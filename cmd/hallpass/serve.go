package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/mbriggs/hallpass/internal/audit"
	"github.com/mbriggs/hallpass/internal/broker"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/proxy"
	"github.com/mbriggs/hallpass/internal/sshgate"
	"github.com/mbriggs/hallpass/internal/system"
)

// A profile gets fewer connections than the top level. Each SSH one can hold
// 10 MB of buffers, and hallpass.service counts them all against one limit.
const (
	profileSSHConns = 8
	profileGHConns  = 32
	profileConns    = 16
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", config.Path, "config file")
	// Whoever starts serve picks its state dir, as with --config. The
	// installed broker's command line is in its root-owned service unit,
	// which never sets it, so the ledger commands find the same file.
	stateDir := fs.String("state-dir", config.StateDir(), "directory for the branch ledgers and the push spool")
	fs.Parse(args)

	handler := slog.NewJSONHandler(system.LogOutput(), &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr})
	log := slog.New(handler)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	creds := broker.LoadCreds(cfg)
	// Each server clones what it needs of these.
	defer creds.Close()
	for name, p := range creds.Problems {
		log.Error("credential didn't load", "credential", name, "problem", p)
	}

	// The spool is in the state dir because the Linux unit lets the broker
	// write only there, and its private /tmp may be memory.
	spoolDir := *stateDir + "/spool"
	spool, err := sshgate.OpenSpool(spoolDir, sshgate.MaxSpool)
	if err != nil {
		log.Error("push spool didn't open; pushes that carry commits will be refused", "dir", spoolDir, "err", err)
	}
	self, _ := os.Executable()
	sh := &shared{
		stateDir: *stateDir, handler: handler, creds: creds, binary: fileHash(self),
		spool: spool, packChecks: make(chan struct{}, 1), fetches: make(chan struct{}, 16), rates: &proxy.Rates{}, account: broker.NewAccount(),
	}
	if err := broker.Sweep(cfg, config.ProfilesDir(), sh.stateDir+"/profiles"); err != nil {
		return err
	}

	var services []*service
	closeAll := sync.OnceFunc(func() {
		for _, s := range services {
			s.stop()
		}
	})
	defer func() {
		closeAll()
		for _, s := range services {
			s.close()
		}
	}()
	add := func(c *config.Config, name string) error {
		s, err := sh.newService(c, name)
		if err != nil {
			if name != "" {
				err = fmt.Errorf("profile %s: %w", name, err)
			}
			return err
		}
		services = append(services, s)
		return nil
	}
	if err := add(cfg, ""); err != nil {
		return err
	}
	for _, p := range cfg.Profiles {
		c, err := cfg.ForProfile(p.Name)
		if err != nil {
			return err
		}
		// Whatever is wrong with one profile's sockets, like a directory
		// that something else made, the others still need the broker.
		if err := add(c, p.Name); err != nil {
			log.Error("a profile's sockets didn't open; its agents can't use hallpass", "hallpass_profile", p.Name, "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		closeAll()
	}()
	errs := make(chan error, 3*len(services))
	for _, s := range services {
		go func() { errs <- s.gate.Serve(s.sshLn) }()
		go func() { errs <- s.px.ServeGH(s.ghLn) }()
		go func() { errs <- s.ctl.Serve(s.ctlLn) }()
	}
	log.Info("serving", "token", len(creds.Token) > 0, "ssh", creds.SSH != nil, "signing", creds.Signing != nil, "aws", len(cfg.AWS), "repos", len(cfg.Repos), "profiles", len(cfg.Profiles))
	var firstErr error
	for range cap(errs) {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
		}
		closeAll()
	}
	return firstErr
}

// shared is what the top level's servers and every profile's have in common:
// the credentials to choose from, and the limits that hold for them together.
type shared struct {
	stateDir   string
	handler    slog.Handler
	creds      broker.Creds
	binary     string
	spool      *sshgate.Spool
	packChecks chan struct{}
	fetches    chan struct{}
	rates      *proxy.Rates
	account    *broker.Account
}

// service is the servers behind one set of sockets. They hold one policy, so
// the socket a request arrives on decides what it may do.
type service struct {
	px   *proxy.Server
	gate *sshgate.Server
	ctl  *broker.Server

	ctlLn, ghLn, sshLn net.Listener
}

// newService makes the servers for cfg and binds their sockets. profile is ""
// for the top level.
func (sh *shared) newService(cfg *config.Config, profile string) (_ *service, err error) {
	s := &service{}
	defer func() {
		if err != nil {
			s.stop()
			s.close()
		}
	}()
	// A profile's agents see only their own refusals counted.
	counts := new(audit.Counters)
	log := slog.New(slog.NewMultiHandler(counts, sh.handler))
	ledger := sh.stateDir + "/branches.jsonl"
	pxOpts := proxy.Options{Rates: sh.rates}
	limits := sshgate.Limits{}
	if profile != "" {
		log = log.With("hallpass_profile", profile)
		dir := profileState(sh.stateDir, profile)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		ledger = dir + "/branches.jsonl"
		pxOpts.Conns, limits.Conns = profileGHConns, profileSSHConns
	}
	creds := sh.creds.For(cfg)
	permitted := func(p peer.Peer) bool { return p.Permitted(cfg.UIDs) }

	pxOpts.Config, pxOpts.Token, pxOpts.Log, pxOpts.Permitted = cfg, creds.Token, log, permitted
	if s.px, err = proxy.NewServer(pxOpts); err != nil {
		return nil, err
	}
	gateOpts := sshgate.Options{
		Config:     cfg,
		Signer:     creds.SSH,
		OwnPR:      s.px.OwnPR,
		Ledger:     sshgate.OpenLedger(ledger),
		Spool:      sh.spool,
		PackChecks: sh.packChecks,
		Fetches:    sh.fetches,
		Limits:     limits,
		Log:        log,
		Permitted:  permitted,
		HostKeys:   cfg.SSHHostKeys,
		GitURL:     cfg.GitURL,
	}
	if cfg.SSHAddr != "" {
		gateOpts.Addrs = []string{cfg.SSHAddr}
	}
	if len(creds.Token) > 0 {
		gateOpts.CurrentName = s.px.CurrentName
	}
	if s.gate, err = sshgate.NewServer(gateOpts); err != nil {
		return nil, err
	}
	ctlOpts := broker.Options{
		Refusals: counts.Snapshot,
		Config:   cfg,
		Creds:    creds,
		Account:  sh.account,
		Log:      log,
		Version:  version,
		Binary:   sh.binary,
	}
	if profile != "" {
		ctlOpts.Conns = profileConns
	}
	if creds.SSH != nil {
		ctlOpts.SSHCheck = s.gate.Check
	}
	if s.ctl, err = broker.NewServer(ctlOpts); err != nil {
		return nil, err
	}

	for name, ln := range map[string]*net.Listener{"hallpass": &s.ctlLn, "gh": &s.ghLn, "ssh": &s.sshLn} {
		if profile == "" {
			*ln, err = broker.Listen(name, config.ServerSocket(name))
		} else {
			// Never one systemd passed in: those are the top level's.
			*ln, err = broker.ListenProfile(config.ProfileSocket(profile, name))
		}
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

// stop closes the sockets, which ends the servers.
func (s *service) stop() {
	for _, ln := range []net.Listener{s.ctlLn, s.ghLn, s.sshLn} {
		if ln != nil {
			ln.Close()
		}
	}
}

// close wipes the servers' copies of the credentials.
func (s *service) close() {
	if s.px != nil {
		s.px.Close()
	}
	if s.ctl != nil {
		s.ctl.Close()
	}
}

// profileState is where the broker keeps a profile's branch ledger.
func profileState(stateDir, profile string) string { return stateDir + "/profiles/" + profile }
