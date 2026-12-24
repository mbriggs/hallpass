package main

import (
	"context"
	"flag"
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

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", config.Path, "config file")
	// Whoever starts serve picks its state dir, as with --config. The
	// installed broker's command line is in its root-owned service unit,
	// which never sets it, so the ledger commands find the same file.
	stateDir := fs.String("state-dir", config.StateDir(), "directory for the branch ledger and the push spool")
	fs.Parse(args)

	counts := new(audit.Counters)
	log := slog.New(slog.NewMultiHandler(counts, slog.NewJSONHandler(system.LogOutput(), &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr})))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	creds := broker.LoadCreds(cfg)
	hasToken := len(creds.Token) > 0
	for name, p := range creds.Problems {
		log.Error("credential didn't load", "credential", name, "problem", p)
	}
	self, _ := os.Executable()
	permitted := func(p peer.Peer) bool { return p.Permitted(cfg.UIDs) }

	px, err := proxy.NewServer(proxy.Options{
		Config:    cfg,
		Token:     creds.Token,
		Log:       log,
		Permitted: permitted,
	})
	if err != nil {
		creds.Close()
		return err
	}
	defer px.Close()

	// The spool is in the state dir because the Linux unit lets the broker
	// write only there, and its private /tmp may be memory.
	spoolDir := *stateDir + "/spool"
	spool, err := sshgate.OpenSpool(spoolDir, sshgate.MaxSpool)
	if err != nil {
		log.Error("push spool didn't open; pushes that carry commits will be refused", "dir", spoolDir, "err", err)
	}
	gateOpts := sshgate.Options{
		Config:    cfg,
		Signer:    creds.SSH,
		OwnPR:     px.OwnPR,
		Ledger:    sshgate.OpenLedger(*stateDir + "/branches.jsonl"),
		Spool:     spool,
		Log:       log,
		Permitted: permitted,
		HostKeys:  cfg.SSHHostKeys,
		GitURL:    cfg.GitURL,
	}
	if cfg.SSHAddr != "" {
		gateOpts.Addrs = []string{cfg.SSHAddr}
	}
	if hasToken {
		gateOpts.CurrentName = px.CurrentName
	}
	gate, err := sshgate.NewServer(gateOpts)
	if err != nil {
		creds.Close()
		return err
	}

	ctlOpts := broker.Options{
		Refusals: counts.Snapshot,
		Config:   cfg,
		Creds:    creds,
		Log:      log,
		Version:  version,
		Binary:   fileHash(self),
	}
	if creds.SSH != nil {
		ctlOpts.SSHCheck = gate.Check
	}
	ctl, err := broker.NewServer(ctlOpts)
	// Both px and ctl hold their own cloned copies of the token bytes.
	creds.Close()
	if err != nil {
		return err
	}
	defer ctl.Close()

	var listeners []net.Listener
	listen := func(name string) (net.Listener, error) {
		ln, err := broker.Listen(name, config.Socket(name))
		if err == nil {
			listeners = append(listeners, ln)
		}
		return ln, err
	}
	closeAll := sync.OnceFunc(func() {
		for _, l := range listeners {
			l.Close()
		}
	})
	defer closeAll()
	ctlLn, err := listen("hallpass")
	if err != nil {
		return err
	}
	ghLn, err := listen("gh")
	if err != nil {
		return err
	}
	sshLn, err := listen("ssh")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		closeAll()
	}()
	errs := make(chan error, 3)
	go func() { errs <- gate.Serve(sshLn) }()
	go func() { errs <- px.ServeGH(ghLn) }()
	go func() { errs <- ctl.Serve(ctlLn) }()
	log.Info("serving", "token", hasToken, "ssh", creds.SSH != nil, "signing", creds.Signing != nil, "aws", len(cfg.AWS), "repos", len(cfg.Repos))
	var firstErr error
	for range 3 {
		if err := <-errs; err != nil && firstErr == nil {
			firstErr = err
		}
		closeAll()
	}
	return firstErr
}
