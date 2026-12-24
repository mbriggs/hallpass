package sshgate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// GitHubHostKeys are the keys GitHub publishes at api.github.com/meta. The
// broker talks to nothing else. ssh.github.com:443 presents the same keys.
var GitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

// GitHubAddrs are where GitHub serves SSH, in the order the broker tries
// them: port 22, then port 443 for networks that block 22.
var GitHubAddrs = []string{"github.com:22", "ssh.github.com:443"}

// Check confirms GitHub accepts the key, and says which address it reached.
// GitHub answers a session with no command by greeting the account the key
// belongs to, and then closing it.
func (s *Server) Check() (login, addr string, err error) {
	client, _, addr, err := s.dial(s.limits.FullDial)
	if err != nil {
		return "", "", err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	// Read the channel's streams directly. They work whether or not GitHub
	// answers the shell request before closing, and each has one reader.
	// Sharing one buffer between the session's stdout and stderr copiers
	// raced, and lost the greeting about half the time.
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return "", "", err
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	_ = sess.Shell()
	// "Hi mbriggs! You've successfully authenticated, but GitHub does not
	// provide shell access."
	b, err := io.ReadAll(io.LimitReader(stderr, 4096))
	if err != nil {
		return "", "", err
	}
	msg := string(b)
	if name, _, ok := strings.Cut(strings.TrimPrefix(msg, "Hi "), "!"); ok && strings.HasPrefix(msg, "Hi ") {
		return name, addr, nil
	}
	return "", "", fmt.Errorf("GitHub didn't recognize the key: %s", strings.TrimSpace(msg))
}

// dial connects to the first of the addresses that completes the SSH
// handshake, starting with the one that worked last. It moves on when the
// connection fails, goes silent, or doesn't speak SSH. Once an address has
// presented a host key, its answer stands: a key that doesn't match, or
// GitHub refusing the broker's key, is the error the caller gets.
func (s *Server) dial(idle time.Duration) (*ssh.Client, *idleConn, string, error) {
	if s.sshSigner == nil {
		return nil, nil, "", errors.New("this machine has no SSH key")
	}
	cfg := &ssh.ClientConfig{
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(s.sshSigner)},
		HostKeyAlgorithms: s.hostKeyAlgs,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, pk := range s.pinnedKeys {
				if bytes.Equal(pk.Marshal(), key.Marshal()) {
					return nil
				}
			}
			return errors.New("GitHub's host key doesn't match the keys GitHub publishes")
		},
	}
	addrs := s.order()
	var failed []string
	for i, addr := range addrs {
		timeout := s.limits.FullDial
		if i < len(addrs)-1 {
			timeout = s.limits.QuickDial
		}
		client, upConn, answered, err := handshake(addr, timeout, idle, cfg)
		if err != nil {
			if answered {
				return nil, nil, "", err
			}
			failed = append(failed, err.Error())
			continue
		}
		s.reached(addr)
		return client, upConn, addr, nil
	}
	return nil, nil, "", errors.New(strings.Join(failed, "; "))
}

// handshake connects to addr and runs the SSH handshake within budget, then
// switches the connection to an idle timeout so long transfers keep going while
// silent peers are cut. answered says the address presented a host key before
// err, so err is its verdict on the host key or the broker's key, not a network
// fault another address might avoid.
func handshake(addr string, budget, idle time.Duration, cfg *ssh.ClientConfig) (client *ssh.Client, upConn *idleConn, answered bool, err error) {
	deadline := time.Now().Add(budget)
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", addr)
	if err != nil {
		return nil, nil, false, err
	}
	var presented atomic.Bool
	attempt := *cfg
	attempt.HostKeyCallback = func(host string, remote net.Addr, key ssh.PublicKey) error {
		presented.Store(true)
		return cfg.HostKeyCallback(host, remote, key)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, nil, false, err
	}
	ic := newIdleConn(conn, 0)
	c, chans, reqs, err := ssh.NewClientConn(ic, addr, &attempt)
	if err != nil {
		conn.Close()
		if !presented.Load() {
			err = fmt.Errorf("%s: %w", addr, err)
		}
		return nil, nil, presented.Load(), err
	}
	ic.setIdle(idle)
	return ssh.NewClient(c, chans, reqs), ic, true, nil
}

// order lists the addresses to try, the one that worked last first.
func (s *Server) order() []string {
	addrs := s.addrs
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	i := slices.Index(addrs, last)
	if i <= 0 {
		return addrs
	}
	return append([]string{last}, slices.Delete(slices.Clone(addrs), i, i+1)...)
}

// reached records addr as the one to try first, and logs when that changes.
func (s *Server) reached(addr string) {
	s.mu.Lock()
	changed := s.last != addr
	s.last = addr
	s.mu.Unlock()
	if changed {
		s.log.Info("reaching GitHub over SSH", "addr", addr)
	}
}
