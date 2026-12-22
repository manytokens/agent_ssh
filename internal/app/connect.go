package app

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"agent_ssh/internal/audit"
	"agent_ssh/internal/platform"
	"agent_ssh/internal/tunnel"
)

// rotate moves a log that has grown large aside before the service opens it.
func rotate(path string) {
	if st, err := os.Stat(path); err == nil && st.Size() > audit.MaxSize {
		_ = os.Rename(path, path+".1")
	}
}

// patience limits the wait for the first connection. Each PTY fallback that an
// attempt turns to extends it once.
type patience struct {
	display  *display
	tunnel   tunnel.Config // with the way that is known to the user as Fallback
	deadline time.Time
	tried    map[string]bool
	started  bool
	attempt  int // whose fallbacks beside the preferred way are counted in beside
	beside   int
}

func newPatience(c tunnel.Config, d *display) *patience {
	// The next attempt follows about a second after the last.
	return &patience{display: d, tunnel: c, deadline: time.Now().Add(c.AttemptTime() + 2*time.Second), tried: map[string]bool{c.Fallback: true}}
}

// over also tells the user when the tunnel starts with a fallback or turns to
// one, and why.
func (p *patience) over(s Status) bool {
	if s.Attempt != 0 { // else no attempt yet, or no answer from the service
		if !p.started && p.tunnel.Fallback != "" {
			p.display.notice(busy, p.tunnel.StartMessage(), "")
		}
		p.started = true
		p.tell(s)
	}
	p.display.wait(p.tunnel, s)
	return time.Now().After(p.deadline)
}

func (p *patience) tell(s Status) {
	if s.Attempt != p.attempt {
		p.attempt, p.beside = s.Attempt, 0
	}
	if s.Phase == "online" && p.beside > 0 {
		p.display.notice(good, tunnel.WonMessage(s.Fallback), "")
		p.tunnel.Fallback, p.beside = s.Fallback, 0
	}
	if s.Fallback != p.tunnel.Fallback {
		p.display.notice(warn, tunnel.FallbackMessage(s.Fallback), s.LastError)
		p.tunnel.Fallback = s.Fallback
		p.extend(s.Fallback)
	}
	for ; p.beside < len(s.Beside); p.beside++ {
		p.display.notice(warn, tunnel.BesideMessage(s.Beside[p.beside]), "")
		p.extend(s.Beside[p.beside])
	}
}

func (p *patience) extend(way string) {
	if !p.tried[way] {
		p.tried[way] = true
		c := p.tunnel
		c.Fallback = way
		p.deadline = time.Now().Add(c.AttemptTime() + 4*time.Second)
	}
}

// A normal SSH session owns its service in the same process. Only explicit
// start/--no-shell detaches a persistent daemon.
func connect(opts Options) error {
	if err := platform.OwnSession(); err != nil {
		return fmt.Errorf("own SSH session processes: %w", err)
	}
	if err := os.MkdirAll(opts.StateDir, 0700); err != nil {
		return err
	}
	logPath := filepath.Join(opts.StateDir, "assh.log")
	rotate(logPath)
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	done := make(chan struct{})
	var serviceErr error
	go func() {
		serviceErr = runContext(ctx, opts, log)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	display := newDisplay()
	defer display.stop()
	patience := newPatience(opts.Tunnel, display)
	for {
		select {
		case <-done:
			return serviceErr
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			s, err := getStatus(opts.StateDir)
			if patience.over(s) {
				if err == nil && s.LastError != "" {
					return fmt.Errorf("tunnel did not become ready: %s (see %s)", s.LastError, logPath)
				}
				return fmt.Errorf("tunnel did not become ready; inspect %s", logPath)
			}
			if err != nil || s.PID != os.Getpid() || s.Phase != "online" {
				continue
			}
			c := opts.Tunnel
			display.connected(s, c, true)
			c.Welcome = display.welcome(s)
			c.ForwardAgent, c.HostKey = s.AgentEndpoint, s.HostKey
			c.RemotePort, c.AgentSocket, c.Fallback = s.RemotePort, s.AgentSocket, s.Fallback
			// An explicit stop also ends the interactive login.
			loginCtx, stopLogin := context.WithCancel(ctx)
			defer stopLogin()
			go func() {
				select {
				case <-done:
					stopLogin()
				case <-loginCtx.Done():
				}
			}()
			return loginContext(loginCtx, c)
		}
	}
}
