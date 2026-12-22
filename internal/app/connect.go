package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
	deadline time.Time     // none for a connection that has worked
	tried    map[string]bool
	started  bool
	attempt  int // whose fallbacks beside the preferred way are counted in beside
	beside   int
	attempts int // before this connection
}

func newPatience(c tunnel.Config, d *display) *patience {
	// The next attempt follows about a second after the last.
	return &patience{display: d, tunnel: c, deadline: time.Now().Add(c.AttemptTime() + 2*time.Second), tried: map[string]bool{c.Fallback: true}}
}

// again returns the patience for connecting again, after s.
func (p *patience) again(s Status) *patience {
	return &patience{display: p.display, tunnel: p.tunnel, started: true, attempt: s.Attempt, attempts: s.Attempt}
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
	s.Attempt = max(0, s.Attempt-p.attempts)
	p.display.wait(p.tunnel, s)
	return !p.deadline.IsZero() && time.Now().After(p.deadline)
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
	if !p.deadline.IsZero() && !p.tried[way] {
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
	service, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	probe := make(chan struct{}, 1)
	opts.Tunnel.Probe = probe
	done := make(chan struct{})
	var serviceErr error
	go func() {
		serviceErr = runContext(service, opts, log)
		close(done)
	}()
	defer func() { cancel(); <-done }()
	// An explicit stop also ends the interactive login.
	ctx, stop := context.WithCancel(service)
	defer stop()
	go func() { <-done; stop() }()
	err = logins(ctx, opts, logPath, probe)
	if errors.Is(err, context.Canceled) && service.Err() == nil {
		<-done
		return serviceErr
	}
	return err
}

// awaitTunnel waits until the tunnel is online and, in the caller's eyes, ready.
func awaitTunnel(ctx context.Context, opts Options, logPath string, p *patience, ready func(Status) bool) (Status, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return Status{}, ctx.Err()
		case <-ticker.C:
			s, err := getStatus(opts.StateDir)
			if p.over(s) {
				if err == nil && s.LastError != "" {
					return s, fmt.Errorf("tunnel did not become ready: %s (see %s)", s.LastError, logPath)
				}
				return s, fmt.Errorf("tunnel did not become ready; inspect %s", logPath)
			}
			if err == nil && s.PID == os.Getpid() && s.Phase == "online" && ready(s) {
				return s, nil
			}
		}
	}
}

// logins runs the interactive login. On a terminal, one that has lost its
// connection is repeated until the user quits. Input that is not typed must not
// go on in another shell.
func logins(ctx context.Context, opts Options, logPath string, probe chan<- struct{}) error {
	display := newDisplay()
	defer display.stop()
	c := opts.Tunnel
	terminal, repeat := platform.SaveTerminal()
	if repeat {
		c.LoginID = tunnel.NewID()
	}
	p := newPatience(c, display)
	s, err := awaitTunnel(ctx, opts, logPath, p, func(Status) bool { return true })
	if err != nil {
		return err
	}
	display.connected(s, c, true)
	var began, lost time.Time // of the last login that has lasted
	var delay time.Duration
	for {
		c.ForwardAgent, c.HostKey = s.AgentEndpoint, s.HostKey
		c.RemotePort, c.AgentSocket, c.Fallback = s.RemotePort, s.AgentSocket, s.Fallback
		c.Welcome = display.welcome(s)
		start := time.Now()
		reason, err := login(ctx, c, terminal)
		if reason == "" || ctx.Err() != nil {
			return err
		}
		if lost.IsZero() || time.Since(start) > time.Minute {
			began, lost, delay = start, time.Now(), 0
		}
		display.lost(reason)
		s, err = reconnect(ctx, opts, logPath, terminal, p, probe, delay)
		if err != nil {
			return err
		}
		display.connectedAgain(s)
		// The relay may have noticed the loss before this computer did.
		c.Return = &tunnel.Return{Lost: time.Since(lost) + 2*time.Minute, Began: time.Since(began)}
		delay = min(max(2*delay, time.Second), 30*time.Second)
	}
}

// reconnect waits, for the given time at least, until another login can work.
// The tunnel is a connection of its own: it is fit once it has answered after
// the loss of the login, or has connected again.
func reconnect(ctx context.Context, opts Options, logPath string, terminal *platform.Terminal, p *patience, probe chan<- struct{}, delay time.Duration) (Status, error) {
	accept := terminal.Ignore()
	defer accept()
	earliest := time.Now().Add(delay)
	before, _ := getStatus(opts.StateDir)
	select {
	case probe <- struct{}{}:
	default: // one is due already
	}
	return awaitTunnel(ctx, opts, logPath, p.again(before), func(s Status) bool {
		return time.Now().After(earliest) && (s.Reconnects != before.Reconnects || !s.Metrics.ProbeAt.Equal(before.Metrics.ProbeAt))
	})
}

// login runs native ssh directly on this terminal, exactly as a plain ssh login
// would: no pseudo console in between and no filtered output. The assh
// environment arrives with the session command (see LoginArgs). If the
// connection was lost, it returns ssh's message about that. For this, what ssh
// itself says passes through here; the session's output does not.
func login(ctx context.Context, c tunnel.Config, terminal *platform.Terminal) (lost string, err error) {
	cmd := exec.CommandContext(ctx, c.SSH, c.LoginArgs()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	messages := &tunnel.Tail{Out: os.Stderr}
	if terminal != nil {
		cmd.Stderr = messages
		cmd.WaitDelay = time.Second // a jump host's ssh may end later
		defer terminal.Restore()
	}
	stop, err := platform.StartInteractive(cmd)
	if err != nil {
		return "", err
	}
	defer stop()
	err = cmd.Wait()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}
	var exit *exec.ExitError
	// On Windows, the status -1 of ssh stays what it is in 32 bits.
	if errors.As(err, &exit) && exit.ExitCode()&255 == 255 {
		lost = tunnel.Lost(messages.String())
	}
	return lost, err
}
