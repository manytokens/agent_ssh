// Package tunnel delegates transport and authentication to native OpenSSH.
package tunnel

import (
	"bufio"
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agent_ssh/internal/platform"
)

const (
	readyMarker = "ASSH_READY_V1"
	echoMarker  = "ASSH_ECHO"
)

type Config struct {
	SSH string `json:"ssh"`
	// Destination only describes the relay (from ssh -G); SSHArgs, the user's
	// OpenSSH arguments exactly as given, name it to OpenSSH.
	Destination string   `json:"destination"`
	SSHArgs     []string `json:"ssh_args"`
	// Effective is a digest of the configuration OpenSSH resolves from
	// SSHArgs (ssh -G); the same settings in another order match.
	Effective      string `json:"effective,omitempty"`
	RemotePort     int    `json:"remote_port"`
	LocalAddress   string `json:"local_address"`
	ConnectTimeout int    `json:"connect_timeout"`
	// Forwards gives the user's port forwards to the tunnel, for a profile
	// without an interactive login (start, run, --no-shell).
	Forwards bool `json:"forwards,omitempty"`
	// PTY starts with a fallback, before the normal connection has failed.
	PTY bool `json:"pty,omitempty"`
	// Welcome is what the login shell prints when it is ready, if not AgentHint.
	Welcome string `json:"-"`
	// Name labels this computer among the tunnels of a relay account.
	Name         string `json:"-"`
	ForwardAgent string `json:"-"`
	HostKey      string `json:"-"`
	// AgentSocket is the tunnel's forwarded agent on the relay when the login
	// starts; relay helpers fall back to it when they cannot look it up.
	AgentSocket string `json:"-"`
	// Previous is the last connection of this profile, which the relay may
	// still hold (see release).
	Previous Session `json:"-"`
	// ID names the connections of this process on the relay.
	ID string `json:"-"`
	// Jump is the ProxyJump that OpenSSH resolves from SSHArgs.
	Jump string `json:"-"`
	// KeepAlive tells that the OpenSSH configuration has a ServerAliveInterval.
	KeepAlive bool `json:"-"`
	// Fallback is viaJump or viaRelay, or empty for a normal connection.
	Fallback string `json:"-"`
	// Failed is when the normal connection last got no answer, if Fallback is
	// remembered from an earlier start.
	Failed time.Time `json:"-"`
	// Proxy is the assh executable, which the fallback runs as ProxyCommand.
	Proxy string `json:"-"`
	// RoundTrip receives the measured time of a message to the relay and back.
	RoundTrip func(time.Duration) `json:"-"`
	// Probe asks for such a message at once. Without an answer to it, the
	// connection counts as lost.
	Probe <-chan struct{} `json:"-"`
	// LoginID names the logins of this process on the relay, if they are
	// repeated after a lost connection.
	LoginID string `json:"-"`
	// Return makes a repeated login go back to the last one's screen or tmux session.
	Return *Return `json:"-"`
}

// Session identifies a connection that may hold a port of the relay.
type Session struct {
	Port int    `json:"port"`
	ID   string `json:"id"`
}

// OpenSSH's single-letter options (ssh.c getopt string) that take a value.
const sshValueFlags = "bceilmopBDEFIJLOPQRSwW"

// Options that belong to an interactive session rather than to the
// connection: forwarding, terminal, mode and logging destinations. The
// tunnel leaves them to the login, which receives them all.
const sshSessionFlags = "aADEefGLMnNOqQRsStTVwWxXyY"

var sshSessionOptions = map[string]bool{
	"clearallforwardings": true, "controlmaster": true, "controlpath": true, "controlpersist": true,
	"dynamicforward": true, "escapechar": true, "forkafterauthentication": true, "forwardagent": true,
	"forwardx11": true, "forwardx11trusted": true, "localcommand": true, "localforward": true,
	"loglevel": true, "permitlocalcommand": true, "remotecommand": true, "remoteforward": true,
	"requesttty": true, "sessiontype": true, "stdinnull": true, "tunnel": true, "tunneldevice": true,
}

// ConnectionArgs is SSHArgs without session options, for the background
// tunnel (and release): separate connections which must not bind the
// login's forwards (unless Forwards is set), take a terminal or detach.
// Everything else, including options this list does not know, reaches
// OpenSSH unchanged. Like ssh, it reads options before and after the
// destination; the first argument after the destination starts the remote
// command, which is kept for OpenSSH to reject (assh supplies RemoteCommand).
func (c Config) ConnectionArgs() []string {
	args, _ := c.connectionArgs()
	return args
}

// connectionArgs also reports whether options may still follow the result,
// that is, whether it ends without "--" or a remote command.
func (c Config) connectionArgs() ([]string, bool) {
	return c.without(func(flag byte, value string) bool {
		return c.session(flag, value) || c.Fallback != "" && isJump(flag, value)
	})
}

// without is SSHArgs less the options that skip selects.
func (c Config) without(skip func(flag byte, value string) bool) ([]string, bool) {
	var args []string
	positional := 0
	for i := 0; i < len(c.SSHArgs); i++ {
		arg := c.SSHArgs[i]
		if arg == "--" || positional > 0 && !strings.HasPrefix(arg, "-") {
			return append(args, c.SSHArgs[i:]...), false
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional++
			args = append(args, arg)
			continue
		}
		for j := 1; j < len(arg); j++ {
			flag := arg[j]
			if !strings.ContainsRune(sshValueFlags, rune(flag)) {
				if !skip(flag, "") {
					args = append(args, "-"+string(flag))
				}
				continue
			}
			value := arg[j+1:]
			if value == "" && i+1 < len(c.SSHArgs) {
				i++
				value = c.SSHArgs[i]
			}
			if !skip(flag, value) {
				args = append(args, "-"+string(flag), value)
			}
			break
		}
	}
	return args, true
}

// session reports whether an option (with its value) belongs to the login.
func (c Config) session(flag byte, value string) bool {
	if c.Forwards && strings.ContainsRune("DLR", rune(flag)) {
		return false
	}
	if flag != 'o' {
		return strings.ContainsRune(sshSessionFlags, rune(flag))
	}
	name := optionName(value)
	if c.Forwards && (name == "localforward" || name == "remoteforward" || name == "dynamicforward") {
		return false
	}
	return sshSessionOptions[name]
}

// optionName is the lower-case keyword of an -o value (Key=Value or Key Value).
func optionName(option string) string {
	option = strings.TrimSpace(option)
	if i := strings.IndexAny(option, "= \t"); i >= 0 {
		option = option[:i]
	}
	return strings.ToLower(option)
}

// remoteCommand passes a session command as RemoteCommand, so OpenSSH itself
// rejects a second command given on the command line; '%' would start a token.
func remoteCommand(command string) []string {
	return []string{"-o", "RemoteCommand=" + strings.ReplaceAll(command, "%", "%%")}
}

func (c Config) Args() []string {
	// OpenSSH takes the first value for each option. Connection-owned lifecycle
	// settings precede user options; user options precede heartbeat defaults.
	args := append([]string{"-T"}, c.proxyArgs()...)
	args = append(args,
		"-o", "ForwardAgent="+c.ForwardAgent,
		"-o", "BatchMode=yes",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "ForkAfterAuthentication=no", "-o", "StdinNull=no",
		"-o", "SessionType=default",
		"-o", "StrictHostKeyChecking=yes",
		"-R", fmt.Sprintf("127.0.0.1:%d:%s", c.RemotePort, c.LocalAddress))
	// A POSIX relay account is required. OpenSSH waits for initial forwarding
	// confirmations before requesting this session. cat keeps the session
	// alive without polling or a custom relay service.
	args = append(args, remoteCommand(c.ReadyCommand())...)
	// Without a mark, the request for the session arrives even where low
	// priority packets are lost. The relay's sshd would otherwise hold the port
	// for a connection that has no session by which release could find it.
	defaults := []string{"-o", "IPQoS=none", "-o", fmt.Sprintf("ConnectTimeout=%d", c.connectTimeout())}
	if !c.KeepAlive {
		defaults = append(defaults, "-o", "ServerAliveInterval=15")
	}
	user, open := c.connectionArgs()
	if !open {
		return append(append(args, defaults...), user...)
	}
	return append(append(args, user...), defaults...)
}

// connectTimeout leaves time for the outer connection of a fallback.
func (c Config) connectTimeout() int {
	if c.Fallback != "" {
		return 2 * c.ConnectTimeout
	}
	return c.ConnectTimeout
}

// ProbeTime limits the answer to a Probe. It also suits a slow network that
// repeats lost packets.
func (c Config) ProbeTime() time.Duration { return 3 * c.HeadStart() }

// AttemptTime limits one attempt, from its start to readiness.
func (c Config) AttemptTime() time.Duration {
	return time.Duration(c.connectTimeout()+15) * time.Second
}

type Update struct {
	Phase       string
	Attempt     int
	Error       string
	AgentSocket string
	RemotePort  int
	Fallback    string    // of this connection, or the preferred one of an attempt
	Beside      []string  // the fallbacks that are tried beside it
	Failed      time.Time // the last normal connection without an answer, unless one has got online
	Session     Session
}

// Tail passes messages on and keeps the last of them.
type Tail struct {
	Out  io.Writer
	mu   sync.Mutex
	data string
}

func (t *Tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.data += string(p)
	if len(t.data) > 4096 {
		t.data = t.data[len(t.data)-4096:]
	}
	_, _ = t.Out.Write(p)
	return len(p), nil
}
func (t *Tail) String() string { t.mu.Lock(); defer t.mu.Unlock(); return strings.TrimSpace(t.data) }

func Run(ctx context.Context, c Config, logger *slog.Logger, diagnostics io.Writer, update func(Update)) error {
	attempt := 0
	delay := time.Second
	c.ID = NewID()
	held := map[int]string{c.Previous.Port: c.Previous.ID}
	worked := ""    // the fallback that has connected
	normal := false // the normal connection has connected
	if c.Fallback != "" {
		logger.Info(c.StartMessage())
	}
	automatic := c.RemotePort == 0
	if automatic {
		c.RemotePort = 22222
	}
	for ctx.Err() == nil {
		attempt++
		preferred := c.Fallback
		var beside []string
		connecting := func() {
			update(Update{Phase: "connecting", Attempt: attempt, RemotePort: c.RemotePort, Fallback: preferred, Beside: slices.Clone(beside)})
		}
		connecting()
		var online time.Time
		result := race(ctx, c, diagnostics, func(way string) {
			beside = append(beside, way)
			logger.Warn(BesideMessage(way))
			connecting()
		}, func(way, socket string) {
			// Keep the chosen port across reconnects so exported shell env stays valid.
			automatic = false
			online = time.Now()
			if len(beside) > 0 {
				logger.Info(WonMessage(way))
			}
			c.Fallback, worked = way, way
			if way == "" {
				c.Failed, normal = time.Time{}, true
			} else if preferred == "" && !normal {
				c.Failed = online.UTC()
			}
			held[c.RemotePort] = c.ID
			update(Update{Phase: "online", Attempt: attempt, AgentSocket: socket, RemotePort: c.RemotePort, Fallback: way, Failed: c.Failed, Session: Session{c.RemotePort, c.ID}})
			logger.Info("reverse tunnel online", "relay", c.Destination, "port", c.RemotePort)
		})
		if ctx.Err() != nil {
			return nil
		}
		err := result.err
		msg := "SSH transport exited"
		if err != nil {
			msg = err.Error()
		}
		// turn makes another way the preferred one.
		turn := func(way string) {
			if way != c.Fallback {
				logger.Warn(FallbackMessage(way))
				c.Fallback = way
			}
		}
		refused := forwardingFailed(err, c.RemotePort)
		// Where the normal connection has worked, the next start tries it first.
		if preferred == "" && result.silent && !normal {
			c.Failed = time.Now().UTC()
		}
		if refused && result.unanswered {
			// The relay answers in this way, and not in the preferred one.
			turn(result.way)
			update(Update{Phase: "reconnecting", Attempt: attempt, Error: msg, RemotePort: c.RemotePort, Fallback: c.Fallback, Session: Session{c.RemotePort, c.ID}})
		}
		if !refused || result.unanswered {
			// It may have got the port even if no answer arrived.
			held[c.RemotePort] = c.ID
		}
		if refused && held[c.RemotePort] != "" {
			released, done := release(ctx, c, held[c.RemotePort])
			if done {
				delete(held, c.RemotePort)
			}
			if released {
				logger.Info("ended the lost connection that still held the relay port", "port", c.RemotePort)
				continue
			}
		}
		if automatic && refused {
			if c.RemotePort >= 22285 {
				return fmt.Errorf("automatic relay ports 22222-22285 unavailable: %w", err)
			}
			logger.Info("relay port unavailable; trying next", "port", c.RemotePort)
			c.RemotePort++
			continue
		}
		switch {
		case refused:
		case result.online && c.Fallback == "" && fellSilent(msg, time.Since(online)):
			turn(c.FirstFallback(""))
		case !result.online && c.Fallback != "" && worked == "":
			// A fallback that has connected is kept.
			turn("")
		}
		update(Update{Phase: "reconnecting", Attempt: attempt, Error: msg, RemotePort: c.RemotePort, Fallback: c.Fallback, Session: Session{c.RemotePort, held[c.RemotePort]}})
		if !online.IsZero() && time.Since(online) > 10*time.Second {
			delay = time.Second
		}
		logger.Warn("tunnel disconnected; retrying", "error", msg, "delay", delay)
		timer := time.NewTimer(delay + time.Duration(rand.Int64N(int64(delay/4+1))))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if delay < 30*time.Second {
			delay *= 2
			if delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
	}
	return nil
}

func forwardingFailed(err error, port int) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), fmt.Sprintf("remote port forwarding failed for listen port %d", port))
}

// NewID returns a random name for connections or logins.
func NewID() string {
	b := make([]byte, 12)
	_, _ = cryptorand.Read(b)
	return hex.EncodeToString(b)
}

// A relay notices only after hours, if at all, that a computer has gone to
// sleep or changed its network, and until then the dead connection holds the
// port. This command ends that connection's sshd, the parent of the process
// that carries the connection's ID (see ReadyCommand). BusyBox grep has no -z.
func releaseCommand(id string) string {
	return fmt.Sprintf(`for f in /proc/[0-9]*; do
{ read -r a b c p d <"$f/stat" && read -r s <"/proc/$p/comm"; } 2>/dev/null || continue
case $s in sshd*) ;; *) continue;; esac
{ tr '\0' '\n' <"$f/environ"; } 2>/dev/null | grep -qxF ASSH_TUNNEL_ID=%s || continue
kill "$p" || continue
n=0; while [ -d "/proc/$p" ] && [ $n -lt 30 ]; do n=$((n+1)); sleep 0.1; done
echo %s
done; exit 0`, id, releasedMarker)
}

const releasedMarker = "ASSH_RELEASED"

// release reports whether it ended a connection, and whether it could look.
func release(ctx context.Context, c Config, id string) (released, done bool) {
	ctx, cancel := context.WithTimeout(ctx, c.AttemptTime())
	defer cancel()
	args := append([]string{"-T"}, c.proxyArgs()...)
	args = append(args, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes",
		"-o", "ForwardAgent=no", "-o", "SessionType=default", "-o", "ControlMaster=no", "-o", "ControlPath=none")
	args = append(append(args, remoteCommand(releaseCommand(id+"."+strconv.Itoa(c.RemotePort)))...), c.ConnectionArgs()...)
	cmd := exec.Command(c.SSH, args...)
	cmd.Env = c.Env()
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	stop, err := platform.Start(cmd)
	if err != nil {
		return false, false
	}
	defer stop()
	defer context.AfterFunc(ctx, stop)()
	err = cmd.Wait()
	return strings.Contains(out.String(), releasedMarker), err == nil
}

func once(ctx context.Context, c Config, diagnostics io.Writer, ready func(string)) error {
	cmd := exec.Command(c.SSH, c.Args()...)
	cmd.Env = c.Env()
	stderr := &Tail{Out: diagnostics}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	stop, err := platform.Start(cmd)
	if err != nil {
		return err
	}
	defer func() { stop() }()
	readDone := make(chan struct{})
	readyCh := make(chan string, 1)
	echoCh := make(chan string, 1)
	go func() {
		defer close(readDone)
		scanner := bufio.NewScanner(stdout)
		var socket string
		for scanner.Scan() {
			if value, ok := strings.CutPrefix(scanner.Text(), "ASSH_AGENT_SOCKET "); ok {
				socket = value
				continue
			}
			if strings.HasPrefix(scanner.Text(), echoMarker) {
				select {
				case echoCh <- scanner.Text():
				default:
				}
				continue
			}
			if scanner.Text() == readyMarker {
				select {
				case readyCh <- socket:
				default:
				}
			} else {
				fmt.Fprintln(diagnostics, scanner.Text())
			}
		}
	}()
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	timer := time.NewTimer(c.AttemptTime())
	defer timer.Stop()
	// The session's cat returns each line, which measures the connection
	// itself. The next one waits for the last, so a stalled pipe cannot block.
	echo := time.NewTimer(0)
	echo.Stop()
	defer echo.Stop()
	var sent time.Time
	waiting := false
	var probe <-chan struct{}
	unanswered := time.NewTimer(0)
	unanswered.Stop()
	defer unanswered.Stop()
	var result error
	active := true
	for active {
		select {
		case socket := <-readyCh:
			timer.Stop()
			ready(socket)
			echo.Reset(0)
			probe = c.Probe
		case <-echo.C:
			sent, waiting = time.Now(), true
			fmt.Fprintln(stdin, echoMarker)
		case <-probe:
			if !waiting {
				echo.Reset(0)
			}
			unanswered.Reset(c.ProbeTime())
		case <-unanswered.C:
			stop()
			stop = func() {}
			<-wait
			result = errors.New("timed out waiting for an answer of the relay")
			active = false
		case <-echoCh:
			waiting = false
			unanswered.Stop()
			if c.RoundTrip != nil {
				c.RoundTrip(time.Since(sent))
			}
			echo.Reset(30 * time.Second)
		case result = <-wait:
			active = false
		case <-ctx.Done():
			stop()
			stop = func() {}
			result = <-wait
			active = false
		case <-timer.C:
			stop()
			stop = func() {}
			<-wait
			result = errors.New("timed out waiting for relay readiness; relay needs a POSIX shell and TCP forwarding")
			active = false
		}
	}
	<-readDone
	if result != nil {
		return fmt.Errorf("%w: %s", result, stderr.String())
	}
	return nil
}
