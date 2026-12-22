package localssh

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"agent_ssh/internal/audit"
	"agent_ssh/internal/execsvc"
	"agent_ssh/internal/state"
	"agent_ssh/internal/telemetry"
	"agent_ssh/internal/toolproto"
	"agent_ssh/internal/toolrpc"
	"github.com/jpillora/sshd-lite/sshd"
	"github.com/jpillora/sshd-lite/xssh"
	"golang.org/x/crypto/ssh"
)

func ResolveShell(shell string) (string, error) {
	if shell == "" {
		if runtime.GOOS == "windows" {
			for _, candidate := range []string{"pwsh.exe", "powershell.exe"} {
				if p, err := exec.LookPath(candidate); err == nil {
					return p, nil
				}
			}
			return "", errors.New("PowerShell not found; install PowerShell or set --shell")
		}
		shell = "bash"
	}
	return exec.LookPath(shell)
}

// Start exposes SSH only to local loopback; the OpenSSH process carries it to
// the relay. Both users and commands run as the current OS user.
func Start(ctx context.Context, dir, shell, workdir string, logger *slog.Logger, ephemeral ...ssh.PublicKey) (net.Listener, <-chan error, error) {
	return StartWithTools(ctx, dir, shell, workdir, logger, nil, nil, nil, ephemeral...)
}

// connID names an SSH connection in the audit log by its session ID prefix.
func connID(c ssh.ConnMetadata) string { return hex.EncodeToString(c.SessionID()[:8]) }

// StartWithTools records connections and plain exec commands, and supplies
// connection attribution to the common tool dispatcher for operation auditing.
func StartWithTools(ctx context.Context, dir, shell, workdir string, logger *slog.Logger, handler toolproto.Handler, metrics *telemetry.Metrics, log *audit.Log, ephemeral ...ssh.PublicKey) (net.Listener, <-chan error, error) {
	keys := append([]ssh.PublicKey(nil), ephemeral...)
	if len(keys) == 0 {
		manual, err := state.AgentKeys(dir)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, manual...)
	} else {
		// Only explicit extra keys are additive. Legacy paired remote identities
		// and the user's system agent are not trusted by the new runtime.
		data, err := os.ReadFile(filepath.Join(dir, "authorized_keys"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		if strings.TrimSpace(string(data)) != "" {
			manual, err := state.ParseKeys(data)
			if err != nil {
				return nil, nil, err
			}
			keys = append(keys, manual...)
		}
	}
	key, err := os.ReadFile(filepath.Join(dir, "host_ed25519"))
	if err != nil {
		return nil, nil, err
	}
	outputs := &sessionOutputs{}
	s, err := sshd.NewServer(sshd.Config{
		Shell: shell, WorkDir: workdir, KeyBytes: key, AuthKeys: keys,
		SFTP: true, TCPForwarding: true, NoClientEnv: true, Logger: logger,
		// SFTP transfers and port forwards are audited at connection level.
		ConnectionHandler: func(connCtx context.Context, c *ssh.ServerConn) {
			opened := time.Now()
			log.Write(audit.Entry{Kind: "connect", Conn: connID(c), User: c.User()})
			<-connCtx.Done()
			log.Write(audit.Entry{Kind: "disconnect", Conn: connID(c), User: c.User(), DurationMS: time.Since(opened).Milliseconds()})
		},
		// Authentication signs through the relay's forwarded agent, so a busy
		// tunnel can push the handshake well past sshd-lite's 10s default. The
		// listener is loopback-only; unauthenticated clients come via the relay.
		HandshakeTimeout: 60 * time.Second,
		// OpenSSH sends this when nothing reads its output any more, as in
		// "ssh host yes | head -1"; the command has to be told.
		SessionRequestHandlers: map[string]xssh.SessionRequestHandler{
			"eow@openssh.com": func(sess *xssh.Session, _ *xssh.Request) error { outputs.end(sess); return nil },
		},
		Attach: func(serverCtx context.Context, _ net.Addr) (xssh.ExecHandler, io.Closer, error) {
			return func(sess *xssh.Session, text string) (bool, error) {
				args, reserved, err := toolrpc.Decode(text)
				started := time.Now()
				entry := audit.Entry{Time: started, Conn: connID(sess.Conn()), User: sess.Conn().User()}
				out := outputs.open(sess)
				defer outputs.end(sess)
				size, terminal := terminalSize(sess)
				if !reserved && terminal && handler != nil {
					// "ssh -t host command" asks for a terminal, which run provides.
					args, reserved = []string{"run", "--pty", "--", text}, true
				}
				if !reserved {
					code := execute(serverCtx, sess, text, out)
					entry.Kind, entry.Args, entry.ExitCode, entry.DurationMS = "exec", []string{text}, audit.Code(code), time.Since(started).Milliseconds()
					log.Write(entry)
					return true, nil
				}
				defer sess.Channel.Close()
				if err != nil {
					finish(sess, 2, err)
					return true, nil
				}
				if handler == nil {
					finish(sess, 1, errors.New("agent tools unavailable on this listener"))
					return true, nil
				}
				toolCtx := audit.WithConnection(serverCtx, log, entry.Conn, entry.User)
				if terminal {
					toolCtx = toolproto.WithTerminal(toolCtx, size)
				}
				serveTool(toolCtx, sess, args, handler, out)
				return true, nil
			}, nil, nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if err := announceOpenSSH(s); err != nil {
		return nil, nil, err
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	l = telemetry.Wrap(l, metrics)
	done := make(chan error, 1)
	go func() { done <- s.StartWithContext(ctx, l) }()
	return l, done, nil
}

// announceOpenSSH sets the version the server presents. An OpenSSH client sends
// eow@openssh.com only to a server whose name starts with OpenSSH. sshd-lite has
// no setting for the version, so this reaches into the pinned release.
func announceOpenSSH(s *sshd.Server) error {
	field := reflect.ValueOf(s).Elem().FieldByName("sshConfig")
	if !field.IsValid() || field.Type() != reflect.TypeFor[*ssh.ServerConfig]() {
		return errors.New("sshd-lite no longer has the expected configuration")
	}
	(*(**ssh.ServerConfig)(unsafe.Pointer(field.UnsafeAddr()))).ServerVersion = "SSH-2.0-OpenSSH_assh"
	return nil
}

// sessionOutputs gives each session's stdout an end that a request can close.
type sessionOutputs struct{ sync.Map }

type sessionOutput struct {
	io.Writer
	ended atomic.Bool
}

func (o *sessionOutput) Write(p []byte) (int, error) {
	if o.ended.Load() {
		return 0, io.ErrClosedPipe
	}
	return o.Writer.Write(p)
}
func (s *sessionOutputs) open(sess *xssh.Session) io.Writer {
	out := &sessionOutput{Writer: sess.Channel}
	s.Store(sess, out)
	return out
}
func (s *sessionOutputs) end(sess *xssh.Session) {
	if out, ok := s.LoadAndDelete(sess); ok {
		out.(*sessionOutput).ended.Store(true)
	}
}

// terminalSize returns the terminal of a session whose client asked for one.
func terminalSize(sess *xssh.Session) (toolproto.Terminal, bool) {
	select {
	case size := <-sess.Resizes:
		if len(size) != 8 {
			return toolproto.Terminal{}, false
		}
		t := toolproto.Terminal{Cols: binary.BigEndian.Uint32(size[:4]), Rows: binary.BigEndian.Uint32(size[4:]), Resizes: sess.Resizes}
		for _, kv := range sess.Env {
			if name, ok := strings.CutPrefix(kv, "TERM="); ok {
				t.Name = name
			}
		}
		return t, true
	default:
		return toolproto.Terminal{}, false
	}
}

// serveTool returns the exit code it reported and any non-exit error.
func serveTool(ctx context.Context, sess *xssh.Session, args []string, handler toolproto.Handler, out io.Writer) (int, error) {
	requestCtx, cancel := sessionContext(ctx, sess)
	defer cancel()
	err := handler(requestCtx, args, sess.Channel, out, sess.Channel.Stderr())
	var code toolproto.ExitError
	var pointer *toolproto.ExitError
	if errors.As(err, &code) || errors.As(err, &pointer) {
		finish(sess, toolproto.ExitCode(err), nil)
		return toolproto.ExitCode(err), nil
	}
	finish(sess, toolproto.ExitCode(err), err)
	return toolproto.ExitCode(err), err
}

// sessionContext ends with the session.
func sessionContext(ctx context.Context, sess *xssh.Session) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-sess.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// execute runs a plain exec request and returns its exit code; -1 means the
// client disconnected first and the process tree was stopped.
func execute(ctx context.Context, sess *xssh.Session, text string, out io.Writer) int {
	defer sess.Channel.Close()
	ctx, cancel := sessionContext(ctx, sess)
	defer cancel()
	// Plain "ssh host 'script'" shares the run tool's wrapper and its fixes.
	cmd, cleanup, err := execsvc.ShellCommand(sess.Config().Shell, text, false)
	if err != nil {
		finish(sess, 1, err)
		return 1
	}
	defer cleanup()
	cmd.Dir, cmd.Env = sess.Config().WorkingDirectory, sess.Env
	code, err := execsvc.Run(ctx, cmd, sess.Channel, out, sess.Channel.Stderr())
	if ctx.Err() != nil {
		return -1
	}
	finish(sess, code, err)
	return code
}

func finish(sess *xssh.Session, code int, err error) {
	// A POSIX client keeps the low byte only; a failure must not become 0.
	if code != 0 && code&0xff == 0 {
		code = 1
	}
	if err != nil {
		_, _ = fmt.Fprintln(sess.Channel.Stderr(), "assh:", err)
	}
	_, _ = sess.Channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
}
