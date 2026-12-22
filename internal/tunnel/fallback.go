package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"agent_ssh/internal/platform"
)

// An sshd marks what it sends for a port forward, for a jump, or for a session
// without a terminal, as low priority (IPQoS cs1), and some networks drop all
// of that. No option of the client changes it. The fallback therefore carries
// the connection inside another one, which has nothing but a terminal session
// (marked as interactive) that connects it to the relay's sshd with nc or Bash.
// Which server's packets get lost is unknown, so it is tried on the last jump
// host and on the relay itself (see race).
const (
	viaJump  = "jump"
	viaRelay = "relay"
)

// ProxyVerb is the assh command that OpenSSH starts as ProxyCommand.
const ProxyVerb = "__pty_proxy"

const proxyMarker = "ASSH_PTY_READY"

// FallbackMemory is how long after the normal connection got no answer a start
// begins with the fallback that worked instead. Then the network gets a new chance.
const FallbackMemory = 24 * time.Hour

// FirstFallback is the fallback for a start: the remembered one, if any.
func (c Config) FirstFallback(remembered string) string {
	if remembered == viaRelay {
		return viaRelay
	}
	return c.fallbacks()[0]
}

// FallbackWay tells where the PTY connection runs, or nothing without one.
func (c Config) FallbackWay() string {
	switch c.Fallback {
	case viaJump:
		return "through the jump host"
	case viaRelay:
		return "to the relay"
	}
	return ""
}

// JumpHosts are the names of the jump hosts, without users.
func (c Config) JumpHosts() (hosts []string) {
	if c.Jump == "" || c.Jump == "none" {
		return nil
	}
	for _, host := range strings.Split(c.Jump, ",") {
		hosts = append(hosts, strings.TrimPrefix(host[strings.LastIndex(host, "@")+1:], "ssh://"))
	}
	return hosts
}

// StartMessage tells that a start uses a fallback at once, and why.
func (c Config) StartMessage() string {
	way := " " + c.FallbackWay()
	if c.PTY {
		return "starting with a PTY connection" + way + ", as --pty asks"
	}
	const minute = "2006-01-02 15:04"
	return "starting with the PTY connection" + way + " that worked last time (the normal connection timed out at " +
		c.Failed.Local().Format(minute) + " and is tried first again after " + c.Failed.Add(FallbackMemory).Local().Format(minute) + ")"
}

// FallbackMessage tells that the next attempt prefers another way.
func FallbackMessage(next string) string {
	if next == "" {
		return "the PTY connection did not work; trying the normal connection"
	}
	return "connection timed out; falling back to a PTY connection " + Config{Fallback: next}.FallbackWay()
}

// BesideMessage tells that an attempt which takes long also uses a fallback.
func BesideMessage(way string) string {
	return "no connection yet; falling back to a PTY connection " + Config{Fallback: way}.FallbackWay() + " as well"
}

// WonMessage tells which of several ways an attempt has connected.
func WonMessage(way string) string {
	if way == "" {
		return "the normal connection was the first to work and is used"
	}
	return "the PTY connection " + Config{Fallback: way}.FallbackWay() + " was the first to work and is used"
}

// fellSilent reports a normal connection that got online and then lost its
// answers, as where low priority packets get lost. One that has worked for long
// has more likely met a sleeping computer or another network. It is then still
// the preferred way, which costs little as the fallbacks soon follow beside it.
func fellSilent(message string, online time.Duration) bool {
	return silent(message) && online < 10*time.Minute
}

// Lost returns the message with which a login's ssh told, on its standard error,
// that it has lost the connection or got none, or nothing if the login ended in
// another way. The exit status 255 alone does not tell: the relay's shell can
// end with it, and so does ssh for the escape sequence "~.", but then the last
// message is just "Connection to HOST closed."
func Lost(messages string) string {
	lines := strings.FieldsFunc(messages, func(r rune) bool { return r == '\r' || r == '\n' })
	for _, line := range lines[max(0, len(lines)-4):] {
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "channel ") && // a port forward
			slices.ContainsFunc(lostMessages, func(m string) bool { return strings.Contains(lower, m) }) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// Unconnected reports a message of Lost about a login that has not even begun.
func Unconnected(message string) bool {
	message = strings.ToLower(message)
	return slices.ContainsFunc([]string{"connect to host", "could not resolve hostname", "banner exchange", "kex_exchange_identification", "pty fallback:"},
		func(m string) bool { return strings.Contains(message, m) })
}

var lostMessages = []string{"closed by remote host", "not responding", "timed out", "read from remote host", "send disconnect", "broken pipe",
	"connection reset", "connection refused", "connection closed by", "connection abort", "no route to host", "network is unreachable", "network is down", "host is down",
	"could not resolve hostname", "kex_exchange_identification", "banner exchange", "pty fallback:"}

// silent reports an attempt that ended because no answer came: at connecting,
// in the banner exchange, before readiness or to ServerAliveInterval.
func silent(message string) bool {
	message = strings.ToLower(message)
	return strings.Contains(message, "timed out") || strings.Contains(message, "not responding")
}

// proxyArgs is the ProxyCommand of a fallback connection. It replaces the
// user's ProxyJump, which OpenSSH does not accept beside it (see isJump).
func (c Config) proxyArgs() []string {
	if c.Fallback == "" {
		return nil
	}
	// The outer connection carries the terminal session and nothing else.
	args := []string{c.SSH, "-tt", "-e", "none", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "SessionType=default", "-o", "RemoteCommand=none",
		"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no", "-o", "ControlMaster=no", "-o", "ControlPath=none"}
	timeout := []string{"-o", fmt.Sprintf("ConnectTimeout=%d", c.ConnectTimeout)}
	if c.Fallback == viaRelay {
		outer := c
		outer.Fallback = ""
		args = append(append(args, timeout...), outer.ConnectionArgs()...)
	} else {
		// As for ProxyJump, only the configuration file also applies to the jump host.
		c.without(func(flag byte, value string) bool {
			if flag == 'F' {
				args = append(args, "-F", value)
			}
			return false
		})
		args = append(args, timeout...)
		last := c.Jump
		if i := strings.LastIndexByte(last, ','); i >= 0 {
			args, last = append(args, "-J", last[:i]), last[i+1:]
		}
		if !strings.HasPrefix(last, "ssh://") {
			last = "ssh://" + last
		}
		args = append(args, last)
	}
	data, _ := json.Marshal(args)
	program := strings.ReplaceAll(c.Proxy, "%", "%%")
	if runtime.GOOS != "windows" {
		program = shellQuote(program)
	} else if strings.Contains(program, " ") {
		program = `"` + program + `"`
	}
	target := " %h %p"
	if c.Fallback == viaRelay {
		target = "" // the address at which the relay's sshd was reached
	}
	return []string{"-o", "ProxyCommand=" + program + " " + ProxyVerb + " " + base64.RawURLEncoding.EncodeToString(data) + target}
}

func isJump(flag byte, _ string) bool { return flag == 'J' }

// proxyCommand runs in the terminal session. The marker follows once the
// terminal passes bytes unchanged; anything sent earlier would be echoed.
func proxyCommand(target []string) string {
	address := "set -- $SSH_CONNECTION; h=$3 p=$4"
	if len(target) == 2 {
		address = "h=" + shellQuote(target[0]) + " p=" + shellQuote(target[1])
	}
	return "exec sh -c " + shellQuote("stty raw -echo || exit 1; "+address+"; echo "+proxyMarker+`
command -v nc >/dev/null && exec nc "$h" "$p"
exec bash -c 'exec 3<>"/dev/tcp/$0/$1" || exit 1; cat <&3 & exec cat >&3' "$h" "$p"`)
}

// RunProxy is the ProxyCommand process: it starts the outer connection, waits
// for its terminal and then passes bytes in both directions.
func RunProxy(ctx context.Context, args []string, in io.Reader, out, diagnostics io.Writer) error {
	if len(args) != 1 && len(args) != 3 {
		return errors.New("internal command: bad arguments")
	}
	var command []string
	data, err := base64.RawURLEncoding.DecodeString(args[0])
	if err == nil {
		err = json.Unmarshal(data, &command)
	}
	if err != nil || len(command) == 0 {
		return errors.New("internal command: bad arguments")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], append(command[1:], proxyCommand(args[1:]))...)
	// OpenSSH for Windows describes its descriptors to the program it starts,
	// here assh, in this variable. The next ssh would take them for its own.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return strings.HasSuffix(name, "_POSIX_FD_STATE")
	})
	cmd.Stderr = diagnostics
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	// Windows ends this process without notice, and then the job ends ssh.
	stop, err := platform.StartInteractive(cmd)
	if err != nil {
		return err
	}
	defer stop()
	reader := bufio.NewReader(stdout)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err = cmd.Wait(); err == nil {
				err = errors.New("the terminal session ended")
			}
			return fmt.Errorf("PTY fallback: %w", err)
		}
		if line = strings.TrimSpace(line); line == proxyMarker {
			break
		} else if line != "" {
			fmt.Fprintln(diagnostics, line)
		}
	}
	go func() {
		// A terminal session does not end with its input.
		defer cancel()
		_, _ = io.Copy(stdin, in)
	}()
	_, _ = io.Copy(out, reader)
	cancel()
	_ = cmd.Wait()
	return nil
}
