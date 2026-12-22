//go:build !windows

package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agent_ssh/internal/toolrpc"
	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

// The relay's sshd of a lost connection is found by the ID that its processes
// carry; the sshd of another one is left alone.
func TestReleaseCommandEndsOnlyTheLostConnection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the relay is Linux")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash unavailable")
	}
	data, err := os.ReadFile(bash)
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), "sshd-session")
	if err := os.WriteFile(fake, data, 0700); err != nil {
		t.Fatal(err)
	}
	start := func(program, id string) *exec.Cmd {
		cmd := exec.Command(program, "-c", "cat; :")
		cmd.Env = append(os.Environ(), "ASSH_TUNNEL_ID="+id)
		in, _ := cmd.StdinPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
		return cmd
	}
	lost, other, noServer := start(fake, "a1.22229"), start(fake, "a1.22228"), start(bash, "a1.22229")
	time.Sleep(300 * time.Millisecond) // cat has started
	// Reap it, as the listener would.
	exited := make(chan error, 1)
	go func() { exited <- lost.Wait() }()
	out, err := exec.Command("sh", "-c", releaseCommand("a1.22229")).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != releasedMarker {
		t.Fatalf("%v %q", err, out)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the lost connection is still there")
	}
	for _, cmd := range []*exec.Cmd{other, noServer} {
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatal("another process was ended", err)
		}
	}
	if out, err = exec.Command("sh", "-c", releaseCommand("b2.22229")).CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("%v %q", err, out)
	}
}

func TestReconnectReleasesItsOldPort(t *testing.T) {
	dir := t.TempDir()
	// The first connection drops, the second finds the port taken until the
	// release has run.
	fake := filepath.Join(dir, "ssh")
	script := `#!/bin/sh
cd '` + dir + `'
case "$*" in
*ASSH_RELEASED*) echo "$*" | grep -q "=$(cat id).22222 " && touch released && echo ASSH_RELEASED; exit 0;;
esac
if [ ! -e first ]; then touch first; echo "$*" | sed -n 's/.*ASSH_TUNNEL_ID=\([0-9a-f]*\)\.22222;.*/\1/p' > id; printf 'ASSH_AGENT_SOCKET /tmp/agent.first\nASSH_READY_V1\n'; sleep 0.3; exit 255; fi
if [ ! -e released ]; then echo 'Error: remote port forwarding failed for listen port 22222' >&2; exit 255; fi
printf 'ASSH_AGENT_SOCKET /tmp/agent.second\nASSH_READY_V1\n'; exec cat
`
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	run := func(c Config, want ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var online []string
		c.SSH, c.SSHArgs, c.ConnectTimeout = fake, []string{"relay"}, 5
		measured := false
		c.RoundTrip = func(d time.Duration) { measured = d > 0; cancel() }
		err := Run(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil)), io.Discard, func(u Update) {
			if u.Phase == "online" {
				if u.RemotePort != 22222 {
					t.Errorf("moved to port %d", u.RemotePort)
				}
				online = append(online, u.AgentSocket)
				if u.AgentSocket == "/tmp/agent.first" {
					measured = false
				}
			}
		})
		if err != nil || !measured || !slices.Equal(online, want) {
			t.Fatalf("error %v, measured %v, online %v", err, measured, online)
		}
	}
	run(Config{}, "/tmp/agent.first", "/tmp/agent.second")
	// The next service of the same profile inherits the lost connection.
	if err := os.Remove(filepath.Join(dir, "released")); err != nil {
		t.Fatal(err)
	}
	id, _ := os.ReadFile(filepath.Join(dir, "id"))
	run(Config{Previous: Session{Port: 22222, ID: strings.TrimSpace(string(id))}}, "/tmp/agent.second")
}

// When no answer comes, the next attempt uses a PTY. It is kept once it has
// worked, and given up for a relay that is not reached that way either.
func TestSilenceFallsBackToPTY(t *testing.T) {
	online := `printf 'ASSH_AGENT_SOCKET /tmp/agent.1\nASSH_READY_V1\n'`
	fail := func(message string) string { return "echo '" + message + "' >&2; exit 255" }
	timeout := fail("Timeout, server relay not responding.")
	earlier := time.Now().Add(-time.Hour)
	for name, tc := range map[string]struct {
		jump     string
		attempts []string
		calls    string
		online   []string
		start    string    // the first attempt's fallback
		failed   time.Time // remembered with it
		recorded string    // the failure reported at the end: none, earlier or now
	}{
		"kept": {"", []string{timeout, online + "; sleep 0.3; " + timeout, fail("Connection timed out during banner exchange"), online + "; exec cat"},
			"plain relay relay relay", []string{"relay", "relay"}, "", time.Time{}, "now"},
		"given up": {"", []string{online + "; sleep 0.3; " + fail("client_loop: send disconnect: Broken pipe"), timeout, fail("PTY fallback: exit status 1"), online + "; exec cat"},
			"plain plain relay plain", []string{"", ""}, "", time.Time{}, "none"},
		"jump": {"a,b", []string{timeout, timeout, online + "; exec cat"}, "plain jump relay", []string{"relay"}, "", time.Time{}, "now"},
		// A start from memory does not renew it; only the normal connection does.
		"remembered":            {"a", []string{online + "; sleep 0.3; " + timeout, online + "; exec cat"}, "relay relay", []string{"relay", "relay"}, viaRelay, earlier, "earlier"},
		"remembered, jump gone": {"a", []string{fail("PTY fallback: exit status 1"), online + "; exec cat"}, "jump relay", []string{"relay"}, viaJump, earlier, "earlier"},
		"remembered, healed":    {"", []string{timeout, online + "; exec cat"}, "relay plain", []string{""}, viaRelay, earlier, "none"},
		"remembered, both fail": {"", []string{timeout, timeout, online + "; exec cat"}, "relay plain relay", []string{"relay"}, viaRelay, earlier, "now"},
		"requested":             {"a", []string{online + "; exec cat"}, "jump", []string{"jump"}, viaJump, time.Time{}, "none"},
		// The normal connection works here, so the next start begins with it.
		"silent later": {"", []string{online + "; sleep 0.3; " + timeout, online + "; exec cat"}, "plain relay", []string{"", "relay"}, "", time.Time{}, "none"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			script := "#!/bin/sh\ncd '" + dir + "'\ncase \"$*\" in *" + ProxyVerb + "*%h\\ %p*) echo jump;; *" + ProxyVerb + "*) echo relay;; *) echo plain;; esac >> calls\ncase \"$(wc -l < calls | tr -d ' ')\" in\n"
			for i, attempt := range tc.attempts {
				script += fmt.Sprintf("%d) %s;;\n", i+1, attempt)
			}
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script+"esac\n"), 0700); err != nil {
				t.Fatal(err)
			}
			// Only now: a program that another test starts meanwhile would inherit
			// the open script, which cannot be executed then ("text file busy").
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			var fallbacks []string
			var failed time.Time
			c := Config{SSH: filepath.Join(dir, "ssh"), Proxy: "assh", Jump: tc.jump, SSHArgs: []string{"relay"}, ConnectTimeout: 5, Fallback: tc.start, Failed: tc.failed}
			err := Run(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil)), io.Discard, func(u Update) {
				if u.Phase == "online" {
					failed = u.Failed
					if fallbacks = append(fallbacks, u.Fallback); len(fallbacks) == len(tc.online) {
						cancel()
					}
				}
			})
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if got := strings.Join(strings.Fields(string(calls)), " "); err != nil || got != tc.calls || !slices.Equal(fallbacks, tc.online) {
				t.Fatalf("%v %q %q", err, got, fallbacks)
			}
			recorded := "none"
			if failed.Equal(earlier) {
				recorded = "earlier"
			} else if time.Since(failed) < time.Minute {
				recorded = "now"
			}
			if recorded != tc.recorded {
				t.Fatalf("normal connection failed at %v, want %s", failed, tc.recorded)
			}
		})
	}
}

func TestRelayHelperStdinAndTerminal(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash unavailable")
	}
	dir := t.TempDir()
	capture := filepath.Join(dir, "capture")
	// Like ssh, the fake reads its stdin unless told not to.
	fake := "#!/bin/bash\nprintf '%s\\0' \"$@\" >> '" + capture + "'\n[ \"$2\" = -n ] || [ -t 0 ] || cat >/dev/null\nprintf '%s' \"${FAKE_OUTPUT-}\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	c := Config{RemotePort: 22224}
	if err := os.WriteFile(filepath.Join(dir, "rc"), []byte(c.RelayShellScript()), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(script string, terminal bool) (out string, code int, calls [][]string) {
		t.Helper()
		os.Remove(capture)
		cmd := exec.Command(bash, "--noprofile", "--norc", "-c", ". '"+filepath.Join(dir, "rc")+"'; "+script)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "XDG_RUNTIME_DIR=")
		var b []byte
		var err error
		if terminal {
			f, e := pty.Start(cmd)
			if e != nil {
				t.Fatal(e)
			}
			b, _ = io.ReadAll(f)
			err = cmd.Wait()
			f.Close()
		} else {
			b, err = cmd.CombinedOutput()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(capture)
		var call []string
		for _, a := range strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00") {
			call = append(call, a)
			if args, ok, err := toolrpc.Decode(a); ok && err == nil {
				calls, call = append(calls, append([]string{call[0], call[1]}, args...)), nil
			}
		}
		return string(b), code, calls
	}
	// A query inside a loop leaves the list to the loop.
	for _, query := range []string{`fs stat "$f"`, "--json session read id", "info", "clip get", "job log id", "--dry-run run x", "dry-run run --pty x", "run --dry-run x"} {
		if out, code, calls := run(`printf 'a\nb\nc\n' | while read -r f; do assh `+query+`; done`, false); code != 0 || len(calls) != 3 || calls[2][1] != "-n" {
			t.Fatalf("%s: %q %d %q", query, out, code, calls)
		}
	}
	for _, tc := range []struct {
		command  string
		terminal bool
		want     string
	}{
		{"assh", true, "-tt shell --pty"},
		{"assh bash", true, "-tt bash --pty"},
		{"assh run --pty top", true, "-tt run --pty top"},
		{"assh run -- echo --pty", true, "-T run -- echo --pty"},
		{"assh session new --pty", true, "-T session new --pty"},
		{"echo ls | assh", false, "-T shell"},
		{"echo ls | assh bash", false, "-T bash"},
		{"assh --help", false, "-T help"},
		{"IFS=,-; assh run a,b-c", false, "-T run a,b-c"},
		{"set -u; assh dry-run info", false, "-T dry-run info"},
		{"assh run dry-run", false, "-T run dry-run"},
		{"assh run -- echo --dry-run", false, "-T run -- echo --dry-run"},
	} {
		out, code, calls := run(tc.command, tc.terminal)
		if code != 0 || len(calls) != 1 || calls[0][0]+" "+strings.Join(calls[0][2:], " ") != tc.want {
			t.Fatalf("%s: %q %d %q", tc.command, out, code, calls)
		}
	}
	// Only a session that has a terminal gets one when attached.
	for output, want := range map[string]string{`{"pty":true}`: "-tt", `{"pty":false}`: "-T"} {
		if out, code, calls := run("export FAKE_OUTPUT='"+output+"'; assh session attach id", true); code != 0 || len(calls) != 2 || calls[1][0] != want {
			t.Fatalf("%s: %q %d %q", output, out, code, calls)
		}
	}
	if out, code, calls := run(`assh run "$(head -c 120000 /dev/zero | tr '\0' x)"`, false); code != 126 || len(calls) != 0 || !strings.Contains(out, "assh < FILE") {
		t.Fatalf("%q %d %d calls", out, code, len(calls))
	}
}

// Every helper reaches the tunnel that @NAME or @PORT means, with the host key
// and the agent of that tunnel, or none at all.
func TestRelayHelpersAddressDevices(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash unavailable")
	}
	dir, err := os.MkdirTemp("/tmp", "assh-devices-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	key := func(c string) string { return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat(c, 42) + "/" }
	socket := func(port int) string { return filepath.Join(dir, fmt.Sprint("agent ", port)) }
	device := func(port int, env ...string) {
		t.Helper()
		l, err := net.Listen("unix", socket(port))
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("cat")
		cmd.Env = append(env, "SSH_AUTH_SOCK="+socket(port), fmt.Sprint("ASSH_TUNNEL_PORT=", port))
		in, _ := cmd.StdinPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close(); cmd.Wait(); l.Close() })
	}
	published := func(name, c string) []string {
		return []string{"ASSH_TUNNEL_NAME=" + name, "ASSH_TUNNEL_OS=plan9", "ASSH_TUNNEL_HOST_KEY=" + key(c)}
	}
	device(61001, published("this.pc", "A")...)
	device(61002, published("other_pc-2", "B")...)
	device(61003, published("twin", "C")...)
	device(61004, published("twin", "D")...)
	device(61005) // an older assh
	record := "#!/bin/bash\n{ printf '%s\\0' \"${0##*/}\" \"$ASSH_PORT\" \"$ASSH_AGENT_SOCKET\" \"$ASSH_CONNECTION_JSON\" \"$ASSH_SSH_COMMAND\" \"$@\"; } > '" + dir + "/capture'\n"
	for _, tool := range []string{"ssh", "scp", "python3"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(record), 0700); err != nil {
			t.Fatal(err)
		}
	}
	c := Config{RemotePort: 61001, HostKey: key("A") + "\n"}
	// macOS lacks /proc, but its Bash 3.2 can still show that the rest works.
	_, err = os.Stat("/proc/self/environ")
	proc, list := err == nil, ""
	if !proc {
		list = "\n__assh_tunnels() { local p n k o=plan9 s; while IFS='|' read -r p n k; do s='" + dir + "/agent '$p; \"$@\" && return; done <<<\"61001|this.pc|" + key("A") +
			"\n61002|other_pc-2|" + key("B") + "\n61003|twin|" + key("C") + "\n61004|twin|" + key("D") + "\"; return 1; }; export -f __assh_tunnels\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "rc"), []byte(c.RelayShellScript()+list), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(script string) (out string, code int, call []string) {
		t.Helper()
		os.Remove(filepath.Join(dir, "capture"))
		cmd := exec.Command(bash, "--noprofile", "--norc", "-c", "set -u; . '"+filepath.Join(dir, "rc")+"'; "+script+"; s=$?; echo \"after $ASSH_PORT\"; exit $s")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "XDG_RUNTIME_DIR=")
		b, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		// Only this one call was for another device.
		out, ok := strings.CutSuffix(string(b), "after 61001\n")
		if !ok {
			t.Fatalf("%s: %s", script, b)
		}
		if data, err := os.ReadFile(filepath.Join(dir, "capture")); err == nil {
			call = strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
		}
		return out, code, call
	}
	for _, tc := range []struct {
		command, tool string
		port          int
		key, args     string
	}{
		{"assh run 'a  b'", "ssh", 61001, "A", "run|a  b"},
		{"assh @other_pc-2 run 'a  b' \"it's\" $'\\n' '中文 @twin'", "ssh", 61002, "B", "run|a  b|it's|\n|中文 @twin"},
		{"assh @61002 mcp", "ssh", 61002, "B", "mcp"},
		{"assh @61004 session attach id", "ssh", 61004, "D", "session|attach|id"},
		{"echo ls | assh @this.pc", "ssh", 61001, "A", "shell"},
		{"assh @61003 -N -L 1:x:2", "ssh", 61003, "C", "-N|-L|1:x:2"},
		{"assh '@{a=1}'", "ssh", 61001, "A", "@{a=1}"},
		{"assh @other_pc-2 --dry-run put 'a b' @twin", "python3", 61002, "B", "put|a b|@twin|--dry-run"},
		{"assh @other_pc-2 connection --write 'a b'", "python3", 61002, "B", "a b"},
		{"asscp @other_pc-2 -r './a b' agent@127.0.0.1:D:/x", "scp", 61002, "B", "-r|./a b|agent@127.0.0.1:/D:/x"},
		{"asscp @types/x agent@127.0.0.1:x", "scp", 61001, "A", "@types/x|agent@127.0.0.1:x"},
	} {
		out, code, call := run("set -eo pipefail; " + tc.command)
		if code != 0 || out != "" || len(call) < 6 {
			t.Fatalf("%s: %d %q %q", tc.command, code, out, call)
		}
		args := call[5:]
		if got, ok, err := toolrpc.Decode(args[len(args)-1]); ok && err == nil {
			args = got
		}
		options := strings.Join(call[5:], " ")
		if tc.tool == "python3" {
			options = call[4] // the file client starts ssh with this
		}
		known := fmt.Sprintf("[127.0.0.1]:%d %s", tc.port, key(tc.key))
		if call[0] != tc.tool || call[1] != fmt.Sprint(tc.port) || call[2] != socket(tc.port) || !strings.Contains(call[3], fmt.Sprintf(`"port":%d,"user":"agent","host_key":"%s"`, tc.port, key(tc.key))) ||
			!strings.Contains(options, known) || !strings.Contains(options, "StrictHostKeyChecking=yes") || !strings.Contains(call[4], fmt.Sprintf(" -p %d ", tc.port)) || !strings.HasSuffix(strings.Join(args, "|"), tc.args) {
			t.Fatalf("%s: %q", tc.command, call)
		}
	}
	for _, tc := range []struct {
		command string
		code    int
		want    []string
	}{
		{"assh @nobody run x", 255, []string{"no device @nobody"}},
		{"assh @ run x", 255, []string{"no device @ "}},
		{"asscp @nobody a agent@127.0.0.1:x", 255, []string{"no device @nobody"}},
		{"assh @twin run x", 255, []string{"2 devices have the name twin"}},
		{"assh --json @twin run x", 2, []string{"give @twin first"}},
		{"asscp -r @twin a agent@127.0.0.1:x", 2, []string{"give @NAME first"}},
		{"assh list --jso", 2, []string{"usage"}},
	} {
		out, code, call := run(tc.command)
		if code != tc.code || call != nil || slices.ContainsFunc(tc.want, func(s string) bool { return !strings.Contains(out, s) }) {
			t.Fatalf("%s: %d %q %q", tc.command, code, call, out)
		}
	}
	if !proc {
		return
	}
	// The errors list the candidates.
	if out, _, _ := run("assh @nobody run x"); !strings.Contains(out, "\n* 61001  this.pc ") || !strings.Contains(out, "\n  61002  other_pc-2 ") || !strings.Contains(out, "\n  61005  ? ") {
		t.Fatal(out)
	}
	if out, _, _ := run("assh @twin run x"); !strings.Contains(out, "\n  61003  twin ") || !strings.Contains(out, "\n  61004  twin ") || strings.Contains(out, "this.pc") {
		t.Fatal(out)
	}
	if out, code, call := run("assh @61005 run x"); code != 255 || call != nil || !strings.Contains(out, "port 61005 has an older assh") {
		t.Fatalf("%d %q %s", code, call, out)
	}
	out, code, _ := run("set -eo pipefail; assh list")
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		return
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key("B")))
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(public)
	if code != 0 || !strings.Contains(out, "\n* 61001  this.pc ") || !strings.Contains(out, "\n  61002  other_pc-2            "+fingerprint+"\n") || strings.Count(out, "*") != 1 {
		t.Fatalf("%d %s", code, out)
	}
	var devices []map[string]any
	out, code, _ = run("assh list --json")
	if err := json.Unmarshal([]byte(out), &devices); err != nil || code != 0 {
		t.Fatalf("%d %v %s", code, err, out)
	}
	devices = slices.DeleteFunc(devices, func(d map[string]any) bool { return d["port"].(float64) < 61001 || d["port"].(float64) > 61005 })
	if len(devices) != 5 || devices[0]["current"] != true || devices[1]["current"] != false || devices[1]["name"] != "other_pc-2" || devices[1]["fingerprint"] != fingerprint ||
		devices[1]["host_key"] != key("B") || devices[4]["port"] != float64(61005) || devices[4]["name"] != nil || devices[4]["fingerprint"] != nil {
		t.Fatal(out)
	}
	// Another device that has taken over the port is not the current one.
	c.HostKey = key("E")
	if err := os.WriteFile(filepath.Join(dir, "rc"), []byte(c.RelayShellScript()), 0600); err != nil {
		t.Fatal(err)
	}
	if out, _, _ = run("assh list"); strings.Contains(out, "*") {
		t.Fatal(out)
	}
}
