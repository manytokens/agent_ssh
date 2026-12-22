//go:build !windows

package tunnel

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeSSH is a script in place of ssh. WAY tells how it was called: normal,
// jump, relay or release. The directory of the script is the relay.
const fakeSSH = `#!/bin/sh
cd "$(dirname "$0")" || exit 1
WAY=normal
case "$*" in
*ASSH_RELEASED*) WAY=release;;
*__pty_proxy*' %h %p'*) WAY=jump;;
*__pty_proxy*) WAY=relay;;
esac
echo "$WAY" >>calls
online() { mkdir port 2>/dev/null || { echo 'Error: remote port forwarding failed for listen port 22222' >&2; exit 255; }; echo ASSH_AGENT_SOCKET "$WAY"; echo ASSH_READY_V1; }
timeout() { echo 'ssh: connect to host relay port 22: Connection timed out' >&2; exit 255; }
case $WAY in
`

func TestRace(t *testing.T) {
	for _, tc := range []struct {
		name, jump, fallback, script string
		want                         []string // the events; phases are followed by the way and those beside it
		calls                        string
		failed                       bool // the normal connection is remembered as failed
	}{
		{"a quick connection is alone", "j", "", `*) online; exec cat;;`,
			[]string{"connecting", "online"}, "normal", false},
		{"silence", "j", "", `normal) exec sleep 60;; jump) online; exec cat;;`,
			[]string{"connecting", "connecting +jump", "online jump"}, "normal jump", true},
		{"without a jump host", "", "", `normal) exec sleep 60;; relay) online; exec cat;;`,
			[]string{"connecting", "connecting +relay", "online relay"}, "normal relay", true},
		{"no answer starts the next way at once", "j", "", `normal|jump) timeout;; relay) online; exec cat;;`,
			[]string{"connecting", "connecting +jump", "connecting +jump+relay", "online relay"}, "normal jump relay", true},
		{"a slow normal connection wins", "j", "", `normal) sleep 1.3; online; exec cat;; jump) exec sleep 60;;`,
			[]string{"connecting", "connecting +jump", "online"}, "normal jump", false},
		{"a preferred fallback goes without the normal connection", "j", "relay", `relay) exit 1;; jump) online; exec cat;;`,
			[]string{"connecting relay", "connecting relay+jump", "online jump"}, "relay jump", false},
		{"a refusal is final", "j", "", `*) [ -e again ] && { online; exec cat; }; touch again; echo 'Permission denied (publickey).' >&2; exit 255;;`,
			[]string{"connecting", "reconnecting", "connecting", "online"}, "normal normal", false},
		{"a connection without answers holds the port", "j", "", `normal) mkdir port; exec sleep 60;; release) rmdir port; echo ASSH_RELEASED;; jump) online; exec cat;;`,
			[]string{"connecting", "connecting +jump", "reconnecting jump", "connecting jump", "online jump"}, "normal jump release jump", true},
		{"all fallbacks fail", "j", "jump", `normal) online; exec cat;; *) exit 1;;`,
			[]string{"connecting jump", "connecting jump+relay", "reconnecting", "connecting", "online"}, "jump relay normal", false},
		{"silence later on", "", "", `normal) online; rmdir port; sleep 0.2; echo 'Timeout, server relay not responding.' >&2; exit 255;; relay) online; exec cat;;`,
			[]string{"connecting", "online", "reconnecting relay", "connecting relay", "online relay"}, "normal relay", false},
	} {
		dir := t.TempDir()
		script := filepath.Join(dir, "ssh")
		if err := os.WriteFile(script, []byte(fakeSSH+tc.script+"\nesac\n"), 0700); err != nil {
			t.Fatal(err)
		}
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel() // also lets the script's descriptor close before it runs
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var got []string
			var last Update
			c := Config{SSH: script, SSHArgs: []string{"relay"}, Jump: tc.jump, Fallback: tc.fallback, Proxy: "assh", ConnectTimeout: 2, RemotePort: 22222}
			if err := Run(ctx, c, slog.New(slog.DiscardHandler), io.Discard, func(u Update) {
				event := strings.TrimSpace(u.Phase + " " + u.Fallback)
				if len(u.Beside) > 0 {
					event = strings.Join(append([]string{u.Phase + " " + u.Fallback}, u.Beside...), "+")
				}
				got, last = append(got, event), u
				if len(got) == len(tc.want) {
					time.AfterFunc(200*time.Millisecond, cancel) // nothing else may follow
				}
			}); err != nil {
				t.Fatal(err)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if !slices.Equal(got, tc.want) || strings.Join(strings.Fields(string(calls)), " ") != tc.calls {
				t.Fatalf("events %q, calls %q", got, strings.Fields(string(calls)))
			}
			if last.AgentSocket != map[string]string{"": "normal"}[last.Fallback]+last.Fallback || last.Failed.IsZero() == tc.failed {
				t.Fatalf("%+v", last)
			}
		})
	}
}

// A probe is answered at once by a connection that works. One that does not
// answer is given up, although its ssh has not noticed anything.
func TestProbe(t *testing.T) {
	script := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(script, []byte(fakeSSH+"*) online; read -r l; echo \"$l\"; read -r l; echo \"$l\"; exec sleep 60;;\nesac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Run("", func(t *testing.T) {
		t.Parallel()
		probe := make(chan struct{}, 1)
		answers := 0
		c := Config{SSH: script, SSHArgs: []string{"relay"}, ConnectTimeout: 2, RemotePort: 22222, Probe: probe, RoundTrip: func(time.Duration) { answers++; probe <- struct{}{} }}
		start := time.Now()
		err := once(context.Background(), c, io.Discard, func(string) {})
		if took := time.Since(start); err == nil || !silent(err.Error()) || answers != 2 || took < c.ProbeTime() || took > c.ProbeTime()+5*time.Second {
			t.Fatalf("%v, %d answers, %s", err, answers, took)
		}
	})
}

func TestFellSilent(t *testing.T) {
	const timeout = "Timeout, server relay not responding."
	if !fellSilent(timeout, time.Minute) || fellSilent(timeout, time.Hour) || fellSilent("Connection reset", time.Minute) {
		t.Fatal("wrong preference after a lost connection")
	}
}

func TestLost(t *testing.T) {
	const closed = "Connection to relay closed.\r\n"
	for messages, want := range map[string]string{
		closed: "", "": "",
		"Connection to relay closed by remote host.\r\n" + closed:                                                              "Connection to relay closed by remote host.",
		"banner\r\nTimeout, server relay not responding.\r\n":                                                                  "Timeout, server relay not responding.",
		"Read from remote host relay: Connection reset by peer\r\n" + closed + "client_loop: send disconnect: Broken pipe\r\n": "Read from remote host relay: Connection reset by peer",
		"ssh: connect to host relay port 22: Connection timed out\r\n":                                                         "ssh: connect to host relay port 22: Connection timed out",
		"channel 3: open failed: connect failed: Connection refused\r\n" + closed:                                              "",
		"user@relay: Permission denied (publickey,password).\r\n":                                                              "",
		"The line timed out yesterday.\r\n1\r\n2\r\n3\r\n" + closed:                                                            "",
	} {
		if got := Lost(messages); got != want || Unconnected(got) != strings.HasPrefix(want, "ssh: connect") {
			t.Errorf("%q: %q", messages, got)
		}
	}
}
