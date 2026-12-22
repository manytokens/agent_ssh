package app

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"

	"agent_ssh/internal/tunnel"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

var onlineStatus = Status{Phase: "online", Name: "laptop", DeviceID: "SHA256:abc", Destination: "u@relay:2022", RemoteAddress: "127.0.0.1:22223", RelayCommand: "ssh -p 22223"}

// Scripts and logs get the same lines as ever.
func TestDisplayWithoutTerminalIsPlain(t *testing.T) {
	var out bytes.Buffer
	d := &display{out: &out}
	d.wait(tunnel.Config{Destination: "u@relay"}, Status{Attempt: 1})
	d.notice(warn, "it failed", "exit status 255: one\r\ntwo")
	d.connected(onlineStatus, tunnel.Config{Jump: "a"}, true)
	d.status(Status{Phase: "stopped"})
	want := "assh: it failed (exit status 255: one two)\n" +
		"online - u@relay:2022 -> 127.0.0.1:22223\nName: laptop\nDevice: SHA256:abc\nIn the assh SSH session: assh 'Get-Location'\nOther relay sessions: ssh -p 22223\n" +
		"stopped\n"
	if out.String() != want || d.welcome(onlineStatus) != "" {
		t.Fatalf("%q", out.String())
	}
}

func TestDisplayOnTerminal(t *testing.T) {
	var out bytes.Buffer
	d := &display{out: &colorprofile.Writer{Forward: &out, Profile: colorprofile.NoTTY}, rich: true, glyphs: unicodeGlyphs, began: time.Now()}
	check := func(want ...string) {
		t.Helper()
		if got := out.String(); got != strings.Join(want, "\n")+"\n" {
			t.Fatalf("%s", got)
		}
		out.Reset()
	}
	d.notice(warn, "it failed", "exit status 255: Connection timed out\r\nConnection to UNKNOWN port 65535 timed out\r\n")
	check("● It failed", "  Connection timed out; Connection to UNKNOWN port 65535 timed out")
	d.notice(busy, "starting (for a reason)", "")
	check("● Starting", "  for a reason")
	d.notice(warn, "it failed", "")
	check("● It failed")

	s := onlineStatus
	s.Fallback = "jump"
	d.connected(s, tunnel.Config{Jump: "root@a,ssh://b:2222"}, true)
	details := []string{"  Relay       u@relay:2022", "  Through     a › b:2222", "  Mode        PTY through the jump host", "  Port        22223 on the relay", "  Computer    laptop", "  Host key    SHA256:abc"}
	check(append(append([]string{"● Connected in 0s"}, details...), "", "Opening a shell on the relay…", "")...)
	s.Fallback, s.Phase, s.LastError = "", "reconnecting", "exit status 255: gone"
	d.status(s)
	check("● Reconnecting", details[0], details[3], details[4], details[5], "  Last error  exit status 255: gone", "", "From another shell on the relay:", "ssh -p 22223")
	d.status(Status{Phase: "stopped"})
	check("● Stopped")

	welcome := d.welcome(onlineStatus)
	if !strings.Contains(welcome, "● laptop is ready\n") || !strings.Contains(welcome, "  assh help ") || strings.Contains(welcome, "\x1b") {
		t.Fatal(welcome)
	}
	if width := lipgloss.Width(welcome); width > 79 {
		t.Fatalf("%d columns", width)
	}
	d.out = &colorprofile.Writer{Forward: &out, Profile: colorprofile.ANSI}
	if !strings.Contains(d.welcome(onlineStatus), "\x1b[32m●") {
		t.Fatal("no color")
	}
}

func TestWaitingLine(t *testing.T) {
	d := &display{rich: true, glyphs: asciiGlyphs, out: &bytes.Buffer{}, began: time.Now().Add(-65 * time.Second)}
	defer d.stop()
	c := tunnel.Config{Destination: "u@relay"}
	d.wait(c, Status{})
	if got := d.waitingLine(); got != " Connecting to u@relay  1m5s" {
		t.Fatal(got)
	}
	c.Fallback = "relay"
	d.wait(c, Status{Attempt: 3, LastError: "exit status 255: u@relay: Permission denied (publickey).\r\n"})
	if got := d.waitingLine(); got != " Connecting to u@relay with a PTY to the relay  1m5s  attempt 3: u@relay: Permission denied (publickey)" {
		t.Fatal(got)
	}
}

func TestGlyphsFollowTheLocale(t *testing.T) {
	for _, tc := range []struct{ all, lang, dot string }{{"", "en_US.UTF-8", "●"}, {"", "zh_CN.utf8", "●"}, {"C", "en_US.UTF-8", "*"}, {"", "", "*"}} {
		t.Setenv("LC_ALL", tc.all)
		t.Setenv("LC_CTYPE", "")
		t.Setenv("LANG", tc.lang)
		if got := terminalGlyphs().dot; got != tc.dot && runtime.GOOS != "windows" {
			t.Errorf("%+v: %s", tc, got)
		}
	}
}
