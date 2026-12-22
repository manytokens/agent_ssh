package app

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"agent_ssh/internal/state"
	"agent_ssh/internal/tunnel"
)

func TestPatienceAnnouncesAndAwaitsFallback(t *testing.T) {
	var out bytes.Buffer
	p := newPatience(tunnel.Config{ConnectTimeout: 10}, &display{out: &out})
	if p.over(Status{Attempt: 1}) || out.Len() != 0 {
		t.Fatal(out.String())
	}
	// Each fallback is told once and gets time for an attempt.
	for _, beside := range [][]string{{"jump"}, {"jump", "relay"}} {
		p.deadline = time.Now()
		for range 2 {
			if p.over(Status{Attempt: 1, Beside: beside}) || time.Until(p.deadline) < 30*time.Second {
				t.Fatal("no time for the fallback")
			}
		}
	}
	p.over(Status{Attempt: 1, Phase: "online", Fallback: "jump"})
	want := "assh: no connection yet; falling back to a PTY connection through the jump host as well\n" +
		"assh: no connection yet; falling back to a PTY connection to the relay as well\n" +
		"assh: the PTY connection through the jump host was the first to work and is used\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
	// The preferred way can change between attempts.
	out.Reset()
	p = newPatience(tunnel.Config{ConnectTimeout: 10, Fallback: "jump"}, &display{out: &out})
	p.started = true
	for _, s := range []Status{{Attempt: 1, Phase: "online", Fallback: "jump"}, {Attempt: 2, Phase: "online"}, {Attempt: 2, Phase: "online"}, {Attempt: 2, Phase: "reconnecting", Fallback: "jump", LastError: "exit status 255: Timeout, server relay\r\nnot responding."},
		{Attempt: 3, Phase: "connecting", Fallback: "jump"}, {Attempt: 3, Phase: "reconnecting", LastError: "x"}, {Attempt: 4, Beside: []string{"jump"}}} {
		if p.over(s) {
			t.Fatal("over")
		}
	}
	want = "assh: the PTY connection did not work; trying the normal connection\n" +
		"assh: connection timed out; falling back to a PTY connection through the jump host (exit status 255: Timeout, server relay not responding.)\n" +
		"assh: the PTY connection did not work; trying the normal connection (x)\n" +
		"assh: no connection yet; falling back to a PTY connection through the jump host as well\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
	p = newPatience(tunnel.Config{ConnectTimeout: 10}, &display{out: &out})
	p.deadline = time.Now().Add(-time.Second)
	if !p.over(Status{Attempt: 3}) {
		t.Fatal("not over")
	}
}

func TestPatienceTellsHowItStarts(t *testing.T) {
	var out bytes.Buffer
	for _, tc := range []struct {
		tunnel tunnel.Config
		want   string
	}{
		{tunnel.Config{}, ""},
		{tunnel.Config{Fallback: "relay", PTY: true}, "assh: starting with a PTY connection to the relay, as --pty asks\n"},
		{tunnel.Config{Fallback: "jump", Failed: time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)}, "assh: starting with the PTY connection through the jump host that worked last time " +
			"(the normal connection timed out at 2026-01-02 03:04 and is tried first again after 2026-01-03 03:04)\n"},
	} {
		out.Reset()
		p := newPatience(tc.tunnel, &display{out: &out})
		// The service does not answer at first; later answers repeat nothing.
		for _, s := range []Status{{Phase: "stopped"}, {Attempt: 1, Fallback: tc.tunnel.Fallback}, {Phase: "stopped"}, {Attempt: 1, Fallback: tc.tunnel.Fallback}} {
			if p.over(s) {
				t.Fatal("over")
			}
		}
		if out.String() != tc.want {
			t.Fatalf("%q", out.String())
		}
	}
}

func TestFallbackIsRememberedForADay(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	check := func(step, connection, want string) {
		t.Helper()
		got := ""
		if f := readFallbacks(dir)[connection]; f.current() {
			got = f.Fallback
		}
		if got != want {
			t.Fatalf("%s: %q, want %q", step, got, want)
		}
	}
	record := func(connection string, f fallback) {
		t.Helper()
		if err := recordFallback(dir, connection, f); err != nil {
			t.Fatal(err)
		}
	}
	record("a", fallback{})
	record("a", fallback{Fallback: "relay"}) // --pty
	if _, err := os.Stat(fallbacksPath(dir)); err == nil {
		t.Fatal("recorded without a failure of the normal connection")
	}
	record("a", fallback{"relay", now})
	record("b", fallback{"jump", now.Add(-23 * time.Hour)})
	check("recorded", "a", "relay")
	check("recorded", "b", "jump")
	check("other connection", "c", "")
	record("c", fallback{})
	record("a", fallback{})
	check("healed", "a", "")
	check("the other one stays", "b", "jump")
	record("b", fallback{"jump", now.Add(-25 * time.Hour)}) // a long session
	check("not renewed", "b", "jump")
	if err := state.WriteJSON(fallbacksPath(dir), map[string]fallback{"b": {"jump", now.Add(-25 * time.Hour)}, "d": {"jump", now.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	check("expired", "b", "")
	check("a clock that was wrong", "d", "")
	record("b", fallback{})
	if _, err := os.Stat(fallbacksPath(dir)); err == nil {
		t.Fatal("nothing is left to remember")
	}
	for _, damaged := range []string{"null", "{", `{"a":1}`} {
		if err := os.WriteFile(fallbacksPath(dir), []byte(damaged), 0600); err != nil {
			t.Fatal(err)
		}
		record("a", fallback{"relay", now})
		check(damaged, "a", "relay")
	}
}

func TestDeviceNames(t *testing.T) {
	for name, want := range map[string]bool{"DESKTOP-1": true, "a.b_c": true, "x": true, strings.Repeat("x", 63): true,
		"": false, "22222": false, "-": false, "my pc": false, "电脑": false, "a\n": false, "a'b": false, strings.Repeat("x", 64): false} {
		if validName(name) != want {
			t.Errorf("%q: valid is not %v", name, want)
		}
	}
	for host, want := range map[string]string{"DESKTOP-1": "DESKTOP-1", "pc.example.com": "pc.example.com", "my pc's": "my-pc-s", "张三的电脑": "device", "张三-PC": "PC", "": "device", "123": "device-123",
		strings.Repeat("x", 62) + "-yz": strings.Repeat("x", 62), strings.Repeat("1", 70): "device-" + strings.Repeat("1", 56)} {
		if got := sanitizeName(host); got != want || !validName(got) {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
	// A setting is part of the configuration, a changed host name is not.
	base := Options{Tunnel: tunnel.Config{Name: "host"}}
	id := configurationID(base)
	base.Tunnel.Name = "dhcp-host"
	if configurationID(base) != id {
		t.Error("the host name changes the configuration")
	}
	base.Name = "x"
	if configurationID(base) == id {
		t.Error("--name does not change the configuration")
	}
	base.Name, base.Tunnel.PTY = "", true
	if configurationID(base) == id {
		t.Error("--pty does not change the configuration")
	}
}
