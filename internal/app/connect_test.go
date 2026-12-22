package app

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"agent_ssh/internal/tunnel"
)

func TestPatienceAnnouncesAndAwaitsFallback(t *testing.T) {
	var out bytes.Buffer
	previous := consoleOutput
	consoleOutput = &out
	t.Cleanup(func() { consoleOutput = previous })
	p := newPatience(tunnel.Config{ConnectTimeout: 10})
	if p.over(Status{}) || out.Len() != 0 {
		t.Fatal(out.String())
	}
	// Each fallback gets time for an attempt, once.
	for _, fallback := range []string{"jump", "relay"} {
		p.deadline = time.Now()
		for range 2 {
			if p.over(Status{Fallback: fallback, LastError: "exit status 255: Timeout, server relay\r\nnot responding."}) || time.Until(p.deadline) < 30*time.Second {
				t.Fatal("no time for the fallback")
			}
		}
	}
	if got := out.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "timed out; falling back to a PTY connection to the relay (exit status 255: Timeout, server relay not responding.)") {
		t.Fatalf("%q", got)
	}
	p.deadline = time.Now().Add(-time.Second)
	if !p.over(Status{}) || !strings.Contains(out.String(), "PTY fallback did not connect either") {
		t.Fatal(out.String())
	}
}
