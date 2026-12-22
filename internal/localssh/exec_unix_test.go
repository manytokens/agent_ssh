//go:build !windows

package localssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"agent_ssh/internal/state"
	"agent_ssh/internal/toolrpc"
	"agent_ssh/internal/tools"
	"golang.org/x/crypto/ssh"
)

func dialTools(t *testing.T) *ssh.Client {
	t.Helper()
	dir, work := t.TempDir(), t.TempDir()
	if err := state.Init(dir); err != nil {
		t.Fatal(err)
	}
	svc := tools.New(tools.Config{Shell: "bash", WorkDir: work, StateDir: dir})
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	ctx, cancel := context.WithCancel(context.Background())
	l, done, err := StartWithTools(ctx, dir, "/bin/bash", work, slog.New(slog.NewTextHandler(io.Discard, nil)), svc.Handle, nil, nil, signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	host, _ := state.HostSigner(dir)
	client, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{User: "agent", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		client.Close()
		cancel()
		<-done
		svc.Close()
	})
	return client
}

func TestPlainExecStatusAndTerminal(t *testing.T) {
	client := dialTools(t)
	run := func(command, stdin string, pty bool) (string, int) {
		t.Helper()
		s, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if pty {
			if err := s.RequestPty("vt100", 33, 77, ssh.TerminalModes{}); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		s.Stdout = &out
		if stdin != "" {
			s.Stdin = strings.NewReader(stdin)
		}
		timer := time.AfterFunc(10*time.Second, func() { s.Close() })
		defer timer.Stop()
		err = s.Run(command)
		if err == nil {
			return out.String(), 0
		}
		if e, ok := err.(*ssh.ExitError); ok {
			return out.String(), e.ExitStatus()
		}
		t.Fatalf("%s: %v %q", command, err, out.String())
		return "", 0
	}
	if out, code := run("kill -KILL $$", "", false); code != 137 {
		t.Fatal(out, code)
	}
	if out, code := run("sleep 60 & echo up; exit 3", "", false); code != 3 || out != "up\n" {
		t.Fatalf("%q %d", out, code)
	}
	if out, code := run("cat", "through stdin", false); code != 0 || out != "through stdin" {
		t.Fatalf("%q %d", out, code)
	}
	// "ssh -t host command" gives the command the terminal it asked for. That of
	// macOS shows the end of the input as ^D and moves back over it.
	if out, code := run("stty size; echo $TERM; test -t 0 && exit 9", "", true); code != 9 || !strings.HasPrefix(strings.ReplaceAll(out, "^D\b\b", ""), "33 77\r\nvt100\r\n") {
		t.Fatalf("%q %d", out, code)
	}
	if out, code := run("test -t 0 || echo none", "", false); code != 0 || out != "none\n" {
		t.Fatalf("%q %d", out, code)
	}
	// A script piped into the shell tool runs without a banner or a terminal.
	if out, code := run(toolrpc.Encode([]string{"shell"}), "echo piped; exit 8", false); code != 8 || out != "piped\n" {
		t.Fatalf("%q %d", out, code)
	}
}

// OpenSSH reports a closed local pipe ("ssh host yes | head -1") this way.
func TestEndOfOutputStopsCommand(t *testing.T) {
	client := dialTools(t)
	if v := string(client.ServerVersion()); !strings.HasPrefix(v, "SSH-2.0-OpenSSH") {
		t.Fatalf("OpenSSH does not report the end of output to %q", v)
	}
	for _, command := range []string{"yes", toolrpc.Encode([]string{"run", "yes"})} {
		s, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Start(command); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(out, make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
		if _, err = s.SendRequest("eow@openssh.com", false, nil); err != nil {
			t.Fatal(err)
		}
		go io.Copy(io.Discard, out)
		done := make(chan error, 1)
		go func() { done <- s.Wait() }()
		select {
		case err := <-done:
			if e, ok := err.(*ssh.ExitError); !ok || e.ExitStatus() != 141 {
				t.Fatalf("%q: %v", command, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%q kept running with no reader", command)
		}
		s.Close()
	}
}
