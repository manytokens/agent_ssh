package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent_ssh/internal/execsvc"
	"agent_ssh/internal/platform"
	"agent_ssh/internal/tunnel"

	"golang.org/x/crypto/ssh"
)

// The console interprets control sequences itself, unlike a Unix terminal
// device, so that only a real one shows what a program that is cut off leaves
// behind. The second login asks it for its modes.
func TestConsoleInOrderAfterLostLogin(t *testing.T) {
	if args := os.Getenv("ASSH_TEST_LOGIN_AGAIN"); args != "" {
		// Its output is lost in the unfinished sequence.
		err := loginTwice(strings.Split(args, "|"))
		_ = os.WriteFile(os.Getenv("ASSH_TEST_RESULT"), fmt.Append(nil, err), 0600)
		return
	}
	program, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH unavailable")
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	answers := make(chan string, 1)
	go serveLogins(l, signer, answers)
	dir := t.TempDir()
	known, config := filepath.Join(dir, "known_hosts"), filepath.Join(dir, "config")
	if err := errors.Join(
		os.WriteFile(known, fmt.Appendf(nil, "[127.0.0.1]:%s %s", port, ssh.MarshalAuthorizedKey(signer.PublicKey())), 0600),
		os.WriteFile(config, fmt.Appendf(nil, "User relay\nIdentityFile none\nIdentityAgent none\nUserKnownHostsFile %q\n", filepath.ToSlash(known)), 0600)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestConsoleInOrderAfterLostLogin$")
	result := filepath.Join(dir, "result")
	cmd.Env = append(os.Environ(), "ASSH_TEST_RESULT="+result, "ASSH_TEST_LOGIN_AGAIN="+strings.Join([]string{program, "-F", config, "-p", port, "127.0.0.1"}, "|"))
	p, err := execsvc.StartTerminal(cmd, execsvc.Size{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	defer p.Kill()
	output := &tunnel.Tail{Out: io.Discard}
	go io.Copy(output, p)
	select {
	case got := <-answers:
		if got != modeAnswers {
			t.Fatalf("modes %q, want %q\n%q", got, modeAnswers, output.String())
		}
		// A terminal around the console has to hear of it too.
		s := output.String()
		for on, off := range map[string]string{"\x1b[?1h": "\x1b[?1l", "\x1b=": "\x1b>"} {
			if strings.LastIndex(s, off) < strings.LastIndex(s, on) {
				t.Errorf("%q was passed on, but not %q\n%q", on, off, s)
			}
		}
	case <-time.After(20 * time.Second):
		message, _ := os.ReadFile(result)
		t.Fatalf("no answer from the console: %s\n%q", message, output.String())
	}
}

// What the first login turns on, the question for these modes and the answers
// of a console in order: cursor keys, mouse, focus, paste, the other screen.
const (
	modesOn = "\x1b[?1049h\x1b[?25l\x1b[?1h\x1b=\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h\x1b[?1004h\x1b[?2004h\x1b[>1u\x1b[>4;2m" +
		"\x1b[5;12r\x1b[?6h\x1b[?7l\x1b[4h\x1b(0\x1b[5 q\x1b[1;31;44mtext\x1b]0;half a tit"
	modesAsked  = "\x1b[?1$p\x1b[?1003$p\x1b[?1004$p\x1b[?2004$p\x1b[?1049$p\x1b[?25$p"
	modeAnswers = "\x1b[?1;2$y\x1b[?1003;2$y\x1b[?1004;2$y\x1b[?2004;2$y\x1b[?1049;2$y\x1b[?25;1$y"
)

func loginTwice(args []string) error {
	terminal, ok := platform.SaveTerminal()
	if !ok {
		return errors.New("no console")
	}
	d := newDisplay()
	c := tunnel.Config{SSH: args[0], SSHArgs: args[1:], ConnectTimeout: 10, LoginID: "x"}
	lost, err := login(context.Background(), c, terminal)
	if lost == "" {
		return fmt.Errorf("the first login was not lost: %w", err)
	}
	d.lost(lost)
	accept := terminal.Ignore()
	d.wait(c, Status{})
	time.Sleep(300 * time.Millisecond)
	accept()
	d.connectedAgain(Status{})
	_, err = login(context.Background(), c, terminal)
	return err
}

func serveLogins(l net.Listener, signer ssh.Signer, answers chan<- string) {
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	for i := 0; ; i++ {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		_, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		channel, requests, err := (<-channels).Accept()
		if err != nil {
			return
		}
		for r := range requests {
			_ = r.Reply(true, nil)
			if r.Type == "exec" {
				break
			}
		}
		go ssh.DiscardRequests(requests)
		if i == 0 {
			_, _ = io.WriteString(channel, modesOn)
			time.Sleep(500 * time.Millisecond)
			conn.Close()
			continue
		}
		_, _ = io.WriteString(channel, modesAsked)
		got := make([]byte, len(modeAnswers))
		n := 0
		for n < len(got) {
			m, err := channel.Read(got[n:])
			if n += m; err != nil {
				break
			}
		}
		answers <- string(got[:n])
		_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		channel.Close()
	}
}
