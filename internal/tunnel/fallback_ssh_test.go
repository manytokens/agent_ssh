package tunnel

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
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestMain lets OpenSSH start this test binary as the ProxyCommand of a
// fallback connection, in place of assh.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ProxyVerb {
		if err := RunProxy(context.Background(), os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "assh:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A fallback is OpenSSH, which starts assh, which starts OpenSSH again. What
// one hands to the next (environment, descriptors, quoting) differs between
// systems, and only the real program shows that the inner one hangs on it.
func TestFallbackThroughNestedSSH(t *testing.T) {
	program, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH unavailable")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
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
	t.Cleanup(func() { l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	var terminals atomic.Int32
	go serveRelay(l, signer, &terminals)
	// Nothing of the user's: no configuration, agent or key. The server asks for none.
	dir := t.TempDir()
	known, config := filepath.Join(dir, "known_hosts"), filepath.Join(dir, "config")
	if err := errors.Join(
		os.WriteFile(known, fmt.Appendf(nil, "[127.0.0.1]:%s %s", port, ssh.MarshalAuthorizedKey(signer.PublicKey())), 0600),
		os.WriteFile(config, fmt.Appendf(nil, "User relay\nIdentityFile none\nIdentityAgent none\nUserKnownHostsFile %q\n", filepath.ToSlash(known)), 0600)); err != nil {
		t.Fatal(err)
	}
	for _, fallback := range []string{viaJump, viaRelay} {
		t.Run(fallback, func(t *testing.T) {
			t.Parallel()
			const limit = 30 * time.Second
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			c := Config{SSH: program, SSHArgs: []string{"-F", config, "-p", port, "127.0.0.1"}, Jump: "relay@127.0.0.1:" + port, Fallback: fallback, Proxy: self,
				ForwardAgent: "no", RemotePort: 22222, LocalAddress: "127.0.0.1:9", ConnectTimeout: 10}
			// Set once the tunnel is ready and a message has come back through it.
			works := false
			c.RoundTrip = func(time.Duration) { works = true; cancel() }
			done := make(chan error, 1)
			go func() { done <- once(ctx, c, io.Discard, func(string) {}) }()
			select {
			case err := <-done:
				if !works {
					t.Fatalf("no connection through the nested ssh within %s (terminal sessions opened by both tests: %d): %v", limit, terminals.Load(), err)
				}
			case <-time.After(limit + 10*time.Second):
				t.Fatal("the nested ssh hangs and could not be ended")
			}
		})
	}
}

// serveRelay stands in for the relay's sshd and for the jump host's. A session
// with a terminal answers as proxyCommand does and leads back to this server;
// one without is the tunnel's, which reports readiness and returns its input.
func serveRelay(l net.Listener, signer ssh.Signer, terminals *atomic.Int32) {
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	session := func(channel ssh.Channel, requests <-chan *ssh.Request) {
		defer channel.Close()
		terminal := false
		for r := range requests {
			_ = r.Reply(r.Type == "pty-req" || r.Type == "exec", nil)
			switch {
			case r.Type == "pty-req":
				terminal = true
			case r.Type == "exec" && !terminal:
				fmt.Fprintf(channel, "ASSH_AGENT_SOCKET /tmp/agent\n%s\n", readyMarker)
				go io.Copy(channel, channel)
			case r.Type == "exec" && strings.Contains(string(r.Payload), proxyMarker):
				target, err := net.Dial("tcp4", l.Addr().String())
				if err != nil {
					return
				}
				defer target.Close()
				terminals.Add(1)
				fmt.Fprintf(channel, "motd\r\n%s\r\n", proxyMarker)
				go io.Copy(target, channel)
				go io.Copy(channel, target)
			}
		}
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			_, channels, requests, err := ssh.NewServerConn(conn, config)
			if err != nil {
				return
			}
			go func() {
				for r := range requests {
					_ = r.Reply(r.Type == "tcpip-forward", nil)
				}
			}()
			for c := range channels {
				if channel, requests, err := c.Accept(); err == nil {
					go session(channel, requests)
				}
			}
		}()
	}
}
