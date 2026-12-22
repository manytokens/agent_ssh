//go:build !windows

package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

// The proxy sends nothing before the terminal is raw, passes every byte
// unchanged and ends with its input. "sh -c" on a pty stands in for ssh.
func TestProxyPassesBytesThroughTerminal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the terminal is on the relay, which is Linux")
	}
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("script(1) unavailable")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(conn, conn)
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	// Set by OpenSSH for Windows for the program it starts, not for the next ssh.
	t.Setenv("C28_POSIX_FD_STATE", "x")
	// The delay lets input arrive long before the terminal is ready.
	command, _ := json.Marshal([]string{"sh", "-c", `[ -z "$C28_POSIX_FD_STATE" ] || exit 9; sleep 0.3; echo motd; exec ` + script + ` -qfec "$1" /dev/null`, "sh"})
	args := []string{base64.RawURLEncoding.EncodeToString(command), host, port}
	want := make([]byte, 300_000)
	_, _ = rand.Read(want)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	in, input := io.Pipe()
	output, out := io.Pipe()
	diagnostics := &Tail{Out: io.Discard}
	done := make(chan error, 1)
	go func() { done <- RunProxy(ctx, args, in, out, diagnostics); out.Close() }()
	go input.Write(want)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(output, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%v, equal %v, %s", err, bytes.Equal(got, want), diagnostics.String())
	}
	input.Close()
	if err := <-done; err != nil || ctx.Err() != nil || diagnostics.String() != "motd" {
		t.Fatalf("%v %v %q", err, ctx.Err(), diagnostics.String())
	}
}
