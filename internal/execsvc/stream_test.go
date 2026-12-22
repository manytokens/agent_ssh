//go:build !windows

package execsvc

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agent_ssh/internal/toolproto"
)

// slowWriter takes longer than outputGrace to accept what a pipe holds.
type slowWriter struct {
	bytes.Buffer
	delay time.Duration
}

func (w *slowWriter) Write(p []byte) (int, error) {
	time.Sleep(w.delay)
	return w.Buffer.Write(p)
}

func TestSlowReceiverGetsAllOutput(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("bash", "-c", "head -c 200000 /dev/zero; exit 3")
	out := &slowWriter{delay: 700 * time.Millisecond}
	n, err := Run(context.Background(), cmd, strings.NewReader(""), out, io.Discard)
	if n != 3 || err != nil || out.Len() != 200000 {
		t.Fatalf("exit %d, error %v, %d bytes", n, err, out.Len())
	}
}

func TestBackgroundChildDoesNotChangeExitStatus(t *testing.T) {
	t.Parallel()
	for _, want := range []int{0, 5} {
		started := time.Now()
		cmd := exec.Command("bash", "-c", fmt.Sprintf("sleep 60 & echo started; exit %d", want))
		var out bytes.Buffer
		n, err := Run(context.Background(), cmd, strings.NewReader(""), &out, io.Discard)
		if n != want || err != nil || out.String() != "started\n" || time.Since(started) > 2*outputGrace {
			t.Fatalf("exit %d, error %v, output %q after %s", n, err, out.String(), time.Since(started))
		}
	}
}

// A background process that never stops writing must not keep the command.
func TestNoisyBackgroundChildEndsWithCommand(t *testing.T) {
	t.Parallel()
	started := time.Now()
	n, err := Run(context.Background(), exec.Command("bash", "-c", "yes & exit 0"), strings.NewReader(""), io.Discard, io.Discard)
	if n != 0 || err != nil || time.Since(started) > 3*outputGrace {
		t.Fatal(n, err, time.Since(started))
	}
}

func TestSignalExitStatus(t *testing.T) {
	t.Parallel()
	s := testService(t)
	m, err := call(t, s, "run", "--json", "kill -TERM $$")
	if toolproto.ExitCode(err) != 143 || m["exit_code"] != float64(143) {
		t.Fatal(m, err)
	}
}

func TestCommandEndsWhenNobodyReadsItsOutput(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := Run(ctx, exec.Command("yes"), strings.NewReader(""), closedWriter{}, io.Discard)
	if n != 128+int(syscall.SIGPIPE) || err != nil {
		t.Fatal(n, err)
	}
}

func TestTerminalEndsWithItsShell(t *testing.T) {
	t.Parallel()
	s := testService(t)
	var out bytes.Buffer
	done := make(chan error, 1)
	in, stdin := io.Pipe()
	go func() {
		ctx := toolproto.WithTerminal(context.Background(), toolproto.Terminal{Name: "xterm", Cols: 80, Rows: 24})
		done <- s.Handle(ctx, []string{"bash"}, in, &out, io.Discard)
	}()
	// The job has a process group of its own and ignores the hangup.
	io.WriteString(stdin, "trap '' HUP; sleep 61 & echo pid=$!=; exit 4\n")
	select {
	case err := <-done:
		if toolproto.ExitCode(err) != 4 {
			t.Fatal(err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a background job kept the terminal open")
	}
	_, rest, _ := strings.Cut(out.String(), "\npid=")
	if i := strings.LastIndex(out.String(), "pid="); rest == "" && i >= 0 {
		rest = out.String()[i+4:]
	}
	text, _, _ := strings.Cut(rest, "=")
	pid, err := strconv.Atoi(text)
	if err != nil {
		t.Fatalf("no pid in %q", out.String())
	}
	for deadline := time.Now().Add(3 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if b, _ := exec.Command("ps", "-o", "stat=", "-p", text).Output(); strings.HasPrefix(string(b), "Z") {
			break
		}
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the background job outlived its terminal")
		}
	}
}

func TestPTYSessionCloseWithBackgroundJob(t *testing.T) {
	t.Parallel()
	s := testService(t)
	m, err := call(t, s, "session", "new", "--pty")
	if err != nil {
		t.Fatal(err)
	}
	id := m["id"].(string)
	call(t, s, "session", "send", id, "sleep 62 & echo job-started")
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(fmt.Sprint(m["stdout"]), "\njob-started"); {
		if m, err = call(t, s, "session", "read", id, "--wait", "100ms"); err != nil || time.Now().After(deadline) {
			t.Fatal(m, err)
		}
	}
	started := time.Now()
	m, err = call(t, s, "session", "close", id)
	if err != nil || m["exit_code"] != float64(0) || m["running"] != false || time.Since(started) > 5*time.Second {
		t.Fatal(m, err, time.Since(started))
	}
}

func TestShellWithoutTerminalRunsStdin(t *testing.T) {
	t.Parallel()
	s := testService(t)
	var out bytes.Buffer
	err := s.Handle(context.Background(), []string{"shell"}, strings.NewReader("read x <<< word\necho \"got $x\"\nexit 6\n"), &out, io.Discard)
	if toolproto.ExitCode(err) != 6 || out.String() != "got word\n" {
		t.Fatalf("%v %q", err, out.String())
	}
	if err = s.Handle(context.Background(), []string{"shell"}, strings.NewReader(""), &out, io.Discard); err == nil || !strings.Contains(err.Error(), "PTY") {
		t.Fatal(err)
	}
}

func TestLongScript(t *testing.T) {
	t.Parallel()
	s := testService(t)
	m, err := call(t, s, "run", "--json", ": '"+strings.Repeat("x", 300_000)+"'\necho long")
	if err != nil || m["stdout"] != "long\n" {
		t.Fatal(m, err)
	}
}
