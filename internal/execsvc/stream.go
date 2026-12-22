package execsvc

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"agent_ssh/internal/platform"
)

// outputGrace is how long a finished command's output is waited for while a
// process it left behind ("server &") still holds it open.
const outputGrace = 2 * time.Second

// terminalGrace is the same for a terminal. The end of its shell is also the end
// of the session, except that ConPTY sends its last output some time later.
func terminalGrace() time.Duration {
	if runtime.GOOS == "windows" {
		return outputGrace
	}
	return 0
}

// stream copies the output of a process. Unlike the copying in os/exec it can
// tell a silent process from a slow receiver, whose remaining data must not be
// cut off.
type stream struct {
	interrupt func()
	done      chan struct{}
	reads     atomic.Int64 // counts read starts and ends, so it is odd during a read
	late      atomic.Int64 // bytes read since the process ended
	ended     atomic.Bool  // the process has ended
	stopped   atomic.Bool
}

// copyStream copies r to w until either fails. unwanted runs when w fails and
// must end the writing process or its pipe; interrupt ends a blocked read.
func copyStream(r io.Reader, w io.Writer, unwanted, interrupt func()) *stream {
	s := &stream{interrupt: interrupt, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		buf := make([]byte, 32*1024)
		for {
			s.reads.Add(1)
			n, err := r.Read(buf)
			s.reads.Add(1)
			if s.stopped.Load() {
				return
			}
			if s.ended.Load() {
				s.late.Add(int64(n))
			}
			if n > 0 {
				if _, e := w.Write(buf[:n]); e != nil {
					unwanted()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *stream) stop() {
	s.stopped.Store(true)
	go s.interrupt() // on Windows closing waits for the read it interrupts
	select {
	case <-s.done:
	case <-time.After(time.Second): // stuck in a write to a dead connection
	}
}

// drain waits for the rest of the output once the process has ended. It
// reports false if ctx ended first.
func drain(ctx context.Context, grace time.Duration, streams ...*stream) bool {
	all := make(chan struct{})
	for _, s := range streams {
		s.ended.Store(true)
	}
	go func() {
		for _, s := range streams {
			<-s.done
		}
		close(all)
	}()
	type seen struct {
		reads int64
		since time.Time
	}
	started := time.Now()
	last := make([]seen, len(streams))
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-all:
			return true
		case <-ctx.Done():
			for _, s := range streams {
				s.stop()
			}
			return false
		case <-tick.C:
		}
		if time.Since(started) < grace {
			continue
		}
		left := 0
		for i, s := range streams {
			if s.stopped.Load() {
				continue
			}
			if n := s.reads.Load(); n != last[i].reads {
				last[i] = seen{n, time.Now()}
			}
			// A read that does not return means that everything the process wrote
			// has been copied. More than a pipe can hold comes from another process.
			if last[i].reads%2 == 1 && time.Since(last[i].since) > 100*time.Millisecond || s.late.Load() > 1<<20 {
				s.stop()
				continue
			}
			left++
		}
		if left == 0 {
			return true
		}
	}
}

// Run executes cmd with the given streams and returns its exit status. When
// ctx ends, the whole process tree does, and the error is that of ctx.
func Run(ctx context.Context, cmd *exec.Cmd, in io.Reader, out, errout io.Writer) (int, error) {
	// StdinPipe avoids waiting for an arbitrary request reader after the exit.
	input, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		input.Close()
		return 1, err
	}
	errRead, errWrite, err := os.Pipe()
	if err != nil {
		input.Close()
		outRead.Close()
		outWrite.Close()
		return 1, err
	}
	defer outRead.Close()
	defer errRead.Close()
	cmd.Stdout, cmd.Stderr = outWrite, errWrite
	stop, err := platform.Start(cmd)
	outWrite.Close()
	errWrite.Close()
	if err != nil {
		input.Close()
		return 1, err
	}
	var once sync.Once
	kill := func() { once.Do(stop) }
	defer kill()
	go func() { io.Copy(input, in); input.Close() }()
	pipe := func(r *os.File, w io.Writer) *stream {
		// Closing the pipe tells the process, as a local "| head" would. Windows
		// has no SIGPIPE, and PowerShell and cmd ignore the failing writes.
		closePipe := func() { r.Close() }
		unwanted := closePipe
		if runtime.GOOS == "windows" {
			unwanted = func() { closePipe(); kill() }
		}
		return copyStream(r, w, unwanted, closePipe)
	}
	streams := []*stream{pipe(outRead, out), pipe(errRead, errout)}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
		if drain(ctx, outputGrace, streams...) {
			return exitCode(cmd, err), nil
		}
	case <-ctx.Done():
		kill()
		err = <-done
		bounded, cancel := context.WithTimeout(context.Background(), outputGrace)
		defer cancel()
		drain(bounded, 0, streams...)
	}
	return exitCode(cmd, err), ctx.Err()
}
