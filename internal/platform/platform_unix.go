//go:build !windows

package platform

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"
)

func ConsoleWriter(f *os.File) io.Writer { return f }

func OwnSession() error { return nil }

func Lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// LockTemporary is Lock for a file that exists only while it is held. The
// returned function removes it and releases the lock.
func LockTemporary(path string) (func(), error) {
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				err = ErrLocked
			}
			return nil, err
		}
		// The previous holder may have removed the file between the open and the
		// lock. A lock on a removed file excludes nobody, so try again.
		held, heldErr := f.Stat()
		named, namedErr := os.Stat(path)
		if heldErr == nil && namedErr == nil && os.SameFile(held, named) {
			return func() { os.Remove(path); f.Close() }, nil
		}
		f.Close()
	}
}

func Detach(cmd *exec.Cmd)  { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func Prepare(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// Tracked and KillRecorded only matter on Windows, where a packaged shell's
// children can escape the job object. Unix process groups are killed whole.
func Tracked() []Record           { return nil }
func KillRecorded(_ []Record) int { return 0 }

// Start creates an independently cancellable process group.
func Start(cmd *exec.Cmd) (func(), error) {
	Prepare(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }, nil
}

// KillSession ends every process of a terminal session, given its leader.
func KillSession(leader int) {
	// Repeat for processes started while the list was read.
	for range 5 {
		pids, err := process.Pids()
		found := false
		for _, pid := range pids {
			if sid, e := unix.Getsid(int(pid)); e == nil && sid == leader && syscall.Kill(int(pid), syscall.SIGKILL) == nil {
				found = true
			}
		}
		if err != nil {
			_ = syscall.Kill(-leader, syscall.SIGKILL)
		}
		if !found {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func StartInteractive(cmd *exec.Cmd) (func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return func() { _ = cmd.Process.Kill() }, nil
}
