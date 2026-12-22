//go:build !windows

package platform

import (
	"os"

	"golang.org/x/sys/unix"
)

func hideInput(f *os.File) {
	if state, err := unix.IoctlGetTermios(int(f.Fd()), getTermios); err == nil {
		state.Lflag &^= unix.ECHO | unix.ICANON
		_ = unix.IoctlSetTermios(int(f.Fd()), setTermios, state)
	}
}

// WithTerminalInput runs write; only a Windows console needs more.
func WithTerminalInput(write func()) { write() }

// discardInput changes nothing but uses the request that also drops the input.
func discardInput(f *os.File) {
	if state, err := unix.IoctlGetTermios(int(f.Fd()), getTermios); err == nil {
		_ = unix.IoctlSetTermios(int(f.Fd()), setTermios, state)
	}
}
