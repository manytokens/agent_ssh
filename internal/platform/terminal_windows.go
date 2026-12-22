package platform

import (
	"os"

	"golang.org/x/sys/windows"
)

// hideInput has nothing to do: the console shows input only to a reader.
func hideInput(*os.File) {}

// WithTerminalInput runs write while the console gives its input as a terminal
// does. Only then does it pass on to a terminal around it, such as that of an
// SSH session, what write changes about the keys.
func WithTerminalInput(write func()) {
	in := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(in, &mode) == nil && windows.SetConsoleMode(in, mode|windows.ENABLE_VIRTUAL_TERMINAL_INPUT) == nil {
		defer windows.SetConsoleMode(in, mode)
	}
	write()
}

func discardInput(f *os.File) { _ = windows.FlushConsoleInputBuffer(windows.Handle(f.Fd())) }
