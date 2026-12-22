package platform

import (
	"os"

	"golang.org/x/term"
)

// Terminal is the state of this process's terminal, for a program that may end
// without restoring it.
type Terminal struct{ in, out *term.State }

// SaveTerminal returns nothing unless both input and output are a terminal.
func SaveTerminal() (*Terminal, bool) {
	in, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		return nil, false
	}
	out, err := term.GetState(int(os.Stdout.Fd()))
	if err != nil {
		return nil, false
	}
	return &Terminal{in, out}, true
}

func (t *Terminal) Restore() {
	_ = term.Restore(int(os.Stdin.Fd()), t.in)
	_ = term.Restore(int(os.Stdout.Fd()), t.out)
}

// Ignore leaves what is typed from now on unseen, except Ctrl+C. The returned
// function discards it and ends this.
func (t *Terminal) Ignore() func() {
	hideInput(os.Stdin)
	return func() {
		discardInput(os.Stdin)
		t.Restore()
	}
}
