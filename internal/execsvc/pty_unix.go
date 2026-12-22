//go:build !windows

package execsvc

import (
	"os"
	"os/exec"

	"agent_ssh/internal/platform"
	"github.com/creack/pty"
)

type unixTerminal struct {
	*os.File
	cmd *exec.Cmd
}

func startTerminal(cmd *exec.Cmd, size Size) (terminal, error) {
	f, e := pty.StartWithSize(cmd, &pty.Winsize{Cols: size.Cols, Rows: size.Rows})
	if e != nil {
		return nil, e
	}
	return &unixTerminal{f, cmd}, nil
}
func (t *unixTerminal) Resize(z Size) error {
	return pty.Setsize(t.File, &pty.Winsize{Cols: z.Cols, Rows: z.Rows})
}
func (t *unixTerminal) Wait() (int, error) { e := t.cmd.Wait(); return code(e), nil }

// An interactive shell gives each of its jobs a process group of its own, so
// the group of the shell is not the whole tree.
func (t *unixTerminal) Kill() { platform.KillSession(t.cmd.Process.Pid) }
