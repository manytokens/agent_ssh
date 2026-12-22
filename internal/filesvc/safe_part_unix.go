//go:build !windows

package filesvc

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// umask is read once, before any goroutine runs: the only way to read it is
// to change it.
var umask = func() uint32 {
	mask := unix.Umask(0)
	unix.Umask(mask)
	return uint32(mask)
}()

// keepAttributes prepares the staged file, private until now, to replace
// target: it takes over the permissions and owner of an existing file, and a
// new file gets mode less the umask. Not every filesystem supports this and
// only root may give files away, so failures do not fail the transfer.
func keepAttributes(f *os.File, target string, mode os.FileMode) {
	perm := uint32(mode.Perm()) &^ umask
	var old, staged unix.Stat_t
	if unix.Stat(target, &old) == nil {
		perm = uint32(old.Mode) & 07777
		if unix.Fstat(int(f.Fd()), &staged) == nil && (old.Uid != staged.Uid || old.Gid != staged.Gid) {
			if unix.Fchown(int(f.Fd()), int(old.Uid), int(old.Gid)) != nil {
				_ = unix.Fchown(int(f.Fd()), -1, int(old.Gid))
			}
		}
	}
	_ = unix.Fchmod(int(f.Fd()), perm)
}

func replaceFile(from, to string) error { return os.Rename(from, to) }

// Never pass O_TRUNC: validate the opened inode before modifying its data.
func openSafePart(path string, flags int) (*os.File, error) {
	if flags&os.O_TRUNC != 0 {
		return nil, fmt.Errorf("unsafe truncate flag for staged file")
	}
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, &os.PathError{Op: "open staged file", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		f.Close()
		return nil, fmt.Errorf("staged file must be a regular file with exactly one link: %s", path)
	}
	return f, nil
}
