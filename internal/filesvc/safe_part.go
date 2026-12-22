package filesvc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// stagedSuffix is assh's own, so that a file somebody else calls "x.part" (a
// browser's unfinished download, say) is never taken for a staged upload.
const stagedSuffix = ".assh-part"

// stagedPath is where the data for target is collected before it replaces
// target. File names are limited to 255 bytes, so a long one is hashed.
func stagedPath(target string) string {
	dir, name := filepath.Split(target)
	if len(name)+len(stagedSuffix) > 255 {
		sum := sha256.Sum256([]byte(name))
		name = "." + hex.EncodeToString(sum[:16])
	}
	return dir + name + stagedSuffix
}

// finalTarget follows a destination that is a symlink, as cp and scp do: the
// link stays and the file it names is replaced.
func finalTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("destination is a broken symlink: %w", err)
	}
	return target, nil
}

// commitSafePart verifies the staged file and renames it over target. Hash and
// permissions go through one open handle: some network and container mounts
// briefly report a file as missing after a rename, so nothing is reopened.
func commitSafePart(target, expected string, mode os.FileMode) (string, error) {
	part := stagedPath(target)
	f, err := openSafePart(part, os.O_RDWR)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	actual := hex.EncodeToString(h.Sum(nil))
	if err == nil && !strings.EqualFold(actual, expected) {
		err = errors.New("file SHA256 mismatch; staged file retained for resume")
	}
	if err == nil {
		keepAttributes(f, target, mode)
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	return actual, replaceFile(part, target)
}
