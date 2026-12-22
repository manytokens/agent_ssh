package filesvc

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// keepAttributes gives the staged file the access list and the attributes of
// the file it replaces. A new file inherits the access of its directory. Not
// every filesystem has access lists, so failures do not fail the transfer.
func keepAttributes(f *os.File, target string, _ os.FileMode) {
	const parts = windows.DACL_SECURITY_INFORMATION
	if sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, parts); err == nil {
		if dacl, _, err := sd.DACL(); err == nil {
			// Inherited entries are inherited again, unless the file refuses them.
			inherit := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
			if control, _, err := sd.Control(); err == nil && control&windows.SE_DACL_PROTECTED != 0 {
				inherit = windows.PROTECTED_DACL_SECURITY_INFORMATION
			}
			_ = windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, parts|inherit, nil, nil, dacl, nil)
		}
	}
	const kept = windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
	if old := attributes(target); old != windows.INVALID_FILE_ATTRIBUTES && old&kept != 0 {
		if name, err := windows.UTF16PtrFromString(f.Name()); err == nil {
			_ = windows.SetFileAttributes(name, old&kept)
		}
	}
}

func attributes(path string) uint32 {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.INVALID_FILE_ATTRIBUTES
	}
	n, err := windows.GetFileAttributes(name)
	if err != nil {
		return windows.INVALID_FILE_ATTRIBUTES
	}
	return n
}

// replaceFile retries for a moment: virus scanners and indexers open files
// they have just seen, which blocks renaming or replacing them.
func replaceFile(from, to string) error {
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := os.Rename(from, to)
		if err == nil || !(errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)) {
			return err
		}
		if old := attributes(to); old != windows.INVALID_FILE_ATTRIBUTES && old&windows.FILE_ATTRIBUTE_READONLY != 0 {
			return fmt.Errorf("cannot replace %s: it is read-only", to)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cannot replace %s: another program has it open, or access is denied", to)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func openSafePart(path string, flags int) (*os.File, error) {
	if flags&os.O_TRUNC != 0 {
		return nil, fmt.Errorf("unsafe truncate flag for staged file")
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	if flags&(os.O_WRONLY|os.O_RDWR) != 0 {
		access |= windows.GENERIC_WRITE
	}
	creation := uint32(windows.OPEN_EXISTING)
	if flags&os.O_CREATE != 0 {
		creation = windows.OPEN_ALWAYS
		if flags&os.O_EXCL != 0 {
			creation = windows.CREATE_NEW
		}
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, creation, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open staged file", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	if err == nil && (info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1) {
		err = fmt.Errorf("staged file must be a regular file with exactly one link: %s", path)
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
