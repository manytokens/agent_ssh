package filesvc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestReplacedFileKeepsAccessAndAttributes(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	defer s.Close()
	target := filepath.Join(dir, "private")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	private, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := private.DACL()
	if err = windows.SetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(target)
	if err = windows.SetFileAttributes(name, windows.FILE_ATTRIBUTE_HIDDEN); err != nil {
		t.Fatal(err)
	}
	access := func(path string) string {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	before := access(target)
	call(t, s, []byte("new"), "put", "private")
	call(t, s, []byte("new"), "put", "plain")
	if after := access(target); after != before || attributes(target)&windows.FILE_ATTRIBUTE_HIDDEN == 0 {
		t.Fatalf("%s became %s, attributes %x", before, after, attributes(target))
	}
	os.WriteFile(filepath.Join(dir, "other"), nil, 0600)
	if plain, other := access(filepath.Join(dir, "plain")), access(filepath.Join(dir, "other")); plain != other {
		t.Fatalf("a new file does not inherit: %s, want %s", plain, other)
	}
	// Refused at once, with the reason.
	if err = windows.SetFileAttributes(name, windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatal(err)
	}
	defer windows.SetFileAttributes(name, windows.FILE_ATTRIBUTE_NORMAL)
	if err = s.Handle(t.Context(), []string{"put", "private"}, strings.NewReader("x"), os.Stderr, os.Stderr); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatal(err)
	}
}
