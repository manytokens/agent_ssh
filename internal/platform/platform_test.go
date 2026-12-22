package platform

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func TestExclusiveLockReleasedOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	a, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := Lock(path); err == nil {
		b.Close()
		a.Close()
		t.Fatal("two owners acquired a profile lock")
	}
	a.Close()
	b, err := Lock(path)
	if err != nil {
		t.Fatal("stale lock file prevented restart:", err)
	}
	b.Close()
}

func TestTemporaryLockLeavesNoFileAndExcludesOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	var holders, rounds atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				unlock, err := LockTemporary(path)
				if errors.Is(err, ErrLocked) {
					continue
				}
				if err != nil {
					// Windows may briefly deny access to a file being removed.
					if runtime.GOOS != "windows" {
						t.Error(err)
					}
					continue
				}
				if holders.Add(1) != 1 {
					t.Error("two owners at once")
				}
				rounds.Add(1)
				holders.Add(-1)
				unlock()
			}
		}()
	}
	wg.Wait()
	if rounds.Load() == 0 {
		t.Fatal("the lock was never acquired")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("lock file left behind:", err)
	}
}
