package filesvc

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"agent_ssh/internal/platform"
)

// Resolve existing ancestors as well as the final component, so aliases into
// a not-yet-created destination cannot bypass overlap checks or write locks.
func canonicalPath(path string) (string, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			if runtime.GOOS == "windows" {
				resolved = strings.ToLower(resolved)
			}
			return filepath.Clean(resolved), nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", err
		}
		suffix = append(suffix, filepath.Base(p))
		p = parent
	}
}

func inside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Timing of reservations. They are fields so that tests need not wait.
const (
	// An upload that sent nothing for this long gives way to another writer: its
	// client is gone, for example with a dropped tunnel. It is also how long a
	// writer waits for a busy destination.
	takeoverAfter = 10 * time.Second
	// An unfinished upload nobody competes with keeps its destination this long.
	idleTimeout = 5 * time.Minute
)

// reservation gives one writer a destination file. A chunked upload (with an
// id) keeps it between its requests, any other write only while it runs.
type reservation struct {
	id     string
	unlock func()
	active bool
	used   time.Time // when its last request ended
	timer  *time.Timer
}

type writeLocks struct {
	sync.Mutex
	held   map[string]*reservation
	closed bool
}

var (
	errBusy    = errors.New("destination is busy with another transfer; retry after it finishes")
	errTaken   = errors.New("another transfer took over this destination")
	errExpired = errors.New("upload is not staged (it expired, or assh restarted); start it again")
)

// destinationLock excludes writers in other assh processes of this user. The
// lock file is outside the destination and disappears with the lock.
func destinationLock(canonical string) (func(), error) {
	dir := "assh-transfer-locks"
	if runtime.GOOS != "windows" {
		// Unlike on Windows, the temporary directory is shared between users.
		dir = fmt.Sprintf("%s-%d", dir, os.Getuid())
	}
	dir = filepath.Join(os.TempDir(), dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	unlock, err := platform.LockTemporary(filepath.Join(dir, fmt.Sprintf("%x.lock", sha256.Sum256([]byte(canonical)))))
	if errors.Is(err, platform.ErrLocked) {
		return nil, errBusy
	}
	if err != nil {
		return nil, fmt.Errorf("lock destination: %w", err)
	}
	return unlock, nil
}

// drop releases a reservation. The caller holds s.writes.
func (s *Service) drop(path string, r *reservation) {
	if r.timer != nil {
		r.timer.Stop()
	}
	r.unlock()
	if s.writes.held[path] == r {
		delete(s.writes.held, path)
	}
}

func (s *Service) expire(path string, r *reservation) {
	s.writes.Lock()
	defer s.writes.Unlock()
	// The end of an active request restarts the timer.
	if s.writes.held[path] == r && !r.active && time.Since(r.used) >= s.idle {
		s.drop(path, r)
	}
}

func (s *Service) Close() error {
	s.writes.Lock()
	defer s.writes.Unlock()
	s.writes.closed = true
	for path, r := range s.writes.held {
		if !r.active {
			s.drop(path, r)
		}
	}
	return nil
}

// reserveWrite claims a destination file for one request. The returned
// function ends the request; keep leaves the destination reserved for the
// next request of the same upload. A busy destination is waited for.
func (s *Service) reserveWrite(ctx context.Context, path, id, operation string) (func(keep bool), error) {
	path, err := canonicalPath(path)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(s.takeover + time.Second)
	for {
		release, err := s.tryReserve(path, id, operation)
		if !errors.Is(err, errBusy) || time.Now().After(deadline) {
			return release, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (s *Service) tryReserve(path, id, operation string) (func(keep bool), error) {
	s.writes.Lock()
	defer s.writes.Unlock()
	if s.writes.closed {
		return nil, errors.New("file service closed")
	}
	r := s.writes.held[path]
	own := r != nil && id != "" && r.id == id
	if !own && (operation == "write" || operation == "commit" || operation == "abort") {
		if r != nil {
			return nil, errTaken
		}
		if operation == "abort" {
			return func(bool) {}, nil
		}
		return nil, errExpired
	}
	if r != nil {
		if r.active || (!own && time.Since(r.used) < s.takeover) {
			return nil, errBusy
		}
		if !own {
			s.drop(path, r)
			r = nil
		}
	}
	if r == nil {
		unlock, err := destinationLock(path)
		if err != nil {
			return nil, err
		}
		r = &reservation{id: id, unlock: unlock}
		if s.writes.held == nil {
			s.writes.held = make(map[string]*reservation)
		}
		s.writes.held[path] = r
	}
	r.active = true
	return func(keep bool) {
		s.writes.Lock()
		defer s.writes.Unlock()
		r.active, r.used = false, time.Now()
		if !keep || id == "" || s.writes.closed {
			s.drop(path, r)
		} else if r.timer == nil {
			r.timer = time.AfterFunc(s.idle, func() { s.expire(path, r) })
		} else {
			r.timer.Reset(s.idle)
		}
	}, nil
}
