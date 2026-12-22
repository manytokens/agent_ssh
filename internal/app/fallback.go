package app

import (
	"maps"
	"os"
	"path/filepath"
	"time"

	"agent_ssh/internal/state"
	"agent_ssh/internal/tunnel"
)

// fallback is the PTY connection that worked after the normal connection got
// no answer, which last happened at the time Failed.
type fallback struct {
	Fallback string    `json:"fallback"`
	Failed   time.Time `json:"normal_failed_at"`
}

func (f fallback) current() bool {
	age := time.Since(f.Failed)
	return age >= 0 && age < tunnel.FallbackMemory
}

func fallbacksPath(dir string) string { return filepath.Join(dir, "pty_fallback.json") }

// readFallbacks returns the remembered ones, by the digest of the connection's
// effective OpenSSH configuration.
func readFallbacks(dir string) map[string]fallback {
	var all map[string]fallback
	if err := state.ReadJSON(fallbacksPath(dir), &all); err != nil || all == nil {
		return map[string]fallback{}
	}
	return all
}

// recordFallback notes how a connection got online: a fallback after a failure
// of the normal connection is remembered, the normal connection ends that.
// Without such a failure (--pty), nothing is known about the normal connection.
func recordFallback(dir, connection string, f fallback) error {
	all := readFallbacks(dir)
	last, known := all[connection]
	switch {
	case f.Fallback == "" && known:
		delete(all, connection)
	case f.Fallback != "" && f.current() && !(f.Fallback == last.Fallback && f.Failed.Equal(last.Failed)):
		all[connection] = f
	default:
		return nil
	}
	maps.DeleteFunc(all, func(_ string, f fallback) bool { return !f.current() })
	if len(all) == 0 {
		return os.Remove(fallbacksPath(dir))
	}
	return state.WriteJSON(fallbacksPath(dir), all)
}
