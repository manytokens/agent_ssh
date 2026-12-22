package filesvc

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

func watch(ctx context.Context, p string, out io.Writer) error {
	w, e := fsnotify.NewWatcher()
	if e != nil {
		return e
	}
	defer w.Close()
	add := func(root string, found func(string) error) error {
		return filepath.Walk(root, func(q string, i os.FileInfo, e error) error {
			if e != nil {
				return e
			}
			if i.IsDir() {
				// Watch before the directory is read, so that nothing is missed.
				if e := w.Add(q); e != nil {
					return e
				}
			}
			if q != root {
				return found(q)
			}
			return nil
		})
	}
	if e = add(p, func(string) error { return nil }); e != nil {
		return e
	}
	if e = emit(out, map[string]any{"event": "ready", "path": p, "recursive": true}); e != nil {
		return e
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case e, ok := <-w.Errors:
			if !ok {
				return nil
			}
			if e = emit(out, map[string]any{"event": "error", "error": e.Error(), "rescan_required": true}); e != nil {
				return e
			}
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			report := func(op, path string) error {
				return emit(out, map[string]any{"event": op, "path": path, "time": time.Now().UTC()})
			}
			if e = report(ev.Op.String(), ev.Name); e != nil {
				return e
			}
			if ev.Op&fsnotify.Create != 0 {
				if i, e := os.Lstat(ev.Name); e == nil && i.IsDir() {
					// Report what the new directory received before it was watched. A
					// file created just now may be reported twice, but never missed.
					e = add(ev.Name, func(q string) error { return report(fsnotify.Create.String(), q) })
					if e != nil && !os.IsNotExist(e) {
						if e = emit(out, map[string]any{"event": "error", "error": e.Error(), "rescan_required": true}); e != nil {
							return e
						}
					}
				}
			}
		}
	}
}
