// Package filesvc implements the structured filesystem and transfer protocol.
package filesvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Service struct {
	Workdir        string
	writes         writeLocks
	takeover, idle time.Duration
}

func New(workdir string) *Service {
	return &Service{Workdir: workdir, takeover: takeoverAfter, idle: idleTimeout}
}

// path resolves a path given to a tool. "~" is the user's home directory.
func (s *Service) path(p string) string {
	posix := strings.HasPrefix(p, "/") // \x is no drive, but a name on the current one
	if runtime.GOOS == "windows" {
		p = strings.ReplaceAll(p, `\`, "/")
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, e := os.UserHomeDir(); e == nil {
			p = home + p[1:]
		}
	}
	if runtime.GOOS == "windows" {
		letter := func(i int) bool { return len(p) > i && (p[i]|0x20) >= 'a' && (p[i]|0x20) <= 'z' }
		if posix && len(p) >= 2 && letter(1) && (len(p) == 2 || p[2] == '/') {
			p = string(p[1]) + ":" + p[2:]
		}
		if len(p) >= 3 && p[0] == '/' && letter(1) && p[2] == ':' {
			p = p[1:]
		}
		if len(p) == 2 && letter(0) && p[1] == ':' {
			p += "/" // the drive itself, not its current directory
		}
		if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") {
			p = filepath.VolumeName(s.Workdir) + p // on the current drive
		}
		// One spelling per drive: /d/x, d:/x and D:/x all report D:\x.
		if len(p) >= 2 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z' {
			p = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	p = filepath.FromSlash(p)
	if !filepath.IsAbs(p) {
		p = filepath.Join(s.Workdir, p)
	}
	return filepath.Clean(p)
}

type options struct {
	dry, text, tar bool
	fresh          bool
	hash           string
	transferID     string
	offset, size   int64
	sized          bool // --size was given
	mode           os.FileMode
	block          int
	excludes       []string
	after          string // get --tar: continue after this entry
	inline         int64  // get --tar: only name files above this size
	position       []string
	ctx            context.Context
}

func (o options) context() context.Context {
	if o.ctx == nil {
		return context.Background()
	}
	return o.ctx
}

// operands is the number of paths each operation takes: required, allowed.
var operands = map[string][2]int{
	"mkdir": {1, 1}, "ls": {0, 1}, "stat": {0, 1}, "hash": {1, 1}, "find": {0, 1},
	"blocks": {1, 1}, "stage": {1, 1}, "write": {1, 1}, "commit": {1, 1}, "abort": {1, 1},
	"compare": {1, 1}, "put": {1, 1}, "tar-put": {1, 1}, "get": {1, 1}, "tar-get": {1, 1},
	"sync": {2, 2}, "watch": {0, 1},
}

func parse(args []string) (o options, err error) {
	o.block = 1024 * 1024
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--dry-run":
			o.dry = true
		case "--text":
			o.text = true
		case "--tar":
			o.tar = true
		case "--json":
		case "--sha256", "--offset", "--size", "--block-size", "--exclude", "--transfer-id", "--mode", "--after", "--inline":
			i++
			if i == len(args) {
				return o, fmt.Errorf("%s requires a value", a)
			}
			v := args[i]
			switch a {
			case "--transfer-id":
				if v == "" || len(v) > 128 {
					return o, errors.New("invalid transfer ID")
				}
				o.transferID = v
			case "--sha256":
				o.hash = v
			case "--after":
				o.after = v
			case "--inline":
				if o.inline, err = strconv.ParseInt(v, 10, 64); err == nil && o.inline < 1 {
					err = errors.New("--inline needs a positive size")
				}
			case "--mode":
				var n uint64
				if n, err = strconv.ParseUint(v, 8, 32); err != nil || n > 0777 {
					return o, errors.New("invalid mode; use octal permissions such as 644")
				}
				o.mode = os.FileMode(n)
			case "--exclude":
				o.excludes = append(o.excludes, v)
			case "--block-size":
				o.block, err = strconv.Atoi(v)
			default:
				var n int64
				n, err = strconv.ParseInt(v, 10, 64)
				if a == "--offset" {
					o.offset = n
				} else {
					o.size, o.sized = n, true
				}
			}
			if err != nil {
				return o, err
			}
		default:
			if strings.HasPrefix(a, "--") {
				return o, fmt.Errorf("unknown file option %s", a)
			}
			o.position = append(o.position, a)
		}
	}
	if o.offset < 0 || o.size < 0 || o.block < 4096 || o.block > 16*1024*1024 {
		return o, errors.New("invalid offset, size, or block size (4096..16777216)")
	}
	return
}
func emit(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }
func sha(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}

type Entry struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	Mode      string    `json:"mode"`
	Modified  time.Time `json:"modified"`
	Directory bool      `json:"directory"`
	SHA256    string    `json:"sha256,omitempty"`
}

func entry(p string, info os.FileInfo) Entry {
	size := info.Size()
	if info.IsDir() {
		// Directory sizes are filesystem-specific (NTFS reports index size).
		size = 0
	}
	return Entry{Path: p, Name: info.Name(), Size: size, Mode: info.Mode().String(), Modified: info.ModTime().UTC(), Directory: info.IsDir()}
}

// regular reports a clear error when p names a directory or a missing file,
// instead of Windows' "Incorrect function." from reading a directory handle.
func regular(p string) error {
	i, e := os.Stat(p)
	if e != nil {
		return e
	}
	if i.IsDir() {
		return fmt.Errorf("%s is a directory (use --tar for directory transfer, or fs ls)", p)
	}
	return nil
}

// writable rejects targets Windows would silently rewrite or misinterpret:
// a colon names an NTFS alternate data stream, trailing dots and spaces are
// stripped (so "x." would overwrite "x"), and device names such as CON
// create files that ordinary tools cannot delete. An existing directory is
// never replaced by a file.
func writable(p string, file bool) error {
	if runtime.GOOS == "windows" {
		rest := strings.TrimPrefix(p, filepath.VolumeName(p))
		for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
			if part == "." || part == ".." {
				continue
			}
			if strings.ContainsAny(part, `:*?"<>|`) || strings.IndexFunc(part, func(r rune) bool { return r < 32 }) >= 0 {
				return fmt.Errorf("invalid Windows file name %q (reserved character)", part)
			}
			if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
				return fmt.Errorf("invalid Windows file name %q (Windows strips trailing dots and spaces)", part)
			}
			base := strings.ToUpper(strings.TrimRight(strings.SplitN(part, ".", 2)[0], " "))
			switch base {
			case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
				return fmt.Errorf("invalid Windows file name %q (reserved device name)", part)
			}
		}
	}
	if file {
		if i, e := os.Stat(p); e == nil && i.IsDir() {
			return fmt.Errorf("%s is an existing directory; give the file path inside it", p)
		}
	}
	return nil
}

// Handle only emits JSON for metadata commands. get/tar-get emit binary bytes.
func (s *Service) Handle(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) (resultErr error) {
	if len(args) == 0 {
		return errors.New("expected fs, put, get, sync, or watch")
	}
	cmd := args[0]
	args = args[1:]
	if cmd == "fs" {
		if len(args) == 0 {
			return errors.New("fs requires ls/stat/hash/find/mkdir/blocks/compare/stage/write/commit/abort")
		}
		cmd = args[0]
		args = args[1:]
	}
	o, e := parse(args)
	if e != nil {
		return e
	}
	o.ctx = ctx
	want, known := operands[cmd]
	if !known {
		return fmt.Errorf("unknown file operation %q", cmd)
	}
	if n := len(o.position); n < want[0] || n > want[1] {
		// A SOURCE meant for "assh put SOURCE DEST" must not be taken for the
		// destination here and be overwritten with an empty stdin.
		if cmd == "put" || cmd == "get" {
			return fmt.Errorf("%s takes one path, on the connected computer, and transfers through stdin/stdout; %s SOURCE DEST is a command of the assh function on the relay", cmd, cmd)
		}
		return fmt.Errorf("%s requires %d path(s), got %d", cmd, want[1], n)
	}
	p := "."
	if len(o.position) > 0 {
		p = o.position[0]
		// An omitted path means the working directory; an empty one is a mistake.
		if p == "" {
			return errors.New("empty path; omit it for the working directory")
		}
		if strings.HasSuffix(filepath.ToSlash(p), "/") {
			switch cmd {
			case "stage", "write", "commit", "put":
				if !o.tar {
					return fmt.Errorf("%s names a directory; give the file path inside it", p)
				}
			}
		}
	}
	p = s.path(p)
	if e = ctx.Err(); e != nil {
		return e
	}
	chunked := cmd == "stage" || cmd == "write" || cmd == "commit" || cmd == "abort"
	if !chunked && o.transferID != "" {
		return errors.New("--transfer-id is only supported by stage/write/commit/abort")
	}
	if chunked && o.transferID == "" && !o.dry {
		return errors.New("chunked uploads require --transfer-id; use one unique ID across stage/write/commit and abort to release it")
	}
	switch cmd {
	case "mkdir", "tar-put", "compare":
		if e := writable(p, false); e != nil {
			return e
		}
	case "stage", "write", "commit":
		if e := writable(p, true); e != nil {
			return e
		}
	case "put":
		if e := writable(p, !o.tar); e != nil {
			return e
		}
	case "get":
		if !o.tar && !o.dry {
			if e := regular(p); e != nil {
				return e
			}
		}
	case "hash":
		if e := regular(p); e != nil {
			return e
		}
	case "ls", "watch":
		if o.dry {
			break
		}
		if i, e := os.Stat(p); e != nil {
			return e
		} else if !i.IsDir() {
			return fmt.Errorf("%s is not a directory", p)
		}
	}
	// Directory operations claim each file as they write it.
	unchanged := false
	if !o.dry && (chunked || cmd == "put" && !o.tar) {
		release, err := s.reserveWrite(ctx, p, o.transferID, cmd)
		if err != nil {
			return err
		}
		defer func() {
			switch cmd {
			case "stage":
				release(resultErr == nil && !unchanged)
			case "commit":
				release(resultErr != nil)
			default:
				release(cmd == "write")
			}
		}()
	}
	switch cmd {
	case "abort":
		return emit(out, map[string]any{"released": true, "path": p, "dry_run": o.dry})
	case "mkdir":
		if !o.dry {
			if e := os.MkdirAll(p, 0755); e != nil {
				return e
			}
		}
		return emit(out, map[string]any{"path": p, "dry_run": o.dry, "operation": "mkdir"})
	case "ls":
		ds, e := os.ReadDir(p)
		if e != nil {
			return e
		}
		result := []Entry{}
		for _, d := range ds {
			i, e := d.Info()
			if os.IsNotExist(e) {
				continue // removed since the directory was read
			}
			if e != nil {
				return e
			}
			result = append(result, entry(filepath.Join(p, d.Name()), i))
		}
		return emit(out, result)
	case "stat", "hash":
		i, e := os.Stat(p)
		if e != nil {
			return e
		}
		v := entry(p, i)
		if cmd == "hash" {
			v.SHA256, e = sha(p)
			if e != nil {
				return e
			}
		}
		return emit(out, v)
	case "find":
		result := []Entry{}
		rules := parseIgnore(o.excludes)
		e := filepath.Walk(p, func(q string, i os.FileInfo, e error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if i == nil {
				if q == p {
					return e
				}
				if !os.IsNotExist(e) {
					fmt.Fprintf(stderr, "assh: %v\n", e)
				}
				return nil
			}
			rel, _ := filepath.Rel(p, q)
			rel = filepath.ToSlash(rel)
			if rules.excluded(rel, i.IsDir()) {
				if i.IsDir() && rules.prunable(rel) {
					return filepath.SkipDir
				}
				return nil
			}
			if e != nil {
				// An unreadable directory, already listed, does not hide the rest.
				fmt.Fprintf(stderr, "assh: %v\n", e)
				return nil
			}
			result = append(result, entry(q, i))
			return nil
		})
		if e != nil {
			return e
		}
		return emit(out, result)
	case "compare":
		return compare(ctx, p, in, out)
	case "blocks":
		return blocks(ctx, p, o.block, out)
	case "stage":
		var e error
		unchanged, e = stage(p, o, out)
		return e
	case "write":
		return writeChunk(p, o, in, out)
	case "commit":
		return commit(p, o, out)
	case "put":
		if o.tar {
			return s.unpack(ctx, p, o, in, out)
		}
		return put(ctx, p, o, in, out)
	case "get":
		if o.tar {
			return pack(ctx, p, o, out)
		}
		if o.dry {
			return emit(out, map[string]any{"dry_run": true, "operation": "get", "path": p})
		}
		return get(ctx, p, o, out)
	case "tar-put":
		return s.unpack(ctx, p, o, in, out)
	case "tar-get":
		return pack(ctx, p, o, out)
	case "sync":
		return s.sync(ctx, p, s.path(o.position[1]), o, out)
	case "watch":
		if o.dry {
			return emit(out, map[string]any{"dry_run": true, "operation": "watch", "path": p, "recursive": true})
		}
		return watch(ctx, p, out)
	}
	return nil
}
