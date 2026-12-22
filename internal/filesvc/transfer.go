package filesvc

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

// hashBlocks hashes exactly size bytes of r in blocks of n. Past the end of r
// it reads zeros, which is what extending the file to size would give.
func hashBlocks(ctx context.Context, r io.Reader, size int64, n int) (sums []string, digest string, err error) {
	r = contextReader{ctx, io.MultiReader(r, zeros{})}
	sums = []string{}
	whole := sha256.New()
	buf := make([]byte, n)
	for size > 0 {
		b := buf[:min(int64(n), size)]
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, "", err
		}
		whole.Write(b)
		sum := sha256.Sum256(b)
		sums = append(sums, hex.EncodeToString(sum[:]))
		size -= int64(len(b))
	}
	return sums, hex.EncodeToString(whole.Sum(nil)), nil
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func blocks(ctx context.Context, p string, n int, out io.Writer) error {
	f, e := os.Open(p)
	if os.IsNotExist(e) {
		return emit(out, map[string]any{"exists": false, "size": 0, "block_size": n, "blocks": []string{}})
	}
	if e != nil {
		return e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return e
	}
	if !i.Mode().IsRegular() {
		return errors.New("blocks requires a regular file")
	}
	sums, digest, e := hashBlocks(ctx, f, i.Size(), n)
	if e != nil {
		return e
	}
	return emit(out, map[string]any{"exists": true, "size": i.Size(), "block_size": n, "blocks": sums, "sha256": digest, "mode": fmt.Sprintf("%04o", i.Mode().Perm())})
}

// identical reports whether target already holds the content to be sent.
func identical(target string, o options) bool {
	if o.hash == "" {
		return false
	}
	i, e := os.Stat(target)
	if e != nil || !i.Mode().IsRegular() || (o.sized && i.Size() != o.size) {
		return false
	}
	digest, e := sha(target)
	return e == nil && strings.EqualFold(digest, o.hash)
}

// stage prepares the staged file and reports the hashes of the blocks it
// already has: those of an interrupted upload, or of the target itself. An
// identical target is left alone. A dry run reports the same without writing.
func stage(p string, o options, out io.Writer) (unchanged bool, err error) {
	target, e := finalTarget(p)
	if e != nil {
		return false, e
	}
	part := stagedPath(target)
	if identical(target, o) {
		if !o.dry {
			if e := os.Remove(part); e != nil && !os.IsNotExist(e) {
				return false, e
			}
		}
		return true, emit(out, map[string]any{"unchanged": true, "dry_run": o.dry, "size": o.size, "sha256": strings.ToLower(o.hash)})
	}
	report := func(f *os.File, had int64) error {
		// Blocks beyond the old end hold nothing yet; the sender sends them.
		n := int64(o.block)
		sums, _, e := hashBlocks(o.context(), f, min(o.size, (had+n-1)/n*n), o.block)
		if e != nil {
			return e
		}
		return emit(out, map[string]any{"dry_run": o.dry, "path": p, "size": o.size, "block_size": o.block, "blocks": sums})
	}
	if o.dry {
		f, e := openSafePart(part, os.O_RDONLY)
		if os.IsNotExist(e) {
			f, e = os.Open(target)
		}
		if os.IsNotExist(e) {
			return false, report(nil, 0)
		}
		if e != nil {
			return false, e
		}
		defer f.Close()
		i, e := f.Stat()
		if e != nil {
			return false, e
		}
		return false, report(f, i.Size())
	}
	if e := os.MkdirAll(filepath.Dir(target), 0755); e != nil {
		return false, e
	}
	if o.fresh {
		if e := os.Remove(part); e != nil && !os.IsNotExist(e) {
			return false, e
		}
	}
	f, e := openSafePart(part, os.O_CREATE|os.O_RDWR|os.O_EXCL)
	if os.IsExist(e) {
		f, e = openSafePart(part, os.O_RDWR)
	} else if e == nil {
		src, err := os.Open(target)
		if err == nil {
			_, err = io.Copy(f, contextReader{o.context(), io.LimitReader(src, o.size)})
			src.Close()
		}
		if err != nil && !os.IsNotExist(err) {
			f.Close()
			os.Remove(part)
			return false, err
		}
	}
	if e != nil {
		return false, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return false, e
	}
	if e = f.Truncate(o.size); e != nil {
		return false, e
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return false, e
	}
	return false, report(f, i.Size())
}
func writeChunk(p string, o options, in io.Reader, out io.Writer) error {
	if o.dry {
		return emit(out, map[string]any{"dry_run": true, "operation": "write", "path": p, "offset": o.offset, "size": o.size})
	}
	if o.hash == "" {
		return errors.New("write requires --sha256")
	}
	target, e := finalTarget(p)
	if e != nil {
		return e
	}
	data, e := io.ReadAll(io.LimitReader(in, 16*1024*1024+1))
	if e != nil {
		return e
	}
	if len(data) > 16*1024*1024 {
		return errors.New("chunk exceeds 16 MiB")
	}
	if int64(len(data)) != o.size {
		return errors.New("chunk size mismatch")
	}
	h := sha256.Sum256(data)
	if !strings.EqualFold(o.hash, hex.EncodeToString(h[:])) {
		return errors.New("chunk SHA256 mismatch")
	}
	f, e := openSafePart(stagedPath(target), os.O_RDWR)
	if e != nil {
		return e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return e
	}
	if o.offset > i.Size() || o.size > i.Size()-o.offset {
		return errors.New("chunk extends beyond staged file")
	}
	// A resumed upload hashes what is really there, and commit syncs the whole
	// file, so a chunk need not be synced by itself.
	if _, e = f.WriteAt(data, o.offset); e != nil {
		return e
	}
	return emit(out, map[string]any{"written": len(data), "offset": o.offset})
}
func commit(p string, o options, out io.Writer) error {
	if o.dry {
		return emit(out, map[string]any{"dry_run": true, "operation": "commit", "path": p})
	}
	if o.hash == "" {
		return errors.New("commit requires --sha256")
	}
	target, e := finalTarget(p)
	if e != nil {
		return e
	}
	if o.mode == 0 {
		o.mode = 0666
	}
	actual, e := commitSafePart(target, o.hash, o.mode)
	if e != nil {
		return e
	}
	return emit(out, map[string]any{"path": p, "sha256": actual, "committed": true})
}
func normalizeText(data []byte) []byte { return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) }
func put(ctx context.Context, p string, o options, in io.Reader, out io.Writer) error {
	if o.dry {
		return emit(out, map[string]any{"dry_run": true, "operation": "put", "path": p})
	}
	target, e := finalTarget(p)
	if e != nil {
		return e
	}
	in = contextReader{ctx, in}
	if identical(target, o) {
		if _, e := io.Copy(io.Discard, in); e != nil {
			return e
		}
		return emit(out, map[string]any{"path": p, "sha256": strings.ToLower(o.hash), "committed": true, "unchanged": true})
	}
	if e := os.MkdirAll(filepath.Dir(target), 0755); e != nil {
		return e
	}
	part := stagedPath(target)
	f, e := openSafePart(part, os.O_CREATE|os.O_WRONLY)
	if e != nil {
		return e
	}
	committed := false
	defer func() {
		// Only chunked uploads resume from a staged file.
		if !committed {
			os.Remove(part)
		}
	}()
	h := sha256.New()
	writer := io.MultiWriter(f, h)
	e = f.Truncate(0)
	if e == nil && o.text {
		e = copyText(writer, in)
	} else if e == nil {
		_, e = io.Copy(writer, in)
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	// A dropped connection also looks like the end of the data.
	if e == nil {
		e = ctx.Err()
	}
	if e != nil {
		return e
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if o.hash != "" && !strings.EqualFold(actual, o.hash) {
		return errors.New("file SHA256 mismatch")
	}
	o.hash = actual
	e = commit(p, o, out)
	committed = e == nil
	return e
}
func copyText(out io.Writer, in io.Reader) error {
	// Streaming CRLF to LF conversion; standalone CR and UTF-8 bytes are preserved.
	buf := make([]byte, 64*1024)
	pending := false
	for {
		n, e := in.Read(buf)
		data := buf[:n]
		if pending {
			data = append([]byte{'\r'}, data...)
			pending = false
		}
		if len(data) > 0 && data[len(data)-1] == '\r' {
			data = data[:len(data)-1]
			pending = true
		}
		if len(data) > 0 {
			if _, err := out.Write(normalizeText(data)); err != nil {
				return err
			}
		}
		if e != nil {
			if e != io.EOF {
				return e
			}
			if pending {
				_, e = out.Write([]byte{'\r'})
				return e
			}
			return nil
		}
	}
}
func get(ctx context.Context, p string, o options, out io.Writer) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	if o.offset > 0 {
		if _, e = f.Seek(o.offset, io.SeekStart); e != nil {
			return e
		}
	}
	r := io.Reader(contextReader{ctx, f})
	if o.size > 0 {
		r = io.LimitReader(r, o.size)
	}
	if o.text {
		return copyText(out, r)
	}
	_, e = io.Copy(out, r)
	return e
}
func pack(ctx context.Context, p string, o options, out io.Writer) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tar source %s is not a directory but a symlink; name the directory it points to", p)
	}
	if !info.IsDir() {
		return fmt.Errorf("tar source %s is not a directory; omit --tar for a file", p)
	}
	if o.dry {
		return emit(out, map[string]any{"dry_run": true, "operation": "tar-get", "path": p})
	}
	tw := tar.NewWriter(out)
	rules := parseIgnore(o.excludes)
	e := filepath.Walk(p, func(q string, i os.FileInfo, e error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(p, q)
		if err != nil {
			return err
		}
		if rel != "." && rules.excluded(filepath.ToSlash(rel), i != nil && i.IsDir()) {
			if i != nil && i.IsDir() && rules.prunable(filepath.ToSlash(rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if rel != "." && o.after != "" {
			// A resumed download has everything up to o.after in walking order.
			name, after := strings.Split(filepath.ToSlash(rel), "/"), strings.Split(o.after, "/")
			if slices.Compare(name, after) <= 0 {
				if i != nil && i.IsDir() && !slices.Equal(name, after[:min(len(name), len(after))]) {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if e != nil || rel == "." {
			return e
		}
		if i.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tar does not follow symlink %s", q)
		}
		h, e := tar.FileInfoHeader(i, "")
		if e != nil {
			return e
		}
		h.Name = filepath.ToSlash(rel)
		if !i.IsDir() && !i.Mode().IsRegular() {
			return fmt.Errorf("tar only supports regular files and directories: %s", q)
		}
		if i.Mode().IsRegular() && o.inline > 0 && i.Size() > o.inline {
			// Only named here: the client fetches it in blocks, which can resume.
			h.PAXRecords = map[string]string{"ASSH.large": "1"}
			h.Format, h.Size = tar.FormatPAX, 0
			return tw.WriteHeader(h)
		}
		if i.Mode().IsRegular() {
			digest, err := sha(q)
			if err != nil {
				return err
			}
			h.PAXRecords = map[string]string{"ASSH.sha256": digest}
			h.Format = tar.FormatPAX
		}
		if e = tw.WriteHeader(h); e != nil {
			return e
		}
		if !i.Mode().IsRegular() {
			return nil
		}
		f, e := os.Open(q)
		if e != nil {
			return e
		}
		_, e = io.Copy(tw, contextReader{ctx, f})
		f.Close()
		return e
	})
	ce := tw.Close()
	if e != nil {
		return e
	}
	return ce
}

// member resolves a slash-separated name of a directory transfer below root.
func member(root, name string, file bool) (string, error) {
	native := filepath.FromSlash(name)
	if !filepath.IsLocal(native) {
		return "", fmt.Errorf("unsafe path in directory transfer: %q", name)
	}
	q := filepath.Join(root, native)
	return q, writable(q, file)
}

// unpack writes a tar stream below p. Links cannot be created by a stream, so
// any that exist below p are the user's own and are followed as cp would.
func (s *Service) unpack(ctx context.Context, p string, o options, in io.Reader, out io.Writer) error {
	if o.dry {
		return emit(out, map[string]any{"dry_run": true, "operation": "tar-put", "path": p})
	}
	// The root exists even when the archive is empty (an empty source directory).
	if e := os.MkdirAll(p, 0755); e != nil {
		return e
	}
	in = contextReader{ctx, in}
	tr := tar.NewReader(in)
	count, dirs := 0, 0
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		q, e := member(p, h.Name, h.Typeflag != tar.TypeDir)
		if e != nil {
			return e
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if e = os.MkdirAll(q, os.FileMode(h.Mode).Perm()|0700); e != nil {
				return e
			}
			dirs++
		case tar.TypeReg:
			release, e := s.reserveWrite(ctx, q, "", "put")
			if e != nil {
				return fmt.Errorf("%s: %w", q, e)
			}
			e = put(ctx, q, options{hash: h.PAXRecords["ASSH.sha256"], size: h.Size, sized: true, mode: os.FileMode(h.Mode).Perm()}, tr, io.Discard)
			release(false)
			if e != nil {
				return fmt.Errorf("%s: %w", q, e)
			}
			count++
		default:
			return fmt.Errorf("unsupported tar member type %d", h.Typeflag)
		}
	}
	// tar.Reader stops at the end markers, before optional record padding.
	// Consume the rest of stdin before closing the channel so a streaming
	// uploader can finish writing its archive without a broken pipe.
	if _, err := io.Copy(io.Discard, in); err != nil {
		return err
	}
	return emit(out, map[string]any{"path": p, "files": count, "directories": dirs, "dry_run": o.dry})
}

// compare reads the files and directories a sender has below p, one JSON
// object per line, and answers which of them p lacks. One request thus settles
// what a directory transfer needs to send. Names are checked before any data
// moves.
func compare(ctx context.Context, p string, in io.Reader, out io.Writer) error {
	type item struct {
		Path      string `json:"path"`
		Directory bool   `json:"directory,omitempty"`
		Size      int64  `json:"size,omitempty"`
		SHA256    string `json:"sha256,omitempty"`
		Exists    bool   `json:"exists"`
	}
	needed := []item{}
	decoder := json.NewDecoder(contextReader{ctx, in})
	for {
		var i item
		if e := decoder.Decode(&i); e == io.EOF {
			break
		} else if e != nil {
			return e
		}
		q, e := member(p, i.Path, !i.Directory)
		if e != nil {
			return e
		}
		info, e := os.Stat(q)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		i.Exists = e == nil
		if i.Directory {
			if i.Exists && !info.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", q)
			}
			if i.Exists {
				continue
			}
		} else if identical(q, options{hash: i.SHA256, size: i.Size, sized: true}) {
			continue
		}
		needed = append(needed, i)
	}
	return emit(out, map[string]any{"path": p, "needed": needed})
}
