package filesvc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type syncResult struct {
	DryRun           bool     `json:"dry_run"`
	Files            int      `json:"files"`
	ChangedFiles     int      `json:"changed_files"`
	ChangedBlocks    int      `json:"changed_blocks"`
	TransferredBytes int64    `json:"transferred_bytes"`
	Paths            []string `json:"paths"`
}

type countWriter struct{ n int64 }

func (w *countWriter) Write(p []byte) (int, error) { w.n += int64(len(p)); return len(p), nil }

func (s *Service) sync(ctx context.Context, src, dst string, o options, out io.Writer) error {
	sourcePath, err := canonicalPath(src)
	if err != nil {
		return err
	}
	targetPath, err := canonicalPath(dst)
	if err != nil {
		return err
	}
	if inside(sourcePath, targetPath) || inside(targetPath, sourcePath) {
		return errors.New("sync source and destination must not overlap")
	}
	result := syncResult{DryRun: o.dry, Paths: []string{}}
	if data, e := os.ReadFile(filepath.Join(src, ".gitignore")); e == nil {
		o.excludes = append(strings.Split(string(data), "\n"), o.excludes...)
	}
	rules := parseIgnore(o.excludes)
	e := filepath.Walk(src, func(p string, i os.FileInfo, e error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel != "." && rules.excluded(filepath.ToSlash(rel), i != nil && i.IsDir()) {
			if i != nil && i.IsDir() && rules.prunable(filepath.ToSlash(rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if e != nil {
			return e
		}
		if rel == "." {
			if !i.IsDir() {
				return errors.New("sync source must be a directory")
			}
			if !o.dry {
				return os.MkdirAll(dst, 0755)
			}
			return nil
		}
		target, e := finalTarget(filepath.Join(dst, rel))
		if e != nil {
			return e
		}
		if i.IsDir() {
			if !o.dry {
				return os.MkdirAll(target, 0755)
			}
			return nil
		}
		if !i.Mode().IsRegular() {
			return fmt.Errorf("sync only supports regular files and directories: %s", p)
		}
		if !o.dry {
			release, err := s.reserveWrite(ctx, target, "", "put")
			if err != nil {
				return err
			}
			defer release(false)
		}
		result.Files++
		source, e := os.Open(p)
		if e != nil {
			return e
		}
		defer source.Close()
		var input io.Reader = source
		size := i.Size()
		if o.text {
			counter := &countWriter{}
			if e = copyText(counter, contextReader{ctx, source}); e != nil {
				return e
			}
			size = counter.n
			if _, e = source.Seek(0, io.SeekStart); e != nil {
				return e
			}
			reader, writer := io.Pipe()
			defer reader.Close()
			input = reader
			go func() { writer.CloseWithError(copyText(writer, contextReader{ctx, source})) }()
		}
		existing, err := os.Open(target)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if existing != nil {
			defer existing.Close()
		}
		buf := make([]byte, o.block)
		other := make([]byte, o.block)
		offset := int64(0)
		changed := false
		hash := sha256.New()
		var staged *os.File
		defer func() {
			if staged != nil {
				staged.Close()
			}
		}()
		for {
			n, readErr := io.ReadFull(input, buf)
			if n > 0 {
				hash.Write(buf[:n])
				m := 0
				if existing != nil {
					m, _ = io.ReadFull(existing, other)
				}
				if m != n || !bytes.Equal(buf[:n], other[:m]) {
					if !changed {
						changed = true
						if !o.dry {
							if _, e := stage(target, options{size: size, block: o.block, fresh: true}, io.Discard); e != nil {
								return e
							}
							staged, e = openSafePart(stagedPath(target), os.O_RDWR)
							if e != nil {
								return e
							}
						}
					}
					result.ChangedBlocks++
					result.TransferredBytes += int64(n)
					if !o.dry {
						if _, e = staged.WriteAt(buf[:n], offset); e != nil {
							return e
						}
					}
				}
				offset += int64(n)
			}
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				break
			}
			if readErr != nil {
				return readErr
			}
		}
		if !changed && (existing == nil || func() bool { j, e := existing.Stat(); return e == nil && j.Size() != size }()) {
			changed = true
			if !o.dry {
				if _, e = stage(target, options{size: size, block: o.block, fresh: true}, io.Discard); e != nil {
					return e
				}
			}
		}
		if changed {
			result.ChangedFiles++
			result.Paths = append(result.Paths, filepath.ToSlash(rel))
			if !o.dry {
				if existing != nil {
					existing.Close()
					existing = nil
				}
				if staged != nil {
					staged.Close()
					staged = nil
				}
				if e = commit(target, options{hash: hex.EncodeToString(hash.Sum(nil)), mode: i.Mode().Perm()}, io.Discard); e != nil {
					return e
				}
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	return emit(out, result)
}
