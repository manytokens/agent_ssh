package filesvc

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirectoryTransfersRespectMemberLocksAcrossServices(t *testing.T) {
	root := t.TempDir()
	first, second := New(root), New(root)
	defer first.Close()
	defer second.Close()
	second.takeover = 0
	if err := first.Handle(context.Background(), []string{"fs", "stage", "dest/file", "--size", "3", "--transfer-id", "A"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	tw.WriteHeader(&tar.Header{Name: "file", Mode: 0600, Size: 3})
	tw.Write([]byte("bad"))
	tw.Close()
	err := second.Handle(context.Background(), []string{"put", "dest", "--tar"}, &archive, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("tar member bypassed lock: %v", err)
	}
	os.Mkdir(filepath.Join(root, "source"), 0700)
	os.WriteFile(filepath.Join(root, "source", "file"), []byte("bad"), 0600)
	err = second.Handle(context.Background(), []string{"sync", "source", "dest"}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("sync member bypassed lock: %v", err)
	}
	part, err := os.ReadFile(stagedPath(filepath.Join(root, "dest", "file")))
	if err != nil || !bytes.Equal(part, make([]byte, 3)) {
		t.Fatalf("staging bytes were modified: %v %v", part, err)
	}
}

func TestCloseKeepsActiveTransferLockedUntilItReturns(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	path, _ := canonicalPath(filepath.Join(root, "file"))
	release, err := s.reserveWrite(context.Background(), path, "A", "stage")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	other := New(root)
	defer other.Close()
	if _, err := other.tryReserve(path, "B", "stage"); !errors.Is(err, errBusy) {
		t.Fatal("close released active destination:", err)
	}
	release(true)
	if _, err := other.tryReserve(path, "B", "stage"); err != nil {
		t.Fatal("active destination never released:", err)
	}
}

func TestSyncRejectsOverlappingDirectories(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	defer s.Close()
	for _, args := range [][]string{
		{"sync", ".", "backup"}, {"sync", ".", ".", "--dry-run"},
		{"sync", ".", "backup", "--dry-run"},
	} {
		if err := s.Handle(context.Background(), args, nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Fatalf("%v accepted overlapping directories: %v", args, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "backup")); !os.IsNotExist(err) {
		t.Fatal("rejected sync created destination")
	}
	if err := os.Mkdir(filepath.Join(root, "source"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Handle(context.Background(), []string{"sync", "source", "."}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted destination containing source")
	}
	t.Run("symlink-alias", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(root, alias); err != nil {
			t.Skip(err)
		}
		err := s.Handle(context.Background(), []string{"sync", root, filepath.Join(alias, "nested")}, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Fatalf("alias bypassed overlap check: %v", err)
		}
	})
}

func TestTransferReservationProtectsWholeUpload(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	defer s.Close()
	request := func(service *Service, data []byte, args ...string) error {
		// A destination in use is waited for; a cancelled request shows it.
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		return service.Handle(ctx, args, bytes.NewReader(data), io.Discard, io.Discard)
	}
	stageA := []string{"fs", "stage", "file", "--size", "3", "--transfer-id", "A"}
	if err := request(s, nil, stageA...); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"fs", "stage", "file", "--size", "9", "--transfer-id", "B"},
		{"put", "file"},
		{"fs", "write", "file", "--size", "3", "--offset", "0", "--sha256", digest([]byte("bad"))},
		{"fs", "write", "file", "--size", "3", "--offset", "0", "--sha256", digest([]byte("bad")), "--transfer-id", "B"},
		{"fs", "abort", "file", "--transfer-id", "B"},
	} {
		if err := request(s, []byte("bad"), args...); err == nil {
			t.Fatalf("conflict accepted: %v", args)
		}
	}
	// Independent service instances must also respect the OS destination lock.
	other := New(root)
	defer other.Close()
	if err := request(other, nil, stageA...); err == nil {
		t.Fatal("another service bypassed lock")
	}
	if err := request(s, nil, stageA...); err != nil {
		t.Fatal("idempotent stage retry:", err)
	}
	if err := request(s, []byte("yes"), "fs", "write", "file", "--offset", "0", "--size", "3", "--sha256", digest([]byte("yes")), "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if err := request(s, nil, "fs", "commit", "file", "--sha256", digest([]byte("yes")), "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "file")); err != nil || string(data) != "yes" {
		t.Fatalf("bad committed file: %q %v", data, err)
	}
	if err := request(other, []byte("new"), "put", "file"); err != nil {
		t.Fatal("commit did not release OS lock:", err)
	}
	if err := request(s, nil, stageA...); err != nil {
		t.Fatal(err)
	}
	if err := request(s, nil, "fs", "abort", "file", "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if err := request(other, nil, stageA...); err != nil {
		t.Fatal("abort did not release OS lock:", err)
	}
	// An identical target ends the upload at once.
	if err := request(s, nil, "fs", "stage", "same", "--size", "0", "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if err := request(s, nil, "fs", "commit", "same", "--sha256", digest(nil), "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if err := request(s, nil, "fs", "stage", "same", "--size", "0", "--sha256", digest(nil), "--transfer-id", "B"); err != nil {
		t.Fatal(err)
	}
	if len(s.writes.held) != 0 {
		t.Fatal("identical target stayed reserved")
	}
}

// The client of an interrupted upload never comes back: another upload takes
// over after a pause, and the first one is told so if it does return.
func TestAbandonedUploadGivesWay(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	defer s.Close()
	s.takeover = 150 * time.Millisecond
	handle := func(data string, args ...string) error {
		return s.Handle(context.Background(), args, strings.NewReader(data), io.Discard, io.Discard)
	}
	if err := handle("", "fs", "stage", "file", "--size", "3", "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	if err := handle("yes", "fs", "write", "file", "--size", "3", "--offset", "0", "--sha256", digest([]byte("yes")), "--transfer-id", "A"); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	var staged struct{ Blocks []string }
	var out bytes.Buffer
	if err := s.Handle(context.Background(), []string{"fs", "stage", "file", "--size", "3", "--transfer-id", "B"}, nil, &out, io.Discard); err != nil {
		t.Fatal("abandoned upload blocked its retry:", err)
	}
	if time.Since(started) < 100*time.Millisecond {
		t.Fatal("took over an upload that was still in use")
	}
	if json.Unmarshal(out.Bytes(), &staged); len(staged.Blocks) != 1 || staged.Blocks[0] != digest([]byte("yes")) {
		t.Fatal("the retry did not resume:", out.String())
	}
	if err := handle("", "fs", "commit", "file", "--sha256", digest([]byte("yes")), "--transfer-id", "A"); !errors.Is(err, errTaken) {
		t.Fatal("first upload continued:", err)
	}
	if err := handle("", "fs", "commit", "file", "--sha256", digest([]byte("yes")), "--transfer-id", "B"); err != nil {
		t.Fatal(err)
	}
	if err := handle("", "fs", "commit", "file", "--sha256", digest([]byte("yes")), "--transfer-id", "B"); !errors.Is(err, errExpired) {
		t.Fatal("commit without a staged upload:", err)
	}
	canonical, err := canonicalPath(filepath.Join(root, "file"))
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := destinationLock(canonical)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(os.TempDir(), "assh-transfer-locks*", fmt.Sprintf("%x.lock", sha256.Sum256([]byte(canonical))))
	if files, _ := filepath.Glob(dir); len(files) != 1 {
		t.Fatal("lock file not found:", files)
	}
	unlock()
	if files, _ := filepath.Glob(dir); len(files) != 0 {
		t.Fatal("lock file left behind:", files)
	}
}

func TestIdleUploadExpires(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	defer s.Close()
	s.idle = 50 * time.Millisecond
	path, _ := canonicalPath(filepath.Join(root, "target"))
	release, err := s.reserveWrite(context.Background(), path, "A", "stage")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := s.tryReserve(path, "B", "stage"); !errors.Is(err, errBusy) {
		t.Fatal("expired during a request:", err)
	}
	release(true)
	other := New(root)
	defer other.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err = other.tryReserve(path, "B", "stage"); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("idle upload kept its destination:", err)
		}
	}
}
