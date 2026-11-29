//go:build unix

package audiomit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/state"
)

func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	s := FileStore{Dir: state.Dir{Path: dir, SkipModeCheck: true}}
	if b, err := s.Read(); err != nil || b != nil {
		t.Fatalf("Read of no record = %q, %v", b, err)
	}
	unlock, err := s.Lock(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// A second lock, as another process would take it, waits and then gives up.
	start := time.Now()
	if _, err := (FileStore{Dir: s.Dir}).Lock(150 * time.Millisecond); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Lock = %v", err)
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatal("did not wait")
	}
	rec := Record{Version: RecordVersion, Stops: []Stop{{Identity: Identity{PID: 77, Start: 3}, AtMS: 9}}}
	if err := s.Write(rec.encode()); err != nil {
		t.Fatal(err)
	}
	unlock()
	unlock2, err := s.Lock(time.Second)
	if err != nil {
		t.Fatalf("Lock after unlock: %v", err)
	}
	unlock2()
	b, err := s.Read()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRecord(b)
	if err != nil || len(got.Stops) != 1 || got.Stops[0].Identity != rec.Stops[0].Identity {
		t.Fatalf("read back %+v, %v", got, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, state.AudioFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", fi, err)
	}
}

func TestFileStoreNoStateDir(t *testing.T) {
	s := FileStore{Dir: state.Dir{Path: filepath.Join(t.TempDir(), "none"), SkipModeCheck: true}}
	if _, err := s.Lock(0); err == nil {
		t.Fatal("locked in a missing state directory")
	}
	if _, err := os.Stat(s.Dir.Path); err == nil {
		t.Fatal("made the state directory")
	}
}

func TestFileStoreLockNotASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.Symlink(target, filepath.Join(dir, state.AudioLock)); err != nil {
		t.Fatal(err)
	}
	s := FileStore{Dir: state.Dir{Path: dir, SkipModeCheck: true}}
	if _, err := s.Lock(0); err == nil {
		t.Fatal("followed a symlink")
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("made the symlink's target")
	}
}
