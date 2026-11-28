package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func enrollment() *Enrollment {
	return &Enrollment{Version: 1, Machine: strings.Repeat("a", 32), Name: "worker0", Class: "worker", Role: "worker-node",
		URL: "https://fleet.example.com", Identity: make([]byte, 32), Enrolled: 1}
}

func TestEnrollCycle(t *testing.T) {
	d := Dir{Path: filepath.Join(t.TempDir(), "s")}
	if _, _, err := d.Load(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("fresh: %v", err)
	}
	k1, err := d.PendingKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := d.PendingKey()
	if err != nil || !k1.Equal(k2) {
		t.Fatal("pending key not reused")
	}
	// Not enrolled until Commit, even with a pending key.
	if _, _, err := d.Load(); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("pending: %v", err)
	}
	if err := d.Commit(enrollment()); err != nil {
		t.Fatal(err)
	}
	key, e, err := d.Load()
	if err != nil || !key.Equal(k1) || e.Name != "worker0" {
		t.Fatalf("load: %v %+v", err, e)
	}
	for _, name := range []string{KeyFile, StateFile} {
		fi, err := os.Stat(filepath.Join(d.Path, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", name, fi.Mode(), err)
		}
	}
	if _, err := os.Stat(filepath.Join(d.Path, PendingFile)); !os.IsNotExist(err) {
		t.Fatal("pending key kept")
	}
	entries, _ := os.ReadDir(d.Path)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
	if err := d.MarkRemoved(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Load(); !errors.Is(err, ErrRemoved) {
		t.Fatalf("removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d.Path, KeyFile)); !os.IsNotExist(err) {
		t.Fatal("key kept after removal")
	}
}

func TestCommitWithoutPendingKey(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	if err := d.Commit(enrollment()); err == nil {
		t.Fatal("committed with no pending key")
	}
	if d.Enrolled() {
		t.Fatal("state file written")
	}
}

func TestLoadRefuses(t *testing.T) {
	setup := func(t *testing.T) Dir {
		d := Dir{Path: t.TempDir()}
		if _, err := d.PendingKey(); err != nil {
			t.Fatal(err)
		}
		if err := d.Commit(enrollment()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	t.Run("readable key", func(t *testing.T) {
		d := setup(t)
		os.Chmod(filepath.Join(d.Path, KeyFile), 0o644)
		if _, _, err := d.Load(); err == nil {
			t.Fatal("loaded a world-readable key")
		}
	})
	t.Run("symlinked state", func(t *testing.T) {
		d := setup(t)
		p := filepath.Join(d.Path, StateFile)
		data, _ := os.ReadFile(p)
		other := filepath.Join(t.TempDir(), "x")
		os.WriteFile(other, data, 0o600)
		os.Remove(p)
		os.Symlink(other, p)
		if _, _, err := d.Load(); err == nil {
			t.Fatal("followed a symlink")
		}
	})
	t.Run("damaged key", func(t *testing.T) {
		d := setup(t)
		os.WriteFile(filepath.Join(d.Path, KeyFile), []byte("nonsense\n"), 0o600)
		if _, _, err := d.Load(); err == nil {
			t.Fatal("loaded a damaged key")
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		d := setup(t)
		os.WriteFile(filepath.Join(d.Path, StateFile), []byte(`{"version":1,"x":1}`), 0o600)
		if _, _, err := d.Load(); err == nil {
			t.Fatal("loaded a state file with an unknown field")
		}
	})
	t.Run("huge", func(t *testing.T) {
		d := setup(t)
		os.WriteFile(filepath.Join(d.Path, StateFile), make([]byte, maxFileBytes+1), 0o600)
		if _, _, err := d.Load(); err == nil {
			t.Fatal("loaded a huge state file")
		}
	})
}
