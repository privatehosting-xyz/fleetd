package state

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

func TestLoadRefusesAFIFOWithoutHanging(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	if err := syscall.Mkfifo(filepath.Join(d.Path, StateFile), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := d.Load(); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Load hung on a FIFO")
	}
}

// TestRootOwned: the root daemon refuses a file in its state directory that root does not own,
// such as one an older install's daemon user wrote, and says how to move it.
func TestRootOwned(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	if _, err := d.PendingKey(); err != nil {
		t.Fatal(err)
	}
	if err := d.Commit(enrollment()); err != nil {
		t.Fatal(err)
	}
	real := fileOwner
	t.Cleanup(func() { fileOwner = real })
	owners := map[string]int{KeyFile: 0, StateFile: 0, RecipeFile: 0}
	fileOwner = func(fi fs.FileInfo) int { return owners[fi.Name()] }
	os.WriteFile(filepath.Join(d.Path, RecipeFile), []byte("{}"), 0o600)
	d.RootOwned = true
	if _, _, err := d.Load(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{KeyFile, StateFile} {
		owners[name] = 1000
		if _, _, err := d.Load(); err == nil || !strings.Contains(err.Error(), "not owned by root") || !strings.Contains(err.Error(), "install again") {
			t.Errorf("%s of another user: %v", name, err)
		}
		owners[name] = 0
	}
	owners[RecipeFile] = 1000
	if _, err := d.ReadRecipeState(); err == nil {
		t.Error("recipe state of another user read")
	}
	// Without RootOwned (macOS, where the daemon is its own user) the owner is not checked.
	d.RootOwned = false
	owners[StateFile] = 1000
	if _, _, err := d.Load(); err != nil {
		t.Fatal(err)
	}
}

func TestParseEnrollment(t *testing.T) {
	d := Dir{Path: t.TempDir()}
	d.PendingKey()
	e := enrollment()
	if err := d.Commit(e); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d.Path, StateFile))
	got, err := ParseEnrollment(b)
	if err != nil || got.Machine != e.Machine || got.Removed {
		t.Fatalf("%+v %v", got, err)
	}
	if err := d.MarkRemoved(); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(d.Path, StateFile))
	if got, err := ParseEnrollment(b); err != nil || !got.Removed {
		t.Fatalf("removed: %+v %v", got, err)
	}
	for _, bad := range []string{"", "{}", `{"version":2}`, `{"version":1,"x":1}`, "null"} {
		if _, err := ParseEnrollment([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}
