//go:build unix

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// devDir is a directory tree like root's config folder, owned by the test's user and writable by
// no one else, with the file path in it.
func devDir(t *testing.T) (top, path string) {
	t.Helper()
	// Resolved, since the working directory a relative path is taken against is (macOS keeps
	// temporary files behind a /var symbolic link).
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(top, "etc", "fleetd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(top, "etc"), dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return top, filepath.Join(dir, "development-mode")
}

func touch(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	os.Chmod(path, 0o600)
	if err := os.WriteFile(path, nil, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func me() uint32 { return uint32(os.Getuid()) }

func TestDevelopmentModeFile(t *testing.T) {
	top, path := devDir(t)
	if on, err := developmentMode(path, me(), top); on || err != nil {
		t.Fatalf("missing file: on %v err %v", on, err)
	}
	touch(t, path, 0o644)
	if on, err := developmentMode(path, me(), top); !on || err != nil {
		t.Fatalf("good file: on %v err %v", on, err)
	}
	// The content is not read: a file with something in it is the same.
	os.WriteFile(path, []byte("off\n"), 0o644)
	if on, err := developmentMode(path, me(), top); !on || err != nil {
		t.Fatalf("file with content: on %v err %v", on, err)
	}
	// Owned by someone else.
	if on, err := developmentMode(path, me()+1, top); on || err == nil {
		t.Fatalf("wrong owner: on %v err %v", on, err)
	}
	for _, m := range []os.FileMode{0o664, 0o646, 0o666, 0o620} {
		touch(t, path, m)
		if on, err := developmentMode(path, me(), top); on || err == nil {
			t.Fatalf("mode %o: on %v err %v", m, on, err)
		}
	}
	// Read-only for everyone is fine; so is a file root alone can read.
	for _, m := range []os.FileMode{0o444, 0o600, 0o400} {
		touch(t, path, m)
		if on, err := developmentMode(path, me(), top); !on || err != nil {
			t.Fatalf("mode %o: on %v err %v", m, on, err)
		}
	}
}

func TestDevelopmentModeNotARegularFile(t *testing.T) {
	top, path := devDir(t)
	good := filepath.Join(filepath.Dir(path), "good")
	touch(t, good, 0o644)

	// A symbolic link to a good file is not followed.
	if err := os.Symlink(good, path); err != nil {
		t.Fatal(err)
	}
	if on, err := developmentMode(path, me(), top); on || err == nil {
		t.Fatalf("symlink: on %v err %v", on, err)
	}
	os.Remove(path)
	// A dangling link is not a missing file.
	os.Symlink(filepath.Join(top, "nothing"), path)
	if on, err := developmentMode(path, me(), top); on || err == nil {
		t.Fatalf("dangling symlink: on %v err %v", on, err)
	}
	os.Remove(path)

	// A second hard link: someone who can link to it elsewhere could keep it after root removes it.
	if err := os.Link(good, path); err != nil {
		t.Fatal(err)
	}
	if on, err := developmentMode(path, me(), top); on || err == nil {
		t.Fatalf("hard link: on %v err %v", on, err)
	}
	os.Remove(path)

	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if on, err := developmentMode(path, me(), top); on || err == nil {
		t.Fatalf("directory: on %v err %v", on, err)
	}
	os.Remove(path)

	// A FIFO is refused without blocking on the open.
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		on, err := developmentMode(path, me(), top)
		if on {
			err = nil
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("fifo: on")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fifo: the open blocked")
	}
}

func TestDevelopmentModeDirectories(t *testing.T) {
	top, path := devDir(t)
	touch(t, path, 0o644)
	for _, d := range []string{filepath.Dir(path), filepath.Dir(filepath.Dir(path)), top} {
		for _, m := range []os.FileMode{0o775, 0o757, 0o777, 0o1777} {
			if err := os.Chmod(d, m); err != nil {
				t.Fatal(err)
			}
			if on, err := developmentMode(path, me(), top); on || err == nil {
				t.Fatalf("%s mode %o: on %v err %v", d, m, on, err)
			}
		}
		os.Chmod(d, 0o755)
	}
	if on, err := developmentMode(path, me(), top); !on || err != nil {
		t.Fatalf("restored: on %v err %v", on, err)
	}
	// A relative path is checked by its absolute directories.
	wd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if on, err := developmentMode("development-mode", me(), top); !on || err != nil {
		t.Fatalf("relative: on %v err %v", on, err)
	}
	os.Chmod(filepath.Dir(path), 0o775)
	if on, err := developmentMode("development-mode", me(), top); on || err == nil {
		t.Fatalf("relative, writable dir: on %v err %v", on, err)
	}
	os.Chmod(filepath.Dir(path), 0o755)
}

// The exported check requires root as the owner of the file and of every directory up to /: a
// file the test's user made is never enough, unless the test runs as root.
func TestDevelopmentModeNeedsRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("runs as root")
	}
	_, path := devDir(t)
	touch(t, path, 0o644)
	if on, err := DevelopmentMode(path); on || err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Fatalf("on %v err %v", on, err)
	}
	if on, err := DevelopmentMode(filepath.Join(t.TempDir(), "absent")); on || err != nil {
		t.Fatalf("absent: on %v err %v", on, err)
	}
}

// The environment cannot turn the mode on: no variable is read, whatever it is called.
func TestDevelopmentModeIgnoresEnvironment(t *testing.T) {
	top, path := devDir(t)
	for _, k := range []string{"FLEETD_DEVELOPMENT_MODE", "FLEETD_DEV", "FLEETD_DEVELOPMENT", "DEVELOPMENT_MODE", "FLEETD_INSECURE"} {
		t.Setenv(k, "1")
	}
	if on, err := developmentMode(path, me(), top); on || err != nil {
		t.Fatalf("on %v err %v", on, err)
	}
	src, err := os.ReadFile("devmode_unix.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Getenv", "LookupEnv", "Environ", "flag."} {
		if strings.Contains(string(src), s) {
			t.Fatalf("devmode_unix.go uses %s", s)
		}
	}
}
