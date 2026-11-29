//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// oldOwners plays the part of the daemon user of older Linux installs, uid+1: the files given to
// it report that owner until install chowns them to root. Tests cannot chown, so ownership is
// kept here, by inode.
type oldOwners struct {
	old   map[uint64]bool
	other map[uint64]bool // owned by a third user, neither root nor the old one
}

// trueOwner is the real owner. Each fake wraps it, not the fake before it: an earlier rig's
// inodes, freed and used again by a later rig, must not keep their fake owner.
var trueOwner = owner

func fakeOwners(t *testing.T) *oldOwners {
	t.Helper()
	w := &oldOwners{old: map[uint64]bool{}, other: map[uint64]bool{}}
	prevOwner, prevChowned := owner, chowned
	t.Cleanup(func() { owner, chowned = prevOwner, prevChowned })
	realOwner := trueOwner
	owner = func(fi fs.FileInfo) (int, int) {
		u, g := realOwner(fi)
		switch n := ino(fi); {
		case w.other[n]:
			return os.Getuid() + 2, os.Getgid() + 2
		case w.old[n]:
			return os.Getuid() + 1, os.Getgid() + 1
		}
		return u, g
	}
	chowned = func(p string) {
		if fi, err := os.Lstat(p); err == nil {
			delete(w.old, ino(fi))
			delete(w.other, ino(fi))
		}
	}
	return w
}

func ino(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

func (w *oldOwners) give(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	w.old[ino(fi)] = true
	// Held open until the test ends, so a file install removes without a chown keeps its inode and
	// no file made later takes it, with its fake owner.
	if f, err := os.Open(p); err == nil {
		t.Cleanup(func() { f.Close() })
	}
}

func (w *oldOwners) owned(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && (w.old[ino(fi)] || w.other[ino(fi)])
}

// oldInstall makes the host an install by an older fleetd: enrolled, with the state directory and
// its files owned by the old daemon user, and a temporary file an interrupted write left. The
// options returned upgrade it: no code, no --mount or --service, a new binary.
func oldInstall(t *testing.T, l Layout) (*fakeHost, Options, *bytes.Buffer, *oldOwners) {
	t.Helper()
	h, o, out := setup(t, l)
	h.oldUser = true
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	w := fakeOwners(t)
	dir := filepath.Join(o.Root, l.StateDir)
	os.WriteFile(filepath.Join(dir, state.KeyFile), []byte("a2V5\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".state.json.tmp-123"), []byte("half"), 0o600)
	for _, p := range []string{dir, filepath.Join(dir, state.KeyFile), filepath.Join(dir, state.StateFile), filepath.Join(dir, ".state.json.tmp-123")} {
		w.give(t, p)
	}
	if l.OS == "darwin" {
		// An older macOS install made _fleetd, said so in the marker, ran the daemon as it from a
		// plist naming it, and gave it the log file.
		os.WriteFile(filepath.Join(o.Root, l.PolicyDir, "created-user"), []byte(l.OldUser+"\n"), 0o644)
		os.WriteFile(filepath.Join(o.Root, l.Service), []byte(oldPlist), 0o644)
		w.give(t, filepath.Join(o.Root, l.LogDir, "fleetd.log"))
	}
	h.ran = nil
	h.enrolled = false
	out.Reset()
	o.Code, o.Mounts, o.Services = "", nil, nil
	o.Source = bytes.NewReader([]byte("binary2"))
	return h, o, out, w
}

func TestUpgradeKeepsTheEnrollment(t *testing.T) {
	h, o, out, w := oldInstall(t, Linux)
	dir := filepath.Join(o.Root, Linux.StateDir)
	before := readFile(t, o.Root, filepath.Join(Linux.StateDir, state.StateFile))
	polBefore := readFile(t, o.Root, Linux.PolicyFile)
	if err := Install(context.Background(), o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if h.enrolled {
		t.Fatal("upgrade enrolled again")
	}
	if readFile(t, o.Root, Linux.Binary) != "binary2" || readFile(t, o.Root, Linux.PolicyFile) != polBefore {
		t.Fatal("binary not replaced, or policy changed")
	}
	if readFile(t, o.Root, filepath.Join(Linux.StateDir, state.StateFile)) != before || readFile(t, o.Root, filepath.Join(Linux.StateDir, state.KeyFile)) != "a2V5\n" {
		t.Fatal("enrollment or machine key changed")
	}
	for _, n := range []string{"", state.KeyFile, state.StateFile} {
		p := filepath.Join(dir, n)
		if w.owned(p) {
			t.Errorf("%s still the old user's", p)
		}
		if fi, _ := os.Lstat(p); fi.Mode().Perm() != map[bool]os.FileMode{true: 0o700, false: 0o600}[n == ""] {
			t.Errorf("%s is %o", p, fi.Mode().Perm())
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, ".state.json.tmp-123")); err == nil {
		t.Error("temporary file kept")
	}
	// The policy's mount stays visible in the new unit.
	if unit := readFile(t, o.Root, Linux.Service); !strings.Contains(unit, "User=root\n") || strings.Contains(unit, "InaccessiblePaths=-/srv\n") {
		t.Fatal("unit not rewritten for the policy's mounts")
	}
	want := []string{systemctl + " stop", systemctl + " daemon-reload", systemctl + " enable " + Linux.Label,
		systemctl + " enable --now " + UpdatePathUnit, systemctl + " reset-failed", systemctl + " restart", systemctl + " show"}
	cmds := h.commands()
	if len(cmds) != len(want) {
		t.Fatalf("ran %q", cmds)
	}
	for i, p := range want {
		if !strings.HasPrefix(cmds[i], p) {
			t.Fatalf("step %d: %q, want %q", i, cmds[i], p)
		}
	}
	// Run again, it changes nothing in the state directory and still starts the daemon.
	fi1, _ := os.Lstat(filepath.Join(dir, state.StateFile))
	h.ran = nil
	o.Source = bytes.NewReader([]byte("binary3"))
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if fi2, _ := os.Lstat(filepath.Join(dir, state.StateFile)); !os.SameFile(fi1, fi2) {
		t.Fatal("a root-owned file was copied again")
	}
	if h.ranPrefix(systemctl+" restart") != 1 || readFile(t, o.Root, Linux.Binary) != "binary3" {
		t.Fatalf("second upgrade: %q", h.commands())
	}
}

// TestUpgradeRefused: everything that stops an upgrade is found before the daemon is stopped or
// anything is written.
func TestUpgradeRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(t *testing.T, o *Options, w *oldOwners, dir string)
		want string
	}{
		"a code":    {func(_ *testing.T, o *Options, _ *oldOwners, _ string) { o.Code = testCode(t).String() }, "already enrolled"},
		"a mount":   {func(_ *testing.T, o *Options, _ *oldOwners, _ string) { o.Mounts = []string{"/data"} }, "cannot be changed by an upgrade"},
		"a service": {func(_ *testing.T, o *Options, _ *oldOwners, _ string) { o.Services = []string{"x.service"} }, "cannot be changed by an upgrade"},
		"removed": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.StateFile)
			b, _ := os.ReadFile(p)
			b = bytes.Replace(b, []byte(`"name"`), []byte(`"removed":true,"name"`), 1)
			os.WriteFile(p, b, 0o600)
		}, "removed from Fleet"},
		"another server's policy": {func(t *testing.T, o *Options, _ *oldOwners, _ string) {
			c := testCode(t)
			c.URL = "https://other.example.com"
			pol, _ := PolicyJSON(c, nil, nil)
			os.WriteFile(filepath.Join(o.Root, Linux.PolicyFile), pol, 0o644)
		}, "does not match"},
		"no policy": {func(t *testing.T, o *Options, _ *oldOwners, _ string) {
			os.Remove(filepath.Join(o.Root, Linux.PolicyFile))
		}, "needs the policy"},
		"a damaged enrollment": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			os.WriteFile(filepath.Join(dir, state.StateFile), []byte("{}"), 0o600)
		}, "cannot read"},
		"an unknown file": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			os.WriteFile(filepath.Join(dir, "notes"), nil, 0o600)
		}, "not a file fleetd writes"},
		"a link": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			os.Symlink("/etc/shadow", filepath.Join(dir, state.PendingFile))
		}, "not a regular file"},
		"a FIFO": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			if err := syscall.Mkfifo(filepath.Join(dir, state.PendingFile), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"a directory": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			os.Mkdir(filepath.Join(dir, state.PendingFile), 0o700)
		}, "not a regular file"},
		"models as a link": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			if err := os.Symlink("/etc", filepath.Join(dir, state.ModelStaging)); err != nil {
				t.Fatal(err)
			}
		}, "not a real directory"},
		"models as a file": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			os.WriteFile(filepath.Join(dir, state.ModelStaging), nil, 0o600)
		}, "not a real directory"},
		"models of the old user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.ModelStaging)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			w.give(t, p)
		}, "not a real directory"},
		"models of a wrong mode": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.ModelStaging)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a real directory"},
		"the update exchange as a link": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, ExchangeName)
			os.RemoveAll(p)
			if err := os.Symlink("/usr/lib/fleetd", p); err != nil {
				t.Fatal(err)
			}
		}, "not a real directory"},
		"the update exchange as a file": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, ExchangeName)
			os.RemoveAll(p)
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not a real directory"},
		"the update exchange of the old user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, ExchangeName)
			os.RemoveAll(p)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			w.give(t, p)
		}, "not a real directory"},
		"the update exchange of a third user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, ExchangeName)
			os.RemoveAll(p)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			fi, _ := os.Lstat(p)
			w.other[ino(fi)] = true
		}, "not a real directory"},
		"the update exchange open to others": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, ExchangeName)
			os.RemoveAll(p)
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a real directory"},
		"models list of the old user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.ModelFile)
			os.WriteFile(p, []byte("{}"), 0o600)
			w.give(t, p)
		}, "only the root daemon writes it"},
		"recipe state of the old user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.RecipeFile)
			os.WriteFile(p, []byte("{}"), 0o600)
			w.give(t, p)
		}, "only the root daemon writes it"},
		"a file of a third user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			fi, _ := os.Lstat(filepath.Join(dir, state.KeyFile))
			w.other[ino(fi)] = true
		}, "neither root nor fleetd"},
		"a directory of a third user": {func(t *testing.T, _ *Options, w *oldOwners, dir string) {
			fi, _ := os.Lstat(dir)
			w.other[ino(fi)] = true
		}, "neither root nor fleetd"},
		"a root file with another name": {func(t *testing.T, o *Options, w *oldOwners, dir string) {
			p := filepath.Join(dir, state.RecipeFile)
			os.WriteFile(p, []byte("{}"), 0o600)
			if err := os.Link(p, filepath.Join(o.Root, "elsewhere")); err != nil {
				t.Fatal(err)
			}
		}, "hard link"},
		"a mount point": {func(t *testing.T, o *Options, w *oldOwners, dir string) {
			real := isMountPoint
			t.Cleanup(func() { isMountPoint = real })
			isMountPoint = func(p string) (bool, error) { return p == dir, nil }
		}, "is a mount point"},
		"a mount table that cannot be read": {func(t *testing.T, o *Options, w *oldOwners, dir string) {
			real := isMountPoint
			t.Cleanup(func() { isMountPoint = real })
			isMountPoint = func(p string) (bool, error) { return false, errors.New("no /proc") }
		}, "mount point"},
		"no old user": {func(t *testing.T, o *Options, w *oldOwners, dir string) {
			o.Lookup = func(string) (int, int, error) { return 0, 0, errors.New("unknown user") }
		}, "neither root nor fleetd"},
	} {
		t.Run(name, func(t *testing.T) {
			h, o, _, w := oldInstall(t, Linux)
			dir := filepath.Join(o.Root, Linux.StateDir)
			tc.edit(t, &o, w, dir)
			binBefore := readFile(t, o.Root, Linux.Binary)
			err := Install(context.Background(), o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if len(h.ran) != 0 || readFile(t, o.Root, Linux.Binary) != binBefore {
				t.Fatalf("changed something: %q", h.commands())
			}
			if name != "a directory of a third user" && name != "no old user" && !w.owned(dir) {
				t.Fatal("state directory taken over")
			}
		})
	}

	// A state directory that is a link is never followed, even to a directory the old user owns.
	h, o, _, w := oldInstall(t, Linux)
	dir := filepath.Join(o.Root, Linux.StateDir)
	elsewhere := filepath.Join(o.Root, "elsewhere")
	if err := os.Rename(dir, elsewhere); err != nil {
		t.Fatal(err)
	}
	os.Symlink(elsewhere, dir)
	err := Install(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("link: %v", err)
	}
	if !w.owned(elsewhere) || len(h.ran) != 0 {
		t.Fatalf("link followed: %q", h.commands())
	}
}

// TestUpgradeKeepsModelState: the files and the staging folder the model engine makes at every
// daemon start are accounted for: install upgrades, leaves the folder and what is staged in it as
// they are, and can run again.
func TestUpgradeKeepsModelState(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		t.Run(l.OS, func(t *testing.T) {
			_, o, out, w := oldInstall(t, l)
			dir := filepath.Join(o.Root, l.StateDir)
			os.WriteFile(filepath.Join(dir, state.ModelFile), []byte("{}"), 0o600)
			os.WriteFile(filepath.Join(dir, state.ModelLock), nil, 0o600)
			stg := filepath.Join(dir, state.ModelStaging)
			if err := os.Mkdir(stg, 0o700); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(stg, "blob"), []byte("staged"), 0o600)
			if err := Install(context.Background(), o); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if readFile(t, o.Root, filepath.Join(l.StateDir, state.ModelStaging, "blob")) != "staged" ||
				readFile(t, o.Root, filepath.Join(l.StateDir, state.ModelFile)) != "{}" {
				t.Fatal("model state changed")
			}
			if fi, err := os.Lstat(stg); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 || w.owned(stg) {
				t.Fatalf("staging folder: %v", err)
			}
			if w.owned(dir) || w.owned(filepath.Join(dir, state.KeyFile)) {
				t.Fatal("state not moved to root")
			}
			o.Source = bytes.NewReader([]byte("binary3"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestUpgradeModelStateEdges: a model list larger than the other state files is copied whole when
// it must be (wrong mode), and a link planted inside the staging folder is neither followed nor
// changed.
func TestUpgradeModelStateEdges(t *testing.T) {
	_, o, out, w := oldInstall(t, Linux)
	dir := filepath.Join(o.Root, Linux.StateDir)
	big := bytes.Repeat([]byte("x"), 100<<10)
	mp := filepath.Join(dir, state.ModelFile)
	if err := os.WriteFile(mp, big, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mp, 0o644); err != nil {
		t.Fatal(err)
	}
	stg := filepath.Join(dir, state.ModelStaging)
	if err := os.Mkdir(stg, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(o.Root, "target")
	if err := os.WriteFile(target, []byte("t"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(stg, "link")); err != nil {
		t.Fatal(err)
	}
	if err := Install(context.Background(), o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, _ := os.ReadFile(mp); !bytes.Equal(got, big) {
		t.Fatal("model list damaged")
	}
	if fi, _ := os.Lstat(mp); fi.Mode().Perm() != 0o600 {
		t.Fatalf("models.json is %o", fi.Mode().Perm())
	}
	if fi, err := os.Lstat(target); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("link target changed: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(stg, "link")); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("link inside models/ changed")
	}
	if w.owned(stg) {
		t.Fatal("staging folder is the old user's")
	}
}

// TestUpgradeReplacesHardLinks: a file the old user hard-linked elsewhere is replaced by a new
// root-owned copy; the other name keeps the old inode, and nothing else is changed through it.
func TestUpgradeReplacesHardLinks(t *testing.T) {
	_, o, _, w := oldInstall(t, Linux)
	dir := filepath.Join(o.Root, Linux.StateDir)
	kept := filepath.Join(o.Root, "kept")
	if err := os.Link(filepath.Join(dir, state.KeyFile), kept); err != nil {
		t.Fatal(err)
	}
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	k, _ := os.Lstat(filepath.Join(dir, state.KeyFile))
	old, _ := os.Lstat(kept)
	if os.SameFile(k, old) || linkCount(k) != 1 || w.owned(filepath.Join(dir, state.KeyFile)) {
		t.Fatal("hard link kept")
	}
	if !w.owned(kept) || old.Mode().Perm() != 0o600 {
		t.Fatal("the other name was changed")
	}
	// Changing the old inode now does not reach the key.
	os.WriteFile(kept, []byte("changed\n"), 0o600)
	if readFile(t, o.Root, filepath.Join(Linux.StateDir, state.KeyFile)) != "a2V5\n" {
		t.Fatal("the old inode reaches the key")
	}
}

// TestUpgradeKilled: an upgrade stopped at any step (a kill, a power cut) leaves the daemon
// stopped and the enrollment whole; running install again finishes the move.
func TestUpgradeKilled(t *testing.T) {
	for _, at := range []string{"locked", "moved " + state.KeyFile, "moved " + state.StateFile} {
		t.Run(at, func(t *testing.T) {
			h, o, _, w := oldInstall(t, Linux)
			dir := filepath.Join(o.Root, Linux.StateDir)
			before := readFile(t, o.Root, filepath.Join(Linux.StateDir, state.StateFile))
			real := migrateHook
			t.Cleanup(func() { migrateHook = real })
			migrateHook = func(step string) error {
				if step == at {
					return errors.New("killed")
				}
				return nil
			}
			if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "killed") {
				t.Fatalf("%v", err)
			}
			if h.ranPrefix(systemctl+" restart") != 0 {
				t.Fatal("daemon started with the move half done")
			}
			if readFile(t, o.Root, filepath.Join(Linux.StateDir, state.StateFile)) != before || readFile(t, o.Root, filepath.Join(Linux.StateDir, state.KeyFile)) != "a2V5\n" {
				t.Fatal("enrollment damaged")
			}
			migrateHook = real
			h.ran = nil
			o.Source = bytes.NewReader([]byte("binary2"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			if h.enrolled || h.ranPrefix(systemctl+" restart") != 1 || readFile(t, o.Root, filepath.Join(Linux.StateDir, state.StateFile)) != before {
				t.Fatalf("rerun: %q", h.commands())
			}
			for _, n := range []string{"", state.KeyFile, state.StateFile} {
				if w.owned(filepath.Join(dir, n)) {
					t.Errorf("%s still the old user's", n)
				}
			}
		})
	}
}

// TestFreshInstallMovesAPendingKey: an older install that stopped before enrollment finished left
// a pending key owned by its user. A new install moves it to root and enrolls with it.
func TestFreshInstallMovesAPendingKey(t *testing.T) {
	h, o, _ := setup(t, Linux)
	h.oldUser = true
	w := fakeOwners(t)
	dir := filepath.Join(o.Root, Linux.StateDir)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, state.PendingFile), []byte("cGVuZGluZw==\n"), 0o600)
	w.give(t, dir)
	w.give(t, filepath.Join(dir, state.PendingFile))
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if w.owned(dir) || w.owned(filepath.Join(dir, state.PendingFile)) || readFile(t, o.Root, filepath.Join(Linux.StateDir, state.PendingFile)) != "cGVuZGluZw==\n" {
		t.Fatal("pending key not moved to root")
	}
	if !h.enrolled {
		t.Fatal("not enrolled")
	}

	// A state directory with something fleetd does not know stops a fresh install before any
	// file is written.
	h, o, _ = setup(t, Linux)
	dir = filepath.Join(o.Root, Linux.StateDir)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "notes"), nil, 0o600)
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "not a file fleetd writes") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Lstat(filepath.Join(o.Root, Linux.PolicyFile)); err == nil || len(h.ran) != 0 {
		t.Fatal("install went ahead")
	}
}

func TestUpgradeDryRun(t *testing.T) {
	h, o, out, w := oldInstall(t, Linux)
	o.DryRun = true
	o.Run = nil
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.ran) != 0 || readFile(t, o.Root, Linux.Binary) != "binary" || !w.owned(filepath.Join(o.Root, Linux.StateDir)) {
		t.Fatal("dry run changed something")
	}
	if !strings.Contains(out.String(), "upgrading fleetd") || !strings.Contains(out.String(), "move  "+Linux.StateDir) {
		t.Fatalf("plan:\n%s", out)
	}
}

func TestTempOf(t *testing.T) {
	for name, want := range map[string]string{".state.json.tmp-123": "state.json", ".machine.key.tmp-migrate": "machine.key", "state.json": "", ".tmp-1": "", ".x": ""} {
		got, ok := tempOf(name)
		if ok != (want != "") || got != want && ok {
			t.Errorf("%q: %q %v", name, got, ok)
		}
	}
}
