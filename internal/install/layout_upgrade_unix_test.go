//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// toOldLayout makes an install's program directory the one older installs had: the binary itself
// at OldBinary, no builds, no update job's copy, no updater state and no exchange directory.
func toOldLayout(t *testing.T, root string, l Layout) {
	t.Helper()
	for _, p := range []string{filepath.Join(l.ProgramDir, updater.CurrentLink), filepath.Join(l.ProgramDir, updater.BuildsDir),
		filepath.Join(l.ProgramDir, updater.SelfDir), l.UpdateDir, l.Exchange()} {
		if err := os.RemoveAll(filepath.Join(root, p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, l.OldBinary), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// checkNewLayout checks that src is the current build, the old binary is gone and the updater's
// directories are there.
func checkNewLayout(t *testing.T, root string, l Layout, src string) {
	t.Helper()
	link, err := os.Readlink(filepath.Join(root, l.ProgramDir, updater.CurrentLink))
	if err != nil || link != updater.BuildsDir+"/"+updater.SHA256([]byte(src)) || readFile(t, root, l.Binary) != src {
		t.Fatalf("current is %q (%v)", link, err)
	}
	if _, err := os.Lstat(filepath.Join(root, l.OldBinary)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old binary is left: %v", err)
	}
	if perm(t, root, l.UpdateDir) != 0o700 {
		t.Fatal("no updater directory")
	}
	if l.OS == "linux" {
		if readFile(t, root, l.SelfBinary()) != src || perm(t, root, l.Exchange()) != 0o700 {
			t.Fatal("no update job copy, or no exchange directory")
		}
	}
}

// TestUpgradeFromOldLayout: an install whose binary sits in the program directory itself gets the
// build layout. The old binary stays until the service manager has the unit or plist that runs the
// new one, so an upgrade that fails before then leaves the old daemon its binary; the rerun ends it.
func TestUpgradeFromOldLayout(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		t.Run(l.OS, func(t *testing.T) {
			h, o, _ := setup(t, l)
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			toOldLayout(t, o.Root, l)
			o.Code, o.Mounts, o.Services = "", nil, nil

			// Switching the service manager over fails.
			fail := systemctl + " daemon-reload"
			if l.OS == "darwin" {
				fail = launchctl + " bootstrap system " + l.Service
			}
			h.fail = map[string]error{fail: errors.New("failed")}
			h.ran = nil
			o.Source = bytes.NewReader([]byte("binary2"))
			if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "failed") {
				t.Fatalf("%v", err)
			}
			if readFile(t, o.Root, l.OldBinary) != "binary" {
				t.Fatal("the old binary is gone before the service manager runs the new one")
			}
			if readFile(t, o.Root, l.Binary) != "binary2" {
				t.Fatal("the new build is not current")
			}

			h.fail, h.ran = nil, nil
			o.Source = bytes.NewReader([]byte("binary2"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			checkNewLayout(t, o.Root, l, "binary2")

			// Installing again with another binary keeps the one before it, for a rollback, and
			// nothing older.
			o.Source = bytes.NewReader([]byte("binary3"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			checkNewLayout(t, o.Root, l, "binary3")
			o.Source = bytes.NewReader([]byte("binary4"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			checkNewLayout(t, o.Root, l, "binary4")
			builds, err := os.ReadDir(filepath.Join(o.Root, l.ProgramDir, updater.BuildsDir))
			if err != nil || len(builds) != 2 {
				t.Fatalf("builds %v %v", builds, err)
			}
		})
	}
}

// TestUninstallRemovesBuilds: uninstall removes the builds, the update job's copy and state, and
// on Linux the update job's units.
func TestUninstallRemovesBuilds(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		t.Run(l.OS, func(t *testing.T) {
			h, o, _ := setup(t, l)
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			h.ran = nil
			if err := Uninstall(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			paths := []string{l.ProgramDir, l.UpdateDir}
			if l.OS == "linux" {
				for _, u := range l.updateUnits() {
					paths = append(paths, u.path)
				}
				if h.ranPrefix(systemctl+" disable --now "+UpdatePathUnit+" "+UpdateTimerUnit) != 1 {
					t.Fatalf("update job not stopped: %q", h.commands())
				}
			}
			for _, p := range paths {
				if _, err := os.Lstat(filepath.Join(o.Root, p)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s left: %v", p, err)
				}
			}
		})
	}
}
