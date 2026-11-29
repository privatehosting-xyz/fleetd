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

	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// oldPlist stands for the plist of older macOS installs, which ran the daemon as _fleetd.
const oldPlist = "<plist><dict><key>UserName</key><string>_fleetd</string></dict></plist>\n"

// TestUpgradeDarwin: an install that ran the daemon as _fleetd becomes a root daemon. The old job
// is booted out before the binary is replaced, the state and the log are moved to root, and the
// root plist is written only after that, then loaded. The marker stays, so uninstall still removes
// the user the old install made.
func TestUpgradeDarwin(t *testing.T) {
	h, o, out, w := oldInstall(t, Darwin)
	var disk []string // the binary and the start of the plist at each command
	o.Run = func(ctx context.Context, c Cmd) ([]byte, error) {
		disk = append(disk, readFile(t, o.Root, Darwin.Binary)+" "+readFile(t, o.Root, Darwin.Service)[:14])
		return h.run(ctx, c)
	}
	before := readFile(t, o.Root, filepath.Join(Darwin.StateDir, state.StateFile))
	// Where older installs kept the updater's record, which the daemon could write.
	old := filepath.Join(o.Root, Darwin.OldUpdateDir)
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(old, "installed.json"), []byte(`{"sequence":99}`), 0o600)
	if err := Install(context.Background(), o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Lstat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old update directory is left: %v", err)
	}
	if perm(t, o.Root, Darwin.UpdateDir) != 0o700 || perm(t, o.Root, Darwin.Exchange()) != 0o700 {
		t.Fatal("update directories")
	}
	if !strings.HasPrefix(Darwin.OldUpdateDir, "/private/") {
		t.Fatal("the old update directory goes through the link /var")
	}
	// The old install has no loader: it is written and loaded before the daemon.
	want := []string{launchctl + " bootout system/" + Darwin.Label,
		launchctl + " bootout system/" + Darwin.LoaderLabel, launchctl + " enable system/" + Darwin.LoaderLabel,
		launchctl + " bootstrap system " + Darwin.LoaderService,
		launchctl + " bootout system/" + Darwin.Label, launchctl + " enable system/" + Darwin.Label, launchctl + " bootstrap system " + Darwin.Service, launchctl + " print system/" + Darwin.Label}
	if got := h.commands(); strings.Join(got, "\n") != strings.Join(want, "\n") || h.enrolled {
		t.Fatalf("ran %q", got)
	}
	// The first bootout ran with the old binary and plist on disk; the loader's commands, the
	// second bootout and the load, with the new binary (the daemon's plist is written just before
	// its own bootout).
	if disk[0] != "binary <plist><dict><" || disk[1] != "binary2 <plist><dict><" || disk[4] != "binary2 <?xml version=" || disk[6] != disk[4] {
		t.Fatalf("on disk: %q", disk)
	}
	if p := readFile(t, o.Root, Darwin.Service); p != LaunchdPlist(Darwin) || strings.Contains(p, "UserName") {
		t.Fatal("plist not replaced")
	}
	if readFile(t, o.Root, Darwin.LoaderService) != LoaderPlist(Darwin) || readFile(t, o.Root, Darwin.LoaderBinary) != "binary2" {
		t.Fatal("no loader plist, or the loader's binary not replaced")
	}
	for _, p := range []string{Darwin.StateDir, filepath.Join(Darwin.StateDir, state.StateFile), filepath.Join(Darwin.StateDir, state.KeyFile), filepath.Join(Darwin.LogDir, "fleetd.log")} {
		if w.owned(filepath.Join(o.Root, p)) {
			t.Errorf("%s still _fleetd's", p)
		}
	}
	if readFile(t, o.Root, filepath.Join(Darwin.StateDir, state.StateFile)) != before || readFile(t, o.Root, Darwin.PolicyDir+"/created-user") != "_fleetd\n" {
		t.Fatal("enrollment or user marker changed")
	}
	if fi, err := os.Lstat(filepath.Join(o.Root, "/opt/fleet")); err != nil || !fi.IsDir() {
		t.Fatal("no /opt/fleet")
	}
	// Uninstall afterwards removes the _fleetd the old install made.
	h.ran = nil
	o.Run = h.run
	if err := Uninstall(context.Background(), o); err != nil || h.oldUser || h.ranPrefix(dscl+" . -delete /Users/_fleetd") != 1 {
		t.Fatalf("uninstall: %v %q", err, h.commands())
	}
}

// TestUpgradeDarwinKilled: a macOS upgrade stopped at any step loads nothing and leaves the old
// plist in place with the enrollment whole; until install runs again, that plist starts the new
// binary as _fleetd, which exits at once with status 0 (see cmd/fleetd), so launchd does not
// restart it. The rerun finishes the move.
func TestUpgradeDarwinKilled(t *testing.T) {
	for _, at := range []string{"locked", "moved " + state.KeyFile, "moved " + state.StateFile} {
		t.Run(at, func(t *testing.T) {
			h, o, _, w := oldInstall(t, Darwin)
			before := readFile(t, o.Root, filepath.Join(Darwin.StateDir, state.StateFile))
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
			if h.ranPrefix(launchctl+" bootstrap") != 0 || h.ranPrefix(launchctl+" enable") != 0 || readFile(t, o.Root, Darwin.Service) != oldPlist {
				t.Fatalf("loaded, or plist replaced, with the move half done: %q", h.commands())
			}
			if readFile(t, o.Root, filepath.Join(Darwin.StateDir, state.StateFile)) != before || readFile(t, o.Root, filepath.Join(Darwin.StateDir, state.KeyFile)) != "a2V5\n" {
				t.Fatal("enrollment damaged")
			}
			migrateHook = real
			h.ran = nil
			o.Source = bytes.NewReader([]byte("binary2"))
			if err := Install(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			if h.enrolled || h.ranPrefix(launchctl+" bootstrap") != 2 || readFile(t, o.Root, Darwin.Service) != LaunchdPlist(Darwin) {
				t.Fatalf("rerun: %q", h.commands())
			}
			for _, n := range []string{"", state.KeyFile, state.StateFile} {
				if w.owned(filepath.Join(o.Root, Darwin.StateDir, n)) {
					t.Errorf("%s still _fleetd's", n)
				}
			}
		})
	}

	// A failed load leaves the root plist on disk and is reported; the rerun boots out and loads it.
	h, o, _, _ := oldInstall(t, Darwin)
	h.fail = map[string]error{launchctl + " bootstrap system " + Darwin.Service: errors.New("Bootstrap failed: 5: Input/output error")}
	if err := Install(context.Background(), o); err == nil || readFile(t, o.Root, Darwin.Service) != LaunchdPlist(Darwin) {
		t.Fatalf("%v", err)
	}
	h.fail, h.ran = nil, nil
	o.Source = bytes.NewReader([]byte("binary2"))
	if err := Install(context.Background(), o); err != nil || h.ranPrefix(launchctl+" bootout") != 3 || h.ranPrefix(launchctl+" bootstrap") != 2 {
		t.Fatalf("%v %q", err, h.commands())
	}

	// A loader that fails to load stops the install before the daemon is loaded; the rerun loads both.
	h, o, _, _ = oldInstall(t, Darwin)
	h.fail = map[string]error{launchctl + " bootstrap system " + Darwin.LoaderService: errors.New("Bootstrap failed: 5: Input/output error")}
	if err := Install(context.Background(), o); err == nil || h.ranPrefix(launchctl+" bootstrap system "+Darwin.Service) != 0 {
		t.Fatalf("%v %q", err, h.commands())
	}
	h.fail, h.ran = nil, nil
	o.Source = bytes.NewReader([]byte("binary2"))
	if err := Install(context.Background(), o); err != nil || h.ranPrefix(launchctl+" bootstrap system "+Darwin.LoaderService) != 1 ||
		h.ranPrefix(launchctl+" bootstrap system "+Darwin.Service) != 1 {
		t.Fatalf("%v %q", err, h.commands())
	}
}

func TestUpgradeDarwinDryRun(t *testing.T) {
	h, o, out, w := oldInstall(t, Darwin)
	o.DryRun = true
	o.Run = nil
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(h.ran) != 0 || readFile(t, o.Root, Darwin.Binary) != "binary" || readFile(t, o.Root, Darwin.Service) != oldPlist || !w.owned(filepath.Join(o.Root, Darwin.StateDir)) {
		t.Fatal("dry run changed something")
	}
	for _, line := range []string{"upgrading fleetd", "run   " + launchctl + " bootout", "move  " + Darwin.StateDir, "file  " + Darwin.Service} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("no %q in plan:\n%s", line, out)
		}
	}
}

// TestRemoveOldUpdateDirNoFollow: the old update directory is in a directory the daemon could
// write. A link put in place of a directory on the way stops the removal, and what it points to
// is left; a link in its place is removed as a link.
func TestRemoveOldUpdateDirNoFollow(t *testing.T) {
	_, o, _ := setup(t, Darwin)
	parent := filepath.Join(o.Root, filepath.Dir(Darwin.OldUpdateDir))
	os.RemoveAll(parent)
	elsewhere := filepath.Join(o.Root, "elsewhere")
	keep := filepath.Join(elsewhere, filepath.Base(Darwin.OldUpdateDir), "keep")
	if err := os.MkdirAll(keep, 0o755); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(parent), 0o755)
	if err := os.Symlink(elsewhere, parent); err != nil {
		t.Fatal(err)
	}
	if err := o.removeNoFollow(Darwin.OldUpdateDir); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("removed through a link: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("what the link points to was removed")
	}
	// The directory itself a link: the link goes, what it names stays.
	os.Remove(parent)
	os.MkdirAll(parent, 0o755)
	os.Symlink(elsewhere, filepath.Join(o.Root, Darwin.OldUpdateDir))
	if err := o.removeNoFollow(Darwin.OldUpdateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(o.Root, Darwin.OldUpdateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the link is left")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("what the link points to was removed")
	}
	// Nothing there, or nothing on the way: fine.
	os.RemoveAll(filepath.Join(o.Root, "private"))
	if err := o.removeNoFollow(Darwin.OldUpdateDir); err != nil {
		t.Fatal(err)
	}
	if err := o.removeNoFollow("relative/x"); err == nil {
		t.Fatal("a relative path taken")
	}
}
