package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
)

// plutilPath is the macOS property list tool, which reads plists as launchd does.
const plutilPath = "/usr/bin/plutil"

// TestLaunchdPlistLints has plutil read the daemon's plist: it must be a valid property list, and
// launchd must get the daemon profile exactly as it is, with nothing lost to escaping.
func TestLaunchdPlistLints(t *testing.T) {
	if _, err := os.Stat(plutilPath); err != nil {
		if os.Getenv("FLEETD_DARWIN_TESTS") == "1" {
			t.Fatal("no plutil")
		}
		t.Skip("no plutil")
	}
	p := filepath.Join(t.TempDir(), "fleetd.plist")
	if err := os.WriteFile(p, []byte(LaunchdPlist(Darwin)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(plutilPath, "-lint", p).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint: %v %s", err, out)
	}
	for key, want := range map[string]string{
		"Label":              Darwin.Label,
		"ProgramArguments.0": seatbelt.SandboxExec,
		"ProgramArguments.2": seatbelt.DaemonProfile,
		"ProgramArguments.3": Darwin.Binary,
	} {
		out, err := exec.Command(plutilPath, "-extract", key, "raw", "-o", "-", p).Output()
		if got := strings.TrimSuffix(string(out), "\n"); err != nil || got != want {
			t.Errorf("%s is %q (%v), want %q", key, got, err, want)
		}
	}
}

// TestLoaderPlistLints: plutil reads the loader's plist as launchd will.
func TestLoaderPlistLints(t *testing.T) {
	if _, err := os.Stat(plutilPath); err != nil {
		if os.Getenv("FLEETD_DARWIN_TESTS") == "1" {
			t.Fatal("no plutil")
		}
		t.Skip("no plutil")
	}
	p := filepath.Join(t.TempDir(), "loader.plist")
	if err := os.WriteFile(p, []byte(LoaderPlist(Darwin)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(plutilPath, "-lint", p).CombinedOutput(); err != nil {
		t.Fatalf("plutil -lint: %v %s", err, out)
	}
	for key, want := range map[string]string{
		"Label":              Darwin.LoaderLabel,
		"ProgramArguments.0": Darwin.LoaderBinary,
		"ProgramArguments.1": "loader",
		"QueueDirectories.0": Darwin.LoaderQueue + "/req",
		"StartInterval":      "60",
		"RunAtLoad":          "true",
	} {
		out, err := exec.Command(plutilPath, "-extract", key, "raw", "-o", "-", p).Output()
		if got := strings.TrimSuffix(string(out), "\n"); err != nil || got != want {
			t.Errorf("%s is %q (%v), want %q", key, got, err, want)
		}
	}
}
