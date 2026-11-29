package recipe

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

// TestRenderPlistLints has plutil read the plist a unit step writes: it must be a valid property
// list, and launchd must get the service profile exactly as it is, with nothing lost to escaping.
func TestRenderPlistLints(t *testing.T) {
	if _, err := os.Stat(plutilPath); err != nil {
		if os.Getenv("FLEETD_DARWIN_TESTS") == "1" {
			t.Fatal("no plutil")
		}
		t.Skip("no plutil")
	}
	for _, restart := range []string{"no", "on-failure", "always"} {
		u := *macRecipe(1).Steps[3].Unit
		u.Restart = restart
		p := filepath.Join(t.TempDir(), "job.plist")
		if err := os.WriteFile(p, renderPlist("web", &u), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(plutilPath, "-lint", p).CombinedOutput(); err != nil {
			t.Fatalf("restart %s: plutil -lint: %v %s", restart, err, out)
		}
		for key, want := range map[string]string{
			"ProgramArguments.0": seatbelt.SandboxExec,
			"ProgramArguments.2": seatbelt.ServiceProfile,
			"UserName":           u.User,
			"EnvironmentVariables.MODE": func() string {
				for _, e := range u.Environment {
					if e.Name == "MODE" {
						return e.Value
					}
				}
				return ""
			}(),
		} {
			out, err := exec.Command(plutilPath, "-extract", key, "raw", "-o", "-", p).Output()
			if got := strings.TrimSuffix(string(out), "\n"); err != nil || got != want {
				t.Errorf("restart %s: %s is %q (%v), want %q", restart, key, got, err, want)
			}
		}
	}
}
