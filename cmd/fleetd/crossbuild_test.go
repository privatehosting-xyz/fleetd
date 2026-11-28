package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCrossBuild compiles fleetd for every supported target with cgo off, so a change that only
// builds on the host is caught. It uses the local module cache and never fetches.
func TestCrossBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-build skipped in -short mode")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	dir := t.TempDir()
	for _, target := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"darwin", "amd64"}} {
		t.Run(target[0]+"-"+target[1], func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(dir, "fleetd-"+target[0]+"-"+target[1])
			cmd := exec.Command(gobin, "build", "-trimpath", "-o", out, ".")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+target[0], "GOARCH="+target[1], "GOPROXY=off")
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, b)
			}
		})
	}
}
