package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// TestVersionStamp builds fleetd for this machine with the flags scripts/release-build.sh uses and
// checks that fleetd version prints the stamped tag and commit and the Go version that built it.
func TestVersionStamp(t *testing.T) {
	if testing.Short() {
		t.Skip("build skipped in -short mode")
	}
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	out := filepath.Join(t.TempDir(), "fleetd")
	const tag, commit = "v1.2.3-rc.1", "0123456789abcdef0123456789abcdef01234567"
	cmd := exec.Command(gobin, "build", "-mod=vendor", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -buildid= -X main.version="+tag+" -X main.commit="+commit, "-o", out, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOPROXY=off", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	got, err := exec.Command(out, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := "fleetd " + tag + " commit " + commit + " " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + "\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
