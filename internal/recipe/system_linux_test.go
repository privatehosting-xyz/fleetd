//go:build linux

package recipe

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
)

// TestRealOneshotFailures runs the transient units through the real systemd-run and checks that
// a unit whose program fails is reported as a failure: systemd-run starts a oneshot unit and
// waits for its start job, which fails when the program exits non-zero. It changes nothing on the
// machine, so it may run on a test machine as root, and only when FLEETD_SYSTEMD_TESTS=1 is set.
func TestRealOneshotFailures(t *testing.T) {
	if os.Getenv("FLEETD_SYSTEMD_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("set FLEETD_SYSTEMD_TESTS=1 and run as root on a systemd test machine")
	}
	real, err := newHostSystem("/", "/usr/lib/fleetd/fleetd", execRunner)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	falseBin := firstExisting("/", "/usr/bin/false", "/bin/false")

	// useradd's unit: a program that fails, and useradd itself refusing an account that exists.
	s := *real
	s.useradd = falseBin
	if err := s.CreateAccount(ctx, "fleettest-none", "/var/lib/fleet/none"); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("a failing account unit: %v", err)
	}
	if err := real.CreateAccount(ctx, "root", "/root"); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("useradd of an account that exists: %v", err)
	}

	// The snapshot helper's unit: a helper that fails leaves no snapshot.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, argv []string) (int, error) {
		_, code, err := execRunner(ctx, argv)
		return code, err
	}
	if snap, err := snapshot.Refresh(ctx, run, real.sdrun, real.systemd, falseBin, dir); err == nil || snap != nil {
		t.Fatalf("a failing helper: %v %v", snap, err)
	}
}
