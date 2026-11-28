//go:build linux

package recipe

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

// NewSystem returns the real System for this machine. binary is the installed fleetd, which
// takes the snapshot of accounts and unit links in a transient unit.
func NewSystem(binary string) (System, error) {
	s, err := newHostSystem("/", binary, execRunner)
	if err != nil {
		return nil, err // not a nil *hostSystem in a non-nil System
	}
	return s, nil
}

// execRunner runs argv with a fixed environment in "/", its output kept from the caller except
// for standard output, which is read only by the lookups that need it.
func execRunner(ctx context.Context, argv []string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// The daemon's root is a sandbox of its own, which systemctl would take for a chroot and then
	// refuse to ask systemd anything; SYSTEMD_IN_CHROOT=0 tells it otherwise.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0",
		"SYSTEMD_IN_CHROOT=0"}
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.Exited() {
		return out.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return nil, -1, err
	}
	return out.Bytes(), 0, nil
}
