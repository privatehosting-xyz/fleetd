//go:build linux

package recipe

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

// NewSystem returns the real System for this machine.
func NewSystem() (System, error) {
	s, err := newHostSystem("/", execRunner)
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
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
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
