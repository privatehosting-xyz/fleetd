//go:build linux || darwin

package recipe

import (
	"context"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
)

// execEnv is the whole environment of every command the daemon runs. The daemon's root is a
// sandbox of its own, which systemctl would take for a chroot and then refuse to ask systemd
// anything; SYSTEMD_IN_CHROOT=0 tells it otherwise.
var execEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0",
	"SYSTEMD_IN_CHROOT=0"}

// execRunner runs argv with a fixed environment in "/". Standard output is read only by the
// lookups that need it; a command that exits other than 0 returns a *cmdrun.ExitError with a
// short, cleaned copy of its standard error, for the local log only.
func execRunner(ctx context.Context, argv []string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return cmdrun.Run(ctx, argv, execEnv, "/")
}
