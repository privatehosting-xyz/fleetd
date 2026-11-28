//go:build unix

package recipe

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var errLocked = errors.New("recipe: another apply holds the lock")

// lockFile takes an exclusive, non-blocking flock on path, so two daemons on one state directory
// never apply at once. The lock goes with the process, so a crash releases it.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, err
	}
	return func() {
		unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}, nil
}
