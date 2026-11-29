//go:build unix

package selfupdate

import (
	"os"
	"syscall"
)

// statfsFree returns the space free to root at path and the device path is on.
func statfsFree(path string) (avail, dev uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, syscall.ENOTSUP
	}
	return uint64(st.Bavail) * uint64(st.Bsize), uint64(sys.Dev), nil
}
