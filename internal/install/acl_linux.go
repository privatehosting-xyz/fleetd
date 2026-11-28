//go:build linux

package install

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// aclNames are the extended attributes that hold POSIX ACLs.
var aclNames = []string{"system.posix_acl_access", "system.posix_acl_default"}

// stripACL removes any POSIX ACL from the file or directory f is open on, so only its owner and
// mode say who may use it. A file system without ACLs has none to remove.
func stripACL(f *os.File) error {
	for _, n := range aclNames {
		err := unix.Fremovexattr(int(f.Fd()), n)
		if err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
			return err
		}
	}
	return nil
}

// isMountPoint reports whether /proc/self/mountinfo lists p as a mount point: a bind mount of
// another directory is on the same device as its parent, so the device alone does not show it.
var isMountPoint = func(p string) (bool, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false, err
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), " ")
		if len(fields) < 5 {
			continue
		}
		if mp, ok := unescapeMount(fields[4]); ok && mp == real {
			return true, nil
		}
	}
	return false, sc.Err()
}
