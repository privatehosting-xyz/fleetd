//go:build darwin

package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// chmodTool is the macOS chmod, whose -N removes a file's ACL. Go has no call for the macOS ACL
// functions without cgo, and the extended attribute that holds an ACL cannot be removed directly.
const chmodTool = "/bin/chmod"

// stripACL removes any ACL from the file or directory f is open on, so only its owner and mode say
// who may use it. It goes by f's path: migrateState calls it only on the state directory, whose
// parents install has checked are root's, once that directory is root's and 0700, and on the files
// in it, which then only root can rename or replace. chmod -N succeeds on a file with no ACL.
func stripACL(f *os.File) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, chmodTool, "-N", f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s -N %s: %w: %s", chmodTool, f.Name(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// isMountPoint is answered by the device check alone.
var isMountPoint = func(string) (bool, error) { return false, nil }
