//go:build unix && !linux

package install

import "os"

// stripACL does nothing: the state directory is migrated on Linux only.
func stripACL(*os.File) error { return nil }

// isMountPoint is answered by the device check alone.
var isMountPoint = func(string) (bool, error) { return false, nil }
