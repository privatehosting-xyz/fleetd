//go:build unix && !linux && !darwin

package install

import "os"

// stripACL does nothing: the state directory is migrated on Linux and macOS only.
func stripACL(*os.File) error { return nil }

// isMountPoint is answered by the device check alone.
var isMountPoint = func(string) (bool, error) { return false, nil }
