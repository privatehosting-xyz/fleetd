package recipe

import "github.com/privatehosting-xyz/fleetd/internal/loader"

// NewSystem returns the real System for this machine: dscl for accounts, launchctl
// and the loader job for services.
// binary is not used on macOS, where the daemon reads the directory service directly.
func NewSystem(binary string) (System, error) {
	return newMacSystem(execRunner, loader.NewClient()), nil
}
