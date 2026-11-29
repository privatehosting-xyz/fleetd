package recipe

// NewSystem returns the real System for this machine: dscl for accounts, launchctl for services.
// binary is not used on macOS, where the daemon reads the directory service directly.
func NewSystem(binary string) (System, error) { return newMacSystem(execRunner), nil }
