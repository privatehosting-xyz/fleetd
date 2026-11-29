//go:build linux

package recipe

// NewSystem returns the real System for this machine. binary is the installed fleetd, which
// takes the snapshot of accounts and unit links in a transient unit.
func NewSystem(binary string) (System, error) {
	s, err := newHostSystem("/", binary, execRunner)
	if err != nil {
		return nil, err // not a nil *hostSystem in a non-nil System
	}
	return s, nil
}
