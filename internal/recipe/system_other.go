//go:build !linux

package recipe

// NewSystem returns ErrUnsupported: recipes are applied on Linux only.
func NewSystem(binary string) (System, error) { return nil, ErrUnsupported }
