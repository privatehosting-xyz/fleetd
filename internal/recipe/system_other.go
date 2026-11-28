//go:build !linux

package recipe

// NewSystem returns ErrUnsupported: recipes are applied on Linux only.
func NewSystem() (System, error) { return nil, ErrUnsupported }
