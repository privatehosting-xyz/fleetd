//go:build !linux && !darwin

package recipe

// NewSystem returns ErrUnsupported: recipes are applied on Linux and macOS only.
func NewSystem(binary string) (System, error) { return nil, ErrUnsupported }
