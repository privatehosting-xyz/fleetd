//go:build unix && !linux && !darwin

package recipe

import "golang.org/x/sys/unix"

// renameNoReplace is not available here; recipes are applied on Linux only.
func renameNoReplace(int, string, string) error { return unix.ENOSYS }
