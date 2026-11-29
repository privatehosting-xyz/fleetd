//go:build unix && !linux && !darwin

package recipe

import "golang.org/x/sys/unix"

// renameNoReplace is not available here; recipes are applied on Linux and macOS only.
func renameNoReplace(int, string, string) error { return unix.ENOSYS }

// renameExchange is not available here; recipes are applied on Linux and macOS only.
func renameExchange(int, string, string) error { return unix.ENOSYS }

// syncTree is not available here; recipes are applied on Linux and macOS only.
func syncTree(int) error { return unix.ENOSYS }

// syncFile is not available here; recipes are applied on Linux and macOS only.
func syncFile(int) error { return unix.ENOSYS }

// syncDir is not available here; recipes are applied on Linux and macOS only.
func syncDir(int) error { return unix.ENOSYS }
