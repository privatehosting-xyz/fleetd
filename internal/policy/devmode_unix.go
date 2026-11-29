//go:build unix

package policy

import (
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
)

// DevelopmentMode reports whether development mode is on: the file at path, whose content is not
// read, exists and is a regular file owned by root, writable by no one else and with one link, in
// directories all owned by root and writable by no one else. The file is opened without following
// a symbolic link. A missing file is off with no error; a file that is there but fails a check is
// off too, and the error says why. Nothing else turns the mode on: the daemon reads it only from
// the fixed path in install.Layout, never from a flag, the environment or the server.
func DevelopmentMode(path string) (bool, error) { return developmentMode(path, 0, "/") }

// DevelopmentModeOwnedBy is DevelopmentMode with the owner it requires and the highest directory
// it checks, for a caller that is given its trusted owner (the updater, whose tests do not run as
// root). With owner 0 and top "/" it is DevelopmentMode.
func DevelopmentModeOwnedBy(path string, owner uint32, top string) (bool, error) {
	return developmentMode(path, owner, top)
}

// developmentMode is DevelopmentMode with the owner it requires and the highest directory it
// checks, so tests can use their own files.
func developmentMode(path string, owner uint32, top string) (bool, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("development mode file %s: %w", path, err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, fmt.Errorf("development mode file %s: %w", path, err)
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return false, fmt.Errorf("development mode file %s: not a regular file", path)
	case st.Uid != owner:
		return false, fmt.Errorf("development mode file %s: must be owned by root", path)
	case st.Mode&0o022 != 0:
		return false, fmt.Errorf("development mode file %s: must not be writable by group or others", path)
	case st.Nlink != 1:
		return false, fmt.Errorf("development mode file %s: must have exactly one link", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		var ds syscall.Stat_t
		if err := syscall.Stat(dir, &ds); err != nil {
			return false, fmt.Errorf("development mode file %s: %w", path, err)
		}
		if ds.Uid != owner || ds.Mode&0o022 != 0 {
			return false, fmt.Errorf("development mode file %s: %s must be owned by root and writable by no one else", path, dir)
		}
		if dir == top || dir == filepath.Dir(dir) {
			return true, nil
		}
	}
}
