package recipe

import (
	"errors"

	"golang.org/x/sys/unix"
)

// renameNoReplace renames from to to in dir, failing with EEXIST if to exists.
func renameNoReplace(dir int, from, to string) error {
	return unix.RenameatxNp(dir, from, dir, to, unix.RENAME_EXCL)
}

// renameExchange swaps the names a and b in dir atomically; both must exist.
func renameExchange(dir int, a, b string) error {
	return unix.RenameatxNp(dir, a, dir, b, unix.RENAME_SWAP)
}

// On macOS fsync(2) hands the data to the drive but does not make the drive write it: only
// fcntl F_FULLFSYNC, which also empties the drive's cache, makes it last through a power cut.
// Go's File.Sync already uses it.

// fullSync makes everything written to the volume that holds fd so far durable. A file system
// that has no F_FULLFSYNC gets fsync, as Go's File.Sync does; any other error is returned.
func fullSync(fd int) error {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ENOTTY) {
		return unix.Fsync(fd)
	}
	return err
}

// syncFile writes a file unpack made to the drive. syncTree then makes it durable, with one
// F_FULLFSYNC for the whole tree rather than one for each file.
func syncFile(fd int) error { return unix.Fsync(fd) }

// syncDir makes a directory's entries durable after a rename or a create in it.
func syncDir(fd int) error { return fullSync(fd) }

// syncTree makes the files unpack wrote, each already handed to the drive by syncFile, and the
// tree's directories durable.
func syncTree(fd int) error { return fullSync(fd) }
