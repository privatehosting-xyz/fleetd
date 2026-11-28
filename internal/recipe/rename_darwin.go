package recipe

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to in dir, failing with EEXIST if to exists.
func renameNoReplace(dir int, from, to string) error {
	return unix.RenameatxNp(dir, from, dir, to, unix.RENAME_EXCL)
}

// renameExchange swaps the names a and b in dir atomically; both must exist.
func renameExchange(dir int, a, b string) error {
	return unix.RenameatxNp(dir, a, dir, b, unix.RENAME_SWAP)
}

// syncTree flushes written files to disk.
func syncTree(int) error {
	unix.Sync()
	return nil
}
