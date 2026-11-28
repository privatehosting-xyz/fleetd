package recipe

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to in dir, failing with EEXIST if to exists.
func renameNoReplace(dir int, from, to string) error {
	return unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
}

// renameExchange swaps the names a and b in dir atomically; both must exist.
func renameExchange(dir int, a, b string) error {
	return unix.Renameat2(dir, a, dir, b, unix.RENAME_EXCHANGE)
}

// syncTree flushes the file system that holds fd to disk.
func syncTree(fd int) error { return unix.Syncfs(fd) }
