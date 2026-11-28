package recipe

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to in dir, failing with EEXIST if to exists.
func renameNoReplace(dir int, from, to string) error {
	return unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
}
