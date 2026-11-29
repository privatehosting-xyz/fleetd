// Package seatbelt holds the macOS sandbox profile fleetd runs under, and the check that it is in
// force. macOS has no systemd and no mount namespaces: the root daemon and the services recipes
// start run under sandbox-exec(1) with Profile, which keeps them out of people's files and
// removable volumes. It is much weaker than the Linux sandbox; see the README.
package seatbelt

import (
	"errors"
	"io/fs"
	"syscall"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// SandboxExec is the program that starts a process under a profile. Apple marks it deprecated,
// but it ships with every macOS fleetd supports.
const SandboxExec = "/usr/bin/sandbox-exec"

// Denied are the directories Profile keeps the daemon and recipe services out of: home folders,
// mounted volumes and root's own home. On a Mac the system and data volumes are joined by
// firmlinks, so each is named at both of the paths the kernel may report for it.
var Denied = []string{
	"/Users",
	"/Volumes",
	"/private/var/root",
	"/System/Volumes/Data/Users",
	"/System/Volumes/Data/Volumes",
	"/System/Volumes/Data/private/var/root",
}

// Profile allows everything but reading the contents of, or writing anything in, the Denied
// directories. Every process started under it inherits it, children too.
var Profile = profile()

func profile() string {
	s := "(version 1)(allow default)(deny file-read-data file-read-xattr file-write*"
	for _, d := range Denied {
		s += ` (subpath "` + d + `")`
	}
	return s + ")"
}

// Probed are the directories Check reads: each must be refused. The firmlinked twins of Denied
// are left out, since they are the same directories.
var Probed = []string{"/Users", "/Volumes", "/private/var/root"}

// Level is the Sandbox fact for a daemon whose Check passes.
const Level = proto.SandboxSeatbelt

// Check reports whether this process is under Profile, by listing each Probed directory: the
// sandbox refuses each with EPERM. Anything else (a listing that works, a directory that is not
// there, or a refusal for another reason, which root would not get) means it is not, and why is
// a fixed word for the facts.
func Check(readDir func(string) ([]fs.DirEntry, error)) (level, why string) {
	for _, d := range Probed {
		_, err := readDir(d)
		switch {
		case err == nil:
			return "", "readable"
		case !errors.Is(err, syscall.EPERM):
			return "", "unexpected"
		}
	}
	return Level, ""
}
