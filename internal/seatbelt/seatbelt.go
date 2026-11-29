// Package seatbelt holds the macOS sandbox profiles fleetd runs under, and the check that one is
// in force. macOS has no systemd and no mount namespaces: the root daemon runs under
// sandbox-exec(1) with DaemonProfile, and each service a recipe starts under ServiceProfile, which
// adds rules against starting work outside the sandbox. Both keep their processes out of people's
// files and removable volumes. They are much weaker than the Linux sandbox; see the README.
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

// Denied are the directories both profiles keep their processes out of: home folders, mounted
// volumes, root's own home, the swap files, and the system's file versions and Spotlight index,
// which hold copies of people's files. On a Mac the system and data volumes are joined by
// firmlinks, so each is named at every path the kernel may report for it.
//
// /private/var/folders is not here: each user's temporary and cache folders are in it, the system
// tools the daemon runs and the frameworks a service links use their own, and each user's is mode
// 0700 already, so a service account cannot read another's.
var Denied = []string{
	"/Users",
	"/Volumes",
	"/private/var/root",
	"/private/var/vm",
	"/.DocumentRevisions-V100",
	"/.Spotlight-V100",
	"/System/Volumes/Data/Users",
	"/System/Volumes/Data/Volumes",
	"/System/Volumes/Data/private/var/root",
	"/System/Volumes/Data/.DocumentRevisions-V100",
	"/System/Volumes/Data/.Spotlight-V100",
	"/System/Volumes/VM",
}

// RawDisks matches the disk device nodes, which would let root read any volume block by block.
const RawDisks = `^/dev/r?disk[0-9]`

// Spawners are the programs a service could ask to run something for it outside its sandbox:
// launchctl loads jobs into launchd, crontab, at and batch hand commands to cron and atrun, and
// osascript and open reach the apps of a signed-in user. crontab and at are set-user-id root, so
// a copy of them could not write the queues; launchctl's work is stopped by job-creation instead.
var Spawners = []string{
	"/bin/launchctl",
	"/usr/bin/crontab",
	"/usr/bin/at",
	"/usr/bin/atq",
	"/usr/bin/atrm",
	"/usr/bin/batch",
	"/usr/bin/osascript",
	"/usr/bin/open",
}

// Queues are the cron and at queues, which ServiceProfile keeps services from writing.
var Queues = []string{
	"/private/var/at",
	"/System/Volumes/Data/private/var/at",
}

// WriteDenied are paths both profiles may read but not write: fleetd's policy directory, whose
// development mode file the macOS update job trusts as root's (the daemon only reads it; install,
// outside the sandbox, writes it); what cron, at and periodic run as root on a schedule: the cron
// and at queues, /etc/crontab, and the periodic scripts and their configuration; and what has
// code or a rule take effect as soon as a person or a root process next signs in or starts a
// shell: the SSH server's configuration, PAM's, the shells' system startup files, sudo's rules,
// the authorization and security agent plugins and the authorization database (auth.db, with
// its SQLite journal files), and the system PATH: its list (/etc/paths and paths.d), and the
// directories outside the sealed system volume that a person's PATH commonly holds:
// /usr/local/bin and sbin, and Homebrew's /opt/homebrew/bin and sbin. Other routes stay open;
// the README lists them.
var WriteDenied = twins(
	"/private/etc/fleetd",
	"/private/etc/crontab",
	"/private/etc/periodic",
	"/private/etc/periodic.conf",
	"/private/etc/defaults/periodic.conf",
	"/private/etc/ssh",
	"/private/etc/pam.d",
	"/private/etc/zshrc",
	"/private/etc/zprofile",
	"/private/etc/zshenv",
	"/private/etc/zlogin",
	"/private/etc/zlogout",
	"/private/etc/profile",
	"/private/etc/bashrc",
	"/private/etc/sudoers",
	"/private/etc/sudoers.d",
	"/Library/Security/SecurityAgentPlugins",
	"/private/var/db/auth.db",
	"/private/var/db/auth.db-wal",
	"/private/var/db/auth.db-shm",
	"/private/etc/paths",
	"/private/etc/paths.d",
	"/usr/local/bin",
	"/usr/local/sbin",
	"/opt/homebrew/bin",
	"/opt/homebrew/sbin",
)

// Ancestors are the directories above the WriteDenied paths and the Queues. Both profiles deny
// writing each one itself (not what is in it): renaming it, or removing it and making another in
// its place, would move a denied path to a name no rule matches.
var Ancestors = twins(
	"/private",
	"/private/etc",
	"/private/etc/defaults",
	"/private/var",
	"/private/var/db",
	"/Library",
	"/Library/Security",
	"/usr",
	"/usr/local",
	"/opt",
	"/opt/homebrew",
)

// twins names each path under / and again under /System/Volumes/Data, the data volume's own
// path for what the firmlinks join.
func twins(paths ...string) []string {
	out := append([]string{}, paths...)
	for _, p := range paths {
		out = append(out, "/System/Volumes/Data"+p)
	}
	return out
}

// DaemonProfile allows everything but reading the contents of, or the extended attributes of,
// and writing anything in, the Denied directories and the raw disks, writing the WriteDenied
// paths and the cron and at Queues, and writing (renaming, removing) the Ancestors themselves. Metadata (file-read-metadata: names in a listing of a parent,
// sizes, times) is not denied. Every process started under it inherits it, children too. The
// daemon itself needs launchctl, so it is not kept from it.
var DaemonProfile = daemonProfile()

// ServiceProfile is DaemonProfile with more rules for the services recipes start, which run code
// fleetd did not write: no job may be submitted to launchd from it (job-creation), the Spawners
// may not be run, and (again, as in DaemonProfile) the cron and at queues may not be written.
// Without these a service could have launchd, cron or atrun start a program for it with no
// profile at all.
var ServiceProfile = serviceProfile()

func daemonProfile() string {
	s := "(version 1)(allow default)(deny file-read-data file-read-xattr file-write*"
	for _, d := range Denied {
		s += ` (subpath "` + d + `")`
	}
	s += ` (regex #"` + RawDisks + `"))(deny file-write*`
	for _, p := range append(append([]string{}, WriteDenied...), Queues...) {
		s += ` (subpath "` + p + `")`
	}
	s += ")(deny file-write*"
	for _, p := range Ancestors {
		s += ` (literal "` + p + `")`
	}
	return s + ")"
}

func serviceProfile() string {
	s := daemonProfile() + "(deny job-creation)(deny process-exec"
	for _, p := range Spawners {
		s += ` (literal "` + p + `")`
	}
	s += ")(deny file-write*"
	for _, q := range Queues {
		s += ` (subpath "` + q + `")`
	}
	return s + ")"
}

// Probed are the directories Check reads: each must be refused. The firmlinked twins of Denied
// are left out, since they are the same directories.
var Probed = []string{"/Users", "/Volumes", "/private/var/root"}

// Level is the Sandbox fact for a daemon whose Check passes.
const Level = proto.SandboxSeatbelt

// Check reports whether this process is under one of the profiles, by listing each Probed directory: the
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
