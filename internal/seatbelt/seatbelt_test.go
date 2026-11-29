package seatbelt

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestProfile(t *testing.T) {
	for name, p := range map[string]string{"daemon": DaemonProfile, "service": ServiceProfile} {
		if !strings.HasPrefix(p, "(version 1)(allow default)(deny file-read-data file-read-xattr file-write* ") {
			t.Fatalf("%s profile: %s", name, p)
		}
		for _, d := range Denied {
			if !strings.Contains(p, `(subpath "`+d+`")`) {
				t.Errorf("%s: %s not denied", name, d)
			}
		}
		if !strings.Contains(p, `(regex #"^/dev/r?disk[0-9]")`) {
			t.Errorf("%s: raw disks not denied", name)
		}
		// Written by neither: the policy directory, and what cron, at and periodic run as root.
		for _, w := range append(append([]string{}, WriteDenied...), Queues...) {
			if !strings.Contains(p, `(subpath "`+w+`")`) {
				t.Errorf("%s: %s writable", name, w)
			}
		}
		// The directories above them may not be renamed or replaced, only written in.
		for _, a := range Ancestors {
			if !strings.Contains(p, `(literal "`+a+`")`) || strings.Contains(p, `(subpath "`+a+`")`) {
				t.Errorf("%s: %s not denied as a literal", name, a)
			}
		}
		for _, w := range append(append([]string{}, WriteDenied...), Queues...) {
			for d := filepath.Dir(w); d != "/" && d != "/System/Volumes/Data" && d != "/System/Volumes" && d != "/System"; d = filepath.Dir(d) {
				if !slices.Contains(Ancestors, d) {
					t.Errorf("%s: %s above %s may be renamed", name, d, w)
				}
			}
		}
		for _, w := range []string{"/private/etc/ssh", "/private/etc/pam.d", "/private/etc/zshrc", "/private/etc/zprofile",
			"/private/etc/zshenv", "/private/etc/profile", "/private/etc/bashrc", "/private/etc/sudoers", "/private/etc/sudoers.d",
			"/Library/Security/SecurityAgentPlugins", "/System/Volumes/Data/private/etc/sudoers.d",
			"/private/etc/paths", "/private/etc/paths.d", "/usr/local/bin", "/System/Volumes/Data/usr/local/bin",
			"/usr/local/sbin", "/opt/homebrew/bin", "/opt/homebrew/sbin",
			"/private/var/db/auth.db", "/private/var/db/auth.db-wal", "/private/var/db/auth.db-shm"} {
			if !strings.Contains(p, `(subpath "`+w+`")`) {
				t.Errorf("%s: %s writable", name, w)
			}
		}
		if strings.Count(p, "(") != strings.Count(p, ")") || strings.Count(p, `"`)%2 != 0 {
			t.Fatalf("%s: unbalanced", name)
		}
	}
	// The daemon runs launchctl itself; only services are kept from it and from launchd jobs.
	// Only written, never read, is denied there: the daemon reads its policy and the development
	// mode file.
	if !strings.Contains(DaemonProfile, `(deny file-write* (subpath "/private/etc/fleetd")`) {
		t.Fatalf("daemon profile: %s", DaemonProfile)
	}
	if strings.Contains(DaemonProfile, "job-creation") || strings.Contains(DaemonProfile, "process-exec") {
		t.Fatal("daemon profile keeps the daemon from launchctl")
	}
	if !strings.HasPrefix(ServiceProfile, DaemonProfile) || !strings.Contains(ServiceProfile, "(deny job-creation)") {
		t.Fatalf("service profile: %s", ServiceProfile)
	}
	for _, p := range append([]string{"/bin/launchctl", "/usr/bin/crontab", "/usr/bin/at", "/usr/bin/batch", "/usr/bin/osascript", "/usr/bin/open"}, Spawners...) {
		if !strings.Contains(ServiceProfile, `(literal "`+p+`")`) {
			t.Errorf("service profile runs %s", p)
		}
	}
	if !strings.Contains(ServiceProfile, `(deny file-write* (subpath "/private/var/at")`) {
		t.Error("service profile writes the cron and at queues")
	}
	for _, p := range Probed {
		found := false
		for _, d := range Denied {
			found = found || d == p
		}
		if !found {
			t.Errorf("%s probed but not denied", p)
		}
	}
}

func TestCheck(t *testing.T) {
	perm := &fs.PathError{Op: "open", Err: syscall.EPERM}
	for _, tc := range []struct {
		name  string
		errs  map[string]error
		level string
		why   string
	}{
		{"all refused", map[string]error{"/Users": perm, "/Volumes": perm, "/private/var/root": perm}, Level, ""},
		{"one readable", map[string]error{"/Users": perm, "/Volumes": nil, "/private/var/root": perm}, "", "readable"},
		{"none refused", map[string]error{}, "", "readable"},
		// Permission denied by the file mode is not the sandbox: root would not get it.
		{"access", map[string]error{"/Users": perm, "/Volumes": perm,
			"/private/var/root": &fs.PathError{Op: "open", Err: syscall.EACCES}}, "", "unexpected"},
		{"missing", map[string]error{"/Users": perm, "/Volumes": perm, "/private/var/root": os.ErrNotExist}, "", "unexpected"},
	} {
		level, why := Check(func(p string) ([]fs.DirEntry, error) { return nil, tc.errs[p] })
		if level != tc.level || why != tc.why {
			t.Errorf("%s: %q %q, want %q %q", tc.name, level, why, tc.level, tc.why)
		}
	}
}
