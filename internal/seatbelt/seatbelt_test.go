package seatbelt

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestProfile(t *testing.T) {
	if !strings.HasPrefix(Profile, "(version 1)(allow default)(deny file-read-data file-read-xattr file-write* ") {
		t.Fatalf("profile: %s", Profile)
	}
	for _, d := range Denied {
		if !strings.Contains(Profile, `(subpath "`+d+`")`) {
			t.Errorf("%s not denied", d)
		}
	}
	if strings.Count(Profile, "(") != strings.Count(Profile, ")") {
		t.Fatal("unbalanced")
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
