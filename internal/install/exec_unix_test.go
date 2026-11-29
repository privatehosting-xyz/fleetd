//go:build unix

package install

import (
	"context"
	"strings"
	"testing"
)

// The real runner runs a plain command and refuses an empty one.
func TestExecRuns(t *testing.T) {
	run := Exec()
	if out, err := run(context.Background(), Cmd{Argv: []string{"/bin/sh", "-c", "echo $PATH; pwd"}}); err != nil || string(out) != "/usr/bin:/bin:/usr/sbin:/sbin\n/\n" {
		t.Fatalf("plain command: %q %v", out, err)
	}
	if _, err := run(context.Background(), Cmd{}); err == nil {
		t.Fatal("empty command ran")
	}
}

// The daemon is root on both systems, so install and uninstall run every command as root,
// enrollment included: there is no path that drops to another user.
func TestInstallRunsEverythingAsRoot(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		h, o, _ := setup(t, l)
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		for _, c := range h.ran {
			if strings.HasPrefix(c.String(), "(as ") || c.Argv[0] == "/usr/bin/sudo" || c.Argv[0] == "/usr/bin/su" {
				t.Fatalf("%s: %s ran as another user", l.OS, c)
			}
		}
	}
}
