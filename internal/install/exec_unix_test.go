//go:build unix

package install

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// The real runner never runs a command meant for the daemon user unless Options.run looked that
// user up, and never as uid or gid 0. It used to look the user up itself, with a lookup that
// fleetd install passed as nil, and crashed.
func TestExecRefusesAUserItWasNotGiven(t *testing.T) {
	run := Exec()
	sh := []string{"/bin/sh", "-c", "exit 0"}
	if _, err := run(context.Background(), Cmd{Argv: sh}); err != nil {
		t.Fatalf("plain command: %v", err)
	}
	if _, err := run(context.Background(), Cmd{Argv: sh, AsUser: "fleetd"}); err == nil || !strings.Contains(err.Error(), "not looked up") {
		t.Fatalf("unresolved user: %v", err)
	}
	for _, c := range []credential{{0, 0}, {0, 500}, {500, 0}} {
		if _, err := run(context.Background(), Cmd{Argv: sh, AsUser: "fleetd", cred: &c}); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("%v: %v", c, err)
		}
	}
	if _, err := run(context.Background(), Cmd{}); err == nil {
		t.Fatal("empty command ran")
	}
}

// Install on a fake root with the real runner for the enrollment step, the one command that runs
// as the macOS daemon user. (On Linux the daemon is root and nothing runs as another user: see
// TestInstallLinuxRunsNothingAsAnotherUser.) As a normal user the kernel then refuses to change
// credentials, which shows the runner got the looked-up ids and tried to use them; as root the
// command runs as that user.
func TestInstallEnrollsThroughTheRealRunner(t *testing.T) {
	for _, l := range []Layout{Darwin} {
		t.Run(l.OS, func(t *testing.T) {
			h, o, _ := setup(t, l)
			real := Exec()
			var got []byte
			var realErr error
			calls := 0
			o.Run = func(ctx context.Context, c Cmd) ([]byte, error) {
				if c.AsUser == "" {
					return h.run(ctx, c)
				}
				calls++
				if c.cred == nil {
					t.Fatalf("%s reached the runner without the user's ids", c)
				}
				c.Argv = []string{"/bin/sh", "-c", "id -u; id -g"}
				got, realErr = real(ctx, c)
				if realErr != nil {
					return nil, realErr
				}
				return h.run(ctx, Cmd{Argv: []string{l.Binary, "enroll"}, AsUser: c.AsUser, Stdin: c.Stdin})
			}
			err := Install(context.Background(), o)
			if calls != 1 {
				t.Fatalf("enroll ran %d times through the real runner (%v)", calls, err)
			}
			if os.Geteuid() != 0 {
				if !errors.Is(realErr, syscall.EPERM) || err == nil || !strings.Contains(err.Error(), "enrollment failed") {
					t.Fatalf("as a normal user: runner %v, install %v", realErr, err)
				}
				return
			}
			want := strconv.Itoa(os.Getuid()) + "\n" + strconv.Itoa(os.Getgid()) + "\n"
			if realErr != nil || string(got) != want {
				t.Fatalf("as root: %v %q, want %q", realErr, got, want)
			}
		})
	}
}

func TestInstallLinuxRunsNothingAsAnotherUser(t *testing.T) {
	h, o, _ := setup(t, Linux)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.ran {
		if c.AsUser != "" || c.cred != nil {
			t.Fatalf("%s ran as another user", c)
		}
	}
}
