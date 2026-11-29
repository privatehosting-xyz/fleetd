package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// TestApplyUpdateRefuses: the update job runs only as systemd runs it, on Linux, as root, with no
// argument; anything else is refused before it touches the system.
func TestApplyUpdateRefuses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		goos   string
		euid   int
		args   []string
		status int
		msg    string
	}{
		{"argument", "linux", 0, []string{"--force"}, exitUsage, "takes no argument"},
		{"macOS", "darwin", 0, nil, exitUsage, "Linux only"},
		{"not root", "linux", 1000, nil, exitFail, "must run as root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			ran := false
			e := &env{goos: tc.goos, stderr: &stderr, geteuid: func() int { return tc.euid },
				runTool: func(context.Context, ...string) error { ran = true; return nil }}
			if got := e.applyUpdate(t.Context(), tc.args); got != tc.status || !strings.Contains(stderr.String(), tc.msg) {
				t.Fatalf("status %d, %q", got, stderr.String())
			}
			if ran {
				t.Fatal("a tool ran")
			}
		})
	}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestConfirmWritesRunningBuild: the daemon confirms the build it runs, once, into the exchange
// directory the update job reads.
func TestConfirmWritesRunningBuild(t *testing.T) {
	ex := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(ex, 0o700); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(t.TempDir(), "fleetd")
	content := []byte("the running build")
	if err := os.WriteFile(self, content, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := 0
	e := &env{goos: "linux", updateExchange: ex, selfPath: func() (string, error) { calls++; return self, nil }}
	h := e.updateHooks(quietLog())
	h.logLast() // no result yet: nothing to log, no failure
	done := make(chan error, 2)
	h.confirm(func(err error) { done <- err })
	h.confirm(func(err error) { done <- err })
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no confirmation")
	}
	select {
	case <-done:
		t.Fatal("confirmed twice")
	case <-time.After(100 * time.Millisecond):
	}
	b, err := os.ReadFile(filepath.Join(ex, updater.ConfirmedFile))
	if err != nil || string(b) != "confirmed "+updater.SHA256(content)+"\n" || calls != 1 {
		t.Fatalf("%q %v calls %d", b, err, calls)
	}
}

// TestConfirmWithoutExchange: an install with no update job has no exchange directory; confirming
// does nothing and does not fail.
func TestConfirmWithoutExchange(t *testing.T) {
	self := filepath.Join(t.TempDir(), "fleetd")
	if err := os.WriteFile(self, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	ex := filepath.Join(t.TempDir(), "missing")
	e := &env{goos: "linux", updateExchange: ex, selfPath: func() (string, error) { return self, nil }}
	h := e.updateHooks(quietLog())
	h.logLast()
	done := make(chan error, 1)
	h.confirm(func(err error) { done <- err })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ex); !os.IsNotExist(err) {
		t.Fatalf("exchange made: %v", err)
	}
}

// TestUpdateHooksOffLinux: only Linux has the update job; elsewhere the hooks are nil and safe.
func TestUpdateHooksOffLinux(t *testing.T) {
	h := (&env{goos: "darwin"}).updateHooks(quietLog())
	if h != nil {
		t.Fatal("hooks on macOS")
	}
	h.logLast()
	h.confirm(func(error) { t.Error("confirmed on macOS") })
}
