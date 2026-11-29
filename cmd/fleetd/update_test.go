package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/state"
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

// TestUpdateHooksElsewhere: only Linux and macOS have an update job; elsewhere the hooks are nil
// and safe.
func TestUpdateHooksElsewhere(t *testing.T) {
	h := (&env{goos: "windows"}).updateHooks(quietLog())
	if h != nil {
		t.Fatal("hooks on windows")
	}
	h.logLast()
	h.confirm(func(error) { t.Error("confirmed on windows") })
}

// TestUpdateHooksDarwin: on macOS the daemon confirms in the layout's exchange, and the binary it
// hashes is the one it runs, its path resolved once, at start.
func TestUpdateHooksDarwin(t *testing.T) {
	h := (&env{goos: "darwin"}).updateHooks(quietLog())
	if h == nil || h.exchange != install.Darwin.Exchange() {
		t.Fatalf("%+v", h)
	}
	p, err := h.self()
	want, _ := executable()
	if err != nil || p != want || !filepath.IsAbs(p) {
		t.Fatalf("self %q %v", p, err)
	}
	if r, _ := filepath.EvalSymlinks(p); r != p {
		t.Fatalf("self %q goes through a link", p)
	}
}

// TestUpdateConfig: the update job uses the Linux layout's root-owned paths, the fixed development
// mode file (which the updater checks itself), root as the trusted owner, and systemctl on the
// daemon's unit alone.
func TestUpdateConfig(t *testing.T) {
	l := install.Linux
	var ran []string
	failed := errors.New("not failed")
	c := updateConfig(l, "/usr/bin/systemctl", func(_ context.Context, argv ...string) error {
		ran = append(ran, strings.Join(argv, " "))
		if argv[1] == "is-failed" {
			return failed
		}
		return nil
	})
	if c.Programs != "/usr/lib/fleetd" || c.Update != "/var/lib/fleetd-update" || c.Exchange != "/var/lib/fleetd/update" ||
		c.DevelopmentFile != "/etc/fleetd/development-mode" || c.UID != 0 || !c.SelfCopy {
		t.Fatalf("config %+v", c.Paths)
	}
	if err := c.Restart(t.Context()); err != nil || c.DaemonFailed(t.Context()) {
		t.Fatal(err)
	}
	failed = nil
	if !c.DaemonFailed(t.Context()) {
		t.Fatal("a failed daemon is not seen")
	}
	want := []string{"/usr/bin/systemctl reset-failed fleetd.service", "/usr/bin/systemctl --no-block restart fleetd.service",
		"/usr/bin/systemctl is-failed --quiet fleetd.service", "/usr/bin/systemctl is-failed --quiet fleetd.service"}
	if !slices.Equal(ran, want) {
		t.Fatalf("ran %q", ran)
	}
}

// TestUpdateEngine: daemon.update is offered only as root, with the exchange directory in place
// and closed to others, in development mode, and on macOS with the loader; it hashes the build it
// runs, and only macOS asks the loader to hand over.
func TestUpdateEngine(t *testing.T) {
	ex := filepath.Join(t.TempDir(), "update")
	if err := os.Mkdir(ex, 0o700); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(t.TempDir(), "fleetd")
	if err := os.WriteFile(self, []byte("running"), 0o755); err != nil {
		t.Fatal(err)
	}
	dev := func() bool { return true }
	mk := func(goos string, euid int, loader bool, exchange string, dev func() bool) bool {
		e := &env{goos: goos, geteuid: func() int { return euid }, hasLoader: func() bool { return loader },
			updateExchange: exchange, selfPath: func() (string, error) { return self, nil }}
		u := e.updateEngine(quietLog(), state.Dir{Path: t.TempDir()}, "m", "https://fleet.example.com", &http.Client{}, e.updateHooks(quietLog()), dev)
		return u.Advertise()
	}
	for _, c := range []struct {
		name     string
		goos     string
		euid     int
		loader   bool
		exchange string
		dev      func() bool
		want     bool
	}{
		{"linux root", "linux", 0, false, ex, dev, true},
		{"not root", "linux", 1000, false, ex, dev, false},
		{"no exchange", "linux", 0, false, ex + "-missing", dev, false},
		{"no development mode", "linux", 0, false, ex, func() bool { return false }, false},
		{"mac with loader", "darwin", 0, true, ex, dev, true},
		{"mac without loader", "darwin", 0, false, ex, dev, false},
		{"elsewhere", "windows", 0, false, ex, dev, false},
	} {
		if got := mk(c.goos, c.euid, c.loader, c.exchange, c.dev); got != c.want {
			t.Errorf("%s: advertised %v", c.name, got)
		}
	}
}
