package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// runBox enrolls a box and starts its daemon with e, returning the first session and a stop
// function that waits for the daemon to end.
func runBox(t *testing.T, b *box, e *env) (*fakefleet.Session, context.Context, func()) {
	t.Helper()
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	b.writePolicy(code)
	b.enroll(code)
	e.stdin, e.stdout, e.stderr = strings.NewReader(""), &b.out, &b.errOut
	b.out.Reset()
	b.errOut.Reset()
	e.readProc = func(string) ([]byte, error) { return []byte(sandboxedStatus), nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- e.main(ctx, b.args("run")) }()
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	s, err := b.srv.NextSession(sctx)
	if err != nil {
		scancel()
		cancel()
		t.Fatal(err)
	}
	return s, sctx, func() {
		scancel()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("daemon did not stop")
		}
	}
}

func reportFacts(t *testing.T, ctx context.Context, s *fakefleet.Session) proto.Facts {
	t.Helper()
	r, err := s.Do(ctx, s.NewCommand(proto.ActionFacts, 1, nil))
	if err != nil || !r.Result.OK {
		t.Fatalf("facts: %v %+v", err, r)
	}
	var f proto.Facts
	if err := json.Unmarshal(r.Result.Data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// While root's file is in place the facts say so and the daemon logged it at start; the file is
// read again for each report, so removing it shows at once.
func TestDevelopmentModeReported(t *testing.T) {
	b := newBox(t)
	var on atomic.Bool
	on.Store(true)
	var asked atomic.Int64
	e := b.env("")
	e.development = func() (bool, error) { asked.Add(1); return on.Load(), nil }
	s, ctx, stop := runBox(t, b, e)
	if f := reportFacts(t, ctx, s); !f.DevelopmentMode {
		t.Fatalf("facts: %+v", f)
	}
	before := asked.Load()
	on.Store(false)
	r, err := s.Do(ctx, s.NewCommand(proto.ActionFacts, 1, nil))
	if err != nil || !r.Result.OK || strings.Contains(string(r.Result.Data), "development_mode") {
		t.Fatalf("facts after the file went: %v %+v", err, r)
	}
	if asked.Load() == before {
		t.Fatal("the report did not read the file again")
	}
	stop()
	log := b.errOut.String()
	if !strings.Contains(log, "development mode is on") || !strings.Contains(log, "/etc/fleetd/development-mode") ||
		!strings.Contains(log, "development_mode=true") {
		t.Fatalf("log: %q", log)
	}
}

// With the file absent nothing is logged about it and the facts leave the field out; a file that
// is there but fails its checks is off, and that is logged.
func TestDevelopmentModeOffByDefault(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"absent":   {nil, ""},
		"rejected": {errors.New("development mode file: must be owned by root"), "development mode is off: the file is there but not usable"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			e := b.env("")
			e.development = func() (bool, error) { return false, c.err }
			s, ctx, stop := runBox(t, b, e)
			r, err := s.Do(ctx, s.NewCommand(proto.ActionFacts, 1, nil))
			if err != nil || !r.Result.OK || strings.Contains(string(r.Result.Data), "development_mode") {
				t.Fatalf("facts: %v %+v", err, r)
			}
			stop()
			log := b.errOut.String()
			if strings.Contains(log, "development mode is on") || !strings.Contains(log, "development_mode=false") {
				t.Fatalf("log: %q", log)
			}
			if c.want != "" && !strings.Contains(log, c.want) {
				t.Fatalf("log lacks %q: %q", c.want, log)
			}
			if c.want == "" && strings.Contains(log, "development mode is off") {
				t.Fatalf("log: %q", log)
			}
		})
	}
}

// Neither the environment, the command line nor the server turns the mode on: with no hook the
// daemon reads only the fixed root file, which this host does not have.
func TestDevelopmentModeNotFromEnvironmentOrServer(t *testing.T) {
	l, err := install.LayoutFor("linux")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(l.DevelopmentFile); !errors.Is(err, os.ErrNotExist) {
		t.Skipf("%s is on this host", l.DevelopmentFile)
	}
	for _, k := range []string{"FLEETD_DEVELOPMENT_MODE", "FLEETD_DEV", "FLEETD_DEVELOPMENT", "DEVELOPMENT_MODE", "FLEETD_INSECURE"} {
		t.Setenv(k, "1")
	}
	b := newBox(t)
	// A development mode file next to the policy the flags point at is not the one read.
	touch := func(p string) {
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	touch(filepath.Join(filepath.Dir(b.policyFile), "development-mode"))
	e := b.env("")
	if e.development != nil {
		t.Fatal("the box set the hook")
	}
	for _, args := range [][]string{{"run", "--development"}, {"run", "--development-mode"}, {"run", "--dev"}} {
		if st := b.env("").main(context.Background(), args); st != exitUsage {
			t.Fatalf("%q: %d", args, st)
		}
	}
	s, ctx, stop := runBox(t, b, e)
	defer stop()
	// The server asks for it in the facts command: facts takes no arguments.
	r, err := s.Do(ctx, s.NewCommand(proto.ActionFacts, 1, json.RawMessage(`{"development_mode":true}`)))
	if err != nil || r.Result.OK {
		t.Fatalf("facts with args: %v %+v", err, r)
	}
	if f := reportFacts(t, ctx, s); f.DevelopmentMode {
		t.Fatal("development mode on")
	}
	if on, _ := e.developmentMode(); on {
		t.Fatal("development mode on")
	}
}

// The file is root's, in the root-only config folder that uninstall removes, on both systems.
func TestDevelopmentFileLayout(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		l, err := install.LayoutFor(goos)
		if err != nil {
			t.Fatal(err)
		}
		if l.DevelopmentFile != "/etc/fleetd/development-mode" || filepath.Dir(l.DevelopmentFile) != l.PolicyDir {
			t.Fatalf("%s: %q in %q", goos, l.DevelopmentFile, l.PolicyDir)
		}
		if strings.HasPrefix(l.DevelopmentFile, l.StateDir) {
			t.Fatalf("%s: in the daemon's own state", goos)
		}
	}
}
