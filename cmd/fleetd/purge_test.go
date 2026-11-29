package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/install"
)

// purgeRoot is a fake Linux root with fleetd's policy directory and systemd's tools in it, and a
// runner that records each command and says no unit is active.
type purgeRoot struct {
	dir  string
	cmds [][]string
}

func newPurgeRoot(t *testing.T) *purgeRoot {
	r := &purgeRoot{dir: t.TempDir()}
	for _, p := range []string{"/usr/bin/systemctl", "/usr/sbin/userdel", "/usr/sbin/groupdel", "/etc/fleetd/policy.json"} {
		os.MkdirAll(filepath.Join(r.dir, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(r.dir, p), nil, 0o755)
	}
	return r
}

func (r *purgeRoot) opts(o *install.Options) {
	o.Root = r.dir
	o.Run = func(_ context.Context, c install.Cmd) ([]byte, error) {
		r.cmds = append(r.cmds, c.Argv)
		if slices.Contains(c.Argv, "is-active") {
			return nil, errors.New("exit status 3")
		}
		return nil, nil
	}
}

func (r *purgeRoot) policyThere() bool {
	_, err := os.Lstat(filepath.Join(r.dir, "etc/fleetd/policy.json"))
	return err == nil
}

func purgeEnv(stdin string, out *bytes.Buffer, r *purgeRoot) *env {
	return &env{
		stdin: strings.NewReader(stdin), stdout: out, stderr: out, goos: "linux",
		skipOwnerCheck: true, skipModeCheck: true, geteuid: func() int { return 0 },
		installOpts: r.opts,
	}
}

func TestPurgeCommandNeedsRoot(t *testing.T) {
	var out bytes.Buffer
	r := newPurgeRoot(t)
	for _, args := range [][]string{{"purge"}, {"purge", "--dry-run"}, {"purge", "--yes"}} {
		e := purgeEnv("", &out, r)
		e.geteuid = func() int { return 1000 }
		if st := e.main(context.Background(), args); st != exitUsage || !strings.Contains(out.String(), "root") {
			t.Fatalf("%q: %d %s", args, st, out.String())
		}
	}
	if len(r.cmds) != 0 || !r.policyThere() {
		t.Fatal("a refused purge changed something")
	}
}

func TestPurgeCommandUsage(t *testing.T) {
	var out bytes.Buffer
	r := newPurgeRoot(t)
	for _, args := range [][]string{{"purge", "now"}, {"purge", "--force"}, {"purge", "--yes=maybe"}} {
		if st := purgeEnv("", &out, r).main(context.Background(), args); st != exitUsage {
			t.Fatalf("%q: %d", args, st)
		}
	}
	if !r.policyThere() {
		t.Fatal("changed")
	}
}

func TestPurgeCommandDryRun(t *testing.T) {
	var out bytes.Buffer
	r := newPurgeRoot(t)
	if st := purgeEnv("", &out, r).main(context.Background(), []string{"purge", "--dry-run"}); st != exitOK {
		t.Fatalf("%d %s", st, out.String())
	}
	if !strings.Contains(out.String(), "/etc/fleetd") || !strings.Contains(out.String(), "dry run") || !r.policyThere() {
		t.Fatalf("%s", out.String())
	}
	for _, c := range r.cmds {
		if slices.Contains(c, "disable") || slices.Contains(c, "userdel") {
			t.Fatalf("a dry run ran %q", c)
		}
	}
}

func TestPurgeCommandConfirms(t *testing.T) {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	for _, typed := range []string{"", "\n", "not-" + host + "\n", strings.ToUpper(host) + "x\n"} {
		var out bytes.Buffer
		r := newPurgeRoot(t)
		if st := purgeEnv(typed, &out, r).main(context.Background(), []string{"purge"}); st != exitFail || !strings.Contains(out.String(), "not confirmed") {
			t.Fatalf("%q: %d %s", typed, st, out.String())
		}
		if !r.policyThere() || len(r.cmds) != 0 {
			t.Fatalf("%q: an unconfirmed purge changed something: %q", typed, r.cmds)
		}
	}
	for _, c := range []struct {
		stdin string
		args  []string
	}{{host + "\n", []string{"purge"}}, {"", []string{"purge", "--yes"}}, {"", []string{"purge", "--yes", "--keep-models"}}} {
		var out bytes.Buffer
		r := newPurgeRoot(t)
		if st := purgeEnv(c.stdin, &out, r).main(context.Background(), c.args); st != exitOK {
			t.Fatalf("%q: %d %s", c.args, st, out.String())
		}
		if r.policyThere() || !strings.Contains(out.String(), "fleetd is purged from this machine") {
			t.Fatalf("%q: %s", c.args, out.String())
		}
	}
}

func TestPurgeJob(t *testing.T) {
	var got []string
	e := &env{goos: "linux", geteuid: func() int { return 0 }, runTool: func(_ context.Context, argv ...string) error {
		got = argv
		return nil
	}}
	p := e.purgeConfig("worker0")
	if p == nil || p.Name != "worker0" {
		t.Fatalf("%+v", p)
	}
	if err := p.Start(true); err != nil {
		t.Fatal(err)
	}
	l, _ := install.LayoutFor("linux")
	tail := []string{"--unit=" + install.PurgeUnit, "--description=fleetd: purge of fleetd from this machine", "--", l.Binary, "purge", "--yes", "--keep-models"}
	if !strings.HasSuffix(got[0], "/systemd-run") || !slices.Contains(got, "--no-block") || !slices.Equal(got[len(got)-len(tail):], tail) {
		t.Fatalf("%q", got)
	}
	if err := p.Start(false); err != nil || slices.Contains(got, "--keep-models") {
		t.Fatalf("%q %v", got, err)
	}
	e.geteuid = func() int { return 1000 }
	if p.Available() {
		t.Fatal("available to a daemon that is not root")
	}
	if (&env{goos: "windows"}).purgeConfig("worker0") != nil {
		t.Fatal("a purge where there is no install")
	}
}
