package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/agent"
	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) { testguard.Main(m) }

type box struct {
	t                    *testing.T
	srv                  *fakefleet.Server
	policyFile, stateDir string
	out, errOut          bytes.Buffer
	sessions             chan string
}

func newBox(t *testing.T) *box {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	return &box{t: t, srv: srv, policyFile: filepath.Join(dir, "policy.json"), stateDir: filepath.Join(dir, "state"), sessions: make(chan string, 8)}
}

func (b *box) writePolicy(code proto.Code) {
	b.t.Helper()
	pol, err := install.PolicyJSON(code, nil, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(b.policyFile, pol, 0o644); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) env(stdin string) *env {
	b.out.Reset()
	b.errOut.Reset()
	client := agent.NewHTTPClient(b.srv.Roots(), testguard.Control)
	return &env{
		stdin: strings.NewReader(stdin), stdout: &b.out, stderr: &b.errOut, goos: "linux",
		// The Linux daemon runs as root; skipOwnerCheck stands in for the root-owned files.
		skipOwnerCheck: true, geteuid: func() int { return 0 },
		collect:   func(context.Context, facts.Request) proto.Facts { return proto.Facts{Hostname: "box.example.com"} },
		enrollCfg: func(c *agent.EnrollConfig) { c.HTTPClient = client },
		agentConfig: func(c *agent.Config) {
			c.HTTPClient = client
			c.MinBackoff, c.MaxBackoff = 5*time.Millisecond, 20*time.Millisecond
			c.OnSession = func(s string) { b.sessions <- s }
		},
	}
}

func (b *box) args(cmd string) []string {
	return []string{cmd, "--policy", b.policyFile, "--state", b.stateDir}
}

func (b *box) enroll(code proto.Code) {
	b.t.Helper()
	if st := b.env(code.String()+"\n").main(context.Background(), b.args("enroll")); st != exitOK {
		b.t.Fatalf("enroll: %d %s", st, b.errOut.String())
	}
}

func TestVersionAndUsage(t *testing.T) {
	b := newBox(t)
	for _, arg := range []string{"version", "--version", "-v"} {
		want := "fleetd build dev commit dev " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + "\n"
		if st := b.env("").main(context.Background(), []string{arg}); st != exitOK || b.out.String() != want {
			t.Fatalf("%s: %d %q, want %q", arg, st, b.out.String(), want)
		}
	}
	for _, args := range [][]string{nil, {"frobnicate"}, {"run", "--bogus"}, {"run", "extra"}} {
		if st := b.env("").main(context.Background(), args); st != exitUsage {
			t.Errorf("%q: %d", args, st)
		}
	}
	e := b.env("")
	e.goos = "windows"
	if st := e.main(context.Background(), []string{"run"}); st == exitOK {
		t.Fatal("unsupported OS ran")
	}
}

func TestEnrollRunAndRemove(t *testing.T) {
	b := newBox(t)
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	b.writePolicy(code)
	b.enroll(code)
	if !strings.Contains(b.out.String(), "enrolled as worker0 (class worker, role worker-node)") {
		t.Fatalf("%q", b.out.String())
	}
	_, printed, _ := strings.Cut(b.out.String(), "machine key ")
	printed = strings.TrimSpace(printed)

	// fingerprint shows the machine key, for comparing with Fleet; enroll printed the same one.
	if st := b.env("").main(context.Background(), []string{"fingerprint", "--state", b.stateDir}); st != exitOK || b.out.String() != "worker0 "+printed+"\n" || !strings.HasPrefix(printed, "SHA256:") {
		t.Fatalf("fingerprint: %d %q, enroll printed %q", st, b.out.String(), printed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	re := b.env("")
	var status atomic.Value
	status.Store(sandboxedStatus)
	re.readProc = func(name string) ([]byte, error) { return []byte(status.Load().(string)), nil }
	go func() { done <- re.main(ctx, b.args("run")) }()
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	s, err := b.srv.NextSession(sctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Do(sctx, s.NewCommand(proto.ActionFacts, 1, nil))
	if err != nil || !r.Result.OK || !strings.Contains(string(r.Result.Data), "box.example.com") || !strings.Contains(string(r.Result.Data), `"sandbox":"minimal"`) ||
		!strings.Contains(string(r.Result.Data), `"privileged":true`) || !strings.Contains(string(r.Result.Data), `"class":"worker"`) {
		t.Fatalf("facts: %v %+v", err, r)
	}
	// Not full: the facts say why in a fixed word, and report no sandbox.
	status.Store(strings.Replace(sandboxedStatus, "0000000000000000", "0000000000000001", 1))
	r, err = s.Do(sctx, s.NewCommand(proto.ActionFacts, 1, nil))
	if err != nil || !r.Result.OK || !strings.Contains(string(r.Result.Data), `"sandbox_mounts"`) || strings.Contains(string(r.Result.Data), `"sandbox":`) {
		t.Fatalf("facts, not full: %v %+v", err, r)
	}

	// Removal in Fleet stops the daemon for good, with status 0 so the service manager leaves it.
	b.srv.Remove(s.Machine)
	g, err := proto.SignGoodbye(b.srv.Identity, s.Machine, s.ID, proto.ReasonRemoved)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(sctx, proto.TypeGoodbye, g); err != nil {
		t.Fatal(err)
	}
	select {
	case st := <-done:
		if st != exitOK {
			t.Fatalf("removed: %d", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon kept running after removal")
	}
	conns := b.srv.Conns()
	if st := b.env("").main(context.Background(), b.args("run")); st != exitOK {
		t.Fatalf("run after removal: %d", st)
	}
	if b.srv.Conns() != conns {
		t.Fatal("removed daemon connected again")
	}
}

func TestRunRefusesStateThatDisagreesWithPolicy(t *testing.T) {
	b := newBox(t)
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	b.writePolicy(code)
	b.enroll(code)
	// Someone with the daemon user's rights cannot repoint it: the policy (root's) names another
	// server identity than the state does.
	other := fakefleet.New()
	t.Cleanup(other.Close)
	b.writePolicy(other.NewCode("worker", "worker-node", time.Hour))
	conns := b.srv.Conns() + other.Conns()
	if st := b.env("").main(context.Background(), b.args("run")); st != exitConfig || !strings.Contains(b.errOut.String(), "does not match") {
		t.Fatalf("%d %q", st, b.errOut.String())
	}
	if b.srv.Conns()+other.Conns() != conns {
		t.Fatal("connected anyway")
	}
}

func TestRunWithoutEnrollment(t *testing.T) {
	b := newBox(t)
	b.writePolicy(b.srv.NewCode("worker", "worker-node", time.Hour))
	if st := b.env("").main(context.Background(), b.args("run")); st != exitConfig {
		t.Fatalf("%d", st)
	}
	os.WriteFile(b.policyFile, []byte(`{"version":1,"extra":true}`), 0o644)
	if st := b.env("").main(context.Background(), b.args("run")); st != exitConfig {
		t.Fatalf("bad policy: %d", st)
	}
}

func TestEnrollRefusesCodeForAnotherServer(t *testing.T) {
	b := newBox(t)
	b.writePolicy(b.srv.NewCode("worker", "worker-node", time.Hour))
	other := fakefleet.New()
	t.Cleanup(other.Close)
	code := other.NewCode("worker", "worker-node", time.Hour)
	if st := b.env(code.String()).main(context.Background(), b.args("enroll")); st != exitConfig {
		t.Fatalf("%d %q", st, b.errOut.String())
	}
	if other.Conns() != 0 || other.Enrolls != 0 || b.srv.Enrolls != 0 {
		t.Fatal("enrollment attempted")
	}
	for _, in := range []string{"", "not a code", strings.Repeat("x", 10000)} {
		if st := b.env(in).main(context.Background(), b.args("enroll")); st != exitUsage {
			t.Errorf("%q: %d", in[:min(len(in), 20)], st)
		}
	}
}

func TestInstallNeedsRootOrDryRun(t *testing.T) {
	b := newBox(t)
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	e := b.env(code.String())
	e.geteuid = func() int { return 1000 }
	if st := e.main(context.Background(), []string{"install"}); st != exitUsage || !strings.Contains(b.errOut.String(), "root") {
		t.Fatalf("%d %q", st, b.errOut.String())
	}
	for _, goos := range []string{"linux", "darwin"} {
		e := b.env(code.String())
		e.goos = goos
		e.installOpts = func(o *install.Options) { o.Root = t.TempDir() }
		if st := e.main(context.Background(), []string{"install", "--dry-run", "--mount", "/srv", "--service", "app.service"}); st != exitOK {
			t.Fatalf("%s dry run: %d %s", goos, st, b.errOut.String())
		}
		if !strings.Contains(b.out.String(), "enroll") || strings.Contains(b.out.String(), code.String()) {
			t.Fatalf("%s plan: %s", goos, b.out.String())
		}
		e = b.env("")
		e.goos = goos
		if st := e.main(context.Background(), []string{"uninstall", "--dry-run"}); st != exitOK || !strings.Contains(b.out.String(), "removing fleetd") {
			t.Fatalf("%s uninstall dry run: %d", goos, st)
		}
	}
}

func TestRunNeedsRoot(t *testing.T) {
	b := newBox(t)
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	b.writePolicy(code)
	b.enroll(code)

	// On Linux the daemon is root, as its unit runs it; as anyone else it stops at once.
	e := b.env("")
	e.geteuid = func() int { return 1000 }
	if st := e.main(context.Background(), b.args("run")); st != exitConfig || !strings.Contains(b.errOut.String(), "must run as root") {
		t.Fatalf("run as a user on Linux: %d %q", st, b.errOut.String())
	}
	// So on macOS, where its launchd job runs it as root.
	e = b.env("")
	e.goos, e.geteuid = "darwin", func() int { return 1000 }
	if st := e.main(context.Background(), b.args("run")); st != exitConfig || !strings.Contains(b.errOut.String(), "must run as root, as its launchd job") {
		t.Fatalf("run as a user on macOS: %d %q", st, b.errOut.String())
	}
	if b.srv.Conns() != 0 {
		t.Fatal("connected")
	}

	// Under launchd an error a restart cannot fix exits 0, so KeepAlive does not restart it: the
	// new binary under the job of an older install, which ran it as its own user, waits so for the
	// job the upgrade writes last.
	e = b.env("")
	e.goos, e.geteuid = "darwin", func() int { return 1000 }
	if st := e.main(context.Background(), append(b.args("run"), "--launchd")); st != exitOK || !strings.Contains(b.errOut.String(), "not restarting") {
		t.Fatalf("launchd, not root: %d %q", st, b.errOut.String())
	}
	os.WriteFile(b.policyFile, []byte("{"), 0o644)
	if st := b.env("").main(context.Background(), b.args("run")); st != exitConfig {
		t.Fatalf("bad policy: %d", st)
	}
	e = b.env("")
	e.goos, e.geteuid = "darwin", func() int { return 1000 }
	if st := e.main(context.Background(), append(b.args("run"), "--launchd")); st != exitOK {
		t.Fatalf("launchd, bad policy: %d", st)
	}
}

// sandboxedStatus is the part of /proc/self/status the sandbox check reads, as the minimal
// sandbox leaves it: no capability.
const sandboxedStatus = "Name:\tfleetd\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"

// TestSandboxFromProc: the sandbox is what /proc shows (install.CheckSandbox, tested there); no
// environment or unit is asked. It is none on macOS and when /proc cannot be read, and not full
// while /proc lists a process that is not the daemon's own.
func TestSandboxFromProc(t *testing.T) {
	vm, err := os.ReadFile("../../internal/install/testdata/mountinfo-vm.txt")
	if err != nil {
		t.Fatal(err)
	}
	full := strings.Replace(sandboxedStatus, "0000000000000000", "0000000000000001", 1)
	proc := func(status, mountinfo string, err error) func(string) ([]byte, error) {
		return func(name string) ([]byte, error) {
			if name == "mountinfo" {
				return []byte(mountinfo), err
			}
			return []byte(status), err
		}
	}
	own := func() (int, []install.Proc, error) {
		return 40, []install.Proc{{PID: 40, PPID: 1}, {PID: 41, PPID: 40}, {PID: 42, PPID: 41}}, nil
	}
	foreign := func() (int, []install.Proc, error) {
		return 40, []install.Proc{{PID: 40, PPID: 1}, {PID: 900, PPID: 899}}, nil
	}
	failing := func() (int, []install.Proc, error) { return 40, nil, os.ErrPermission }
	count := func(n int) *snapshot.Snapshot { return &snapshot.Snapshot{RootThreads: &n} }
	helper := count(0)
	snap := func(context.Context) *snapshot.Snapshot { return helper }
	t.Setenv("FLEETD_SANDBOX", "full")
	for _, tc := range []struct {
		goos, status, mountinfo string
		err                     error
		procs                   func() (int, []install.Proc, error)
		want, why               string
	}{
		{"linux", sandboxedStatus, "", nil, own, "minimal", ""},
		{"linux", full, string(vm), nil, own, "full", ""},
		{"linux", full, string(vm), nil, foreign, "", install.NotFullProcesses},
		{"linux", full, string(vm), nil, failing, "", install.NotFullProcesses},
		{"linux", full, "21 1 8:1 / / rw - ext4 /dev/root rw\n", nil, own, "", install.NotFullMounts},
		{"linux", strings.Replace(sandboxedStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1), string(vm), nil, own, "", install.NotFullFilter},
		{"linux", sandboxedStatus, "", os.ErrNotExist, own, "", install.NotFullFilter},
		// No /Users or /Volumes to be refused here: not the macOS sandbox.
		{"darwin", full, string(vm), nil, own, "", "unexpected"},
		{"freebsd", full, string(vm), nil, own, "", ""},
	} {
		// The folders are not there to be refused, whichever system the test runs on.
		absent := func(string) ([]fs.DirEntry, error) { return nil, fs.ErrNotExist }
		e := &env{goos: tc.goos, readProc: proc(tc.status, tc.mountinfo, tc.err), listProcs: tc.procs, helperSnap: snap, readDir: absent}
		if got, why := e.sandbox(context.Background()); got != tc.want || why != tc.why {
			t.Errorf("%s %q %v: %q %q, want %q %q", tc.goos, tc.status, tc.err, got, why, tc.want, tc.why)
		}
	}
	// On macOS the sandbox is what the daemon may list: each home and volume folder refused, and
	// for nothing else than the profile's EPERM.
	for name, tc := range map[string]struct {
		errs      map[string]error
		want, why string
	}{
		"refused":  {map[string]error{"/Users": &os.PathError{Op: "open", Path: "/Users", Err: syscall.EPERM}, "/Volumes": syscall.EPERM, "/private/var/root": syscall.EPERM}, proto.SandboxSeatbelt, ""},
		"readable": {map[string]error{"/Users": syscall.EPERM, "/Volumes": nil, "/private/var/root": syscall.EPERM}, "", "readable"},
		"missing":  {map[string]error{"/Users": syscall.EPERM, "/Volumes": syscall.EPERM, "/private/var/root": fs.ErrNotExist}, "", "unexpected"},
		"mode":     {map[string]error{"/Users": syscall.EACCES, "/Volumes": syscall.EPERM, "/private/var/root": syscall.EPERM}, "", "unexpected"},
	} {
		e := &env{goos: "darwin", readDir: func(d string) ([]fs.DirEntry, error) { return nil, tc.errs[d] },
			helperSnap: func(context.Context) *snapshot.Snapshot { t.Fatal("helper asked"); return nil }}
		if got, why := e.sandbox(context.Background()); got != tc.want || why != tc.why {
			t.Errorf("darwin %s: %q %q, want %q %q", name, got, why, tc.want, tc.why)
		}
	}
	if recipeSandbox("darwin") != proto.SandboxSeatbelt || recipeSandbox("linux") != proto.SandboxFull {
		t.Fatal("recipe sandbox")
	}
	// Full as the daemon's /proc shows it, the sandbox is not full while the helper counts a root
	// thread the daemon could reach (processes), or could not count (-1), failed (no snapshot) or
	// is of a fleetd that does not count (no field) (helper). Either way it is not full, which
	// refuses recipes. The minimal sandbox does not ask the helper.
	for name, tc := range map[string]struct {
		s   *snapshot.Snapshot
		why string
	}{
		"one":     {count(1), install.NotFullProcesses},
		"many":    {count(70000), install.NotFullProcesses},
		"unknown": {count(-1), install.NotFullHelper},
		"failed":  {nil, install.NotFullHelper},
		"old":     {&snapshot.Snapshot{}, install.NotFullHelper},
	} {
		helper = tc.s
		e := &env{goos: "linux", readProc: proc(full, string(vm), nil), listProcs: own, helperSnap: snap}
		if got, why := e.sandbox(context.Background()); got != "" || why != tc.why {
			t.Errorf("%s: %q %q, want %q", name, got, why, tc.why)
		}
		if got, _ := e.ownSandbox(); got != "full" {
			t.Errorf("%s: own %q", name, got)
		}
		e = &env{goos: "linux", readProc: proc(sandboxedStatus, "", nil), listProcs: own,
			helperSnap: func(context.Context) *snapshot.Snapshot { t.Fatal("helper asked"); return nil }}
		if got, _ := e.sandbox(context.Background()); got != "minimal" {
			t.Errorf("%s: minimal %q", name, got)
		}
	}
}

// TestSnapshotCommand: the helper takes no argument, and is for Linux only.
func TestSnapshotCommand(t *testing.T) {
	var out bytes.Buffer
	e := &env{goos: "linux", stdout: &out, stderr: &out}
	if st := e.main(context.Background(), []string{"snapshot", "--policy", "/tmp/x"}); st != exitUsage {
		t.Fatalf("snapshot with an argument: %d", st)
	}
	e.goos = "darwin"
	if st := e.main(context.Background(), []string{"snapshot"}); st != exitUsage {
		t.Fatalf("snapshot on macOS: %d", st)
	}
	// On Linux it first makes itself not dumpable, then refuses to run unless it holds the marker
	// capability alone: the daemon could reach it otherwise. Nothing is read or written then.
	marker := "NoNewPrivs:\t1\nCapPrm:\t0000001000000000\nCapEff:\t0000001000000000\n"
	for _, tc := range []struct {
		status string
		dump   error
	}{
		{strings.ReplaceAll(marker, "0000001000000000", "0000000000000000"), nil}, // no marker
		{strings.ReplaceAll(marker, "0000001000000000", "0000001000000001"), nil}, // more than it
		{strings.Replace(marker, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1), nil},
		{marker, errors.New("prctl refused")},
	} {
		out.Reset()
		dumped, read := false, []string{}
		e := &env{goos: "linux", stdout: &out, stderr: &out,
			noDump: func() error { dumped = true; return tc.dump },
			readProc: func(name string) ([]byte, error) {
				read = append(read, name)
				return []byte(tc.status), nil
			}}
		if st := e.main(context.Background(), []string{"snapshot"}); st != exitFail || !dumped {
			t.Fatalf("%q: %d %v %s", tc.status, st, dumped, out.String())
		}
		if tc.dump == nil && (len(read) != 1 || !strings.Contains(out.String(), "CAP_BLOCK_SUSPEND")) {
			t.Fatalf("%q: read %q: %s", tc.status, read, out.String())
		}
	}
}

func TestSelfExecutable(t *testing.T) {
	f, err := selfExecutable()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := f.Read(head); err != nil || bytes.Equal(head, make([]byte, 4)) {
		t.Fatalf("read %x: %v", head, err)
	}
}

func TestCheckSelf(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "fleetd")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	me := os.Geteuid()
	other := me + 1000
	if err := checkSelf(p, fi, me, ""); err != nil {
		t.Errorf("own file: %v", err)
	}
	if me != 0 {
		if err := checkSelf(p, fi, other, ""); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Errorf("file of another user: %v", err)
		}
		// As root under sudo, the file of the user who ran sudo is accepted, anyone else's not.
		if err := checkSelf(p, fi, 0, strconv.Itoa(me)); err != nil {
			t.Errorf("sudo user's file: %v", err)
		}
		if err := checkSelf(p, fi, 0, strconv.Itoa(other)); err == nil {
			t.Error("another user's file accepted under sudo")
		}
		if err := checkSelf(p, fi, 0, ""); err == nil {
			t.Error("another user's file accepted as root")
		}
	}
	os.Chmod(p, 0o775)
	fi, _ = os.Stat(p)
	if err := checkSelf(p, fi, me, ""); err == nil {
		t.Error("group-writable file accepted")
	}
	di, _ := os.Stat(dir)
	if err := checkSelf(dir, di, me, ""); err == nil {
		t.Error("directory accepted")
	}
}

func TestReadCodeHidesInput(t *testing.T) {
	master, slave, err := openPty()
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	defer slave.Close()
	echoOn := func() bool {
		tio, err := unix.IoctlGetTermios(int(slave.Fd()), ioctlGetTermios)
		if err != nil {
			t.Fatal(err)
		}
		return tio.Lflag&unix.ECHO != 0
	}
	if !echoOn() {
		t.Fatal("pty starts without echo")
	}
	stderr := &syncBuffer{}
	e := &env{stdin: slave, stderr: stderr}
	got := make(chan string, 1)
	go func() {
		c, err := e.readCode()
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()
	// Wait for the prompt, which is written after echo is off, then type.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(stderr.String(), "enrollment code") {
		if time.Now().After(deadline) {
			t.Fatal("no prompt")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if echoOn() {
		t.Fatal("echo on while reading the code")
	}
	master.Write([]byte("fleetd1-secretcode\n"))
	select {
	case c := <-got:
		if c != "fleetd1-secretcode" {
			t.Fatalf("read %q", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("code not read")
	}
	if !echoOn() {
		t.Fatal("echo not restored")
	}
	// Nothing typed came back on the terminal; only the newline ECHONL gives.
	master.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 256)
	n, _ := master.Read(buf)
	if bytes.Contains(buf[:n], []byte("secret")) {
		t.Fatalf("code echoed: %q", buf[:n])
	}
}

// syncBuffer is a bytes.Buffer safe to write and read from two goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestReadCodeFromDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var stderr bytes.Buffer
	e := &env{stdin: f, stderr: &stderr}
	c, err := e.readCode()
	if err != nil || c != "" || stderr.Len() != 0 {
		t.Fatalf("%q %v %q", c, err, stderr.String())
	}
}

// TestInstallGivesARealRunnerThatWorks drives fleetd install as root (faked) on both systems far
// enough to get the runner it hands to the installer, and runs that runner: a plain command runs
// and an empty one is refused. fleetd install used to hand over a runner that crashed.
func TestInstallGivesARealRunnerThatWorks(t *testing.T) {
	b := newBox(t)
	code := b.srv.NewCode("worker", "worker-node", time.Hour)
	for _, goos := range []string{"linux", "darwin"} {
		e := b.env(code.String())
		e.goos = goos
		e.geteuid = func() int { return 0 }
		self := filepath.Join(t.TempDir(), "fleetd")
		os.WriteFile(self, []byte("binary"), 0o755)
		e.openSelf = func() (*os.File, error) { return os.Open(self) }
		checked := false
		e.installOpts = func(o *install.Options) {
			if o.Run == nil {
				t.Fatalf("%s: no runner", goos)
			}
			sh := []string{"/bin/sh", "-c", "exit 0"}
			if _, err := o.Run(context.Background(), install.Cmd{Argv: sh}); err != nil {
				t.Fatalf("%s: plain command: %v", goos, err)
			}
			if _, err := o.Run(context.Background(), install.Cmd{}); err == nil {
				t.Fatalf("%s: empty command ran", goos)
			}
			checked = true
			// Stop before anything else runs on this machine.
			o.Root = t.TempDir()
			o.Run = func(context.Context, install.Cmd) ([]byte, error) { return nil, errors.New("stopped by the test") }
		}
		e.main(context.Background(), []string{"install"})
		if !checked {
			t.Fatalf("%s: install did not reach the installer: %s", goos, b.errOut.String())
		}
	}
}

// TestLoaderFact: a Mac without the loader job says so in its facts; Linux never does.
func TestLoaderFact(t *testing.T) {
	for _, tc := range []struct {
		goos    string
		present bool
		want    string
	}{
		{"darwin", false, "[other loader_missing]"},
		{"darwin", true, "[other]"},
		{"linux", false, "[other]"},
	} {
		e := &env{goos: tc.goos, hasLoader: func() bool { return tc.present }}
		if got := fmt.Sprint(e.loaderErrors([]string{"other"})); got != tc.want {
			t.Errorf("%s present=%v: %s", tc.goos, tc.present, got)
		}
	}
}

// TestLoaderCommand: fleetd loader runs only as launchd starts it on macOS, as root.
func TestLoaderCommand(t *testing.T) {
	var out bytes.Buffer
	for _, tc := range []struct {
		goos string
		euid int
		args []string
		want int
	}{
		{"linux", 0, []string{"loader", "--launchd"}, exitUsage},
		{"darwin", 0, []string{"loader"}, exitUsage},
		{"darwin", 0, []string{"loader", "--launchd", "x"}, exitUsage},
		{"darwin", 501, []string{"loader", "--launchd"}, exitFail},
	} {
		e := &env{goos: tc.goos, stdout: &out, stderr: &out, geteuid: func() int { return tc.euid }}
		if st := e.main(context.Background(), tc.args); st != tc.want {
			t.Errorf("%s %d %q: %d", tc.goos, tc.euid, tc.args, st)
		}
	}
}

func TestModelsSupported(t *testing.T) {
	for goos, want := range map[string]bool{"linux": true, "darwin": true, "windows": false, "freebsd": false} {
		if got := modelsSupported(goos, true); got != want {
			t.Errorf("%s with recipes: %v", goos, got)
		}
		if modelsSupported(goos, false) {
			t.Errorf("%s without recipes is supported", goos)
		}
	}
}
