package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/agent"
	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/install"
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
	re.getenv = func(k string) string {
		if k == "FLEETD_SANDBOX" {
			return "minimal"
		}
		return ""
	}
	re.readProc = func(name string) ([]byte, error) { return []byte(sandboxedStatus), nil }
	go func() { done <- re.main(ctx, b.args("run")) }()
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	s, err := b.srv.NextSession(sctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Do(sctx, s.NewCommand(proto.ActionFacts, 1, nil))
	if err != nil || !r.Result.OK || !strings.Contains(string(r.Result.Data), "box.example.com") || !strings.Contains(string(r.Result.Data), `"sandbox":"minimal"`) ||
		!strings.Contains(string(r.Result.Data), `"privileged":true`) {
		t.Fatalf("facts: %v %+v", err, r)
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

func TestRunNeedsRootOnLinuxOnly(t *testing.T) {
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
	// On macOS it runs as its own user and refuses root.
	e = b.env("")
	e.goos = "darwin"
	if st := e.main(context.Background(), b.args("run")); st != exitConfig || !strings.Contains(b.errOut.String(), "root") {
		t.Fatalf("run as root on macOS: %d %q", st, b.errOut.String())
	}
	if b.srv.Conns() != 0 {
		t.Fatal("connected")
	}

	// Under launchd an error a restart cannot fix exits 0, so KeepAlive does not restart it.
	e = b.env("")
	e.goos = "darwin"
	if st := e.main(context.Background(), append(b.args("run"), "--launchd")); st != exitOK || !strings.Contains(b.errOut.String(), "not restarting") {
		t.Fatalf("launchd, root: %d %q", st, b.errOut.String())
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

// sandboxedStatus is the part of /proc/self/status the sandbox check reads, as the unit leaves it.
const sandboxedStatus = "Name:\tfleetd\nCapBnd:\t000000000000000b\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"

func TestSandboxFromEnvironment(t *testing.T) {
	roMount := "21 1 8:1 / / ro,relatime shared:1 - ext4 /dev/root rw\n"
	for in, want := range map[string]string{"full": "full", "minimal": "minimal", "": "", "none": "", "full\n": ""} {
		e := &env{goos: "linux", getenv: func(string) string { return in }, readProc: func(name string) ([]byte, error) {
			if name == "mountinfo" {
				return []byte(roMount), nil
			}
			return []byte(sandboxedStatus), nil
		}}
		if got := e.sandbox(); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	// Not on Linux, and not when /proc cannot be read.
	e := &env{goos: "darwin", getenv: func(string) string { return "full" }}
	if e.sandbox() != "" {
		t.Fatal("sandbox on macOS")
	}
	e = &env{goos: "linux", getenv: func(string) string { return "minimal" }, readProc: func(string) ([]byte, error) { return nil, os.ErrNotExist }}
	if e.sandbox() != "" {
		t.Fatal("sandbox claimed without /proc")
	}
}

// TestVerifySandbox: the unit's word is believed only when /proc shows the restrictions it names,
// so a daemon started some other way (by hand, or by a unit someone edited) does not claim one.
func TestVerifySandbox(t *testing.T) {
	ro := "1 0 8:1 / / rw - ext4 /dev/root rw\n30 1 8:1 / / ro,nosuid - ext4 /dev/root rw\n"
	rw := "1 0 8:1 / / ro - ext4 /dev/root rw\n30 1 8:1 / / rw,nosuid - ext4 /dev/root rw\n"
	for name, tc := range map[string]struct {
		claimed, status, mountinfo, want string
	}{
		"minimal":              {"minimal", sandboxedStatus, "", "minimal"},
		"full":                 {"full", sandboxedStatus, ro, "full"},
		"full, root writable":  {"full", sandboxedStatus, rw, ""},
		"full, no mountinfo":   {"full", sandboxedStatus, "", ""},
		"no seccomp":           {"minimal", strings.Replace(sandboxedStatus, "Seccomp:\t2", "Seccomp:\t0", 1), "", ""},
		"seccomp strict":       {"minimal", strings.Replace(sandboxedStatus, "Seccomp:\t2", "Seccomp:\t1", 1), "", ""},
		"new privileges":       {"minimal", strings.Replace(sandboxedStatus, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1), "", ""},
		"all capabilities":     {"minimal", strings.Replace(sandboxedStatus, "000000000000000b", "000001ffffffffff", 1), "", ""},
		"CAP_SYS_ADMIN":        {"minimal", strings.Replace(sandboxedStatus, "000000000000000b", "000000000020000b", 1), "", ""},
		"fewer capabilities":   {"minimal", strings.Replace(sandboxedStatus, "000000000000000b", "0000000000000001", 1), "", "minimal"},
		"no capability line":   {"minimal", "NoNewPrivs:\t1\nSeccomp:\t2\n", "", ""},
		"bad capability line":  {"minimal", strings.Replace(sandboxedStatus, "000000000000000b", "zz", 1), "", ""},
		"unknown sandbox word": {"strict", sandboxedStatus, ro, ""},
	} {
		if got := verifySandbox(tc.claimed, []byte(tc.status), []byte(tc.mountinfo)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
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
// enough to get the runner it hands to the installer, and runs that runner: a plain command runs,
// and a command meant for the daemon user that did not come through the installer's user lookup
// is refused. fleetd install used to hand over a runner that crashed on any such command.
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
			if _, err := o.Run(context.Background(), install.Cmd{Argv: sh, AsUser: "fleetd"}); err == nil || !strings.Contains(err.Error(), "not looked up") {
				t.Fatalf("%s: unresolved user: %v", goos, err)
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
