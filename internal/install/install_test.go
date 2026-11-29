package install

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func testCode(t *testing.T) proto.Code {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	return proto.Code{URL: "https://fleet.example.com", Fingerprint: proto.Fingerprint(pub), Secret: bytes.Repeat([]byte{1}, proto.SecretSize)}
}

// Where the default fake Linux host keeps its programs: a merged /usr.
const systemctl = "/usr/bin/systemctl"

var defaultLinuxTools = []string{systemctl, "/usr/sbin/useradd", "/usr/sbin/nologin"}

// testEnrollment is what the fake enroll writes: an enrollment with the server of testCode.
func testEnrollment(t *testing.T) []byte {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	b, err := proto.Canonical(&state.Enrollment{Version: 1, Machine: strings.Repeat("a", 32), Name: "worker0", Class: "worker",
		Role: "worker-node", URL: "https://fleet.example.com", Identity: pub, Enrolled: 1})
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// fakeHost records commands and plays the part of the OS tools.
type fakeHost struct {
	t        *testing.T
	root     string
	layout   Layout
	ran      []Cmd
	user     bool // the daemon user exists
	oldUser  bool // the Linux daemon user of older installs exists, as uid+1
	fail     map[string]error
	status   []string // systemctl show output, one per call; the last one repeats
	launchd  string   // launchctl print output; empty means a running job
	enrolled bool
	shell    string // the existing user's shell
	groups   string // dscl -search output, or /etc/group member lines on Linux
}

func (h *fakeHost) show() []byte {
	if len(h.status) == 0 {
		return []byte("ExecMainStatus=0\nActiveState=active\n")
	}
	s := h.status[0]
	if len(h.status) > 1 {
		h.status = h.status[1:]
	}
	return []byte(s)
}

// addUser puts the daemon user in the fake /etc/passwd and /etc/group, as the user tools would.
func (h *fakeHost) addUser() {
	h.user = true
	if h.layout.OS != "linux" {
		return
	}
	shell := h.shell
	if shell == "" {
		shell = "/usr/sbin/nologin"
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	os.MkdirAll(filepath.Join(h.root, "etc"), 0o755)
	os.WriteFile(filepath.Join(h.root, "/etc/passwd"), []byte("root:x:0:0::/root:/bin/bash\n"+h.layout.User+":x:"+uid+":"+gid+"::/var/lib/fleetd:"+shell+"\n"), 0o644)
	os.WriteFile(filepath.Join(h.root, "/etc/group"), []byte("root:x:0:\n"+h.layout.User+":x:"+gid+":\n"+h.groups), 0o644)
}

func (h *fakeHost) run(_ context.Context, c Cmd) ([]byte, error) {
	h.ran = append(h.ran, c)
	key := strings.Join(c.Argv, " ")
	for prefix, err := range h.fail {
		if strings.HasPrefix(key, prefix) {
			return nil, err
		}
	}
	switch {
	case base(c) == "useradd", base(c) == "adduser", base(c) == "systemd-sysusers", len(c.Argv) > 3 && c.Argv[0] == dscl && c.Argv[2] == "-create" && strings.HasPrefix(c.Argv[3], "/Users/"):
		h.addUser()
	case base(c) == "userdel":
		h.user = false
	case len(c.Argv) > 3 && c.Argv[0] == dscl && c.Argv[2] == "-delete" && c.Argv[3] == "/Users/"+h.layout.OldUser:
		h.oldUser = false
	case len(c.Argv) > 1 && c.Argv[1] == "enroll":
		// The daemon is root, and so is its enrollment.
		if !strings.HasPrefix(c.Stdin, proto.CodePrefix) {
			h.t.Errorf("enroll run with stdin %q", c.Stdin)
		}
		h.enrolled = true
		os.WriteFile(filepath.Join(h.root, h.layout.StateDir, state.StateFile), testEnrollment(h.t), 0o600)
		return []byte("enrolled as worker0 (class worker, role worker-node)\nmachine key SHA256:testfingerprint\n"), nil
	case base(c) == "systemctl" && c.Argv[1] == "show":
		return h.show(), nil
	case c.Argv[0] == launchctl && c.Argv[1] == "print":
		if h.launchd == "" {
			return []byte("system/" + h.layout.Label + " = {\n\tactive count = 1\n\tstate = running\n\tpid = 99\n}\n"), nil
		}
		return []byte(h.launchd), nil
	case c.Argv[0] == dscl && c.Argv[2] == "-read":
		shell := h.shell
		if shell == "" {
			shell = "/usr/bin/false"
		}
		return []byte("UserShell: " + shell + "\n"), nil
	case c.Argv[0] == dscl && c.Argv[2] == "-search":
		return []byte(h.groups), nil
	case c.Argv[0] == dscl && c.Argv[2] == "-list" && c.Argv[3] == "/Users":
		return []byte("root 0\n_www 70\n_taken 400\n"), nil
	case c.Argv[0] == dscl && c.Argv[2] == "-list" && c.Argv[3] == "/Groups":
		return []byte("wheel 0\n_grp 401\n"), nil
	}
	return nil, nil
}

func base(c Cmd) string { return filepath.Base(c.Argv[0]) }

func (h *fakeHost) lookup(name string) (int, int, error) {
	if name == h.layout.OldUser && h.oldUser {
		return os.Getuid() + 1, os.Getgid() + 1, nil
	}
	if name != h.layout.User || !h.user {
		return 0, 0, errors.New("unknown user")
	}
	return os.Getuid(), os.Getgid(), nil
}

func (h *fakeHost) commands() []string {
	var s []string
	for _, c := range h.ran {
		s = append(s, c.String())
	}
	return s
}

func (h *fakeHost) ranPrefix(prefix string) int {
	n := 0
	for _, c := range h.commands() {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func setup(t *testing.T, l Layout) (*fakeHost, Options, *bytes.Buffer) {
	return setupWith(t, l, defaultLinuxTools, true)
}

// setupWith makes a fake host; on Linux it holds the given programs and, if systemd is set, the
// directory systemd makes when it is running.
func setupWith(t *testing.T, l Layout, tools []string, systemd bool) (*fakeHost, Options, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	if l.OS == "linux" {
		for _, p := range tools {
			os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
			os.WriteFile(filepath.Join(root, p), nil, 0o755)
		}
		if systemd {
			os.MkdirAll(filepath.Join(root, "/run/systemd/system"), 0o755)
		}
	}
	if l.OS == "darwin" {
		macRootHome(t, root)
	}
	src := bytes.NewReader([]byte("binary"))
	h := &fakeHost{t: t, root: root, layout: l}
	out := &bytes.Buffer{}
	o := Options{
		Layout: l, Root: root, Out: out, Run: h.run, Lookup: h.lookup, Sleep: func(time.Duration) {},
		Source: src, Code: testCode(t).String(), Mounts: []string{"/srv"}, Services: []string{"app.service"},
	}
	return h, o, out
}

// macRootHome makes root's home folder in the tree, as macOS has it: 0750.
func macRootHome(t *testing.T, root string) {
	t.Helper()
	home := filepath.Dir(Darwin.LoaderCopies)
	if err := os.MkdirAll(filepath.Join(root, home), 0o755); err != nil {
		t.Fatal(err)
	}
	for d := filepath.Dir(home); d != "/"; d = filepath.Dir(d) {
		os.Chmod(filepath.Join(root, d), 0o755)
	}
	if err := os.Chmod(filepath.Join(root, home), 0o750); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, root, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallLinux(t *testing.T) {
	h, o, out := setup(t, Linux)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(readFile(t, o.Root, Linux.PolicyFile)))
	if err != nil {
		t.Fatal(err)
	}
	if pol.Fleet.URL != "https://fleet.example.com" || pol.Report.Services[0] != "app.service" {
		t.Fatalf("%+v", pol)
	}
	if readFile(t, o.Root, Linux.Binary) != "binary" {
		t.Fatal("binary not copied")
	}
	fi, _ := os.Stat(filepath.Join(o.Root, Linux.StateDir))
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %o", fi.Mode().Perm())
	}
	unit := readFile(t, o.Root, Linux.Service)
	if unit != SystemdUnit(Linux) || !strings.Contains(unit, "User=root\n") {
		t.Fatal("unit not written")
	}
	// The full sandbox is the default, in a drop-in; the transient units get theirs.
	for _, d := range Linux.dropIns(true) {
		if readFile(t, o.Root, d.path) != d.data {
			t.Fatalf("drop-in %s not written", d.path)
		}
		if got := perm(t, o.Root, d.path); got != 0o644 {
			t.Fatalf("%s is %o", d.path, got)
		}
	}
	if sb := readFile(t, o.Root, Linux.Service+".d/"+DropInName); !strings.Contains(sb, "TemporaryFileSystem=/:ro\n") ||
		!strings.Contains(sb, "CapabilityBoundingSet=CAP_CHOWN\n") {
		t.Fatal("full sandbox not used")
	}
	// No user is made on Linux: the daemon is root.
	if _, err := os.Lstat(filepath.Join(o.Root, Linux.Sysusers)); err == nil {
		t.Fatal("sysusers entry written")
	}
	// The skeleton bound at /sys is made beside the binary, with a directory for each part of
	// sysfs bound onto it, and nothing else.
	for _, d := range append([]string{""}, sysSkeletonDirs...) {
		if got := perm(t, o.Root, filepath.Join(Linux.SysSkeleton(), d)); got != 0o755 {
			t.Fatalf("skeleton %q is %o", d, got)
		}
	}
	for _, p := range sysPoints() {
		if fi, err := os.Stat(filepath.Join(o.Root, Linux.SysSkeleton(), strings.TrimPrefix(p, "/sys/"))); err != nil || !fi.IsDir() {
			t.Fatalf("no skeleton directory for %s", p)
		}
	}
	// The recipe roots are made, root's and 0755, so the unit can grant them.
	for _, d := range Linux.RecipeDirs {
		if got := perm(t, o.Root, d); got != 0o755 {
			t.Fatalf("%s is %o", d, got)
		}
	}
	want := []string{Linux.Binary + " enroll", systemctl + " daemon-reload", systemctl + " enable " + Linux.Label,
		systemctl + " enable --now " + UpdatePathUnit + " " + UpdateTimerUnit, systemctl + " reset-failed", systemctl + " restart", systemctl + " show"}
	cmds := h.commands()
	if len(cmds) != len(want) {
		t.Fatalf("ran %q", cmds)
	}
	for i, w := range want {
		if !strings.HasPrefix(cmds[i], w) {
			t.Fatalf("step %d: %q, want %q", i, cmds[i], w)
		}
	}
	// The enrollment secret is never printed.
	if strings.Contains(out.String(), o.Code) || strings.Contains(strings.Join(cmds, "\n"), o.Code) {
		t.Fatal("enrollment code printed")
	}

	// The enroll output, with the machine key fingerprint, is shown.
	if !strings.Contains(out.String(), "machine key SHA256:testfingerprint") {
		t.Fatalf("fingerprint not shown:\n%s", out)
	}

	// Install with a code on an enrolled machine is refused before anything is touched, with
	// the server's code or another's.
	polBefore := readFile(t, o.Root, Linux.PolicyFile)
	other := testCode(t)
	other.URL = "https://other.example.com"
	for _, c := range []string{testCode(t).String(), other.String()} {
		h.ran = nil
		o.Code = c
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "run fleetd uninstall first") {
			t.Fatalf("install over an enrollment: %v", err)
		}
		if len(h.ran) != 0 || readFile(t, o.Root, Linux.PolicyFile) != polBefore {
			t.Fatalf("install over an enrollment changed something: %q", h.commands())
		}
	}
}

// TestInstallLinuxNoFallback: a daemon the full sandbox keeps from starting is an install error
// that names --sandbox minimal; install never turns to the minimal sandbox by itself.
func TestInstallLinuxNoFallback(t *testing.T) {
	dropIn := Linux.Service + ".d/" + DropInName
	for _, st := range []string{"ExecMainStatus=226\nActiveState=activating\n", "ExecMainStatus=226\nActiveState=failed\n", "ExecMainStatus=3\nActiveState=failed\n"} {
		h, o, _ := setup(t, Linux)
		h.status = []string{st, "ExecMainStatus=0\nActiveState=active\n"}
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "did not start") || !strings.Contains(err.Error(), "--sandbox minimal") {
			t.Fatalf("%q: %v", st, err)
		}
		if h.ranPrefix(systemctl+" restart") != 1 || readFile(t, o.Root, dropIn) != sandboxConf(Linux, true) {
			t.Fatalf("%q: fell back: %q", st, h.commands())
		}
	}

	// A restart that fails is an error whatever the status says after.
	h, o, _ := setup(t, Linux)
	h.fail = map[string]error{systemctl + " restart": errors.New("exit status 1")}
	h.status = []string{"ExecMainStatus=1\nActiveState=failed\n"}
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("failed start: %v", err)
	}

	// --sandbox minimal is written only when asked for, and said to be less.
	h, o, out := setup(t, Linux)
	o.Sandbox = "minimal"
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if readFile(t, o.Root, dropIn) != sandboxConf(Linux, false) || !strings.Contains(out.String(), "refuses every recipe") {
		t.Fatalf("minimal not written: %s", out)
	}

	// Any other word is refused before anything is touched.
	for _, bad := range []string{"bogus", "auto", "Full"} {
		h, o, _ = setup(t, Linux)
		o.Sandbox = bad
		if err := Install(context.Background(), o); err == nil || len(h.ran) != 0 {
			t.Fatalf("%q accepted: %v %q", bad, err, h.commands())
		}
		if _, err := os.Lstat(filepath.Join(o.Root, Linux.PolicyFile)); err == nil {
			t.Fatalf("%q: policy written", bad)
		}
	}
}

func TestInstallEnrollFailsThenRetry(t *testing.T) {
	h, o, _ := setup(t, Linux)
	h.fail = map[string]error{Linux.Binary + " enroll": errors.New("exit status 1")}
	err := Install(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "run install again") {
		t.Fatalf("enroll failure: %v", err)
	}
	if h.ranPrefix(systemctl) != 0 {
		t.Fatal("service started without an enrollment")
	}
	// A pending key the failed enroll left is kept by the retry, so the server sees one machine.
	pending := filepath.Join(o.Root, Linux.StateDir, state.PendingFile)
	os.WriteFile(pending, []byte("pending\n"), 0o600)
	h.fail = nil
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !h.enrolled || h.ranPrefix(systemctl+" enable "+Linux.Label) != 1 {
		t.Fatalf("retry: %q", h.commands())
	}
	if b, _ := os.ReadFile(pending); string(b) != "pending\n" {
		t.Fatal("pending key lost by the retry")
	}
}

func TestInstallLinuxNeedsSystemd(t *testing.T) {
	// No systemd running (a container booted with another init, say): stop before writing anything.
	h, o, _ := setupWith(t, Linux, defaultLinuxTools, false)
	err := Install(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "systemd is not running") {
		t.Fatalf("no systemd: %v", err)
	}
	if len(h.ran) != 0 {
		t.Fatalf("ran %q", h.commands())
	}
	if _, err := os.Stat(filepath.Join(o.Root, Linux.PolicyFile)); err == nil {
		t.Fatal("policy written without systemd")
	}
	// An older layout, systemctl in /bin and no user tools at all, is enough: no user is made.
	h, o, _ = setupWith(t, Linux, []string{"/bin/systemctl"}, true)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if h.ranPrefix("/bin/systemctl enable "+Linux.Label) != 1 {
		t.Fatalf("%q", h.commands())
	}
}

func TestInstallRefusesBadInput(t *testing.T) {
	for name, edit := range map[string]func(*Options){
		"no code":        func(o *Options) { o.Code = "" },
		"garbage code":   func(o *Options) { o.Code = "fleetd1-!!!" },
		"relative mount": func(o *Options) { o.Mounts = []string{"srv"} },
		"option service": func(o *Options) { o.Services = []string{"--all"} },
		"no binary":      func(o *Options) { o.Source = nil },
		"empty binary":   func(o *Options) { o.Source = bytes.NewReader(nil) },
	} {
		h, o, _ := setup(t, Linux)
		edit(&o)
		if err := Install(context.Background(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(h.ran) != 0 {
			t.Errorf("%s: ran %q", name, h.commands())
		}
		if _, err := os.Stat(filepath.Join(o.Root, Linux.PolicyFile)); err == nil {
			t.Errorf("%s: policy written", name)
		}
	}
}

func TestInstallDarwin(t *testing.T) {
	h, o, out := setup(t, Darwin)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	// No account is made or used: the daemon and its enrollment are root's.
	want := []string{Darwin.Binary + " enroll --policy " + Darwin.PolicyFile + " --state " + Darwin.StateDir + " < (enrollment code)",
		launchctl + " bootout system/" + Darwin.LoaderLabel, launchctl + " enable system/" + Darwin.LoaderLabel,
		launchctl + " bootstrap system " + Darwin.LoaderService,
		launchctl + " bootout system/" + Darwin.Label, launchctl + " enable system/" + Darwin.Label,
		launchctl + " bootstrap system " + Darwin.Service, launchctl + " print system/" + Darwin.Label}
	if got := h.commands(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ran %q", got)
	}
	if readFile(t, o.Root, Darwin.Binary) != "binary" || readFile(t, o.Root, Darwin.Service) != LaunchdPlist(Darwin) ||
		readFile(t, o.Root, Darwin.LoaderService) != LoaderPlist(Darwin) {
		t.Fatal("files missing")
	}
	// The loader's own binary, where the daemon cannot write.
	if readFile(t, o.Root, Darwin.LoaderBinary) != "binary" || perm(t, o.Root, Darwin.LoaderBinary) != 0o500 ||
		perm(t, o.Root, Darwin.LoaderCopies) != 0o700 || perm(t, o.Root, filepath.Dir(Darwin.LoaderCopies)) != 0o750 {
		t.Fatal("loader binary")
	}
	// The updater's own directory is in root's home folder too, and the exchange the daemon and
	// the loader share is in the state directory; both root's alone.
	if perm(t, o.Root, Darwin.UpdateDir) != 0o700 || perm(t, o.Root, Darwin.Exchange()) != 0o700 ||
		filepath.Dir(Darwin.UpdateDir) != filepath.Dir(Darwin.LoaderCopies) {
		t.Fatal("update directories")
	}
	// The loader's queue: root's, 0700, all the way down.
	for _, d := range []string{"", "/req", "/res", "/tmp"} {
		if fi, err := os.Lstat(filepath.Join(o.Root, Darwin.LoaderQueue+d)); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("queue %q: %v %v", d, fi, err)
		}
	}
	if c := readFile(t, o.Root, Darwin.NewsysConf); !strings.Contains(c, "/var/log/fleetd/fleetd.log\troot:wheel\t640") ||
		!strings.Contains(c, "/var/log/fleetd/loader.log\troot:wheel\t640") {
		t.Fatalf("newsyslog conf: %q", c)
	}
	for _, line := range []string{"dir   /var/log/fleetd 755 root", "file  /var/log/fleetd/fleetd.log 640 root", "dir   /opt/fleet 755 root"} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("no %q in:\n%s", line, out)
		}
	}
	for p, m := range map[string]os.FileMode{Darwin.LogDir: 0o755, Darwin.StateDir: 0o700, "/opt/fleet": 0o755} {
		if fi, err := os.Lstat(filepath.Join(o.Root, p)); err != nil || !fi.IsDir() || fi.Mode().Perm() != m {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(o.Root, Darwin.LogDir, "fleetd.log")); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("log file: %v %v", fi, err)
	}
	if _, err := os.Lstat(filepath.Join(o.Root, Darwin.PolicyDir, "created-user")); err == nil {
		t.Fatal("a user marker was written")
	}

	// --sandbox is for Linux: only the default is taken.
	h, o, _ = setup(t, Darwin)
	o.Sandbox = proto.SandboxMinimal
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "--sandbox is for Linux") || len(h.ran) != 0 {
		t.Fatalf("minimal: %v %q", err, h.commands())
	}
}

func TestLogFileReplacesALink(t *testing.T) {
	// A link left in the log directory (by an older install that gave the directory to the
	// daemon user) is replaced by a plain file; its target is never touched.
	_, o, _ := setup(t, Darwin)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.MkdirAll(filepath.Join(o.Root, Darwin.LogDir), 0o755)
	if err := os.Symlink(target, filepath.Join(o.Root, Darwin.LogDir, "fleetd.log")); err != nil {
		t.Fatal(err)
	}
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(o.Root, Darwin.LogDir, "fleetd.log"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("link kept: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("link target changed")
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
		t.Fatal("link target mode changed")
	}
}

func TestInstallDarwinNotRunning(t *testing.T) {
	for name, out := range map[string]string{
		"exited":  "system/" + Darwin.Label + " = {\n\tstate = not running\n\tlast exit code = 0\n}\n",
		"nested":  "system/" + Darwin.Label + " = {\n\tstate = spawn scheduled\n\tendpoints = {\n\t\tstate = running\n\t}\n}\n",
		"no job":  "Could not find service\n",
		"garbage": "\x00",
	} {
		h, o, _ := setup(t, Darwin)
		h.launchd = out
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "did not start") || !strings.Contains(err.Error(), "kickstart") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// launchctl print failing outright is a failure too.
	h, o, _ := setup(t, Darwin)
	h.fail = map[string]error{launchctl + " print": errors.New("exit status 113")}
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "exit status 113") {
		t.Errorf("print failed: %v", err)
	}
}

func TestLogFileRefusesAHardLink(t *testing.T) {
	// A hard link to another file at the log path would let the chown reach that file.
	_, o, _ := setup(t, Darwin)
	dir := filepath.Join(o.Root, Darwin.LogDir)
	os.MkdirAll(dir, 0o755)
	target := filepath.Join(dir, "other")
	os.WriteFile(target, []byte("keep"), 0o600)
	if err := os.Link(target, filepath.Join(dir, "fleetd.log")); err != nil {
		t.Fatal(err)
	}
	err := Install(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Fatalf("hard link: %v", err)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
		t.Fatal("link target mode changed")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("link target changed")
	}
}

func TestUninstall(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		h, o, out := setup(t, l)
		h.oldUser = true
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if l.OS == "darwin" {
			// A copy the loader made, which uninstall removes with the loader.
			os.MkdirAll(filepath.Join(o.Root, l.LoaderCopies), 0o700)
			os.WriteFile(filepath.Join(o.Root, l.LoaderCopies, "xyz.privatehosting.fleet-web.plist"), []byte("x"), 0o644)
		}
		h.ran = nil
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", l.OS, err)
		}
		left := append([]string{l.Service, l.Binary, filepath.Dir(l.Binary), l.StateDir, l.PolicyDir, l.LogDir, l.NewsysConf, l.Sysusers,
			l.LoaderService, l.LoaderQueue, l.LoaderCopies}, l.RecipeDirs...)
		if l.OS == "linux" {
			for _, d := range l.dropIns(true) {
				left = append(left, d.path, filepath.Dir(d.path))
			}
		}
		for _, p := range left {
			if p == "" {
				continue
			}
			if _, err := os.Lstat(filepath.Join(o.Root, p)); err == nil {
				t.Errorf("%s: %s left behind", l.OS, p)
			}
		}
		if h.user {
			t.Errorf("%s: user left behind", l.OS)
		}
		if l.OS == "darwin" {
			// The daemon goes first, then the loader it uses.
			want := []string{launchctl + " bootout system/" + l.Label, launchctl + " bootout system/" + l.LoaderLabel}
			if got := h.commands(); len(got) < 2 || got[0] != want[0] || got[1] != want[1] {
				t.Errorf("darwin uninstall ran %q", got)
			}
		}
		if l.OS == "linux" {
			// The daemon user of older installs is never removed, only named.
			if h.ranPrefix("/usr/sbin/userdel") != 0 || !strings.Contains(out.String(), "userdel fleetd") {
				t.Errorf("old user: %q\n%s", h.commands(), out)
			}
		}
		// A second uninstall, with nothing left and the stop commands failing, still succeeds.
		h.fail = map[string]error{systemctl: errors.New("not loaded"), launchctl: errors.New("not loaded")}
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatalf("%s: second uninstall: %v", l.OS, err)
		}
	}

	// The macOS user _fleetd of older installs goes only when the marker such an install wrote
	// names it; any other marker, or none, leaves it and says so.
	for marker, removed := range map[string]bool{"_fleetd\n": true, "": false, "root\n": false, "_fleetd2\n": false} {
		h, o, out := setup(t, Darwin)
		h.oldUser = true
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if marker != "" {
			os.WriteFile(filepath.Join(o.Root, Darwin.PolicyDir, "created-user"), []byte(marker), 0o644)
		}
		h.ran = nil
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		dels := h.ranPrefix(dscl + " . -delete /Users/")
		switch {
		case removed && (h.oldUser || dels != 1 || h.ranPrefix(dscl+" . -delete /Groups/_fleetd") != 1):
			t.Errorf("marker %q: user kept: %q", marker, h.commands())
		case !removed && (!h.oldUser || dels != 0 || !strings.Contains(out.String(), "keep  user _fleetd: install did not create it")):
			t.Errorf("marker %q: %q\n%s", marker, h.commands(), out)
		}
	}
	var h *fakeHost
	var o Options

	// A recipe root that holds something (a recipe's files) is left in place.
	h, o, _ = setup(t, Linux)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(o.Root, "/opt/fleet/app.conf"), []byte("x"), 0o644)
	if err := Uninstall(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.Root, "/opt/fleet/app.conf")); err != nil {
		t.Fatal("a recipe's file was removed")
	}
	_ = h
}

func TestDryRunTouchesNothing(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		h, o, out := setup(t, l)
		o.Root = t.TempDir() // an empty host: no programs, no systemd
		o.DryRun = true
		o.Run = nil
		if err := Install(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", l.OS, err)
		}
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", l.OS, err)
		}
		entries, _ := os.ReadDir(o.Root)
		if len(entries) != 0 || len(h.ran) != 0 {
			t.Fatalf("%s: dry run changed something: %v %q", l.OS, entries, h.commands())
		}
		for _, want := range []string{l.PolicyFile, l.Binary, l.Service, "enroll", "removing fleetd"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: plan does not mention %s:\n%s", l.OS, want, out)
			}
		}
		if strings.Contains(out.String(), o.Code) {
			t.Fatalf("%s: dry run printed the code", l.OS)
		}
	}
}

func TestSystemdUnit(t *testing.T) {
	u := SystemdUnit(Linux)
	for _, want := range []string{"User=root\n", "Group=root\n", "ExecStart=/usr/lib/fleetd/current/fleetd run\n", "Restart=on-failure\n",
		"RestartPreventExitStatus=3\n", "WantedBy=multi-user.target\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	// The sandbox is all in the drop-in.
	for _, bad := range []string{"Protect", "Capability", "SystemCall", "Paths=", "TemporaryFileSystem", "Environment", "StateDirectory", "DynamicUser"} {
		if strings.Contains(u, bad) {
			t.Errorf("unit has %q", bad)
		}
	}

	full, min := sandboxConf(Linux, true), sandboxConf(Linux, false)
	// Each list setting is reset first, so nothing a unit or another drop-in says is added to.
	for _, reset := range []string{"CapabilityBoundingSet=\n", "SystemCallFilter=\n", "RestrictAddressFamilies=\n", "DeviceAllow=\n",
		"ReadWritePaths=\n", "ReadOnlyPaths=\n", "InaccessiblePaths=\n", "TemporaryFileSystem=\n", "BindPaths=\n", "BindReadOnlyPaths=\n"} {
		for name, c := range map[string]string{"full": full, "minimal": min} {
			if !strings.Contains(c, reset) {
				t.Errorf("%s does not reset %q", name, reset)
			}
		}
	}
	for _, want := range []string{"UMask=0077\n", "NoNewPrivileges=yes\n", "AmbientCapabilities=\n", "RestrictSUIDSGID=yes\n",
		"SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n", "SystemCallErrorNumber=EPERM\n",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n", "MemoryDenyWriteExecute=yes\n", "SystemCallArchitectures=native\n"} {
		if !strings.Contains(full, want) || !strings.Contains(min, want) {
			t.Errorf("a sandbox lacks %q", want)
		}
	}
	// The full sandbox keeps CAP_CHOWN alone, and @chown after the deny list; the minimal none.
	if !strings.Contains(full, "CapabilityBoundingSet=CAP_CHOWN\n") || !strings.Contains(full, "~@privileged @resources\n") ||
		strings.Index(full, "SystemCallFilter=@chown\n") < strings.Index(full, "~@privileged") {
		t.Error("full capabilities wrong")
	}
	if strings.Contains(min, "CAP_") || strings.Contains(min, "@chown") || strings.Contains(min, "TemporaryFileSystem=/") {
		t.Error("minimal has more than it should")
	}
	for _, bad := range []string{"CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_SYS_ADMIN", "CAP_SETUID", "/run/dbus", "docker", "containerd", "/home", "/root", "/var\n", "/var "} {
		if strings.Contains(full, bad) {
			t.Errorf("full sandbox has %q", bad)
		}
	}
	// An empty read-only root with only the allowlist bound into it.
	for _, want := range []string{"TemporaryFileSystem=/:ro\n", "BindReadOnlyPaths=/usr -/bin", "BindReadOnlyPaths=/etc/fleetd -/etc/os-release",
		"BindPaths=/var/lib/fleetd /etc/fleet /opt/fleet\n", "BindPaths=/run/systemd/private\n", "TemporaryFileSystem=/tmp /run/systemd/system:ro /usr/local:ro\n",
		"RuntimeDirectory=fleetd\n", "RuntimeDirectoryMode=0700\n", "PrivateDevices=yes\n", "BindPaths=-/dev/nvidiactl", "DeviceAllow=char-nvidia-frontend rw\n",
		"RestrictNamespaces=yes\n", "Environment=SYSTEMD_IN_CHROOT=0\n", "ProtectProc=ptraceable\n", "ReadOnlyPaths=/proc\n",
		"InaccessiblePaths=-/proc/kallsyms -/proc/kcore\n", "BindReadOnlyPaths=-/usr/lib/fleetd/sys:/sys\n",
		"BindReadOnlyPaths=-/sys/devices -/sys/class -/sys/bus -/sys/module -/sys/hypervisor -/sys/firmware/devicetree -/sys/firmware/dmi -/sys/kernel/mm\n",
		"MemoryPressureWatch=off\n", "ProtectKernelModules=yes\n", "ProtectKernelLogs=yes\n"} {
		if !strings.Contains(full, want) {
			t.Errorf("full sandbox lacks %q", want)
		}
	}
	// Neither the host's /proc nor all of /sys is bound, and neither the sysfs tunables nor the
	// cgroup tree is in it (ProtectKernelTunables and ProtectControlGroups would need it). No PID
	// namespace either: systemctl refuses the private socket from inside one.
	for _, bad := range []string{"BindReadOnlyPaths=/proc", " /proc ", "/sys ", "/sys/fs", "/sys/kernel/debug", "/sys/firmware/efi",
		"ProtectKernelTunables=yes", "ProtectControlGroups=yes", "ProcSubset", "PrivatePIDs"} {
		if strings.Contains(directives(full), bad) {
			t.Errorf("full sandbox has %q", bad)
		}
	}
	// /etc as a whole is never bound, and no secret of it is.
	for _, bad := range []string{" /etc ", " /etc\n", "/etc/shadow", "/etc/ssh", "/etc/sudoers", "/etc/systemd"} {
		if strings.Contains(full, bad) {
			t.Errorf("full sandbox binds %q", bad)
		}
	}

	// The drop-ins sort after a container's and the transient units get one each.
	ds := Linux.dropIns(true)
	if len(ds) != 4 || ds[0].path != "/etc/systemd/system/fleetd.service.d/"+DropInName ||
		ds[1].path != "/etc/systemd/system/fleetd-account-.service.d/"+DropInName ||
		ds[2].path != "/etc/systemd/system/fleetd-snapshot.service.d/"+DropInName ||
		ds[3].path != "/etc/systemd/system/fleetd-update.service.d/"+DropInName || DropInName <= "zzz-lxc-service.conf" {
		t.Fatalf("%+v", ds)
	}
	for _, d := range ds[1:] {
		if !strings.Contains(d.data, "NoNewPrivileges=yes\n") || !strings.Contains(d.data, "ProtectSystem=strict\n") {
			t.Errorf("%s: %s", d.path, d.data)
		}
	}
}

// TestUpdateUnits: the update job runs its own copy as root with no capability and no network,
// writes only the program directory, its own and the exchange directory, and is started by the
// daemon's files, a timer and the daemon's failure.
func TestUpdateUnits(t *testing.T) {
	us := Linux.updateUnits()
	if len(us) != 3 || us[0].path != "/etc/systemd/system/fleetd-update.service" ||
		us[1].path != "/etc/systemd/system/fleetd-update.path" || us[2].path != "/etc/systemd/system/fleetd-update.timer" {
		t.Fatalf("%+v", us)
	}
	for _, want := range []string{"Type=oneshot\n", "ExecStart=/usr/lib/fleetd/updater/fleetd apply-update\n", "TimeoutStartSec=5min\n"} {
		if !strings.Contains(us[0].data, want) {
			t.Errorf("service lacks %q", want)
		}
	}
	for _, want := range []string{"PathExists=/var/lib/fleetd/update/request\n", "PathExists=/var/lib/fleetd/update/confirmed\n",
		"Unit=fleetd-update.service\n", "WantedBy=paths.target\n"} {
		if !strings.Contains(us[1].data, want) {
			t.Errorf("path unit lacks %q", want)
		}
	}
	for _, want := range []string{"OnBootSec=1min\n", "OnUnitActiveSec=1min\n", "Unit=fleetd-update.service\n", "WantedBy=timers.target\n"} {
		if !strings.Contains(us[2].data, want) {
			t.Errorf("timer lacks %q", want)
		}
	}
	if !strings.Contains(SystemdUnit(Linux), "OnFailure=fleetd-update.service\n") {
		t.Error("the daemon's failure does not start the update job")
	}
	sb := updateSandboxConf(Linux)
	for _, want := range []string{"User=root\n", "CapabilityBoundingSet=\n", "AmbientCapabilities=\n", "NoNewPrivileges=yes\n",
		"PrivateNetwork=yes\n", "IPAddressDeny=any\n", "RestrictAddressFamilies=AF_UNIX\n", "ProtectSystem=strict\n",
		"ReadWritePaths=/usr/lib/fleetd /var/lib/fleetd-update -/var/lib/fleetd\n", "ProtectHome=yes\n", "PrivateTmp=yes\n",
		"SystemCallFilter=~@privileged @resources\n"} {
		if !strings.Contains(sb, want) {
			t.Errorf("update sandbox lacks %q", want)
		}
	}
	// No path the daemon can replace with a link is bound: the exchange directory is reached
	// through the state directory, which the daemon cannot replace.
	if strings.Contains(sb, Linux.Exchange()) {
		t.Error("the update job binds the daemon's exchange directory, which systemd would follow if it were a link")
	}
	// The capability set is emptied after its reset, and nothing grants one back.
	if strings.Count(sb, "CapabilityBoundingSet=") != 1 || strings.Contains(sb, "CAP_") || strings.Contains(sb, "AF_INET") {
		t.Errorf("update sandbox grants more: %s", sb)
	}
	// The daemon's own sandbox binds the program directory read-only (under /usr) and the update
	// job's directory not at all.
	if full := sandboxConf(Linux, true); strings.Contains(full, Linux.UpdateDir) || !strings.HasPrefix(Linux.ProgramDir, "/usr/") {
		t.Error("the daemon can write the builds or the updater's state")
	}
}

// directives is a drop-in without its comments.
func directives(conf string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(conf, "\n") {
		if !strings.HasPrefix(line, "#") {
			b.WriteString(line)
		}
	}
	return b.String()
}

func TestLaunchdPlist(t *testing.T) {
	p := LaunchdPlist(Darwin)
	d := xml.NewDecoder(strings.NewReader(p))
	d.Strict = true
	d.Entity = xml.HTMLEntity
	for {
		_, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("plist is not well-formed XML: %v", err)
		}
	}
	for _, want := range []string{"<string>xyz.privatehosting.fleetd</string>", "<string>/usr/local/libexec/fleetd/current/fleetd</string>",
		"<string>/usr/bin/sandbox-exec</string>", "<key>WorkingDirectory</key>\n\t<string>/</string>", "<key>SuccessfulExit</key>\n\t\t<false/>", "/var/log/fleetd/fleetd.log",
		"<string>run</string>\n\t\t<string>--launchd</string>"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q", want)
		}
	}
	// The daemon is root: the plist names no user or group to drop to.
	for _, no := range []string{"UserName", "GroupName", "_fleetd"} {
		if strings.Contains(p, no) {
			t.Errorf("plist has %q", no)
		}
	}
}

// TestLoaderPlist: the loader runs the installed binary as root, with no sandbox (launchd loads no
// job for a sandboxed caller), while its queue has a request and once a minute for the pending
// update, and the daemon's plist stays sandboxed.
func TestLoaderPlist(t *testing.T) {
	p := LoaderPlist(Darwin)
	d := xml.NewDecoder(strings.NewReader(p))
	d.Strict = true
	for {
		_, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("loader plist is not well-formed XML: %v", err)
		}
	}
	for _, want := range []string{"<string>xyz.privatehosting.fleetd-loader</string>",
		"<string>/private/var/root/.fleetd-loader/fleetd</string>\n\t\t<string>loader</string>\n\t\t<string>--launchd</string>",
		"<key>QueueDirectories</key>\n\t<array>\n\t\t<string>/var/db/fleetd-loader/req</string>", "/var/log/fleetd/loader.log",
		"<key>Umask</key>\n\t<integer>63</integer>", "<key>RunAtLoad</key>\n\t<true/>",
		"<key>StartInterval</key>\n\t<integer>60</integer>"} {
		if !strings.Contains(p, want) {
			t.Errorf("loader plist lacks %q", want)
		}
	}
	for _, no := range []string{"UserName", "GroupName", "sandbox-exec", "KeepAlive", "Sockets"} {
		if strings.Contains(p, no) {
			t.Errorf("loader plist has %q", no)
		}
	}
	if !strings.Contains(LaunchdPlist(Darwin), "<string>/usr/bin/sandbox-exec</string>") {
		t.Error("daemon plist lost its sandbox")
	}
	// The installer and the loader agree on where things are.
	if Darwin.LoaderLabel != loader.Label || Darwin.LoaderService != loader.Plist || Darwin.LoaderQueue != loader.Queue ||
		Darwin.LoaderCopies != loader.CopyDir || Darwin.Label != loader.DaemonLabel || filepath.Dir(Darwin.Service) != loader.JobDir {
		t.Errorf("layout %+v and loader disagree", Darwin)
	}
	// And on where the loader runs the updater: the same paths, but without the links /var and
	// /etc are on macOS.
	if Darwin.ProgramDir != loader.ProgramDir || Darwin.UpdateDir != loader.UpdateDir ||
		"/private"+Darwin.Exchange() != loader.Exchange || "/private"+Darwin.DevelopmentFile != loader.DevelopmentFile {
		t.Errorf("layout %+v and the loader's updater disagree", Darwin)
	}
}

func TestLayoutFor(t *testing.T) {
	if _, err := LayoutFor("windows"); err == nil {
		t.Fatal("windows accepted")
	}
	for _, l := range []Layout{Linux, Darwin} {
		if l.PolicyFile != filepath.Join(l.PolicyDir, "policy.json") || !filepath.IsAbs(l.Binary) || filepath.Base(l.ProgramDir) != "fleetd" ||
			l.Binary != filepath.Join(l.ProgramDir, "current", "fleetd") || l.OldBinary != filepath.Join(l.ProgramDir, "fleetd") ||
			l.UpdateDir == l.StateDir || (l.OS == "linux" && filepath.Dir(l.UpdateDir) != filepath.Dir(l.StateDir)) ||
			(l.OS == "darwin" && filepath.Dir(l.UpdateDir) != filepath.Dir(l.LoaderCopies)) {
			t.Fatalf("%+v", l)
		}
	}
}

// withUmask runs the test under umask m, as install.sh (umask 077) runs fleetd install.
func withUmask(t *testing.T, m int) {
	t.Helper()
	old := syscall.Umask(m)
	t.Cleanup(func() { syscall.Umask(old) })
}

func perm(t *testing.T, root, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestInstallMakesParentsTraversable(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		h, o, out := setup(t, l)
		withUmask(t, 0o077)
		if err := Install(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", l.OS, err)
		}
		// Every directory install made on the way to each of its paths is 0755, whatever the umask.
		for _, p := range []string{l.Binary, l.PolicyFile, l.StateDir, l.Service, l.LogDir, l.NewsysConf} {
			if p == l.Binary {
				// Binary is in a build, which the link current names: the program directory and
				// that build are 0755, the builds directory between them root's alone.
				if got := perm(t, o.Root, filepath.Dir(l.Binary)); got != 0o755 {
					t.Errorf("%s: the current build is %o, want 755", l.OS, got)
				}
				if got := perm(t, o.Root, filepath.Join(l.ProgramDir, "builds")); got != 0o700 {
					t.Errorf("%s: builds is %o, want 700", l.OS, got)
				}
				p = filepath.Join(l.ProgramDir, "x")
			}
			if p == "" {
				continue
			}
			for d := filepath.Dir(p); d != "/"; d = filepath.Dir(d) {
				if got := perm(t, o.Root, d); got != 0o755 {
					t.Errorf("%s: %s is %o, want 755", l.OS, d, got)
				}
			}
		}
		if !strings.Contains(out.String(), "dir   "+filepath.Dir(l.ProgramDir)+" 755 root") {
			t.Errorf("%s: made parent not in the log:\n%s", l.OS, out)
		}
		_ = h
	}
}

// TestParentsRefused: a directory that is already there on install's path and is writable by
// others, or that other users cannot pass through, stops the install before anything is
// written or run, is named in the error, and is left as it was.
func TestParentsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		mode  os.FileMode
		extra string // another entry in the directory
		want  string
	}{
		"world writable":        {0o777, "", "can be written by users other than root"},
		"sticky world writable": {0o777 | os.ModeSticky, "", "can be written by users other than root"},
		"not searchable":        {0o750, "", "cannot pass through it"},
		"700 holding more":      {0o700, "other", "cannot pass through it"},
		"700 empty":             {0o700, "", "cannot pass through it"},
	} {
		h, o, _ := setup(t, Darwin)
		d := filepath.Join(o.Root, "/usr/local/libexec")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if tc.extra != "" {
			os.Mkdir(filepath.Join(d, tc.extra), 0o755)
		}
		if err := os.Chmod(d, tc.mode); err != nil {
			t.Fatal(err)
		}
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "/usr/local/libexec") || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", name, err)
		}
		fi, _ := os.Stat(d)
		if fi.Mode()&(os.ModePerm|os.ModeSticky) != tc.mode {
			t.Errorf("%s: mode changed to %v", name, fi.Mode())
		}
		if _, err := os.Lstat(filepath.Join(o.Root, Darwin.PolicyDir)); err == nil || len(h.ran) != 0 {
			t.Errorf("%s: install went ahead: %q", name, h.commands())
		}
	}

	// Group writable is refused for a group other than root's (here: the tests' own group).
	if groups, _ := os.Getgroups(); len(groups) > 0 {
		for _, g := range groups {
			if g == os.Getgid() || g == 0 {
				continue
			}
			_, o, _ := setup(t, Darwin)
			d := filepath.Join(o.Root, "/usr/local")
			os.MkdirAll(d, 0o755)
			if err := os.Chown(d, -1, g); err != nil {
				continue
			}
			os.Chmod(d, 0o775)
			if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "can be written by users other than root") {
				t.Errorf("group %d writable: %v", g, err)
			}
			break
		}
	}

	// A file where a directory belongs is refused.
	_, o, _ := setup(t, Darwin)
	os.MkdirAll(filepath.Join(o.Root, "/usr/local"), 0o755)
	os.WriteFile(filepath.Join(o.Root, "/usr/local/libexec"), nil, 0o644)
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "/usr/local/libexec is not a directory") {
		t.Fatalf("file as parent: %v", err)
	}
	// So is a link where install's own directory belongs.
	_, o, _ = setup(t, Darwin)
	os.MkdirAll(filepath.Join(o.Root, "/usr/local/libexec"), 0o755)
	os.MkdirAll(filepath.Join(o.Root, "/elsewhere"), 0o755)
	os.Symlink("/elsewhere", filepath.Join(o.Root, "/usr/local/libexec/fleetd"))
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Fatalf("link as own dir: %v", err)
	}
}

// TestParentsThroughLinks: a parent that is a link, as /etc and /var are on macOS, is followed
// and what it points to is checked like any directory.
func TestParentsThroughLinks(t *testing.T) {
	h, o, _ := setup(t, Darwin)
	withUmask(t, 0o077)
	for _, d := range []string{"private/etc", "private/var"} {
		if err := os.MkdirAll(filepath.Join(o.Root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(o.Root, d), 0o755)
		os.Chmod(filepath.Join(o.Root, "private"), 0o755)
	}
	os.Symlink("private/etc", filepath.Join(o.Root, "etc"))
	os.Symlink("private/var", filepath.Join(o.Root, "var"))
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(o.Root, "etc")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("link replaced")
	}
	for _, d := range []string{"/private/etc/fleetd", "/private/var/db", "/private/var/log"} {
		if got := perm(t, o.Root, d); got != 0o755 {
			t.Errorf("%s is %o", d, got)
		}
	}
	if !h.enrolled {
		t.Fatal("not enrolled")
	}

	// A link to a directory others can write is refused like that directory.
	_, o, _ = setup(t, Darwin)
	os.MkdirAll(filepath.Join(o.Root, "private/etc"), 0o755)
	os.Chmod(filepath.Join(o.Root, "private"), 0o755)
	os.Chmod(filepath.Join(o.Root, "private/etc"), 0o777)
	os.Symlink("private/etc", filepath.Join(o.Root, "etc"))
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "/etc (mode 777") {
		t.Fatalf("link to 777: %v", err)
	}

	// A link to a good directory under one others can write is refused too: whoever can write
	// /evil can swap /evil/local, and with it everything install puts under /usr/local.
	h, o, _ = setup(t, Darwin)
	for _, d := range []string{"/usr", "/evil", "/evil/local"} {
		os.Mkdir(filepath.Join(o.Root, d), 0o755)
		os.Chmod(filepath.Join(o.Root, d), 0o755)
	}
	os.Chmod(filepath.Join(o.Root, "/evil"), 0o777)
	os.Symlink("../evil/local", filepath.Join(o.Root, "/usr/local"))
	err := Install(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "/evil (mode 777") || !strings.Contains(err.Error(), "following the link /usr/local") {
		t.Fatalf("link under 777: %v", err)
	}
	if len(h.ran) != 0 {
		t.Fatalf("install went ahead: %q", h.commands())
	}
	// And so is one that the daemon user could not pass through on the way, or that leads out of
	// the install tree.
	os.Chmod(filepath.Join(o.Root, "/evil"), 0o750)
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "/evil is mode 750") {
		t.Fatalf("link under 750: %v", err)
	}
	os.Remove(filepath.Join(o.Root, "/usr/local"))
	os.Symlink("../../outside", filepath.Join(o.Root, "/usr/local"))
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "leads out of the install tree") {
		t.Fatalf("link out: %v", err)
	}

	// Links met while following a link count too, at every hop: the directories they are read
	// from, the directories they lead through, and the links themselves.
	for name, tc := range map[string]struct {
		build func(root string)
		want  string
	}{
		// /usr/local -> ../mid/hop, /mid 0777, hop -> /real/local
		"a link read from a writable directory": {func(root string) {
			mk(root, "/mid", 0o777)
			mk(root, "/real", 0o755)
			mk(root, "/real/local", 0o755)
			os.Symlink("/real/local", filepath.Join(root, "/mid/hop"))
			os.Symlink("../mid/hop", filepath.Join(root, "/usr/local"))
		}, "/mid (mode 777"},
		// /usr/local -> /a/b/local, /a 0777, /a/b -> /real
		"a writable directory a link leads through": {func(root string) {
			mk(root, "/a", 0o777)
			mk(root, "/real", 0o755)
			mk(root, "/real/local", 0o755)
			os.Symlink("/real", filepath.Join(root, "/a/b"))
			os.Symlink("/a/b/local", filepath.Join(root, "/usr/local"))
		}, "/a (mode 777"},
		"a loop": {func(root string) {
			os.Symlink("loop2", filepath.Join(root, "/usr/loop1"))
			os.Symlink("loop1", filepath.Join(root, "/usr/loop2"))
			os.Symlink("loop1", filepath.Join(root, "/usr/local"))
		}, "too many links"},
		"too many hops": {func(root string) {
			mk(root, "/real", 0o755)
			mk(root, "/real/local", 0o755)
			prev := "/real/local"
			for i := range maxHops + 1 {
				l := fmt.Sprintf("/usr/l%d", i)
				os.Symlink(prev, filepath.Join(root, l))
				prev = l
			}
			os.Symlink(prev, filepath.Join(root, "/usr/local"))
		}, "too many links"},
	} {
		h, o, _ := setup(t, Darwin)
		mk(o.Root, "/usr", 0o755)
		tc.build(o.Root)
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(h.ran) != 0 {
			t.Errorf("%s: install went ahead: %q", name, h.commands())
		}
	}

	// The same shape with nothing writable installs. (Relative links only: the real mkdir would take
	// an absolute one from the real /, not from the test tree.)
	h, o, _ = setup(t, Darwin)
	withUmask(t, 0o022)
	for _, d := range []string{"/usr", "/mid", "/real", "/real/local"} {
		mk(o.Root, d, 0o755)
	}
	os.Symlink("../real/local", filepath.Join(o.Root, "/mid/hop"))
	os.Symlink("../mid/hop", filepath.Join(o.Root, "/usr/local"))
	if err := Install(context.Background(), o); err != nil || !h.enrolled {
		t.Fatalf("two good hops: %v", err)
	}
	if got := perm(t, o.Root, "/real/local/libexec"); got != 0o755 {
		t.Fatalf("made through links: %o", got)
	}
}

// mk makes the directory d in the tree root with exactly mode m.
func mk(root, d string, m os.FileMode) {
	os.Mkdir(filepath.Join(root, d), 0o755)
	os.Chmod(filepath.Join(root, d), m)
}

// TestAdoptionLooksAllTheWayDown: a 0700 directory is opened only if everything under it, down to
// install's own paths, is fleetd's.
func TestAdoptionLooksAllTheWayDown(t *testing.T) {
	for name, tc := range map[string]struct {
		build func(root string)
		ok    bool
	}{
		"only fleetd's": {func(root string) {}, true},
		"something else further down": {func(root string) {
			os.Mkdir(filepath.Join(root, "/usr/local/bin"), 0o755)
		}, false},
		"something else next to fleetd's directory": {func(root string) {
			os.WriteFile(filepath.Join(root, "/usr/local/libexec/other"), nil, 0o644)
		}, false},
		"a link on the way": {func(root string) {
			os.Rename(filepath.Join(root, "/usr/local"), filepath.Join(root, "/real-local"))
			os.Symlink("../real-local", filepath.Join(root, "/usr/local"))
		}, false},
		"anything inside fleetd's own directory": {func(root string) {
			os.WriteFile(filepath.Join(root, "/usr/local/libexec/fleetd/fleetd.old"), nil, 0o644)
		}, true},
	} {
		h, o, _ := setup(t, Darwin)
		for _, d := range []string{"/usr", "/usr/local", "/usr/local/libexec", "/usr/local/libexec/fleetd"} {
			os.Mkdir(filepath.Join(o.Root, d), 0o755)
			os.Chmod(filepath.Join(o.Root, d), 0o755)
		}
		tc.build(o.Root)
		os.Chmod(filepath.Join(o.Root, "/usr"), 0o700)
		err := Install(context.Background(), o)
		if tc.ok {
			if err != nil || perm(t, o.Root, "/usr") != 0o755 {
				t.Errorf("%s: not opened: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "/usr is mode 700") || len(h.ran) != 0 {
			t.Errorf("%s: opened: %v", name, err)
		}
		if perm(t, o.Root, "/usr") != 0o700 {
			t.Errorf("%s: mode changed", name)
		}
	}
}

// TestRerunAfterUnreachableBinary is the failure an earlier install left behind on a Mac without
// /usr/local/libexec: it made that directory 0700 under install.sh's umask, so enrollment as the
// daemon user failed with "permission denied". Running install again opens that directory, records
// it, and finishes with the user and files it finds.
func TestRerunAfterUnreachableBinary(t *testing.T) {
	h, o, out := setup(t, Darwin)
	withUmask(t, 0o077)
	h.fail = map[string]error{Darwin.Binary + " enroll": errors.New("fork/exec: permission denied")}
	if err := Install(context.Background(), o); err == nil {
		t.Fatal("enroll failure not reported")
	}
	// What the earlier install left: the directories it made 0700 and not on any list. /etc is
	// one of them here, above the list itself.
	for _, d := range []string{"/usr", "/usr/local", "/usr/local/libexec", "/etc"} {
		os.Chmod(filepath.Join(o.Root, d), 0o700)
	}
	os.Remove(filepath.Join(o.Root, Darwin.PolicyDir, "created-dirs"))
	h.fail = nil
	out.Reset()
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	made := readFile(t, o.Root, Darwin.PolicyDir+"/created-dirs")
	for _, d := range []string{"/usr", "/usr/local", "/usr/local/libexec", "/etc"} {
		if got := perm(t, o.Root, d); got != 0o755 {
			t.Errorf("%s left %o", d, got)
		}
		if !strings.Contains(out.String(), "dir   "+d+" 755 root (was 700") {
			t.Errorf("opening %s not in the log:\n%s", d, out)
		}
		if !strings.Contains(made, d+"\n") {
			t.Errorf("opened %s not recorded:\n%s", d, made)
		}
	}
	if h.ranPrefix(dscl+" . -create /Users/") != 0 || !h.enrolled {
		t.Fatalf("rerun: %q", h.commands())
	}
}

// TestUninstallRemovesOnlyMadeParents: uninstall takes away the directories install made above its
// own, keeps those that were there before, and keeps a made one that is no longer empty.
func TestUninstallRemovesOnlyMadeParents(t *testing.T) {
	_, o, out := setup(t, Darwin)
	os.MkdirAll(filepath.Join(o.Root, "/usr/local/bin"), 0o755)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	made := readFile(t, o.Root, Darwin.PolicyDir+"/created-dirs")
	for _, d := range []string{"/usr/local/libexec", "/etc", "/var/db", "/var/log", "/Library/LaunchDaemons", "/etc/newsyslog.d"} {
		if !strings.Contains(made, d+"\n") {
			t.Errorf("%s not recorded:\n%s", d, made)
		}
	}
	if strings.Contains(made, "/usr/local\n") || strings.Contains(made, "/usr\n") {
		t.Errorf("a directory that was there is recorded:\n%s", made)
	}
	// Something else now lives in a directory install made, and the list holds entries that are
	// not install's to take.
	os.WriteFile(filepath.Join(o.Root, "/var/log/other.log"), nil, 0o644)
	os.MkdirAll(filepath.Join(o.Root, "/home/x"), 0o755)
	f, _ := os.OpenFile(filepath.Join(o.Root, Darwin.PolicyDir, "created-dirs"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("/home/x\n/\nrelative\n/usr/local/../../home/x\n/usr/local/bin\n")
	f.Close()

	if err := Uninstall(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"/usr/local/libexec", "/var/db", "/Library", "/etc"} {
		if _, err := os.Lstat(filepath.Join(o.Root, d)); err == nil {
			t.Errorf("%s left behind", d)
		}
	}
	for _, d := range []string{"/usr/local/bin", "/var/log/other.log", "/home/x"} {
		if _, err := os.Lstat(filepath.Join(o.Root, d)); err != nil {
			t.Errorf("%s removed", d)
		}
	}
	if !strings.Contains(out.String(), "keep  /var/log: not empty") {
		t.Errorf("kept directory not in the log:\n%s", out)
	}
}

// TestLoaderBinaryRefused: the loader's binary goes only into a directory of root's alone, in a
// home folder of root's; anything else stops the install before anything runs.
func TestLoaderBinaryRefused(t *testing.T) {
	for name, c := range map[string]struct {
		build func(t *testing.T, root string)
		want  string
	}{
		"no home folder": {func(t *testing.T, root string) {
			os.Remove(filepath.Join(root, filepath.Dir(Darwin.LoaderCopies)))
		}, "root's home folder"},
		"home folder a link": {func(t *testing.T, root string) {
			home := filepath.Join(root, filepath.Dir(Darwin.LoaderCopies))
			os.Remove(home)
			os.Mkdir(filepath.Join(root, "elsewhere"), 0o750)
			os.Symlink("../../elsewhere", home)
		}, "is not a directory"},
		"home folder writable by others": {func(t *testing.T, root string) {
			os.Chmod(filepath.Join(root, filepath.Dir(Darwin.LoaderCopies)), 0o757)
		}, "can be written by users other than root"},
		"copies a link": {func(t *testing.T, root string) {
			os.Mkdir(filepath.Join(root, "elsewhere"), 0o700)
			os.Symlink("../../../elsewhere", filepath.Join(root, Darwin.LoaderCopies))
		}, "is not a directory"},
		"copies a file": {func(t *testing.T, root string) {
			os.WriteFile(filepath.Join(root, Darwin.LoaderCopies), nil, 0o600)
		}, "is not a directory"},
	} {
		h, o, _ := setup(t, Darwin)
		c.build(t, o.Root)
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(h.ran) != 0 {
			t.Errorf("%s: ran %q", name, h.commands())
		}
		if _, err := os.Stat(filepath.Join(o.Root, "elsewhere", "fleetd")); err == nil {
			t.Errorf("%s: wrote through the link", name)
		}
	}
}

// TestUninstallLeavesAnEmptyTree: on a host where install made every directory, uninstall leaves
// nothing behind.
func TestUninstallLeavesAnEmptyTree(t *testing.T) {
	_, o, _ := setup(t, Darwin)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	// Root's home folder is the host's own, and is kept; the loader's directory in it goes.
	if entries, _ := os.ReadDir(o.Root); len(entries) != 1 || entries[0].Name() != "private" {
		t.Fatalf("left behind: %v", entries)
	}
	if entries, err := os.ReadDir(filepath.Join(o.Root, filepath.Dir(Darwin.LoaderCopies))); err != nil || len(entries) != 0 {
		t.Fatalf("left in root's home folder: %v %v", entries, err)
	}
}

// TestLinksOwnedByOthers: every link on the way, not only the first, must be root's, because its
// owner can point it anywhere.
func TestLinksOwnedByOthers(t *testing.T) {
	real := owner
	t.Cleanup(func() { owner = real })
	owner = func(fi fs.FileInfo) (int, int) {
		u, g := real(fi)
		if fi.Mode()&fs.ModeSymlink != 0 && strings.HasPrefix(fi.Name(), "theirs") {
			return u + 1, g
		}
		return u, g
	}
	for name, build := range map[string]func(root string){
		"the first link": func(root string) {
			os.Symlink("../real/local", filepath.Join(root, "/usr/theirs"))
			os.Symlink("theirs", filepath.Join(root, "/usr/local"))
		},
		"a link deeper in": func(root string) {
			os.Symlink("../real/local", filepath.Join(root, "/mid/theirs"))
			os.Symlink("../mid/theirs", filepath.Join(root, "/usr/local"))
		},
	} {
		h, o, _ := setup(t, Darwin)
		for _, d := range []string{"/usr", "/mid", "/real", "/real/local"} {
			mk(o.Root, d, 0o755)
		}
		build(o.Root)
		err := Install(context.Background(), o)
		if err == nil || !strings.Contains(err.Error(), "theirs is a link owned by uid") {
			t.Errorf("%s: %v", name, err)
		}
		if len(h.ran) != 0 {
			t.Errorf("%s: install went ahead: %q", name, h.commands())
		}
		if _, _, err := o.resolve(Darwin.Binary, o.passable); err == nil || !strings.Contains(err.Error(), "theirs is a link owned by uid") {
			t.Errorf("%s: resolve: %v", name, err)
		}
	}
}

// TestResolveThroughAFile: a link to a file cannot be passed through, and the error names the file.
func TestResolveThroughAFile(t *testing.T) {
	_, o, _ := setup(t, Darwin)
	mk(o.Root, "/usr", 0o755)
	os.WriteFile(filepath.Join(o.Root, "/usr/file"), nil, 0o644)
	os.Symlink("file", filepath.Join(o.Root, "/usr/local"))
	_, _, err := o.resolve("/usr/local/libexec", o.passable)
	if err == nil || !strings.Contains(err.Error(), "/usr/file is not a directory") {
		t.Fatalf("through a file: %v", err)
	}
}

// TestUninstallResumesAudio: on macOS uninstall resumes what the audio mitigation stopped once
// the daemon is booted out (so it cannot stop it again) and before the state directory, which
// holds the record, is removed. A failure is reported and the rest is still removed.
func TestUninstallResumesAudio(t *testing.T) {
	h, o, out := setup(t, Darwin)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	h.ran = nil
	calls := 0
	o.ResumeAudio = func() error {
		calls++
		got := h.commands()
		if len(got) < 2 || got[0] != launchctl+" bootout system/"+Darwin.Label || got[1] != launchctl+" bootout system/"+Darwin.LoaderLabel {
			t.Errorf("resumed before the bootouts: %q", got)
		}
		if _, err := os.Stat(filepath.Join(o.Root, Darwin.StateDir)); err != nil {
			t.Errorf("state directory gone before the resume: %v", err)
		}
		return errors.New("SIGCONT refused")
	}
	err := Uninstall(context.Background(), o)
	if calls != 1 || err == nil || !strings.Contains(err.Error(), "resuming the audio daemon") {
		t.Fatalf("calls %d, err %v", calls, err)
	}
	if _, err := os.Lstat(filepath.Join(o.Root, Darwin.Service)); err == nil {
		t.Error("a failed resume left the service behind")
	}
	if !strings.Contains(out.String(), "resume the audio daemon") {
		t.Errorf("not said:\n%s", out)
	}

	// A dry run says it and does not call it.
	h, o, out = setup(t, Darwin)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	o.DryRun = true
	o.ResumeAudio = func() error { t.Error("called in a dry run"); return nil }
	if err := Uninstall(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "resume the audio daemon") {
		t.Errorf("dry run did not say it:\n%s", out)
	}
	_ = h
}
