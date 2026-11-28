package install

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func testCode(t *testing.T) proto.Code {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	return proto.Code{URL: "https://fleet.example.com", Fingerprint: proto.Fingerprint(pub), Secret: bytes.Repeat([]byte{1}, proto.SecretSize)}
}

// Where the default fake Linux host keeps its programs: a merged /usr with systemd-sysusers.
const (
	systemctl = "/usr/bin/systemctl"
	sysusers  = "/usr/bin/systemd-sysusers"
	useradd   = "/usr/sbin/useradd"
	userdel   = "/usr/sbin/userdel"
)

var defaultLinuxTools = []string{systemctl, sysusers, useradd, userdel, "/usr/sbin/nologin"}

// fakeHost records commands and plays the part of the OS tools.
type fakeHost struct {
	t        *testing.T
	root     string
	layout   Layout
	ran      []Cmd
	user     bool // the daemon user exists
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
	case base(c) == "userdel", len(c.Argv) > 3 && c.Argv[0] == dscl && c.Argv[2] == "-delete" && strings.HasPrefix(c.Argv[3], "/Users/"):
		h.user = false
	case len(c.Argv) > 1 && c.Argv[1] == "enroll":
		if c.AsUser != h.layout.User || !strings.HasPrefix(c.Stdin, proto.CodePrefix) {
			h.t.Errorf("enroll run as %q with stdin %q", c.AsUser, c.Stdin)
		}
		h.enrolled = true
		os.WriteFile(filepath.Join(h.root, h.layout.StateDir, "state.json"), []byte("{}"), 0o600)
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
	src := bytes.NewReader([]byte("binary"))
	h := &fakeHost{t: t, root: root, layout: l}
	out := &bytes.Buffer{}
	o := Options{
		Layout: l, Root: root, Out: out, Run: h.run, Lookup: h.lookup, Sleep: func(time.Duration) {},
		Source: src, Code: testCode(t).String(), Mounts: []string{"/srv"}, Services: []string{"app.service"},
	}
	return h, o, out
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
	if !strings.Contains(readFile(t, o.Root, Linux.Service), "ProtectSystem=strict") {
		t.Fatal("full sandbox not used")
	}
	if readFile(t, o.Root, Linux.Sysusers) != "# fleetd daemon user\nu fleetd - \"fleetd daemon\" /var/lib/fleetd\n" {
		t.Fatal("sysusers entry")
	}
	want := []string{sysusers + " " + Linux.Sysusers, "(as fleetd) " + Linux.Binary + " enroll", systemctl + " daemon-reload", systemctl + " enable", systemctl + " restart", systemctl + " show"}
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
	// The minimal settings and the sandbox report are in the unit.
	if !strings.Contains(readFile(t, o.Root, Linux.Service), "Environment=FLEETD_SANDBOX=full\n") {
		t.Fatal("sandbox not reported")
	}

	// Install on an enrolled (or removed) machine is refused before anything is touched, with or
	// without a code, and with a code for another server.
	polBefore := readFile(t, o.Root, Linux.PolicyFile)
	other := testCode(t)
	other.URL = "https://other.example.com"
	for _, c := range []string{"", testCode(t).String(), other.String()} {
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

func TestInstallLinuxSandboxFallback(t *testing.T) {
	h, o, out := setup(t, Linux)
	h.status = []string{"ExecMainStatus=226\nActiveState=activating\n", "ExecMainStatus=0\nActiveState=active\n"}
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	unit := readFile(t, o.Root, Linux.Service)
	if strings.Contains(unit, "ProtectSystem") || !strings.Contains(unit, "FLEETD_SANDBOX=minimal") {
		t.Fatal("full sandbox kept after status 226")
	}
	if h.ranPrefix(systemctl+" restart") != 2 || !strings.Contains(out.String(), "minimal sandbox") {
		t.Fatalf("no fallback restart: %q", h.commands())
	}

	// The minimal sandbox that still fails is an error too.
	h, o, _ = setup(t, Linux)
	h.status = []string{"ExecMainStatus=226\nActiveState=failed\n"}
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("failed fallback: %v", err)
	}

	// --sandbox full never falls back, and a failed start is an error.
	h, o, _ = setup(t, Linux)
	o.Sandbox = "full"
	h.fail = map[string]error{systemctl + " restart": errors.New("exit status 1")}
	h.status = []string{"ExecMainStatus=1\nActiveState=failed\n"}
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("failed start: %v", err)
	}
	if h.ranPrefix(systemctl+" restart") != 1 {
		t.Fatalf("full sandbox fell back: %q", h.commands())
	}

	// A start that dies without the 226 status (a crash, a bad policy) is not a success, whatever
	// the restart command said.
	h, o, _ = setup(t, Linux)
	h.status = []string{"ExecMainStatus=3\nActiveState=failed\n"}
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("crashed start: %v", err)
	}
	if h.ranPrefix(systemctl+" restart") != 1 {
		t.Fatalf("fell back without status 226: %q", h.commands())
	}
	o.Sandbox = "bogus"
	if err := Install(context.Background(), o); err == nil {
		t.Fatal("bad sandbox accepted")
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
	// The retry finishes the job without making the user twice.
	h.fail = nil
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if h.ranPrefix(sysusers) != 1 || !h.enrolled || h.ranPrefix(systemctl+" enable") != 1 {
		t.Fatalf("retry: %q", h.commands())
	}
}

func TestInstallLinuxDistributions(t *testing.T) {
	for name, tc := range map[string]struct {
		tools    []string
		wantUser string // prefix of the command that makes the user
		wantCtl  string
	}{
		// Arch, Debian 12 and Ubuntu 24.04 have a merged /usr and systemd-sysusers.
		"merged usr": {defaultLinuxTools, sysusers, systemctl},
		// An older layout: systemctl in /bin, no systemd-sysusers, shadow's useradd.
		"split usr with useradd": {[]string{"/bin/systemctl", useradd, "/usr/sbin/nologin"}, useradd + " --system", "/bin/systemctl"},
		// Only Debian's adduser.
		"adduser only": {[]string{systemctl, "/usr/sbin/adduser"}, "/usr/sbin/adduser --system --group", systemctl},
	} {
		h, o, _ := setupWith(t, Linux, tc.tools, true)
		if err := Install(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cmds := h.commands()
		if !strings.HasPrefix(cmds[0], tc.wantUser) {
			t.Errorf("%s: user made with %q", name, cmds[0])
		}
		if h.ranPrefix(tc.wantCtl+" enable") != 1 {
			t.Errorf("%s: %q", name, cmds)
		}
		if name == "adduser only" && !strings.Contains(cmds[0], "--shell /bin/false") {
			t.Errorf("%s: shell fallback: %q", name, cmds[0])
		}
	}
}

func TestInstallLinuxNeedsSystemdAndAUserTool(t *testing.T) {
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
	// systemd but no way to make a user.
	_, o, _ = setupWith(t, Linux, []string{systemctl}, true)
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "to create the user") {
		t.Fatalf("no user tool: %v", err)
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
	cmds := strings.Join(h.commands(), "\n")
	// 400 and 401 are taken by a user and a group; the user and group share 402.
	if !strings.Contains(cmds, "/Users/_fleetd UniqueID 402") || !strings.Contains(cmds, "/Groups/_fleetd PrimaryGroupID 402") {
		t.Fatalf("id not chosen: %s", cmds)
	}
	if !strings.Contains(cmds, "(as _fleetd) "+Darwin.Binary+" enroll") || !strings.HasSuffix(cmds, launchctl+" bootstrap system "+Darwin.Service+"\n"+launchctl+" print system/"+Darwin.Label) {
		t.Fatalf("%s", cmds)
	}
	if readFile(t, o.Root, Darwin.Binary) != "binary" || !strings.Contains(readFile(t, o.Root, Darwin.Service), Darwin.Label) {
		t.Fatal("files missing")
	}
	if !strings.Contains(readFile(t, o.Root, Darwin.NewsysConf), "/var/log/fleetd/fleetd.log") {
		t.Fatal("newsyslog conf missing")
	}
	// The log directory is root's and world-readable, not the daemon's; only the file is its.
	if !strings.Contains(out.String(), "dir   /var/log/fleetd 755 root") || !strings.Contains(out.String(), "file  /var/log/fleetd/fleetd.log 640 _fleetd") {
		t.Fatalf("log dir and file owners:\n%s", out)
	}
	fi, err := os.Stat(filepath.Join(o.Root, Darwin.LogDir))
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("log dir: %v %v", fi, err)
	}
	if fi, err := os.Lstat(filepath.Join(o.Root, Darwin.LogDir, "fleetd.log")); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("log file: %v %v", fi, err)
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

func TestExistingUserChecked(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		for name, tc := range map[string]struct {
			shell, groups string
			uid           int
			want          string // "" means accepted
		}{
			"plain":        {want: ""},
			"login shell":  {shell: "/bin/bash", want: "login shell"},
			"uid 0":        {uid: -1, want: "uid or gid 0"},
			"extra groups": {groups: map[string]string{"linux": "sudo:x:27:" + l.User + "\n", "darwin": "admin\t\tGroupMembership = (\n    root\n    _fleetd\n)\n"}[l.OS], want: "member of"},
		} {
			h, o, _ := setup(t, l)
			h.shell, h.groups = tc.shell, tc.groups
			h.addUser()
			if tc.uid == -1 {
				o.Lookup = func(string) (int, int, error) { return 0, 0, nil }
			}
			err := Install(context.Background(), o)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("%s %s: %v", l.OS, name, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("%s %s: %v", l.OS, name, err)
			case tc.want != "" && h.enrolled:
				t.Errorf("%s %s: enrolled as a refused user", l.OS, name)
			}
		}
	}
	// On Linux a primary group that is not the user's own counts as another group.
	h, o, _ := setup(t, Linux)
	h.addUser()
	os.WriteFile(filepath.Join(o.Root, "/etc/group"), []byte("wheel:x:"+strconv.Itoa(os.Getgid())+":\n"), 0o644)
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "primary group") {
		t.Fatalf("primary group: %v", err)
	}
	// A user missing from /etc/passwd (a directory user, say) is refused.
	h, o, _ = setup(t, Linux)
	h.user = true
	if err := Install(context.Background(), o); err == nil || !strings.Contains(err.Error(), "could not be checked") {
		t.Fatalf("user not in /etc/passwd: %v", err)
	}
}

func TestUninstall(t *testing.T) {
	for _, l := range []Layout{Linux, Darwin} {
		h, o, _ := setup(t, l)
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		h.ran = nil
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatalf("%s: %v", l.OS, err)
		}
		for _, p := range []string{l.Service, l.Binary, filepath.Dir(l.Binary), l.StateDir, l.PolicyDir, l.LogDir, l.NewsysConf, l.Sysusers} {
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
		// A second uninstall, with nothing left and the stop commands failing, still succeeds.
		h.fail = map[string]error{systemctl: errors.New("not loaded"), launchctl: errors.New("not loaded")}
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatalf("%s: second uninstall: %v", l.OS, err)
		}

		// A user that was there before install is left in place by uninstall.
		h, o, out := setup(t, l)
		h.addUser()
		if err := Install(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if err := Uninstall(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if !h.user || !strings.Contains(out.String(), "install did not create it") {
			t.Errorf("%s: a user install did not make was removed: %q", l.OS, h.commands())
		}
	}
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
	full, min := SystemdUnit(Linux, true), SystemdUnit(Linux, false)
	for _, want := range []string{"User=fleetd", "ExecStart=/usr/lib/fleetd/fleetd run", "Restart=on-failure",
		"RestartPreventExitStatus=3", "StateDirectory=fleetd", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "WantedBy=multi-user.target"} {
		if !strings.Contains(full, want) || !strings.Contains(min, want) {
			t.Errorf("unit lacks %q", want)
		}
	}
	if !strings.Contains(full, "ProtectSystem=strict") || strings.Contains(min, "ProtectSystem") {
		t.Fatal("sandbox levels wrong")
	}
	// The minimal sandbox keeps what needs no namespaces.
	for _, want := range []string{"SystemCallFilter=@system-service\n", "SystemCallFilter=~@privileged @resources\n", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n",
		"MemoryDenyWriteExecute=yes\n", "RestrictNamespaces=yes\n", "SystemCallArchitectures=native\n"} {
		if !strings.Contains(min, want) || !strings.Contains(full, want) {
			t.Errorf("a sandbox lacks %q", want)
		}
	}
	// Namespace-based settings are in the full one only.
	for _, want := range []string{"ProtectProc=invisible\n", "InaccessiblePaths=-/home\n", "InaccessiblePaths=-/root\n", "PrivateTmp=yes\n"} {
		if !strings.Contains(full, want) || strings.Contains(min, want) {
			t.Errorf("%q misplaced", want)
		}
	}
	if !strings.Contains(full, "Environment=FLEETD_SANDBOX=full\n") || !strings.Contains(min, "Environment=FLEETD_SANDBOX=minimal\n") {
		t.Fatal("sandbox not named in the unit")
	}
	if strings.Contains(full, "PrivateDevices") {
		t.Fatal("devices hidden: nvidia-smi would fail")
	}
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
	for _, want := range []string{"<string>xyz.privatehosting.fleetd</string>", "<string>/usr/local/libexec/fleetd/fleetd</string>",
		"<key>UserName</key>\n\t<string>_fleetd</string>", "<key>SuccessfulExit</key>\n\t\t<false/>", "/var/log/fleetd/fleetd.log",
		"<string>run</string>\n\t\t<string>--launchd</string>"} {
		if !strings.Contains(p, want) {
			t.Errorf("plist lacks %q", want)
		}
	}
}

func TestFreeMacID(t *testing.T) {
	if id, err := FreeMacID([]byte("a 400\nb 401\nweird\n"), []byte("g 402\n")); err != nil || id != 403 {
		t.Fatalf("%d %v", id, err)
	}
	var full bytes.Buffer
	for i := 400; i <= 499; i++ {
		full.WriteString("u " + strconv.Itoa(i) + "\n")
	}
	if _, err := FreeMacID(full.Bytes(), nil); err == nil {
		t.Fatal("full range accepted")
	}
}

func TestLayoutFor(t *testing.T) {
	if _, err := LayoutFor("windows"); err == nil {
		t.Fatal("windows accepted")
	}
	for _, l := range []Layout{Linux, Darwin} {
		if l.PolicyFile != filepath.Join(l.PolicyDir, "policy.json") || !filepath.IsAbs(l.Binary) || filepath.Base(filepath.Dir(l.Binary)) != "fleetd" {
			t.Fatalf("%+v", l)
		}
	}
}
