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
	"github.com/privatehosting-xyz/fleetd/proto"
)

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
	status   string // systemctl show output
	enrolled bool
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
		h.user = true
	case base(c) == "userdel", len(c.Argv) > 3 && c.Argv[0] == dscl && c.Argv[2] == "-delete" && strings.HasPrefix(c.Argv[3], "/Users/"):
		h.user = false
	case len(c.Argv) > 1 && c.Argv[1] == "enroll":
		if c.AsUser != h.layout.User || !strings.HasPrefix(c.Stdin, proto.CodePrefix) {
			h.t.Errorf("enroll run as %q with stdin %q", c.AsUser, c.Stdin)
		}
		h.enrolled = true
		os.WriteFile(filepath.Join(h.root, h.layout.StateDir, "state.json"), []byte("{}"), 0o600)
	case base(c) == "systemctl" && c.Argv[1] == "show":
		return []byte(h.status), nil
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
	src := filepath.Join(t.TempDir(), "fleetd")
	os.WriteFile(src, []byte("binary"), 0o755)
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

	// Running install again on an enrolled machine, without a code, keeps the policy and enrollment.
	h.ran = nil
	o.Code = ""
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if h.ranPrefix("(as fleetd)") != 0 || h.ranPrefix(sysusers) != 0 {
		t.Fatalf("reinstall reran setup: %q", h.commands())
	}
}

func TestInstallLinuxSandboxFallback(t *testing.T) {
	h, o, out := setup(t, Linux)
	h.status = "ExecMainStatus=226\nActiveState=activating\n"
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readFile(t, o.Root, Linux.Service), "ProtectSystem") {
		t.Fatal("full sandbox kept after status 226")
	}
	if h.ranPrefix(systemctl+" restart") != 2 || !strings.Contains(out.String(), "minimal sandbox") {
		t.Fatalf("no fallback restart: %q", h.commands())
	}

	// --sandbox full never falls back, and a failed start is an error.
	h, o, _ = setup(t, Linux)
	o.Sandbox = "full"
	h.fail = map[string]error{systemctl + " restart": errors.New("exit status 1")}
	if err := Install(context.Background(), o); err == nil {
		t.Fatal("failed start not reported")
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
		"no binary":      func(o *Options) { o.Source = "/no/such/file" },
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
	h, o, _ := setup(t, Darwin)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	cmds := strings.Join(h.commands(), "\n")
	// 400 and 401 are taken by a user and a group; the user and group share 402.
	if !strings.Contains(cmds, "/Users/_fleetd UniqueID 402") || !strings.Contains(cmds, "/Groups/_fleetd PrimaryGroupID 402") {
		t.Fatalf("id not chosen: %s", cmds)
	}
	if !strings.Contains(cmds, "(as _fleetd) "+Darwin.Binary+" enroll") || !strings.HasSuffix(cmds, launchctl+" bootstrap system "+Darwin.Service) {
		t.Fatalf("%s", cmds)
	}
	if readFile(t, o.Root, Darwin.Binary) != "binary" || !strings.Contains(readFile(t, o.Root, Darwin.Service), Darwin.Label) {
		t.Fatal("files missing")
	}
	if !strings.Contains(readFile(t, o.Root, Darwin.NewsysConf), "/var/log/fleetd/fleetd.log") {
		t.Fatal("newsyslog conf missing")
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
	if !strings.Contains(full, "ProtectSystem=strict") || strings.Contains(min, "ProtectSystem") || strings.Contains(min, "RestrictNamespaces") {
		t.Fatal("sandbox levels wrong")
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
		"<key>UserName</key>\n\t<string>_fleetd</string>", "<key>SuccessfulExit</key>\n\t\t<false/>", "/var/log/fleetd/fleetd.log"} {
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
