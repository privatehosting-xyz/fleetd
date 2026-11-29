package recipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

// fakeSystem is the machine as far as accounts and systemd go. It outlives a simulated crash, as
// a real machine would.
type fakeSystem struct {
	mu        sync.Mutex
	accounts  map[string]Account
	enabled   map[string]bool
	active    map[string]bool
	links     map[string]string // unit name to the file systemd links it to
	reloads   int
	restarts  int
	refreshes int
	events    *[]string
	hook      func(string)
	failOn    string // a method name that fails
	failErr   error  // the error it fails with, if not "fake failure"
	// unprivileged makes Privileged false, as for a daemon not running as root.
	unprivileged bool
	// hang makes CreateAccount wait for its context to end and then fail with an error of its
	// own, as systemd-run killed at the deadline does.
	hang bool
	// stopIgnored and disableKeepsLink make StopUnit and DisableUnit report success without doing
	// it, as a unit that will not stop or a link systemd left would.
	stopIgnored, disableKeepsLink bool
	// restarting holds the units waiting to be restarted after a crash, as Restart= does: not
	// active, not stopped either. StopUnit ends the wait.
	restarting map[string]bool
}

func newFakeSystem(events *[]string) *fakeSystem {
	return &fakeSystem{
		accounts:   map[string]Account{"root": {Name: "root", UID: os.Getuid(), GID: os.Getgid(), Home: "/root", Shell: "/bin/sh"}},
		enabled:    map[string]bool{},
		active:     map[string]bool{},
		restarting: map[string]bool{},
		links:      map[string]string{},
		events:     events,
	}
}

func (f *fakeSystem) event(s string) {
	if f.events != nil {
		*f.events = append(*f.events, s)
	}
	if f.hook != nil {
		f.hook(s)
	}
}

func (f *fakeSystem) fail(m string) error {
	if f.failOn == m {
		if f.failErr != nil {
			return f.failErr
		}
		return errors.New("fake failure")
	}
	return nil
}

func (f *fakeSystem) Refresh(context.Context) error {
	if err := f.fail("Refresh"); err != nil {
		return err
	}
	f.mu.Lock()
	f.refreshes++
	f.mu.Unlock()
	return nil
}

func (f *fakeSystem) LookupAccount(name string) (Account, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.accounts[name]
	return a, ok, f.fail("LookupAccount")
}

func (f *fakeSystem) CreateAccount(ctx context.Context, name, home string) error {
	if err := f.fail("CreateAccount"); err != nil {
		return err
	}
	if f.hang {
		<-ctx.Done()
		return errors.New("signal: killed")
	}
	f.mu.Lock()
	// The test runs as an ordinary user, so the accounts it makes are that user: the files they
	// own can then be written.
	f.accounts[name] = Account{Name: name, UID: os.Getuid(), GID: os.Getgid(), Group: name, Home: home, Shell: "/usr/sbin/nologin"}
	f.mu.Unlock()
	f.event("useradd " + name)
	return nil
}

func (f *fakeSystem) UnitLinked(u, path string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch t, ok := f.links[u]; {
	case !ok:
		return false, nil
	case t != path:
		return false, errUnitExists
	}
	return true, nil
}

func (f *fakeSystem) LinkUnit(_ context.Context, path string) error {
	if err := f.fail("LinkUnit"); err != nil {
		return err
	}
	f.mu.Lock()
	f.links[filepath.Base(path)] = path
	f.mu.Unlock()
	f.event("link " + path)
	return nil
}

func (f *fakeSystem) NologinShell(s string) bool { return s == "/usr/sbin/nologin" }
func (f *fakeSystem) Privileged() bool           { return !f.unprivileged }

func (f *fakeSystem) DaemonReload(context.Context) error {
	if err := f.fail("DaemonReload"); err != nil {
		return err
	}
	f.mu.Lock()
	f.reloads++
	f.mu.Unlock()
	f.event("reload")
	return nil
}

func (f *fakeSystem) UnitEnabled(_ context.Context, u string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabled[u], nil
}

func (f *fakeSystem) EnableUnit(_ context.Context, u string) error {
	if err := f.fail("EnableUnit"); err != nil {
		return err
	}
	f.mu.Lock()
	f.enabled[u] = true
	f.mu.Unlock()
	f.event("enable " + u)
	return nil
}

func (f *fakeSystem) UnitActive(_ context.Context, u string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[u], nil
}

func (f *fakeSystem) RestartUnit(_ context.Context, u string) error {
	if err := f.fail("RestartUnit"); err != nil {
		return err
	}
	f.mu.Lock()
	f.active[u] = true
	f.restarts++
	f.mu.Unlock()
	f.event("restart " + u)
	return nil
}

func (f *fakeSystem) StopUnit(_ context.Context, u string) error {
	if err := f.fail("StopUnit"); err != nil {
		return err
	}
	f.mu.Lock()
	if !f.stopIgnored {
		f.active[u] = false
		delete(f.restarting, u)
	}
	f.mu.Unlock()
	f.event("stop " + u)
	return nil
}

func (f *fakeSystem) UnitStopped(_ context.Context, u string) (bool, error) {
	if err := f.fail("UnitStopped"); err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.active[u] && !f.restarting[u], nil
}

func (f *fakeSystem) DisableUnit(_ context.Context, u string) error {
	if err := f.fail("DisableUnit"); err != nil {
		return err
	}
	f.mu.Lock()
	delete(f.enabled, u)
	if !f.disableKeepsLink {
		delete(f.links, u)
	}
	f.mu.Unlock()
	f.event("disable " + u)
	return nil
}

// rig is one machine: a file tree, a state directory and a fake system.
type rig struct {
	t      *testing.T
	root   string
	dir    state.Dir
	sys    *fakeSystem
	pub    ed25519.PublicKey
	key    ed25519.PrivateKey
	seq    int64
	events []string
	// unsandboxed is set for a daemon that did not find itself under the full sandbox.
	unsandboxed bool
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, root: t.TempDir()}
	for _, d := range []string{"etc", "etc/systemd", "etc/systemd/system", "opt", "var", "var/lib"} {
		if err := os.Mkdir(filepath.Join(r.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(r.root, d), 0o755)
	}
	r.dir = state.Dir{Path: filepath.Join(t.TempDir(), "state")}
	if err := os.Mkdir(r.dir.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.sys = newFakeSystem(&r.events)
	var err error
	r.pub, r.key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) engine(hook func(string)) *Engine {
	e := NewEngine(Config{
		OwnerKeys: []ed25519.PublicKey{r.pub},
		Class:     "gpu",
		Store:     r.dir,
		System:    r.sys,
		Root:      r.root,
		LockPath:  r.dir.RecipeLockPath(),
		Sandboxed: func() bool { return !r.unsandboxed },
		hook:      hook,
	})
	e.cfg.goos = testOS
	return e
}

func (r *rig) args(recipe []byte, vals map[string]string) json.RawMessage {
	return r.argsSig(recipe, string(sshsigtest.Sign(r.key, Namespace, recipe)), vals)
}

func (r *rig) argsSig(recipe []byte, sig string, vals map[string]string) json.RawMessage {
	b, err := json.Marshal(proto.RecipeApplyArgs{Recipe: recipe, Signature: sig, Values: vals})
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func (r *rig) apply(e *Engine, args json.RawMessage) (*proto.RecipeApplyResult, *proto.ResultError) {
	r.seq++
	data, rerr := e.Apply(context.Background(), Request{Seq: r.seq, Args: args}, nil)
	if data == nil {
		return nil, rerr
	}
	var res proto.RecipeApplyResult
	if err := json.Unmarshal(data, &res); err != nil {
		r.t.Fatal(err)
	}
	return &res, rerr
}

// tree lists every path under the root with its mode and content hash.
func (r *rig) tree() map[string]string {
	out := map[string]string{}
	filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == r.root {
			return err
		}
		fi, _ := os.Lstat(p)
		rel, _ := filepath.Rel(r.root, p)
		v := fi.Mode().String()
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			sum := sha256.Sum256(b)
			v += " " + hex.EncodeToString(sum[:8])
		}
		out[rel] = v
		return nil
	})
	return out
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func file(path, mode, owner, tmpl, content string) Step {
	return Step{Action: ActFilePut, File: &FileSpec{Path: path, Mode: mode, Owner: owner, Template: tmpl, Content: content, SHA256: sum(content)}}
}

// webRecipe is a recipe that uses every action.
func webRecipe(version int) *Recipe {
	steps := []Step{
		{Action: ActAccountEnsure, Account: &AccountSpec{Name: "fleet-web", Home: "/var/lib/fleet/web"}},
		file("/etc/fleet/web/web.conf", "0640", "fleet-web", TemplateConf, "listen {{addr}}:{{port}}\nname {{host}}\n"),
		file("/opt/fleet/web/bin/web", "0755", "root", TemplateNone, "#!/bin/sh\necho {{not a slot}}\n"),
		file("/opt/fleet/web/web.json", "0644", "root", TemplateJSON, `{"host":"{{host}}"}`),
		{Action: ActUnitPut, Unit: &UnitSpec{
			Name: "fleet-web.service", Description: "Fleet web 100%", User: "fleet-web",
			Exec:        []string{"/opt/fleet/web/bin/web", "--config", "/etc/fleet/web/web.conf", "$HOME"},
			Environment: []EnvVar{{Name: "MODE", Value: `a "b" $c`}},
			Restart:     "on-failure",
		}},
		{Action: ActUnitEnable, Name: "fleet-web.service"},
		{Action: ActUnitRestart, Name: "fleet-web.service"},
	}
	for i := range steps {
		steps[i].ID = fmt.Sprintf("s%d", i)
	}
	return &Recipe{
		Format: 1, Name: "web", Class: "gpu", OS: testOS, Version: version,
		Values: []ValueDecl{
			{Name: "addr", Type: TypeIPv4InCIDR, CIDR: "192.0.2.0/24"},
			{Name: "port", Type: TypePort},
			{Name: "host", Type: TypeHostnameUnderSuffix, Suffix: "example.com"},
		},
		Steps: steps,
	}
}

// otherOS and otherArch name a platform this test binary was not built for.
// testOS is the system the engine tests are written for, whatever they run on: the rig's engine
// takes itself for Linux. The macOS steps have their own tests.
const testOS = "linux"

func otherOS() string { return "plan9" }

func otherArch() string {
	if runtime.GOARCH == "s390x" {
		return "amd64"
	}
	return "s390x"
}

// A recipe for this os with no arch is for every architecture; one listing several applies on
// any of them. Both are part of the signed bytes.
func TestPlatform(t *testing.T) {
	for name, arch := range map[string][]string{
		"arch omitted":  nil,
		"this arch":     {runtime.GOARCH},
		"among several": {otherArch(), runtime.GOARCH},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			rec := webRecipe(1)
			rec.Arch = arch
			b := encode(t, rec)
			if arch == nil && strings.Contains(string(b), `"arch"`) {
				t.Fatalf("arch written: %s", b)
			}
			if _, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 1, Args: r.args(b, goodValues)}, nil); rerr != nil {
				t.Fatalf("%+v", rerr)
			}
		})
	}
	rec := webRecipe(1)
	for _, c := range []struct {
		os, arch string
		want     bool
	}{
		{testOS, runtime.GOARCH, true},
		{testOS, otherArch(), true}, // no arch list: any
		{otherOS(), runtime.GOARCH, false},
	} {
		if got := rec.ForPlatform(c.os, c.arch); got != c.want {
			t.Errorf("ForPlatform(%s, %s) = %v", c.os, c.arch, got)
		}
	}
	rec.Arch = []string{"arm64"}
	if rec.ForPlatform(testOS, "amd64") || !rec.ForPlatform(testOS, "arm64") {
		t.Error("arch list not honoured")
	}
	// The os is signed: changing it after signing breaks the signature.
	r := newRig(t)
	signed := encode(t, webRecipe(1))
	sig := string(sshsigtest.Sign(r.key, Namespace, signed))
	moved := strings.Replace(string(signed), `"os":"`+testOS+`"`, `"os":"`+otherOS()+`"`, 1)
	if moved == string(signed) {
		t.Fatal("os not in the recipe bytes")
	}
	_, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 1, Args: r.argsSig([]byte(moved), sig, goodValues)}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadSig)
}

func encode(t *testing.T, r *Recipe) []byte {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var goodValues = map[string]string{"addr": "192.0.2.10", "port": "8080", "host": "web1.example.com"}

func statuses(res *proto.RecipeApplyResult) string {
	var s []string
	for _, st := range res.Steps {
		w := st.Status
		if st.Error != "" {
			w += ":" + st.Error
		}
		s = append(s, w)
	}
	return strings.Join(s, " ")
}

func TestApplyAndReapply(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	rec := encode(t, webRecipe(1))
	res, rerr := r.apply(e, r.args(rec, goodValues))
	if rerr != nil {
		t.Fatalf("apply: %+v", rerr)
	}
	if !res.Done || statuses(res) != "changed changed changed changed changed changed changed" {
		t.Fatalf("first apply: %s", statuses(res))
	}
	conf, _ := os.ReadFile(filepath.Join(r.root, "etc/fleet/web/web.conf"))
	if string(conf) != "listen 192.0.2.10:8080\nname web1.example.com\n" {
		t.Fatalf("conf = %q", conf)
	}
	if res.Steps[1].SHA256 != sum(string(conf)) || res.Steps[0].SHA256 != "" {
		t.Fatal("step hashes wrong")
	}
	script, _ := os.ReadFile(filepath.Join(r.root, "opt/fleet/web/bin/web"))
	if string(script) != "#!/bin/sh\necho {{not a slot}}\n" {
		t.Fatalf("a none template was substituted: %q", script)
	}
	if fi, _ := os.Stat(filepath.Join(r.root, "opt/fleet/web/bin/web")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Join(r.root, "etc/fleet/web")); fi.Mode().Perm() != 0o755 {
		t.Fatalf("made directory mode %v", fi.Mode())
	}
	unit, _ := os.ReadFile(filepath.Join(r.root, "etc/fleet/web/units/fleet-web.service"))
	for _, want := range []string{"User=fleet-web\n", "NoNewPrivileges=yes\n", "ProtectSystem=strict\n", "ProtectHome=yes\n",
		"PrivateTmp=yes\n", "CapabilityBoundingSet=\n", `ExecStart="/opt/fleet/web/bin/web" "--config" "/etc/fleet/web/web.conf" "$$HOME"` + "\n",
		`Environment="MODE=a \"b\" $c"` + "\n", "Description=Fleet web 100%%\n"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	if !r.sys.enabled["fleet-web.service"] || !r.sys.active["fleet-web.service"] {
		t.Fatal("unit not enabled and running")
	}
	if i, j := indexOf(r.events, "reload"), indexOf(r.events, "enable fleet-web.service"); i < 0 || i > j {
		t.Fatalf("daemon-reload must run before enable: %v", r.events)
	}
	if r.sys.links["fleet-web.service"] != "/etc/fleet/web/units/fleet-web.service" ||
		indexOf(r.events, "link /etc/fleet/web/units/fleet-web.service") > indexOf(r.events, "reload") {
		t.Fatalf("unit not linked before the reload: %v %v", r.sys.links, r.events)
	}
	before := r.tree()
	restarts := r.sys.restarts

	res, rerr = r.apply(e, r.args(rec, goodValues))
	if rerr != nil || statuses(res) != "unchanged unchanged unchanged unchanged unchanged unchanged unchanged" {
		t.Fatalf("second apply: %v %s", rerr, statuses(res))
	}
	if r.sys.restarts != restarts {
		t.Fatal("an unchanged apply restarted the unit")
	}
	if fmt.Sprint(r.tree()) != fmt.Sprint(before) {
		t.Fatal("an unchanged apply changed files")
	}

	// A new version that changes only the config restarts the unit.
	v2 := webRecipe(2)
	res, rerr = r.apply(e, r.args(encode(t, v2), map[string]string{"addr": "192.0.2.11", "port": "8080", "host": "web1.example.com"}))
	if rerr != nil || statuses(res) != "unchanged changed unchanged unchanged unchanged unchanged changed" {
		t.Fatalf("v2 apply: %v %s", rerr, statuses(res))
	}

	// A stopped unit is started again.
	r.sys.active["fleet-web.service"] = false
	res, rerr = r.apply(e, r.args(encode(t, v2), map[string]string{"addr": "192.0.2.11", "port": "8080", "host": "web1.example.com"}))
	if rerr != nil || !strings.HasSuffix(statuses(res), "unchanged changed") {
		t.Fatalf("restart of a stopped unit: %v %s", rerr, statuses(res))
	}

	// The state file holds names, versions, hashes and steps only.
	b, _ := r.dir.ReadRecipeState()
	for _, secret := range []string{"192.0.2", "example.com", "listen"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("state file holds %q: %s", secret, b)
		}
	}
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func refusedWith(t *testing.T, rerr *proto.ResultError, code, msg string) {
	t.Helper()
	if rerr == nil || rerr.Code != code || rerr.Message != msg {
		t.Fatalf("got %+v, want %s %s", rerr, code, msg)
	}
}

// untouched checks that a refused apply changed nothing on the machine.
func (r *rig) untouched() {
	r.t.Helper()
	for p := range r.tree() {
		switch p {
		case "etc", "etc/systemd", "etc/systemd/system", "opt", "var", "var/lib":
		default:
			r.t.Fatalf("refused apply wrote %s", p)
		}
	}
	if len(r.events) != 0 {
		r.t.Fatalf("refused apply changed the system: %v", r.events)
	}
}

func TestRefusals(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	tests := []struct {
		name string
		mk   func(r *rig) json.RawMessage
		want string
	}{
		{"signed by another key", func(r *rig) json.RawMessage {
			rec := encode(r.t, webRecipe(1))
			return r.argsSig(rec, string(sshsigtest.Sign(otherKey, Namespace, rec)), goodValues)
		}, proto.RecipeBadSig},
		{"recipe changed after signing", func(r *rig) json.RawMessage {
			rec := encode(r.t, webRecipe(1))
			sig := string(sshsigtest.Sign(r.key, Namespace, rec))
			bad := webRecipe(1)
			bad.Steps[2].File.Path = "/opt/fleet/web/bin/other"
			return r.argsSig(encode(r.t, bad), sig, goodValues)
		}, proto.RecipeBadSig},
		{"wrong namespace", func(r *rig) json.RawMessage {
			rec := encode(r.t, webRecipe(1))
			return r.argsSig(rec, string(sshsigtest.Sign(r.key, "file", rec)), goodValues)
		}, proto.RecipeBadSig},
		{"no signature", func(r *rig) json.RawMessage {
			return r.argsSig(encode(r.t, webRecipe(1)), "", goodValues)
		}, proto.RecipeBadArgs},
		{"unknown arg", func(r *rig) json.RawMessage {
			return json.RawMessage(`{"recipe":"e30=","signature":"x","values":{},"path":"/etc/passwd"}`)
		}, proto.RecipeBadArgs},
		{"wrong class", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.Class = "mini"
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeWrongClass},
		{"wrong os", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.OS = otherOS()
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeWrongPlatform},
		{"wrong arch", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.Arch = []string{otherArch()}
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeWrongPlatform},
		{"right arch, wrong os", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.OS, rec.Arch = otherOS(), []string{runtime.GOARCH}
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeWrongPlatform},
		{"missing os", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.OS = ""
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeBadRecipe},
		{"unknown os", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.OS = "macos"
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeBadRecipe},
		{"empty arch list", func(r *rig) json.RawMessage {
			rec := strings.Replace(string(encode(r.t, webRecipe(1))), `"format":1`, `"format":1,"arch":[]`, 1)
			return r.args([]byte(rec), goodValues)
		}, proto.RecipeBadRecipe},
		{"unknown arch", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.Arch = []string{runtime.GOARCH, "x86_64"}
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeBadRecipe},
		{"repeated arch", func(r *rig) json.RawMessage {
			rec := webRecipe(1)
			rec.Arch = []string{runtime.GOARCH, runtime.GOARCH}
			return r.args(encode(r.t, rec), goodValues)
		}, proto.RecipeBadRecipe},
		{"unknown recipe field", func(r *rig) json.RawMessage {
			rec := strings.Replace(string(encode(r.t, webRecipe(1))), `"format":1`, `"format":1,"run":"sh"`, 1)
			return r.args([]byte(rec), goodValues)
		}, proto.RecipeBadRecipe},
	}
	vals := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range goodValues {
			m[a] = b
		}
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for _, bad := range []map[string]string{
		vals("addr", "198.51.100.1"), vals("addr", "192.0.2.010"), vals("addr", "::1"), vals("addr", "192.0.2.1\n"),
		vals("addr", "192.0.2.1/32"), vals("port", "0"), vals("port", "65536"), vals("port", "080"), vals("port", "+80"),
		vals("port", "80 "), vals("host", "example.com"), vals("host", "a.example.org"), vals("host", "a.example.net"),
		vals("host", "a\nb.example.com"), vals("host", "../x.example.com"), vals("host", "a/b.example.com"),
		vals("host", "A.example.com"), vals("host", "a..example.com"), vals("host", ""), vals("extra", "1"),
	} {
		tests = append(tests, struct {
			name string
			mk   func(r *rig) json.RawMessage
			want string
		}{fmt.Sprintf("values %q", bad), func(r *rig) json.RawMessage { return r.args(encode(r.t, webRecipe(1)), bad) }, proto.RecipeBadValues})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			_, rerr := r.apply(r.engine(nil), tc.mk(r))
			refusedWith(t, rerr, proto.ErrCodeRefused, tc.want)
			r.untouched()
		})
	}
}

// With no owner key (a build whose key file is empty), the action is not offered and every apply
// is refused before anything is read. The key set is injected, so the test does not depend on the
// key built into this tree.
func TestNoOwnerKey(t *testing.T) {
	for name, keys := range map[string][]ed25519.PublicKey{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			e := r.engine(nil)
			e.cfg.OwnerKeys = keys
			if e.Advertise() {
				t.Fatal("advertised with no owner key")
			}
			_, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
			refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeNoOwnerKey)
			r.untouched()
		})
	}
	// An empty key file, as a build without the owner's key has, gives that empty set.
	if keys, err := ParseOwnerKeys("# no key\n\n"); err != nil || len(keys) != 0 {
		t.Fatalf("keys %v err %v", keys, err)
	}

	r := newRig(t)
	e := r.engine(nil)
	e.cfg.System = nil
	_, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeUnsupported)
	if e.Advertise() {
		t.Fatal("advertised with no system")
	}
}

// The key file built into this tree parses and holds exactly one Ed25519 key, with no comment but
// a neutral label.
func TestEmbeddedOwnerKey(t *testing.T) {
	keys, err := EmbeddedOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || len(keys[0]) != ed25519.PublicKeySize {
		t.Fatalf("want one Ed25519 owner key, got %d", len(keys))
	}
	var lines []string
	for _, l := range strings.Split(ownerKeysFile, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if f := strings.Fields(lines[0]); len(lines) != 1 || f[0] != "ssh-ed25519" || len(f) > 3 || (len(f) == 3 && f[2] != "owner") {
		t.Fatalf("owner key line: %q", lines)
	}
}

// A recipe signed by any other key, here one made for the test, is refused by the build's real
// key set, and nothing changes.
func TestEmbeddedOwnerKeyRefusesOthers(t *testing.T) {
	keys, err := EmbeddedOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(t)
	for _, k := range keys {
		if k.Equal(r.pub) {
			t.Fatal("the test key is the owner key")
		}
	}
	e := r.engine(nil)
	e.cfg.OwnerKeys = keys
	if !e.Advertise() {
		t.Fatal("not advertised with the owner key built in")
	}
	_, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadSig)
	r.untouched()
}

func TestParseOwnerKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys, err := ParseOwnerKeys("# c\n\n" + sshsigtest.AuthorizedKey(pub, "owner") + "\n")
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("keys %v err %v", keys, err)
	}
	if _, err := ParseOwnerKeys(sshsigtest.AuthorizedKey(pub, "") + "\nssh-rsa AAAA\n"); err == nil {
		t.Fatal("a bad line must make the whole file fail")
	}
}

func TestRollbackAndReplay(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	if _, rerr := r.apply(e, r.args(encode(t, webRecipe(3)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	_, rerr := r.apply(e, r.args(encode(t, webRecipe(2)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeRollback)
	// The same version again is allowed.
	if _, rerr := r.apply(e, r.args(encode(t, webRecipe(3)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	// The rollback check survives a restart of the daemon.
	_, rerr = r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeRollback)

	args := r.args(encode(t, webRecipe(3)), goodValues)
	for _, seq := range []int64{r.seq, r.seq - 1, 1} {
		_, rerr := e.Apply(context.Background(), Request{Seq: seq, Args: args}, nil)
		refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
	}
	_, rerr = r.engine(nil).Apply(context.Background(), Request{Seq: r.seq, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
	_, rerr = e.Apply(context.Background(), Request{Seq: 0, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeNeedsSeq)

	// A refused command still spends its seq.
	r.seq++
	_, rerr = e.Apply(context.Background(), Request{Seq: r.seq, Args: r.args(encode(t, webRecipe(1)), goodValues)}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeRollback)
	_, rerr = e.Apply(context.Background(), Request{Seq: r.seq, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
}

// Only a recipe the owner signed for this machine's class spends a seq: a server without one
// cannot move the seq, however high the seq it sends.
func TestSeqSpentOnlyWhenSigned(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	other := webRecipe(1)
	other.Class = "cpu"
	wrongOS := webRecipe(1)
	wrongOS.OS = otherOS()
	wrongArch := webRecipe(1)
	wrongArch.Arch = []string{otherArch()}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	rec := encode(t, webRecipe(1))
	for name, tc := range map[string]struct {
		args json.RawMessage
		want string
	}{
		"unsigned":    {r.argsSig(rec, "", goodValues), proto.RecipeBadArgs},
		"bad args":    {json.RawMessage(`{"recipe":"x"}`), proto.RecipeBadArgs},
		"other key":   {r.argsSig(rec, string(sshsigtest.Sign(stranger, Namespace, rec)), goodValues), proto.RecipeBadSig},
		"other bytes": {r.argsSig(rec, string(sshsigtest.Sign(r.key, Namespace, []byte("{}"))), goodValues), proto.RecipeBadSig},
		"not recipe":  {r.args([]byte(`{"format":99}`), goodValues), proto.RecipeBadRecipe},
		"other class": {r.args(encode(t, other), goodValues), proto.RecipeWrongClass},
		"other os":    {r.args(encode(t, wrongOS), goodValues), proto.RecipeWrongPlatform},
		"other arch":  {r.args(encode(t, wrongArch), goodValues), proto.RecipeWrongPlatform},
	} {
		_, rerr := e.Apply(context.Background(), Request{Seq: math.MaxInt64, Args: tc.args}, nil)
		refusedWith(t, rerr, proto.ErrCodeRefused, tc.want)
		if b, _ := r.dir.ReadRecipeState(); b != nil {
			t.Fatalf("%s: state written: %s", name, b)
		}
	}
	r.untouched()
	if _, rerr := e.Apply(context.Background(), Request{Seq: 1, Args: r.args(rec, goodValues)}, nil); rerr != nil {
		t.Fatalf("after: %+v", rerr)
	}
}

// A signed recipe may raise the seq by at most MaxSeqStep at a time, so even a server holding one
// cannot push the seq to the top and lock every later apply out. The same command is still not
// taken twice.
func TestSeqStep(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	args := r.args(encode(t, webRecipe(1)), goodValues)
	seq := func() int64 {
		b, err := r.dir.ReadRecipeState()
		if err != nil {
			t.Fatal(err)
		}
		var st struct{ Seq int64 }
		if b != nil {
			json.Unmarshal(b, &st)
		}
		return st.Seq
	}
	apply := func(n int64) *proto.ResultError {
		_, rerr := e.Apply(context.Background(), Request{Seq: n, Args: args}, nil)
		return rerr
	}
	// A fresh machine: the first seq is counted from 0.
	for _, n := range []int64{math.MaxInt64, MaxSeqStep + 1} {
		refusedWith(t, apply(n), proto.ErrCodeRefused, proto.RecipeBadArgs)
	}
	if seq() != 0 {
		t.Fatal("a refused jump spent its seq")
	}
	if rerr := apply(MaxSeqStep); rerr != nil {
		t.Fatal(rerr)
	}
	refusedWith(t, apply(2*MaxSeqStep+1), proto.ErrCodeRefused, proto.RecipeBadArgs)
	refusedWith(t, apply(math.MaxInt64), proto.ErrCodeRefused, proto.RecipeBadArgs)
	if seq() != MaxSeqStep {
		t.Fatalf("seq %d", seq())
	}
	if rerr := apply(2 * MaxSeqStep); rerr != nil {
		t.Fatal(rerr)
	}
	refusedWith(t, apply(2*MaxSeqStep), proto.ErrCodeRefused, proto.RecipeReplayed)
	if rerr := apply(2*MaxSeqStep + 1); rerr != nil {
		t.Fatal(rerr)
	}
	// Near the top a step does not overflow: a seq at the top is refused only as a replay once
	// it was reached by steps (state set directly here).
	r.dir.WriteRecipeState([]byte(fmt.Sprintf(`{"version":1,"seq":%d,"recipes":{}}`, int64(math.MaxInt64-5))))
	if rerr := apply(math.MaxInt64); rerr != nil {
		t.Fatal(rerr)
	}
	refusedWith(t, apply(math.MaxInt64), proto.ErrCodeRefused, proto.RecipeReplayed)
}

// A daemon that stops after the signature checked but before the seq is stored has spent nothing
// and changed nothing: the same command, if it came again, would be taken.
func TestCrashBeforeSeqStored(t *testing.T) {
	r := newRig(t)
	args := r.args(encode(t, webRecipe(1)), goodValues)
	func() {
		defer func() {
			if v := recover(); v == nil {
				t.Fatal("no crash")
			}
		}()
		r.engine(func(p string) {
			if p == "verified" {
				panic(crash{p})
			}
		}).Apply(context.Background(), Request{Seq: 7, Args: args}, nil)
	}()
	if b, _ := r.dir.ReadRecipeState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	r.untouched()
	if _, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 7, Args: args}, nil); rerr != nil {
		t.Fatal(rerr)
	}
	_, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 7, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
}

func TestDamagedState(t *testing.T) {
	for _, s := range []string{"{", `{"version":2,"seq":1,"recipes":{}}`, `{"version":1,"seq":1,"recipes":{},"x":1}`,
		`{"version":1,"seq":1,"recipes":{"web":{"version":1,"hash":"zz","step":0}}}`} {
		r := newRig(t)
		if err := r.dir.WriteRecipeState([]byte(s)); err != nil {
			t.Fatal(err)
		}
		_, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
		refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeStateError)
		r.untouched()
	}
}

func TestParseRefuses(t *testing.T) {
	mod := func(f func(*Recipe)) *Recipe {
		r := webRecipe(1)
		f(r)
		return r
	}
	setPath := func(p string) *Recipe { return mod(func(r *Recipe) { r.Steps[2].File.Path = p }) }
	setMode := func(m string) *Recipe { return mod(func(r *Recipe) { r.Steps[2].File.Mode = m }) }
	cases := map[string]*Recipe{
		"etc passwd":              setPath("/etc/passwd"),
		"etc fleet prefix":        setPath("/etc/fleetx/a"),
		"etc fleet itself":        setPath("/etc/fleet"),
		"other recipe":            setPath("/opt/fleet/other/a"),
		"systemd by file.put":     setPath("/etc/systemd/system/fleet-x.service"),
		"units by file.put":       setPath("/etc/fleet/web/units/fleet-web.service"),
		"units dir by file.put":   setPath("/etc/fleet/web/units"),
		"other units by file.put": setPath("/etc/fleet/units/fleet-units.service"),
		"dot dot":                 setPath("/etc/fleet/../passwd"),
		"dot":                     setPath("/etc/fleet/./a"),
		"relative":                setPath("etc/fleet/a"),
		"double slash":            setPath("/etc/fleet//a"),
		"trailing slash":          setPath("/etc/fleet/a/"),
		"newline":                 setPath("/etc/fleet/a\nb"),
		"space":                   setPath("/etc/fleet/a b"),
		"hidden":                  setPath("/etc/fleet/.a"),
		"setuid":                  setMode("4755"),
		"setgid":                  setMode("2755"),
		"sticky":                  setMode("1755"),
		"world writable":          setMode("0666"),
		"short mode":              setMode("755"),
		"bad content hash":        mod(func(r *Recipe) { r.Steps[2].File.SHA256 = sum("other") }),
		"unknown owner":           mod(func(r *Recipe) { r.Steps[2].File.Owner = "nobody" }),
		"owner before account":    mod(func(r *Recipe) { r.Steps[0], r.Steps[1] = r.Steps[1], r.Steps[0] }),
		"undeclared slot":         mod(func(r *Recipe) { r.Steps[1].File.Content = "{{secret}}"; r.Steps[1].File.SHA256 = sum("{{secret}}") }),
		"unclosed slot":           mod(func(r *Recipe) { r.Steps[1].File.Content = "{{addr"; r.Steps[1].File.SHA256 = sum("{{addr") }),
		"account name":            mod(func(r *Recipe) { r.Steps[0].Account.Name = "web" }),
		"account home":            mod(func(r *Recipe) { r.Steps[0].Account.Home = "/home/web" }),
		"unit name":               mod(func(r *Recipe) { r.Steps[4].Unit.Name = "web.service" }),
		"unit name path":          mod(func(r *Recipe) { r.Steps[4].Unit.Name = "fleet-../x.service" }),
		"unit user root":          mod(func(r *Recipe) { r.Steps[4].Unit.User = "root" }),
		"exec outside":            mod(func(r *Recipe) { r.Steps[4].Unit.Exec[0] = "/bin/sh" }),
		"exec other recipe":       mod(func(r *Recipe) { r.Steps[4].Unit.Exec[0] = "/opt/fleet/other/x" }),
		"exec arg newline":        mod(func(r *Recipe) { r.Steps[4].Unit.Exec[1] = "a\nExecStartPre=/bin/sh" }),
		"env newline":             mod(func(r *Recipe) { r.Steps[4].Unit.Environment[0].Value = "a\n[Service]" }),
		"description newline":     mod(func(r *Recipe) { r.Steps[4].Unit.Description = "a\nUser=root" }),
		"credentials":             mod(func(r *Recipe) { r.Steps[4].Unit.Credentials = []string{"x"} }),
		"restart policy":          mod(func(r *Recipe) { r.Steps[4].Unit.Restart = "on-abort" }),
		"enable foreign unit":     mod(func(r *Recipe) { r.Steps[5].Name = "fleet-other.service" }),
		"enable sshd":             mod(func(r *Recipe) { r.Steps[5].Name = "ssh.service" }),
		"two fields":              mod(func(r *Recipe) { r.Steps[5].File = r.Steps[1].File }),
		"unknown action":          mod(func(r *Recipe) { r.Steps[5].Action = "pkg.install" }),
		"repeated id":             mod(func(r *Recipe) { r.Steps[1].ID = "s0" }),
		"bad class":               mod(func(r *Recipe) { r.Class = "GPU" }),
		"version zero":            mod(func(r *Recipe) { r.Version = 0 }),
		"format":                  mod(func(r *Recipe) { r.Format = 2 }),
		"cidr not masked":         mod(func(r *Recipe) { r.Values[0].CIDR = "192.0.2.1/24" }),
		"suffix bad":              mod(func(r *Recipe) { r.Values[2].Suffix = "example.com." }),
		"port with params":        mod(func(r *Recipe) { r.Values[1].CIDR = "192.0.2.0/24" }),
		"repeated value":          mod(func(r *Recipe) { r.Values[1].Name = "addr" }),
		"same path twice":         mod(func(r *Recipe) { r.Steps[3].File.Path = r.Steps[2].File.Path }),
		// Each recipe owns only its own files, accounts and units.
		"etc fleet shared":       setPath("/etc/fleet/a"),
		"etc fleet other recipe": setPath("/etc/fleet/other/a"),
		"etc fleet prefix name":  setPath("/etc/fleet/webx/a"),
		"opt fleet prefix name":  setPath("/opt/fleet/webx/a"),
		"other account":          mod(func(r *Recipe) { r.Steps[0].Account.Name = "fleet-other" }),
		"account prefix name":    mod(func(r *Recipe) { r.Steps[0].Account.Name = "fleet-webx" }),
		"account bad suffix":     mod(func(r *Recipe) { r.Steps[0].Account.Name = "fleet-web-" }),
		"account too long":       mod(func(r *Recipe) { r.Steps[0].Account.Name = "fleet-web-" + strings.Repeat("a", 23) }),
		"other home":             mod(func(r *Recipe) { r.Steps[0].Account.Home = "/var/lib/fleet/other" }),
		"shared home":            mod(func(r *Recipe) { r.Steps[0].Account.Home = "/var/lib/fleet" }),
		"other unit":             mod(func(r *Recipe) { r.Steps[4].Unit.Name = "fleet-other.service" }),
		"unit prefix name":       mod(func(r *Recipe) { r.Steps[4].Unit.Name = "fleet-webx.service" }),
		"unit other type":        mod(func(r *Recipe) { r.Steps[4].Unit.Name = "fleet-web.socket" }),
		"recipe name hyphen":     mod(func(r *Recipe) { r.Name = "web-a" }),
		"recipe name too long":   mod(func(r *Recipe) { r.Name = strings.Repeat("a", 17) }),
		// A trailing backslash would continue a unit line onto the next.
		"description backslash": mod(func(r *Recipe) { r.Steps[4].Unit.Description = `a\` }),
		"exec arg backslash":    mod(func(r *Recipe) { r.Steps[4].Unit.Exec[1] = `a\` }),
		"env backslash":         mod(func(r *Recipe) { r.Steps[4].Unit.Environment[0].Value = `a\` }),
		"json slot bare":        mod(func(r *Recipe) { setContent(r, 3, `{"port":{{port}}}`) }),
	}
	for name, rec := range cases {
		if _, err := Parse(encode(t, rec)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// One past the largest version, written as text so the test also builds where int is 32 bits.
	big := bytes.Replace(encode(t, webRecipe(1)), []byte(`"version":1,`), []byte(`"version":2147483648,`), 1)
	if !bytes.Contains(big, []byte(`"version":2147483648,`)) {
		t.Fatal("version not replaced")
	}
	if _, err := Parse(big); err == nil {
		t.Error("version too large: parsed")
	}
	for name, s := range map[string]string{
		"unknown field":   `{"format":1,"name":"a","class":"gpu","version":1,"values":[],"steps":[],"x":1}`,
		"duplicate field": `{"format":1,"name":"a","name":"b","class":"gpu","version":1,"values":[],"steps":[]}`,
		"wrong case":      `{"Format":1,"name":"a","class":"gpu","version":1,"values":[],"steps":[]}`,
		"trailing":        `{"format":1,"name":"a","class":"gpu","version":1,"values":[],"steps":[]} {}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := Parse(encode(t, webRecipe(1))); err != nil {
		t.Fatalf("good recipe: %v", err)
	}
	// Names with a suffix, a home below the recipe's own, the largest version and a backslash
	// inside a field are all fine.
	ok := mod(func(r *Recipe) {
		r.Version = 1<<31 - 1
		r.Steps[0].Account = &AccountSpec{Name: "fleet-web-worker", Home: "/opt/fleet/web/home"}
		r.Steps[1].File.Owner = "fleet-web-worker"
		r.Steps[4].Unit.Name = "fleet-web-worker.service"
		r.Steps[4].Unit.User = "fleet-web-worker"
		r.Steps[4].Unit.Description = `a\b`
		r.Steps[5].Name = "fleet-web-worker.service"
		r.Steps[6].Name = "fleet-web-worker.service"
	})
	if _, err := Parse(encode(t, ok)); err != nil {
		t.Fatalf("suffixed names: %v", err)
	}
}

func setContent(r *Recipe, i int, c string) {
	r.Steps[i].File.Content = c
	r.Steps[i].File.SHA256 = sum(c)
}

func TestContentHash(t *testing.T) {
	r := webRecipe(1)
	c := r.Steps[1].File.Content
	r.Steps[1].File.SHA256 = sum(c)
	if _, err := Parse(encode(t, r)); err != nil {
		t.Fatalf("matching sha256 refused: %v", err)
	}
	for _, bad := range []string{strings.ToUpper(sum(c)), sum(c)[:63], "", sum(c + "\n")} {
		r.Steps[1].File.SHA256 = bad
		if _, err := Parse(encode(t, r)); err == nil {
			t.Errorf("sha256 %q parsed", bad)
		}
	}
}

func TestJSONSlots(t *testing.T) {
	decl := map[string]ValueDecl{"port": {Name: "port", Type: TypePort}, "host": {Name: "host", Type: TypeHostnameUnderSuffix, Suffix: "example.net"}}
	for _, c := range []string{
		`{"port":"{{port}}"}`,
		`{"a":"x{{port}}y","b":["{{host}}"]}`,
		`{"a":"\"{{port}}"}`,        // after an escaped quote, still inside the string
		`{"a":"\\{{port}}"}`,        // after an escaped backslash
		`{"a":"}"}{"b":"{{port}}"}`, // braces inside strings do not count
	} {
		if _, err := parseTemplate(TemplateJSON, c, decl); err != nil {
			t.Errorf("%s: %v", c, err)
		}
	}
	for _, c := range []string{
		`{"port":{{port}}}`,
		`{{{port}}:1}`,
		`{"a":"x"{{port}}}`,
		`{"a":"\{{port}}"}`,  // the value would finish an escape
		`{"a":"\\"}{{port}}`, // an escaped backslash, then the string ends
		`[{{port}}, "{{host}}"]`,
	} {
		if _, err := parseTemplate(TemplateJSON, c, decl); err == nil {
			t.Errorf("%s: parsed", c)
		}
	}
	tp, _ := parseTemplate(TemplateJSON, `{"h":"{{host}}"}`, decl)
	out, err := tp.render(map[string]string{"host": "a\"\n<b>"})
	if err != nil || string(out) != `{"h":"a\"\n\u003cb\u003e"}` {
		t.Fatalf("render %s %v", out, err)
	}
	var v map[string]string
	if json.Unmarshal(out, &v) != nil || v["h"] != "a\"\n<b>" {
		t.Fatalf("not one string: %s", out)
	}
}

func TestUnprivileged(t *testing.T) {
	r := newRig(t)
	r.sys.unprivileged = true
	e := r.engine(nil)
	if e.Advertise() {
		t.Fatal("advertised while not root")
	}
	args := r.args(encode(t, webRecipe(1)), goodValues)
	_, rerr := e.Apply(context.Background(), Request{Seq: 5, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeUnsupported)
	r.untouched()
	if b, _ := r.dir.ReadRecipeState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	if _, err := os.Stat(r.dir.RecipeLockPath()); err == nil {
		t.Fatal("lock file made")
	}
	// The seq was not spent and no version floor was set.
	r.sys.unprivileged = false
	if _, rerr := e.Apply(context.Background(), Request{Seq: 5, Args: args}, nil); rerr != nil {
		t.Fatalf("after: %+v", rerr)
	}
}

// A daemon that did not find itself under the full sandbox neither advertises nor applies, and
// refuses before the seq or the state is touched.
func TestUnsandboxed(t *testing.T) {
	r := newRig(t)
	r.unsandboxed = true
	e := r.engine(nil)
	if e.Advertise() {
		t.Fatal("advertised without the full sandbox")
	}
	args := r.args(encode(t, webRecipe(1)), goodValues)
	_, rerr := e.Apply(context.Background(), Request{Seq: 5, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeUnsupported)
	r.untouched()
	if b, _ := r.dir.ReadRecipeState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	if _, err := os.Stat(r.dir.RecipeLockPath()); err == nil {
		t.Fatal("lock file made")
	}
	// The check is made at each call, so the same engine applies once the sandbox is whole, and
	// refuses again when it no longer is (a mount that appeared later, say).
	r.unsandboxed = false
	if r.sys.refreshes != 0 {
		t.Fatal("a refused apply took a snapshot")
	}
	if !e.Advertise() {
		t.Fatal("not advertised under the full sandbox")
	}
	if _, rerr := e.Apply(context.Background(), Request{Seq: 5, Args: args}, nil); rerr != nil {
		t.Fatalf("after: %+v", rerr)
	}
	if r.sys.refreshes != 1 {
		t.Fatalf("an apply took %d snapshots", r.sys.refreshes)
	}
	r.unsandboxed = true
	before, _ := r.dir.ReadRecipeState()
	_, rerr = e.Apply(context.Background(), Request{Seq: 6, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeUnsupported)
	if after, _ := r.dir.ReadRecipeState(); string(after) != string(before) {
		t.Fatal("state changed by a refused apply")
	}
	// No check at all is no sandbox.
	cfg := r.engine(nil).cfg
	cfg.Sandboxed = nil
	if NewEngine(cfg).Advertise() {
		t.Fatal("advertised with no sandbox check")
	}
}

// An apply whose snapshot of the accounts fails stops before any step.
func TestRefreshFails(t *testing.T) {
	r := newRig(t)
	r.sys.failOn = "Refresh"
	_, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeStateError)
	r.untouched()
	if len(r.events) != 0 {
		t.Fatalf("a step ran: %v", r.events)
	}
}

func TestExistingDirsKept(t *testing.T) {
	r := newRig(t)
	for d, m := range map[string]os.FileMode{"etc/fleet": 0o700, "etc/fleet/web": 0o750, "opt/fleet": 0o711} {
		os.MkdirAll(filepath.Join(r.root, d), 0o700)
		os.Chmod(filepath.Join(r.root, d), m)
	}
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	if rerr != nil || !res.Done {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	for d, m := range map[string]os.FileMode{"etc/fleet": 0o700, "etc/fleet/web": 0o750, "opt/fleet": 0o711, "opt/fleet/web": 0o755} {
		if fi, _ := os.Stat(filepath.Join(r.root, d)); fi.Mode().Perm() != m {
			t.Errorf("%s: mode %v, want %v", d, fi.Mode().Perm(), m)
		}
	}
	// A group-writable directory is refused, not tightened.
	r = newRig(t)
	os.MkdirAll(filepath.Join(r.root, "etc/fleet"), 0o700)
	os.Chmod(filepath.Join(r.root, "etc/fleet"), 0o770)
	res, _ = r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	if !strings.Contains(statuses(res), "failed:unsafe_directory") {
		t.Fatalf("group-writable: %s", statuses(res))
	}
	if fi, _ := os.Stat(filepath.Join(r.root, "etc/fleet")); fi.Mode().Perm() != 0o770 {
		t.Fatalf("mode changed to %v", fi.Mode().Perm())
	}
}

func TestEscape(t *testing.T) {
	for _, v := range []string{"a\nb", "a b", "a#b", "a\"b", "a$b", "a/b", "a=b", "a;b", "a\x00b"} {
		if _, err := escape(TemplateConf, v); err == nil {
			t.Errorf("conf slot took %q", v)
		}
	}
	got, err := escape(TemplateJSON, "a\"b\\c\n</")
	if err != nil || got != `a\"b\\c\n\u003c/` {
		t.Fatalf("json escape: %q %v", got, err)
	}
}

func TestSymlinks(t *testing.T) {
	for _, tc := range []struct{ name, link, want string }{
		{"directory in path", "etc/fleet", "symlink"},
		{"fixed component", "opt", "symlink"},
		{"the file itself", "etc/fleet/web/web.conf", "symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			outside := t.TempDir()
			link := filepath.Join(r.root, tc.link)
			os.RemoveAll(link)
			os.MkdirAll(filepath.Dir(link), 0o755)
			target := outside
			if strings.HasSuffix(tc.link, ".conf") {
				target = filepath.Join(outside, "victim")
				os.WriteFile(target, []byte("keep"), 0o644)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
			refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
			if !strings.Contains(statuses(res), "failed:"+tc.want) {
				t.Fatalf("statuses %s", statuses(res))
			}
			entries, _ := os.ReadDir(outside)
			for _, e := range entries {
				if e.Name() != "victim" {
					t.Fatalf("wrote through a link: %s", e.Name())
				}
			}
			if b, _ := os.ReadFile(filepath.Join(outside, "victim")); tc.link == "etc/fleet/web/web.conf" && string(b) != "keep" {
				t.Fatal("link target changed")
			}
		})
	}
}

func TestUnsafeTree(t *testing.T) {
	r := newRig(t)
	os.Mkdir(filepath.Join(r.root, "etc/fleet"), 0o777)
	os.Chmod(filepath.Join(r.root, "etc/fleet"), 0o777)
	res, _ := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	if !strings.Contains(statuses(res), "failed:unsafe_directory") {
		t.Fatalf("world-writable parent: %s", statuses(res))
	}

	r = newRig(t)
	os.MkdirAll(filepath.Join(r.root, "etc/fleet/web/web.conf"), 0o755)
	res, _ = r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	if !strings.Contains(statuses(res), "failed:not_regular") {
		t.Fatalf("directory at file path: %s", statuses(res))
	}

	// A missing fixed root (/etc) is not made.
	r = newRig(t)
	for _, d := range []string{"etc/systemd/system", "etc/systemd", "etc"} {
		os.Remove(filepath.Join(r.root, d))
	}
	res, _ = r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	if !strings.Contains(statuses(res), "failed:missing_parent") {
		t.Fatalf("missing /etc: %s", statuses(res))
	}
	if _, err := os.Stat(filepath.Join(r.root, "etc")); err == nil {
		t.Fatal("made a fixed root")
	}

	// A file that is setuid on disk is replaced with the recipe's mode.
	r = newRig(t)
	e := r.engine(nil)
	r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	p := filepath.Join(r.root, "opt/fleet/web/bin/web")
	if err := os.Chmod(p, 0o4755); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode()&os.ModeSetuid == 0 {
		t.Skip("this file system does not keep a setuid bit set by an ordinary user")
	}
	res, _ = r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	if fi, _ := os.Stat(p); fi.Mode()&os.ModeSetuid != 0 || res.Steps[2].Status != proto.StepChanged {
		t.Fatalf("setuid bit kept: %v", fi.Mode())
	}
}

func TestAccountMismatch(t *testing.T) {
	for name, a := range map[string]Account{
		"login shell":   {Name: "fleet-web", UID: 500, GID: 500, Group: "fleet-web", Home: "/var/lib/fleet/web", Shell: "/bin/bash"},
		"other home":    {Name: "fleet-web", UID: 500, GID: 500, Group: "fleet-web", Home: "/home/web", Shell: "/usr/sbin/nologin"},
		"in a group":    {Name: "fleet-web", UID: 500, GID: 500, Group: "fleet-web", Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin", Groups: []string{"sudo"}},
		"uid 0":         {Name: "fleet-web", UID: 0, GID: 500, Group: "fleet-web", Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin"},
		"gid 0":         {Name: "fleet-web", UID: 500, GID: 0, Group: "fleet-web", Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin"},
		"other primary": {Name: "fleet-web", UID: 500, GID: 100, Group: "users", Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin"},
		"shared gid":    {Name: "fleet-web", UID: 500, GID: 500, Group: "", Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin"},
	} {
		r := newRig(t)
		r.sys.accounts["fleet-web"] = a
		res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
		refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
		if statuses(res) != "failed:account_mismatch" {
			t.Fatalf("%s: %s", name, statuses(res))
		}
		if fmt.Sprint(r.sys.accounts["fleet-web"]) != fmt.Sprint(a) || len(r.events) != 0 {
			t.Fatalf("%s: account changed", name)
		}
	}
}

func TestSystemFailure(t *testing.T) {
	r := newRig(t)
	r.sys.failOn = "RestartUnit"
	e := r.engine(nil)
	res, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	if !strings.HasSuffix(statuses(res), "failed:system") || res.Done {
		t.Fatalf("statuses %s", statuses(res))
	}
	r.sys.failOn = ""
	res, rerr = r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	if rerr != nil || !strings.HasSuffix(statuses(res), "unchanged changed") {
		t.Fatalf("rerun after a failed restart: %v %s", rerr, statuses(res))
	}
}

// A failing step logs its index, id, action and real error at error level, on one line however
// many lines the command wrote to standard error; the result carries the word only.
func TestStepFailureLog(t *testing.T) {
	r := newRig(t)
	var buf bytes.Buffer
	r.sys.failOn = "RestartUnit"
	e := r.engine(nil)
	e.cfg.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	res, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	if strings.Contains(rerr.Message, "fake") || !strings.HasSuffix(statuses(res), "failed:system") {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	line := strings.TrimSuffix(buf.String(), "\n")
	for _, want := range []string{"level=ERROR", `msg="recipe step failed"`, "recipe=web", "index=", "step=", "action=",
		"word=system", `err="fake failure"`} {
		if !strings.Contains(line, want) {
			t.Fatalf("log %q lacks %q", line, want)
		}
	}

	// A command's standard error that tries to forge a second log line stays on one.
	buf.Reset()
	r.sys.failErr = &cmdrun.ExitError{Name: "launchctl", Code: 5, Stderr: "first\nlevel=INFO msg=forged\x1b[2J"}
	_, rerr = r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	out := buf.String()
	if strings.Count(out, "\n") != 1 || strings.Contains(out, "\x1b") || !strings.Contains(out, "first | level=INFO msg=forged?[2J") {
		t.Fatalf("log %q", out)
	}
}

// A step that runs out of time fails with "timeout", not with the error of the command killed at
// the deadline, and nothing after it runs.
func TestStepTimeout(t *testing.T) {
	r := newRig(t)
	r.sys.hang = true
	e := r.engine(nil)
	e.cfg.StepTimeout = 50 * time.Millisecond
	res, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	if !strings.HasSuffix(statuses(res), "failed:timeout") || res.Done {
		t.Fatalf("statuses %s", statuses(res))
	}
}

// One account step runs useradd's unit and then the snapshot helper's. Each at its worst, killed
// at its start limit and then hard, must end inside the step's time, with time to spare for the
// commands around them, so a step that cannot finish fails with "timeout" and leaves no unit
// running under its fixed name. The helper must also end inside the minute the facts give it.
func TestAccountStepFitsItsTime(t *testing.T) {
	step := NewEngine(Config{}).cfg.StepTimeout
	if got := snapshot.Worst(AccountUnitTimeout) + snapshot.Worst(snapshot.Timeout); got+10*time.Second > step {
		t.Fatalf("an account step may take %v of %v", got, step)
	}
	if snapshot.Worst(snapshot.Timeout)+10*time.Second > time.Minute {
		t.Fatalf("the helper may take %v", snapshot.Worst(snapshot.Timeout))
	}
	// systemd kills a unit that ran out of time well inside the 30 seconds Stop gives systemctl.
	if 2*snapshot.StopTimeout > 15*time.Second {
		t.Fatalf("stop timeout %v", snapshot.StopTimeout)
	}
}

// unreadableRecipe writes one file the daemon cannot read back once written: mode 0200, as a file
// given to an account with no read bit for its owner's group or others is to a root daemon
// without CAP_DAC_OVERRIDE.
func unreadableRecipe() *Recipe {
	rec := webRecipe(1)
	rec.Steps = []Step{file("/etc/fleet/web/secret.conf", "0200", "root", TemplateNone, "token\n")}
	rec.Steps[0].ID = "s0"
	return rec
}

func TestUnreadableFileFingerprint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	r := newRig(t)
	e := r.engine(nil)
	p := filepath.Join(r.root, "etc/fleet/web/secret.conf")
	res, rerr := r.apply(e, r.args(encode(t, unreadableRecipe()), goodValues))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("first apply: %v %s", rerr, statuses(res))
	}
	if _, err := os.Open(p); err == nil {
		t.Fatal("the test file is readable; the case is not covered")
	}
	// Unchanged by its fingerprint, with no read.
	res, rerr = r.apply(e, r.args(encode(t, unreadableRecipe()), goodValues))
	if rerr != nil || statuses(res) != "unchanged" {
		t.Fatalf("second apply: %v %s", rerr, statuses(res))
	}
	// Any change to the file (here a write of the same size) moves its change time, so it is
	// written again.
	if err := os.WriteFile(p, []byte("TOKEN\n"), 0o200); err != nil {
		t.Fatal(err)
	}
	res, rerr = r.apply(e, r.args(encode(t, unreadableRecipe()), goodValues))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("after tampering: %v %s", rerr, statuses(res))
	}
	os.Chmod(p, 0o600)
	if b, _ := os.ReadFile(p); string(b) != "token\n" {
		t.Fatalf("not rewritten: %q", b)
	}
	os.Chmod(p, 0o200)
	// With no fingerprint kept (state lost, or from before), it is written again too.
	b, _ := r.dir.ReadRecipeState()
	var st stateFile
	json.Unmarshal(b, &st)
	if len(st.Recipes["web"].Files) != 1 {
		t.Fatalf("fingerprint not kept: %s", b)
	}
	rs := st.Recipes["web"]
	rs.Files = nil
	st.Recipes["web"] = rs
	b, _ = json.Marshal(st)
	if err := r.dir.WriteRecipeState(b); err != nil {
		t.Fatal(err)
	}
	res, rerr = r.apply(e, r.args(encode(t, unreadableRecipe()), goodValues))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("no fingerprint: %v %s", rerr, statuses(res))
	}
	res, rerr = r.apply(e, r.args(encode(t, unreadableRecipe()), goodValues))
	if rerr != nil || statuses(res) != "unchanged" {
		t.Fatalf("after the rewrite: %v %s", rerr, statuses(res))
	}
}

func TestDamagedFingerprints(t *testing.T) {
	good := sum("x")
	for _, files := range []string{
		`{"/etc/fleet/web/a":"nonsense"}`,
		`{"etc/fleet/web/a":"1:2:3.000000000:4:644:0:0:` + good + `"}`,
		`{"/etc/fleet/web/../a":"1:2:3.000000000:4:644:0:0:` + good + `"}`,
		`{"/etc/fleet/web/a":"1:2:3.0:4:644:0:0:` + good + `"}`,
	} {
		r := newRig(t)
		s := `{"version":1,"seq":1,"recipes":{"web":{"version":1,"hash":"` + sum("h") + `","step":0,"files":` + files + `}}}`
		if err := r.dir.WriteRecipeState([]byte(s)); err != nil {
			t.Fatal(err)
		}
		_, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
		refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeStateError)
		r.untouched()
	}
	// The same state with a well-formed fingerprint is accepted.
	r := newRig(t)
	s := `{"version":1,"seq":1,"recipes":{"web":{"version":1,"hash":"` + sum("h") + `","step":0,"files":{"/etc/fleet/web/a":"1:2:3.000000000:4:644:0:0:` + good + `"}}}}`
	if err := r.dir.WriteRecipeState([]byte(s)); err != nil {
		t.Fatal(err)
	}
	r.seq = 1
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatalf("good fingerprint refused: %+v", rerr)
	}
}

func TestLinkFailure(t *testing.T) {
	r := newRig(t)
	r.sys.failOn = "LinkUnit"
	e := r.engine(nil)
	res, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	if !strings.HasSuffix(statuses(res), "failed:system") || len(res.Steps) != 5 {
		t.Fatalf("statuses %s", statuses(res))
	}
	r.sys.failOn = ""
	res, rerr = r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	if rerr != nil || !res.Done || res.Steps[4].Status != proto.StepChanged {
		t.Fatalf("rerun: %v %s", rerr, statuses(res))
	}
}

func TestUnitExists(t *testing.T) {
	r := newRig(t)
	// A unit of the same name that is not the recipe's link: left alone, the step fails.
	r.sys.links["fleet-web.service"] = "/usr/lib/systemd/system/fleet-web.service"
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
	if !strings.HasSuffix(statuses(res), "failed:unit_exists") {
		t.Fatalf("statuses %s", statuses(res))
	}
	if r.sys.links["fleet-web.service"] != "/usr/lib/systemd/system/fleet-web.service" || indexOf(r.events, "reload") >= 0 {
		t.Fatalf("other unit touched: %v %v", r.sys.links, r.events)
	}
}

type crash struct{ point string }

// TestCrashConverges kills an apply at every point where it can stop (before and after each step,
// inside each file write, after each system change), then applies again, and checks that the
// machine ends as a clean apply leaves it, with the unit restarted after the last change.
func TestCrashConverges(t *testing.T) {
	ref := newRig(t)
	if _, rerr := ref.apply(ref.engine(nil), ref.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	want := fmt.Sprint(ref.tree())

	for n := 1; ; n++ {
		r := newRig(t)
		calls := 0
		var point string
		hook := func(p string) {
			if calls++; calls == n {
				point = p
				panic(crash{p})
			}
		}
		r.sys.hook = hook
		crashed := func() (c bool) {
			defer func() {
				if v := recover(); v != nil {
					if _, ok := v.(crash); !ok {
						panic(v)
					}
					c = true
				}
			}()
			r.apply(r.engine(hook), r.args(encode(t, webRecipe(1)), goodValues))
			return false
		}()
		r.sys.hook = nil
		if !crashed {
			if n < 10 {
				t.Fatalf("only %d crash points", n)
			}
			break
		}
		mark := len(r.events)
		res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
		if rerr != nil || !res.Done {
			t.Fatalf("crash %d at %s: rerun %v %s", n, point, rerr, statuses(res))
		}
		if got := fmt.Sprint(r.tree()); got != want {
			t.Fatalf("crash %d at %s: tree differs\n got %s\nwant %s", n, point, got, want)
		}
		if !r.sys.enabled["fleet-web.service"] || !r.sys.active["fleet-web.service"] {
			t.Fatalf("crash %d at %s: unit not enabled and running", n, point)
		}
		// If the crashed run did not get to restart the unit, the rerun must.
		if indexOf(r.events[:mark], "restart fleet-web.service") < 0 && indexOf(r.events[mark:], "restart fleet-web.service") < 0 {
			t.Fatalf("crash %d at %s: unit never restarted: %v", n, point, r.events)
		}
		b, _ := r.dir.ReadRecipeState()
		var st stateFile
		json.Unmarshal(b, &st)
		if st.Recipes["web"].Step != len(webRecipe(1).Steps)-1 {
			t.Fatalf("crash %d at %s: state %s", n, point, b)
		}
		// A third apply finds nothing to do.
		res, _ = r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
		if statuses(res) != strings.TrimSpace(strings.Repeat("unchanged ", len(webRecipe(1).Steps))) {
			t.Fatalf("crash %d at %s: third apply %s", n, point, statuses(res))
		}
	}
}

// TestCrashBeforeRestart covers the case a rerun must catch: the config changed, then the daemon
// died before the restart step, so the rerun sees the config unchanged but must still restart.
func TestCrashBeforeRestart(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	if _, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	v2 := encode(t, webRecipe(2))
	vals := map[string]string{"addr": "192.0.2.20", "port": "8080", "host": "web1.example.com"}
	steps := 0
	func() {
		defer func() { recover() }()
		r.apply(r.engine(func(p string) {
			if p == "step" {
				if steps++; steps == 7 {
					panic(crash{p})
				}
			}
		}), r.args(v2, vals))
	}()
	restarts := r.sys.restarts
	res, rerr := r.apply(e, r.args(v2, vals))
	if rerr != nil || statuses(res) != "unchanged unchanged unchanged unchanged unchanged unchanged changed" || r.sys.restarts != restarts+1 {
		t.Fatalf("rerun %v %s", rerr, statuses(res))
	}
}

func TestConcurrentApplyRefused(t *testing.T) {
	r := newRig(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	e := r.engine(func(p string) {
		if p == "step" {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
	})
	args := r.args(encode(t, webRecipe(1)), goodValues)
	done := make(chan *proto.ResultError)
	go func() {
		_, rerr := e.Apply(context.Background(), Request{Seq: 1, Args: args}, nil)
		done <- rerr
	}()
	<-entered
	_, rerr := e.Apply(context.Background(), Request{Seq: 2, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeBusy, proto.RecipeBusy)
	// A second engine on the same state directory (a second daemon) is refused by the file lock.
	_, rerr = r.engine(nil).Apply(context.Background(), Request{Seq: 3, Args: args}, nil)
	refusedWith(t, rerr, proto.ErrCodeBusy, proto.RecipeBusy)
	close(release)
	if rerr := <-done; rerr != nil {
		t.Fatal(rerr)
	}
	// The refused commands did not spend their seq: nothing was read while they were refused.
	if _, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 2, Args: args}, nil); rerr != nil {
		t.Fatal(rerr)
	}
}

func TestInterrupted(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	steps := 0
	e := r.engine(func(p string) {
		if p == "saved" {
			if steps++; steps == 2 {
				cancel()
			}
		}
	})
	var reported []string
	data, rerr := e.Apply(ctx, Request{Seq: 1, Args: r.args(encode(t, webRecipe(1)), goodValues)}, func(name string, v int, h string, st proto.RecipeStepStatus) {
		reported = append(reported, st.Step+"="+st.Status)
	})
	refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeInterrupted)
	var res proto.RecipeApplyResult
	json.Unmarshal(data, &res)
	if len(res.Steps) != 2 || res.Done || strings.Join(reported, ",") != "s0=changed,s1=changed" {
		t.Fatalf("res %+v reported %v", res, reported)
	}
}

func TestReportsAreWellFormed(t *testing.T) {
	r := newRig(t)
	var got []proto.RecipeStepStatus
	_, rerr := r.engine(nil).Apply(context.Background(), Request{Seq: 1, Args: r.args(encode(t, webRecipe(1)), goodValues)},
		func(name string, v int, h string, st proto.RecipeStepStatus) {
			if name != "web" || v != 1 || !proto.ValidHexHash(h) {
				t.Errorf("report %s %d %s", name, v, h)
			}
			got = append(got, st)
		})
	if rerr != nil || len(got) != 7 {
		t.Fatalf("%v %d", rerr, len(got))
	}
	for _, st := range got {
		if err := st.Check(); err != nil {
			t.Errorf("%+v: %v", st, err)
		}
	}
}

func TestHostSystem(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"usr/sbin/useradd", "usr/sbin/nologin", "usr/bin/systemctl", "usr/bin/systemd-run"} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(root, p), nil, 0o755)
	}
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n# c\nfleet-web:x:998:997::/var/lib/fleet/web:/usr/sbin/nologin\n"+
		"fleet-db:x:996:995::/var/lib/fleet/db:/usr/sbin/nologin\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\nsudo:x:27:alice,fleet-web\nfleet-web:x:997:\nfleet-db:x:995:\nshare:x:995:\n"), 0o644)
	unitDir := filepath.Join(root, "etc/systemd/system")
	os.MkdirAll(unitDir, 0o755)
	if err := os.MkdirAll(filepath.Join(root, snapshot.Dir), 0o700); err != nil {
		t.Fatal(err)
	}
	// The helper is played by the runner: on its command line it takes the snapshot of root.
	var calls []string
	helperFails, useraddFails := false, false
	stopExit, isActive, isActiveExit := 0, "", 3
	const binary = "/usr/lib/fleetd/fleetd"
	snapArgv := strings.Join(snapshot.Argv("/usr/bin/systemd-run", binary), " ")
	s, err := newHostSystem(root, binary, func(_ context.Context, argv []string) ([]byte, int, error) {
		line := strings.Join(argv, " ")
		calls = append(calls, line)
		switch {
		case line == snapArgv:
			if helperFails {
				return nil, 1, nil
			}
			snap, err := snapshot.Take(root, "fleetd.service", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			return nil, 0, snapshot.Write(filepath.Join(root, snapshot.Dir), snap)
		case useraddFails && strings.Contains(line, "/usr/sbin/useradd"):
			return nil, 1, nil
		case argv[1] == "is-enabled":
			return []byte("disabled\n"), 1, nil
		case argv[1] == "stop" && strings.HasPrefix(argv[len(argv)-1], "fleet-"):
			return nil, stopExit, nil
		case argv[1] == "is-active" && argv[2] == "--":
			return []byte(isActive + "\n"), isActiveExit, nil
		}
		return nil, 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LookupAccount("root"); !errors.Is(err, errNoSnapshot) {
		t.Fatalf("lookup before a snapshot: %v", err)
	}
	ctx := context.Background()
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.LookupAccount("fleet-web")
	if err != nil || !ok || a.UID != 998 || a.GID != 997 || a.Group != "fleet-web" || a.Home != "/var/lib/fleet/web" || fmt.Sprint(a.Groups) != "[sudo]" {
		t.Fatalf("%+v %v %v", a, ok, err)
	}
	// A primary gid that two groups share names no single group.
	if a, _, _ := s.LookupAccount("fleet-db"); a.Group != "" {
		t.Fatalf("shared gid: %+v", a)
	}
	s.euid = func() int { return 1000 }
	if s.Privileged() {
		t.Fatal("privileged as uid 1000")
	}
	s.euid = func() int { return 0 }
	if !s.Privileged() {
		t.Fatal("not privileged as root")
	}
	if _, ok, _ := s.LookupAccount("fleet-none"); ok {
		t.Fatal("found a missing account")
	}
	calls = nil
	s.CreateAccount(ctx, "fleet-db", "/var/lib/fleet/db")
	s.DaemonReload(ctx)
	on, _ := s.UnitEnabled(ctx, "fleet-db.service")
	s.EnableUnit(ctx, "fleet-db.service")
	act, _ := s.UnitActive(ctx, "fleet-db.service")
	s.RestartUnit(ctx, "fleet-db.service")
	if on || !act {
		t.Fatal("unit state misread")
	}
	// useradd keeps CAP_CHOWN, and the marker that puts it out of the daemon's reach, and nothing
	// else. Drop-ins add to a capability set, so none may name more.
	if all := strings.Join(AccountUnitSandbox, "\n"); !strings.Contains(all, "CapabilityBoundingSet=CAP_CHOWN "+snapshot.MarkerCap+"\n") ||
		strings.Count(all, "CAP_") != 2 || !strings.HasSuffix(all, "\nTimeoutStartSec=55s\nTimeoutStopSec=5s") {
		t.Fatalf("useradd capabilities: %v", AccountUnitSandbox)
	}
	props := ""
	for _, p := range AccountUnitSandbox {
		props += " --property=" + p
	}
	want := []string{
		"/usr/bin/systemd-run --quiet --collect --no-ask-password --service-type=oneshot --unit=fleetd-account-fleet-db.service" +
			" --description=fleetd: make account fleet-db" + props +
			" -- /usr/sbin/useradd --system --user-group --no-create-home --no-log-init --home-dir /var/lib/fleet/db --shell /usr/sbin/nologin -- fleet-db",
		snapArgv,
		"/usr/bin/systemctl daemon-reload",
		"/usr/bin/systemctl is-enabled -- fleet-db.service",
		"/usr/bin/systemctl enable -- fleet-db.service",
		"/usr/bin/systemctl is-active --quiet -- fleet-db.service",
		"/usr/bin/systemctl restart -- fleet-db.service",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}

	// stop and disable take the unit after "--"; stop of a unit systemd has not loaded (exit 5)
	// is no error, any other failure is.
	calls = nil
	if err := s.StopUnit(ctx, "fleet-db.service"); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableUnit(ctx, "fleet-db.service"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, "\n"); got != "/usr/bin/systemctl stop -- fleet-db.service\n/usr/bin/systemctl disable -- fleet-db.service" {
		t.Fatalf("calls:\n%s", got)
	}
	stopExit = systemctlNotLoaded
	if err := s.StopUnit(ctx, "fleet-db.service"); err != nil {
		t.Fatalf("stop of an unloaded unit: %v", err)
	}
	stopExit = 1
	if err := s.StopUnit(ctx, "fleet-db.service"); err == nil {
		t.Fatal("failed stop: no error")
	}
	stopExit = 0

	// A unit is stopped when is-active prints inactive or failed (unknown on older systemd),
	// whatever the exit status; a unit waiting to restart prints activating and is not.
	for state, want := range map[string]bool{"inactive": true, "failed": true, "unknown": true,
		"active": false, "activating": false, "deactivating": false, "reloading": false, "": false} {
		isActive, calls = state, nil
		if got, err := s.UnitStopped(ctx, "fleet-db.service"); err != nil || got != want {
			t.Errorf("is-active %q: stopped %v %v", state, got, err)
		}
		if got := strings.Join(calls, " "); got != "/usr/bin/systemctl is-active -- fleet-db.service" {
			t.Fatalf("calls: %s", got)
		}
	}
	// "unknown" with any other status is not is-active's answer for an unknown unit.
	for code, want := range map[int]bool{3: true, 4: true, 0: false, 1: false} {
		isActive, isActiveExit = "unknown", code
		if got, _ := s.UnitStopped(ctx, "fleet-db.service"); got != want {
			t.Errorf("unknown, exit %d: stopped %v", code, got)
		}
	}
	isActiveExit = 3

	// A unit is linked only as systemd links it: a symbolic link to the recipe's file. The links
	// are seen as of the last snapshot.
	const p = "/etc/fleet/db/units/fleet-db.service"
	if ok, err := s.UnitLinked("fleet-db.service", p); ok || err != nil {
		t.Fatalf("missing link: %v %v", ok, err)
	}
	os.Symlink(p, filepath.Join(unitDir, "fleet-db.service"))
	if ok, _ := s.UnitLinked("fleet-db.service", p); ok {
		t.Fatal("link seen before a snapshot")
	}
	os.Symlink("/etc/fleet/x/units/fleet-db.service", filepath.Join(unitDir, "fleet-dbx.service"))
	os.WriteFile(filepath.Join(unitDir, "fleet-dby.service"), nil, 0o644)
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.UnitLinked("fleet-db.service", p); !ok || err != nil {
		t.Fatalf("link: %v %v", ok, err)
	}
	for _, u := range []string{"fleet-dbx.service", "fleet-dby.service"} {
		if _, err := s.UnitLinked(u, "/etc/fleet/db/units/"+u); !errors.Is(err, errUnitExists) {
			t.Fatalf("%s: %v", u, err)
		}
	}
	calls = nil
	s.LinkUnit(ctx, p)
	if fmt.Sprint(calls) != "[/usr/bin/systemctl link -- "+p+"]" {
		t.Fatalf("link: %v", calls)
	}
	// useradd's unit failing is CreateAccount failing, and nothing is refreshed after it.
	useraddFails = true
	calls = nil
	// Its unit is then stopped and its failed state cleared, even when ctx has ended, so a retry
	// under the same name is not blocked.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.CreateAccount(cctx, "fleet-x", "/var/lib/fleet/x"); err == nil || len(calls) != 3 ||
		calls[1] != "/usr/bin/systemctl stop -- fleetd-account-fleet-x.service" ||
		calls[2] != "/usr/bin/systemctl reset-failed -- fleetd-account-fleet-x.service" {
		t.Fatalf("a failing useradd: %v, calls %v", err, calls)
	}
	useraddFails = false
	// A helper that fails leaves no snapshot, so nothing is looked up from an old one, and its
	// unit is stopped and cleared too.
	helperFails = true
	calls = nil
	if err := s.Refresh(ctx); err == nil || fmt.Sprint(calls) != "["+snapArgv+" /usr/bin/systemctl stop -- "+snapshot.Unit+
		" /usr/bin/systemctl reset-failed -- "+snapshot.Unit+"]" {
		t.Fatalf("refresh with a failing helper: %v %v", err, calls)
	}
	if _, _, err := s.LookupAccount("root"); !errors.Is(err, errNoSnapshot) {
		t.Fatalf("lookup after a failed refresh: %v", err)
	}
	if _, err := s.UnitLinked("fleet-db.service", p); !errors.Is(err, errNoSnapshot) {
		t.Fatalf("link after a failed refresh: %v", err)
	}
	// Without systemd-run, recipes cannot make accounts, and the system is not made at all.
	os.Remove(filepath.Join(root, "usr/bin/systemd-run"))
	if _, err := newHostSystem(root, binary, nil); err == nil {
		t.Fatal("made without systemd-run")
	}
}

func TestNoTempFilesLeft(t *testing.T) {
	r := newRig(t)
	r.sys.failOn = "DaemonReload"
	r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues))
	var names []string
	for p := range r.tree() {
		if strings.Contains(p, ".fleet-tmp") || strings.Contains(p, ".fleet-dir") {
			names = append(names, p)
		}
	}
	sort.Strings(names)
	if len(names) != 0 {
		t.Fatalf("temporary files left: %v", names)
	}
}

// TestUnitPinned changes the unit file just before each time the daemon checks it against the
// recipe, which is just before each call that has systemd read it (link, reload, enable,
// restart): the step fails with unit_changed and systemd is not asked to do anything more.
func TestUnitPinned(t *testing.T) {
	p, _ := unitPath(testOS, "web", "fleet-web.service")
	for _, second := range []bool{false, true} {
		for n := 1; ; n++ {
			r := newRig(t)
			if second {
				if _, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
					t.Fatal(rerr)
				}
				// Not running: the second apply restarts it, so it checks the file there too.
				r.sys.active["fleet-web.service"] = false
			}
			pins, mark := 0, -1
			hook := func(point string) {
				if point != "pin" {
					return
				}
				if pins++; pins == n {
					mark = len(r.events)
					f := filepath.Join(r.root, p)
					b, err := os.ReadFile(f)
					if err != nil {
						t.Fatal(err)
					}
					// The same size, mode and owner: only the content tells.
					b[len(b)-2] ^= 1
					if err := os.WriteFile(f, b, 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			res, rerr := r.apply(r.engine(hook), r.args(encode(t, webRecipe(1)), goodValues))
			if mark < 0 {
				if rerr != nil || n < 3 {
					t.Fatalf("second=%v: only %d checks: %v", second, n-1, rerr)
				}
				break
			}
			if rerr == nil || rerr.Message != proto.RecipeStepFailed {
				t.Fatalf("second=%v check %d: %v %s", second, n, rerr, statuses(res))
			}
			last := res.Steps[len(res.Steps)-1]
			if last.Error != "unit_changed" {
				t.Fatalf("second=%v check %d: %+v", second, n, last)
			}
			if after := r.events[mark:]; len(after) != 0 {
				t.Fatalf("second=%v check %d: systemd was asked %v after the change", second, n, after)
			}
			// The next apply writes the file again and goes on.
			if res, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil || !res.Done {
				t.Fatalf("second=%v check %d: rerun %v", second, n, rerr)
			}
		}
	}
}

// TestUnitPinnedMissing: a unit file removed or replaced by a link after it was written is not
// handed to systemd either.
func TestUnitPinnedMissing(t *testing.T) {
	p, _ := unitPath(testOS, "web", "fleet-web.service")
	for _, how := range []string{"remove", "link", "chmod"} {
		r := newRig(t)
		done := false
		hook := func(point string) {
			if point != "pin" || done {
				return
			}
			done = true
			f := filepath.Join(r.root, p)
			switch how {
			case "remove":
				os.Remove(f)
			case "link":
				os.Rename(f, f+".x")
				os.Symlink(f+".x", f)
			case "chmod":
				os.Chmod(f, 0o664)
			}
		}
		res, rerr := r.apply(r.engine(hook), r.args(encode(t, webRecipe(1)), goodValues))
		if rerr == nil || indexOf(r.events, "link "+p) >= 0 {
			t.Fatalf("%s: %v %v", how, rerr, r.events)
		}
		if w := res.Steps[len(res.Steps)-1].Error; w != "unit_changed" && w != "symlink" {
			t.Fatalf("%s: %s", how, w)
		}
	}
}

// TestSandboxLostDuringApply: the sandbox is asked again once the apply holds its lock, and
// before each step. Lost under the lock, the apply is refused before the seq is spent; lost
// before a step, the apply stops there and nothing more is changed.
func TestSandboxLostDuringApply(t *testing.T) {
	steps := len(webRecipe(1).Steps)
	// Calls: 1 before the lock, 2 under it, then one before each step.
	for fail := 2; fail <= steps+2; fail++ {
		r := newRig(t)
		cfg := r.engine(nil).cfg
		calls := 0
		cfg.Sandboxed = func() bool { calls++; return calls < fail }
		e := NewEngine(cfg)
		data, rerr := e.Apply(context.Background(), Request{Seq: 5, Args: r.args(encode(t, webRecipe(1)), goodValues)}, nil)
		if fail == 2 {
			refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeUnsupported)
			if b, _ := r.dir.ReadRecipeState(); b != nil || r.sys.refreshes != 0 {
				t.Fatalf("refused under the lock, yet state %s, %d snapshots", b, r.sys.refreshes)
			}
			r.untouched()
			continue
		}
		if rerr == nil || rerr.Code != proto.ErrCodeFailed || rerr.Message != proto.RecipeUnsupported {
			t.Fatalf("lost before step %d: %+v", fail-3, rerr)
		}
		var res proto.RecipeApplyResult
		if err := json.Unmarshal(data, &res); err != nil || len(res.Steps) != fail-3 || res.Done {
			t.Fatalf("lost before step %d: ran %d steps (%s)", fail-3, len(res.Steps), data)
		}
		if calls != fail {
			t.Fatalf("asked %d times", calls)
		}
	}
}

// TestMarkerKept: systemd takes some capabilities out of the bounding set for some directives,
// and does so after CapabilityBoundingSet. The snapshot helper and useradd's unit both hold
// snapshot.MarkerCap to keep the daemon out, so no directive of either may take it. The helper
// checks it got the marker when it runs; useradd's unit has the same such directives as the
// helper's, so a helper that runs means useradd's unit kept the marker too.
func TestMarkerKept(t *testing.T) {
	strips := map[string][]string{
		"ProtectClock=yes":         {"CAP_SYS_TIME", "CAP_WAKE_ALARM"},
		"ProtectKernelModules=yes": {"CAP_SYS_MODULE"},
		"ProtectKernelLogs=yes":    {"CAP_SYSLOG"},
		"PrivateDevices=yes":       {"CAP_MKNOD", "CAP_SYS_RAWIO"},
	}
	stripping := func(props []string) []string {
		var out []string
		for _, p := range props {
			if caps, ok := strips[p]; ok {
				out = append(out, p)
				if slices.Contains(caps, snapshot.MarkerCap) {
					t.Errorf("%s takes %s out", p, snapshot.MarkerCap)
				}
			}
		}
		return out
	}
	if h, a := stripping(snapshot.Sandbox), stripping(AccountUnitSandbox); !slices.Equal(h, a) {
		t.Errorf("the helper's unit has %v, useradd's %v", h, a)
	}
}
