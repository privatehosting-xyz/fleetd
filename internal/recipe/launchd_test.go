package recipe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// fakeLaunchd is a Mac: the fake accounts, and launchd jobs in place of systemd units.
type fakeLaunchd struct {
	*fakeSystem
	root     string
	disabled map[string]bool
	loaded   map[string]string // label to the property list it was loaded from, as it was then
	running  map[string]bool
	// bootoutIgnored makes BootoutJob report success and leave the job loaded.
	bootoutIgnored bool
}

func newFakeLaunchd(root string, events *[]string) *fakeLaunchd {
	return &fakeLaunchd{fakeSystem: newFakeSystem(events), root: root, disabled: map[string]bool{},
		loaded: map[string]string{}, running: map[string]bool{}}
}

func (f *fakeLaunchd) JobDisabled(_ context.Context, l string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disabled[l], f.fail("JobDisabled")
}

func (f *fakeLaunchd) DisableJob(_ context.Context, l string) error {
	if err := f.fail("DisableJob"); err != nil {
		return err
	}
	f.mu.Lock()
	f.disabled[l] = true
	f.mu.Unlock()
	f.event("disable " + l)
	return nil
}

func (f *fakeLaunchd) EnableJob(_ context.Context, l string) error {
	if err := f.fail("EnableJob"); err != nil {
		return err
	}
	f.mu.Lock()
	delete(f.disabled, l)
	f.mu.Unlock()
	f.event("enable " + l)
	return nil
}

func (f *fakeLaunchd) JobState(_ context.Context, l string) (bool, bool, error) {
	if err := f.fail("JobState"); err != nil {
		return false, false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.loaded[l]
	return ok, f.running[l], nil
}

// BootstrapJob loads the job as launchd does: refused when disabled, when loaded already or when
// the file is missing, and started at once (RunAtLoad).
func (f *fakeLaunchd) BootstrapJob(_ context.Context, l string) error {
	if err := f.fail("BootstrapJob"); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(f.root, "/Library/LaunchDaemons", l+".plist"))
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disabled[l] {
		return errors.New("disabled")
	}
	if _, ok := f.loaded[l]; ok {
		return errors.New("loaded already")
	}
	f.loaded[l] = string(b)
	f.running[l] = true
	f.restarts++
	f.event("bootstrap " + l)
	return nil
}

func (f *fakeLaunchd) BootoutJob(_ context.Context, l string) error {
	if err := f.fail("BootoutJob"); err != nil {
		return err
	}
	f.mu.Lock()
	if !f.bootoutIgnored {
		delete(f.loaded, l)
		delete(f.running, l)
	}
	f.mu.Unlock()
	f.event("bootout " + l)
	return nil
}

// macRig is a rig for a Mac: /opt and /Library/LaunchDaemons only, and a darwin/arm64 engine.
type macRig struct {
	*rig
	mac *fakeLaunchd
}

func newMacRig(t *testing.T) *macRig {
	r := newRig(t)
	for _, d := range []string{"Library", "Library/LaunchDaemons"} {
		if err := os.Mkdir(filepath.Join(r.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(r.root, d), 0o755)
	}
	m := &macRig{rig: r, mac: newFakeLaunchd(r.root, &r.events)}
	m.mac.fakeSystem = r.sys
	return m
}

func (m *macRig) engine(hook func(string)) *Engine {
	e := m.rig.engine(hook)
	e.cfg.System = m.mac
	e.cfg.goos, e.cfg.goarch = "darwin", "arm64"
	return e
}

const macLabel = "xyz.privatehosting.fleet-web"
const macPlist = "/Library/LaunchDaemons/" + macLabel + ".plist"

func macRecipe(version int) *Recipe {
	steps := []Step{
		{Action: ActAccountEnsure, Account: &AccountSpec{Name: "fleet-web", Home: "/opt/fleet/web"}},
		file("/opt/fleet/web/web.conf", "0640", "fleet-web", TemplateConf, "listen {{addr}}:{{port}}\nname {{host}}\n"),
		file("/opt/fleet/web/bin/web", "0755", "root", TemplateNone, "#!/bin/sh\n"),
		{Action: ActUnitPut, Unit: &UnitSpec{
			Name: "fleet-web.service", Description: "Fleet web", User: "fleet-web",
			Exec:        []string{"/opt/fleet/web/bin/web", "--config", "/opt/fleet/web/web.conf", "</string><key>UserName</key><string>root"},
			Environment: []EnvVar{{Name: "MODE", Value: `a & "b" <c>`}, {Name: "OLLAMA_HOST", Value: "127.0.0.1:11434"}},
			Restart:     "always",
			DataDir:     true,
		}},
		{Action: ActUnitEnable, Name: "fleet-web.service"},
		{Action: ActUnitRestart, Name: "fleet-web.service"},
	}
	for i := range steps {
		steps[i].ID = fmt.Sprintf("s%d", i)
	}
	return &Recipe{
		Format: 1, Name: "web", Class: "gpu", OS: "darwin", Arch: []string{"arm64"}, Version: version,
		Values: []ValueDecl{
			{Name: "addr", Type: TypeIPv4InCIDR, CIDR: "192.0.2.0/24"},
			{Name: "port", Type: TypePort},
			{Name: "host", Type: TypeHostnameUnderSuffix, Suffix: "example.com"},
		},
		Steps: steps,
	}
}

func TestDarwinApply(t *testing.T) {
	m := newMacRig(t)
	e := m.engine(nil)
	res, rerr := m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	if rerr != nil || !res.Done {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	if got := statuses(res); got != "changed changed changed changed changed changed" {
		t.Fatalf("first apply: %s", got)
	}
	// The job is disabled before its file is first written, then enabled, then loaded.
	want := []string{"useradd fleet-web", "disable " + macLabel, "enable " + macLabel, "bootstrap " + macLabel}
	if fmt.Sprint(m.events) != fmt.Sprint(want) {
		t.Fatalf("events %v, want %v", m.events, want)
	}
	fi, err := os.Stat(filepath.Join(m.root, macPlist))
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("plist %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Join(m.root, "opt/fleet/web/data")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("data dir %v %v", fi, err)
	}
	// Nothing is written under /etc on a Mac.
	if _, err := os.Stat(filepath.Join(m.root, "etc/fleet")); !os.IsNotExist(err) {
		t.Fatalf("/etc/fleet: %v", err)
	}
	m.events = nil
	res, rerr = m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	if rerr != nil || statuses(res) != "unchanged unchanged unchanged unchanged unchanged unchanged" || len(m.events) != 0 {
		t.Fatalf("reapply %v %s %v", rerr, statuses(res), m.events)
	}
	// A stopped job is loaded again; a changed value restarts it.
	delete(m.mac.loaded, macLabel)
	delete(m.mac.running, macLabel)
	res, _ = m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	if statuses(res) != "unchanged unchanged unchanged unchanged unchanged changed" || !m.mac.running[macLabel] {
		t.Fatalf("stopped job: %s", statuses(res))
	}
	m.events = nil
	vals := map[string]string{"addr": "192.0.2.20", "port": "8080", "host": "web1.example.com"}
	res, _ = m.apply(e, m.args(encode(t, macRecipe(2)), vals))
	if statuses(res) != "unchanged changed unchanged unchanged unchanged changed" ||
		fmt.Sprint(m.events) != fmt.Sprint([]string{"bootout " + macLabel, "bootstrap " + macLabel}) {
		t.Fatalf("new value: %s %v", statuses(res), m.events)
	}
}

// The property list holds the fixed keys only; every recipe field is escaped, so none can add a
// key, and the job runs as its account under the seatbelt profile.
func TestRenderPlist(t *testing.T) {
	u := macRecipe(1).Steps[3].Unit
	b := string(renderPlist("web", u))
	for _, s := range []string{
		"<key>Label</key>\n\t<string>" + macLabel + "</string>",
		"<key>UserName</key>\n\t<string>fleet-web</string>",
		"<key>GroupName</key>\n\t<string>fleet-web</string>",
		"\t\t<string>" + seatbelt.SandboxExec + "</string>\n\t\t<string>-p</string>\n",
		"\t\t<string>/opt/fleet/web/bin/web</string>",
		"&lt;/string&gt;&lt;key&gt;UserName&lt;/key&gt;&lt;string&gt;root",
		"<key>MODE</key>\n\t\t<string>a &amp; &quot;b&quot; &lt;c&gt;</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<key>WorkingDirectory</key>\n\t<string>/</string>",
	} {
		if !strings.Contains(b, s) {
			t.Errorf("missing %q in\n%s", s, b)
		}
	}
	if n := strings.Count(b, "<key>UserName</key>"); n != 1 {
		t.Fatalf("%d UserName keys", n)
	}
	var keys []string
	for _, line := range strings.Split(b, "\n") {
		if k, ok := strings.CutPrefix(line, "\t<key>"); ok {
			keys = append(keys, strings.TrimSuffix(k, "</key>"))
		}
	}
	if fmt.Sprint(keys) != "[Label UserName GroupName ProgramArguments EnvironmentVariables RunAtLoad KeepAlive WorkingDirectory Umask]" {
		t.Fatalf("keys %v", keys)
	}
	for restart, want := range map[string]string{
		"no":         "<key>KeepAlive</key>\n\t<false/>",
		"on-failure": "<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>",
	} {
		v := *u
		v.Restart = restart
		if !strings.Contains(string(renderPlist("web", &v)), want) {
			t.Errorf("restart %s", restart)
		}
	}
	// The XML is well formed: the profile's quotes and parentheses are escaped too.
	if strings.Contains(strings.SplitN(b, "<dict>", 2)[1], `"`) {
		t.Fatal("unescaped quote")
	}
}

// The loader accepts every property list renderPlist writes, and loads it exactly as written,
// less the comment.
func TestRenderPlistPassesLoader(t *testing.T) {
	for _, restart := range []string{"no", "on-failure", "always"} {
		v := *macRecipe(1).Steps[3].Unit
		v.Restart = restart
		b := renderPlist("web", &v)
		canon, word := loader.Check(b, macLabel)
		if word != "" {
			t.Fatalf("restart %s: refused %s", restart, word)
		}
		lines := strings.Split(string(b), "\n")
		want := strings.Join(append(lines[:2:2], lines[3:]...), "\n")
		if !strings.HasPrefix(lines[2], "<!-- ") || string(canon) != want {
			t.Fatalf("restart %s:\n%s\nwant\n%s", restart, canon, want)
		}
		if lbl, ok := loader.UnitLabel(v.Name); !ok || lbl != macLabel {
			t.Fatalf("label %q %v", lbl, ok)
		}
	}
}

// TestLoaderRulesAgree: the loader checks a job's program, user and environment names by the
// rules the recipe package checks a unit by; a unit one allows the other allows, and one it
// refuses the other refuses.
func TestLoaderRulesAgree(t *testing.T) {
	if loader.OptRoot != rootOpt || loader.DataName != dataName || loader.MaxPathLen != MaxPathLen ||
		loader.MaxPathDepth != MaxPathDepth || loader.MaxAccountLen != maxAccountLen ||
		loader.MinAccountID != macMinID || loader.MaxAccountID != macMaxID {
		t.Fatal("the loader's limits differ from the recipe package's")
	}
	long := strings.Repeat("a", 120)
	for _, exec := range []string{"/opt/fleet/web/bin/web", "/opt/fleet/web/web", "/opt/fleet/web", "/opt/fleet/web/",
		"/opt/fleet/web/data", "/opt/fleet/web/data/x", "/opt/fleet/web/datax/x", "/opt/fleet/other/x", "/opt/fleet/webx/x",
		"/bin/sh", "opt/fleet/web/x", "-p", "-f", "/opt/fleet/web/../x", "/opt/fleet/web/./x", "/opt/fleet/web//x",
		"/opt/fleet/web/.x", "/opt/fleet/web/x y", "/opt/fleet/web" + strings.Repeat("/d", 13),
		"/opt/fleet/web" + strings.Repeat("/d", 14), "/opt/fleet/web/" + long + "/" + long + "/" + long + "/" + long,
		"/opt/fleet/web" + strings.Repeat("/"+long, 5)} {
		v := *macRecipe(1).Steps[3].Unit
		v.Exec = append([]string{exec}, v.Exec[1:]...)
		agree(t, "exec "+exec, &v, v.check("darwin", "web", map[string]bool{v.User: true}) == nil)
	}
	for _, user := range []string{"fleet-web", "fleet-web-db", "fleet-web-a-b", "fleet-web-", "fleet-web--a", "fleet-webx",
		"fleet-other", "root", "daemon", "fleet-web-" + strings.Repeat("a", 22), "fleet-web-" + strings.Repeat("a", 23),
		"fleet-web-A"} {
		v := *macRecipe(1).Steps[3].Unit
		v.User = user
		acct := &AccountSpec{Name: user, Home: "/opt/fleet/web"}
		ok := acct.check("darwin", "web") == nil && v.check("darwin", "web", map[string]bool{user: true}) == nil
		agree(t, "user "+user, &v, ok)
	}
	for _, name := range []string{"MODE", "_X", "A1", "DYLD_INSERT_LIBRARIES", "DYLD_", "X_DYLD_", "mode", "1A", "A-B",
		strings.Repeat("A", 64), strings.Repeat("A", 65)} {
		v := *macRecipe(1).Steps[3].Unit
		v.Environment = []EnvVar{{Name: name, Value: "1"}}
		agree(t, "env "+name, &v, v.check("darwin", "web", map[string]bool{v.User: true}) == nil)
	}
}

func agree(t *testing.T, what string, v *UnitSpec, recipeOK bool) {
	t.Helper()
	_, word := loader.Check(renderPlist("web", v), macLabel)
	if (word == "") != recipeOK {
		t.Errorf("%s: recipe allows it %v, loader refuses it with %q", what, recipeOK, word)
	}
}

// TestDarwinCrashConverges kills an apply at every point and applies again: the machine ends as a
// clean apply leaves it, the job loaded from the file the recipe says.
func TestDarwinCrashConverges(t *testing.T) {
	ref := newMacRig(t)
	if _, rerr := ref.apply(ref.engine(nil), ref.args(encode(t, macRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	want := fmt.Sprint(ref.tree())
	for n := 1; ; n++ {
		m := newMacRig(t)
		calls := 0
		var point string
		hook := func(p string) {
			if calls++; calls == n {
				point = p
				panic(crash{p})
			}
		}
		m.sys.hook = hook
		crashed := func() (c bool) {
			defer func() {
				if v := recover(); v != nil {
					if _, ok := v.(crash); !ok {
						panic(v)
					}
					c = true
				}
			}()
			m.apply(m.engine(hook), m.args(encode(t, macRecipe(1)), goodValues))
			return false
		}()
		m.sys.hook = nil
		if !crashed {
			if n < 10 {
				t.Fatalf("only %d crash points", n)
			}
			break
		}
		res, rerr := m.apply(m.engine(nil), m.args(encode(t, macRecipe(1)), goodValues))
		if rerr != nil || !res.Done {
			t.Fatalf("crash %d at %s: rerun %v %s", n, point, rerr, statuses(res))
		}
		if got := fmt.Sprint(m.tree()); got != want {
			t.Fatalf("crash %d at %s: tree differs\n got %s\nwant %s", n, point, got, want)
		}
		plist, _ := os.ReadFile(filepath.Join(m.root, macPlist))
		if m.mac.disabled[macLabel] || !m.mac.running[macLabel] || m.mac.loaded[macLabel] != string(plist) {
			t.Fatalf("crash %d at %s: job not enabled and running from its file", n, point)
		}
		res, _ = m.apply(m.engine(nil), m.args(encode(t, macRecipe(1)), goodValues))
		if statuses(res) != "unchanged unchanged unchanged unchanged unchanged unchanged" {
			t.Fatalf("crash %d at %s: third apply %s", n, point, statuses(res))
		}
	}
}

// A property list changed after unit.put wrote it is never loaded.
func TestDarwinPlistChanged(t *testing.T) {
	m := newMacRig(t)
	e := m.engine(nil)
	m.sys.hook = func(p string) {
		if p == "enable "+macLabel {
			os.WriteFile(filepath.Join(m.root, macPlist), []byte("<plist>evil</plist>"), 0o644)
		}
	}
	res, rerr := m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	if rerr == nil || !strings.HasSuffix(statuses(res), "failed:unit_changed") || len(m.mac.loaded) != 0 {
		t.Fatalf("%v %s %v", rerr, statuses(res), m.mac.loaded)
	}
}

func macRemoveRecipe(version int) *Recipe {
	r := macRecipe(version)
	r.Steps = []Step{{ID: "rm", Action: ActUnitRemove, Name: "fleet-web.service"}}
	r.Values = nil
	return r
}

func TestDarwinRemove(t *testing.T) {
	m := newMacRig(t)
	e := m.engine(nil)
	if _, rerr := m.apply(e, m.args(encode(t, macRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	m.events = nil
	res, rerr := m.apply(e, m.args(encode(t, macRemoveRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	if fmt.Sprint(m.events) != fmt.Sprint([]string{"disable " + macLabel, "bootout " + macLabel}) {
		t.Fatalf("events %v", m.events)
	}
	if _, err := os.Stat(filepath.Join(m.root, macPlist)); !os.IsNotExist(err) || len(m.mac.loaded) != 0 {
		t.Fatalf("job left: %v %v", err, m.mac.loaded)
	}
	b, _ := m.dir.ReadRecipeState()
	if strings.Contains(string(b), macPlist) {
		t.Fatalf("fingerprint kept: %s", b)
	}
	// Again: nothing to do, and no override added for a job that is not there.
	m.events = nil
	res, _ = m.apply(e, m.args(encode(t, macRemoveRecipe(3)), nil))
	if statuses(res) != "unchanged" || len(m.events) != 0 {
		t.Fatalf("again: %s %v", statuses(res), m.events)
	}
	// The data directory and the account stay.
	if _, err := os.Stat(filepath.Join(m.root, "opt/fleet/web/data")); err != nil {
		t.Fatal(err)
	}
}

// A later version that leaves the unit out keeps its fingerprint, and a later unit.remove still
// removes a job a crash left loaded with no file.
func TestDarwinRemoveAfterCrash(t *testing.T) {
	for _, point := range []string{"disable", "stop", "removed"} {
		t.Run(point, func(t *testing.T) {
			m := newMacRig(t)
			if _, rerr := m.apply(m.engine(nil), m.args(encode(t, macRecipe(1)), goodValues)); rerr != nil {
				t.Fatal(rerr)
			}
			// Version 2 leaves the unit out; its fingerprint is kept.
			v2 := macRecipe(2)
			v2.Steps = v2.Steps[:3]
			if _, rerr := m.apply(m.engine(nil), m.args(encode(t, v2), goodValues)); rerr != nil {
				t.Fatal(rerr)
			}
			if b, _ := m.dir.ReadRecipeState(); !strings.Contains(string(b), macPlist) {
				t.Fatalf("fingerprint dropped: %s", b)
			}
			func() {
				defer func() { recover() }()
				m.apply(m.engine(func(p string) {
					if p == point {
						panic(crash{p})
					}
				}), m.args(encode(t, macRemoveRecipe(3)), nil))
			}()
			res, rerr := m.apply(m.engine(nil), m.args(encode(t, macRemoveRecipe(3)), nil))
			if rerr != nil || !res.Done {
				t.Fatalf("%v %s", rerr, statuses(res))
			}
			if _, err := os.Stat(filepath.Join(m.root, macPlist)); !os.IsNotExist(err) || len(m.mac.loaded) != 0 {
				t.Fatalf("job left: %v %v", err, m.mac.loaded)
			}
		})
	}
}

// A job that will not unload fails the step and keeps the fingerprint, so a later run tries again.
func TestDarwinBootoutFails(t *testing.T) {
	m := newMacRig(t)
	if _, rerr := m.apply(m.engine(nil), m.args(encode(t, macRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	m.mac.failOn = "BootoutJob"
	res, rerr := m.apply(m.engine(nil), m.args(encode(t, macRemoveRecipe(2)), nil))
	if rerr == nil || statuses(res) != "failed:system" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	if b, _ := m.dir.ReadRecipeState(); !strings.Contains(string(b), macPlist) {
		t.Fatalf("fingerprint dropped: %s", b)
	}
	if !m.mac.disabled[macLabel] {
		t.Fatal("not disabled before the bootout")
	}
	m.mac.failOn = ""
	res, rerr = m.apply(m.engine(nil), m.args(encode(t, macRemoveRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" || len(m.mac.loaded) != 0 {
		t.Fatalf("retry %v %s", rerr, statuses(res))
	}
}

// Without the launchd methods the unit steps fail rather than fall back to systemd.
func TestDarwinNeedsLaunchd(t *testing.T) {
	m := newMacRig(t)
	e := m.engine(nil)
	e.cfg.System = m.sys
	res, rerr := m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	if rerr == nil || statuses(res) != "changed changed changed failed:system" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
}

// A Linux recipe is refused by a darwin daemon, and a darwin one by a Linux daemon.
func TestDarwinPlatform(t *testing.T) {
	m := newMacRig(t)
	lin := macRecipe(1)
	lin.OS = "linux"
	_, rerr := m.apply(m.engine(nil), m.args(encode(t, lin), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeWrongPlatform)
	e := m.engine(nil)
	e.cfg.goos = "linux"
	_, rerr = m.apply(e, m.args(encode(t, macRecipe(1)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeWrongPlatform)
	amd := macRecipe(1)
	amd.Arch = []string{"amd64"}
	_, rerr = m.apply(m.engine(nil), m.args(encode(t, amd), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeWrongPlatform)
}

func TestDarwinParse(t *testing.T) {
	if _, err := Parse(encode(t, macRecipe(1))); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Recipe){
		"file under /etc": func(r *Recipe) { r.Steps[1].File.Path = "/etc/fleet/web/web.conf" },
		"home under /var": func(r *Recipe) { r.Steps[0].Account.Home = "/var/lib/fleet/web" },
		"home under /Users": func(r *Recipe) {
			r.Steps[0].Account.Home = "/Users/fleet-web"
		},
		"file in LaunchDaemons": func(r *Recipe) { r.Steps[1].File.Path = macPlist },
		"loopback":              func(r *Recipe) { r.Steps[3].Unit.Network = NetworkLoopback },
		"restart before enable": func(r *Recipe) { r.Steps[4], r.Steps[5] = r.Steps[5], r.Steps[4] },
		"restart without enable": func(r *Recipe) {
			r.Steps = append(r.Steps[:4], r.Steps[5])
		},
		"exec outside opt": func(r *Recipe) { r.Steps[3].Unit.Exec[0] = "/usr/bin/true" },
		"exec in data":     func(r *Recipe) { r.Steps[3].Unit.Exec[0] = "/opt/fleet/web/data/x" },
		"dyld library": func(r *Recipe) {
			r.Steps[3].Unit.Environment = append(r.Steps[3].Unit.Environment, EnvVar{Name: "DYLD_INSERT_LIBRARIES", Value: "/opt/fleet/web/data/x.dylib"})
		},
		"dyld path": func(r *Recipe) {
			r.Steps[3].Unit.Environment = append(r.Steps[3].Unit.Environment, EnvVar{Name: "DYLD_LIBRARY_PATH", Value: "/opt/fleet/web/data"})
		},
	} {
		r := macRecipe(1)
		change(r)
		if _, err := Parse(encode(t, r)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// The same steps for Linux still take /etc and /var/lib.
	r := macRecipe(1)
	r.OS = "linux"
	r.Steps[0].Account.Home = "/var/lib/fleet/web"
	r.Steps[1].File.Path = "/etc/fleet/web/web.conf"
	r.Steps[3].Unit.Network = NetworkLoopback
	r.Steps[3].Unit.Environment = append(r.Steps[3].Unit.Environment, EnvVar{Name: "DYLD_LIBRARY_PATH", Value: "/x"})
	if _, err := Parse(encode(t, r)); err != nil {
		t.Fatal(err)
	}
}

func TestUnitPaths(t *testing.T) {
	for _, c := range []struct{ os, name, path string }{
		{"darwin", "fleet-web.service", macPlist},
		{"darwin", "fleet-web-api.service", "/Library/LaunchDaemons/xyz.privatehosting.fleet-web-api.plist"},
		{"linux", "fleet-web.service", "/etc/fleet/web/units/fleet-web.service"},
	} {
		p, _ := unitPath(c.os, "web", c.name)
		if p != c.path {
			t.Errorf("%s %s: %s", c.os, c.name, p)
		}
		if n, ok := unitFromPath(c.os, "web", p); !ok || n != c.name {
			t.Errorf("%s %s: back %q %v", c.os, c.name, n, ok)
		}
	}
	for _, p := range []string{
		"/Library/LaunchDaemons/xyz.privatehosting.fleet-other.plist",
		"/Library/LaunchDaemons/xyz.privatehosting.fleet-web.plist.tmp",
		"/Library/LaunchDaemons/xyz.privatehosting.fleet-web/x.plist",
		"/Library/LaunchDaemons/com.example.fleet-web.plist",
		"/Library/LaunchDaemons/xyz.privatehosting.fleetd.plist",
		"/etc/fleet/web/units/fleet-web.service",
	} {
		if n, ok := unitFromPath("darwin", "web", p); ok {
			t.Errorf("%s taken as %s", p, n)
		}
	}
	// The daemon's own job is never a recipe's.
	if ownUnit("d", "fleetd.service") {
		t.Fatal("fleetd")
	}
}
