package recipe

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/privatehosting-xyz/fleetd/proto"
)

const webUnitFile = "etc/fleet/web/units/fleet-web.service"

// TestRenderUnit pins the whole unit text, with and without the data directory and the loopback
// network, so no line is added or lost unnoticed.
func TestRenderUnit(t *testing.T) {
	head := "# Written by fleetd from recipe web. Changes here are overwritten.\n" +
		"[Unit]\n" +
		"Description=Fleet web 100%%\n" +
		"\n[Service]\n" +
		"Type=simple\n" +
		"User=fleet-web\n" +
		"Group=fleet-web\n" +
		`ExecStart="/opt/fleet/web/bin/web" "--config" "/etc/fleet/web/web.conf" "$$HOME"` + "\n" +
		`Environment="MODE=a \"b\" $c"` + "\n" +
		"Restart=on-failure\n"
	tail := "NoNewPrivileges=yes\n" +
		"ProtectSystem=strict\n" +
		"ProtectHome=yes\n" +
		"PrivateTmp=yes\n" +
		"CapabilityBoundingSet=\n" +
		"AmbientCapabilities=\n" +
		"\n[Install]\n" +
		"WantedBy=multi-user.target\n"
	for _, c := range []struct {
		name    string
		data    bool
		network string
		extra   string
	}{
		{"plain", false, "", ""},
		{"data dir", true, "", "ReadWritePaths=/opt/fleet/web/data\n"},
		{"loopback", false, NetworkLoopback, "IPAddressDeny=any\nIPAddressAllow=localhost\n"},
		{"both", true, NetworkLoopback, "ReadWritePaths=/opt/fleet/web/data\nIPAddressDeny=any\nIPAddressAllow=localhost\n"},
	} {
		u := *webRecipe(1).Steps[4].Unit
		u.DataDir, u.Network = c.data, c.network
		got := string(renderUnit("web", &u))
		if want := head + c.extra + tail; got != want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, want)
		}
		// No device or memory rule: a recipe's service may need device nodes and to generate code.
		for _, bad := range []string{"PrivateDevices", "DevicePolicy", "DeviceAllow", "MemoryDenyWriteExecute", "PrivateNetwork"} {
			if strings.Contains(got, bad) {
				t.Errorf("%s: unit has %s", c.name, bad)
			}
		}
	}
}

// The unit the apply writes is the rendered one, new lines included.
func TestUnitFileHasDataAndNetwork(t *testing.T) {
	r := newRig(t)
	rec := webRecipe(1)
	rec.Steps[4].Unit.DataDir = true
	rec.Steps[4].Unit.Network = NetworkLoopback
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	got, _ := os.ReadFile(filepath.Join(r.root, webUnitFile))
	if string(got) != string(renderUnit("web", rec.Steps[4].Unit)) ||
		!strings.Contains(string(got), "ReadWritePaths=/opt/fleet/web/data\nIPAddressDeny=any\nIPAddressAllow=localhost\n") {
		t.Fatalf("unit:\n%s", got)
	}
}

// otherGroup is a group of this user's other than its primary one, so a test can see that the
// data directory gets the account's group and not the daemon's.
func otherGroup(t *testing.T) int {
	gs, _ := os.Getgroups()
	for _, g := range gs {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("this user is in no group but its own")
	return -1
}

// dataRig is a rig whose fleet-web account has the group gid, and the web recipe with data_dir.
func dataRig(t *testing.T, gid int) (*rig, *Recipe) {
	r := newRig(t)
	r.sys.accounts["fleet-web"] = Account{Name: "fleet-web", UID: os.Getuid(), GID: gid, Group: "fleet-web",
		Home: "/var/lib/fleet/web", Shell: "/usr/sbin/nologin"}
	rec := webRecipe(1)
	rec.Steps[4].Unit.DataDir = true
	return r, rec
}

func statOwner(t *testing.T, p string) (os.FileMode, int, int) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fi.Mode(), int(st.Uid), int(st.Gid)
}

// TestDataDir: unit.put makes the data directory, the account's and 0700, before the unit file;
// a later apply puts its owner and mode back without touching what is in it.
func TestDataDir(t *testing.T) {
	gid := otherGroup(t)
	r, rec := dataRig(t, gid)
	data := filepath.Join(r.root, "opt/fleet/web/data")
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues))
	if rerr != nil {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	if m, uid, g := statOwner(t, data); m != os.ModeDir|0o700 || uid != os.Getuid() || g != gid {
		t.Fatalf("data dir %v %d:%d, want 0700 %d:%d", m, uid, g, os.Getuid(), gid)
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left behind: %v", l)
	}
	// Nothing to do on a second apply.
	res, _ = r.apply(r.engine(nil), r.args(encode(t, rec), goodValues))
	if statuses(res) != strings.TrimSpace(strings.Repeat("unchanged ", len(rec.Steps))) {
		t.Fatalf("second apply: %s", statuses(res))
	}
	// The service's own file in it, and a changed mode and group on the directory.
	keep := filepath.Join(data, "keep")
	os.WriteFile(keep, []byte("x"), 0o640)
	os.Chmod(keep, 0o640)
	os.Chown(keep, -1, os.Getgid()) // a new file may take the directory's group
	os.Chmod(data, 0o755)
	os.Chown(data, -1, os.Getgid())
	res, rerr = r.apply(r.engine(nil), r.args(encode(t, rec), goodValues))
	if rerr != nil || res.Steps[4].Status != proto.StepChanged {
		t.Fatalf("re-assert: %v %s", rerr, statuses(res))
	}
	if m, uid, g := statOwner(t, data); m != os.ModeDir|0o700 || uid != os.Getuid() || g != gid {
		t.Fatalf("data dir after re-assert %v %d:%d", m, uid, g)
	}
	if m, _, g := statOwner(t, keep); m != 0o640 || g != os.Getgid() {
		t.Fatalf("file in the data dir changed: %v group %d", m, g)
	}
	// The new lines are not the only change: the account's group alone is put back too.
	os.Chown(data, -1, os.Getgid())
	res, _ = r.apply(r.engine(nil), r.args(encode(t, rec), goodValues))
	if res.Steps[4].Status != proto.StepChanged {
		t.Fatalf("group re-assert: %s", statuses(res))
	}
	if _, _, g := statOwner(t, data); g != gid {
		t.Fatalf("group %d", g)
	}
}

// Without data_dir no data directory is made.
func TestNoDataDir(t *testing.T) {
	r := newRig(t)
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	if _, err := os.Lstat(filepath.Join(r.root, "opt/fleet/web/data")); !os.IsNotExist(err) {
		t.Fatalf("data dir made: %v", err)
	}
}

// Anything at the data path that is not a directory is refused and left as it is, and the unit
// file is not written.
func TestDataDirRefusesOthers(t *testing.T) {
	for name, c := range map[string]struct {
		make func(t *testing.T, p, target string)
		word string
	}{
		"symlink": {func(t *testing.T, p, target string) { os.Symlink(target, p) }, "symlink"},
		"file":    {func(t *testing.T, p, _ string) { os.WriteFile(p, []byte("x"), 0o644) }, "not_directory"},
	} {
		t.Run(name, func(t *testing.T) {
			r, rec := dataRig(t, os.Getgid())
			web := filepath.Join(r.root, "opt/fleet/web")
			os.MkdirAll(web, 0o755)
			os.Chmod(filepath.Join(r.root, "opt/fleet"), 0o755)
			os.Chmod(web, 0o755)
			target := filepath.Join(t.TempDir(), "elsewhere")
			os.Mkdir(target, 0o755)
			os.Chmod(target, 0o755)
			c.make(t, filepath.Join(web, "data"), target)
			// Refused before any change: the owner of the link itself is not touched either.
			fixed := false
			hook := func(p string) { fixed = fixed || p == "datadir" }
			res, rerr := r.apply(r.engine(hook), r.args(encode(t, rec), goodValues))
			if fixed {
				t.Fatal("tried to fix the owner and mode of something that is not a directory")
			}
			refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
			if !strings.HasSuffix(statuses(res), "failed:"+c.word) {
				t.Fatalf("statuses %s", statuses(res))
			}
			if m, _, _ := statOwner(t, target); m != os.ModeDir|0o755 {
				t.Fatalf("link target changed: %v", m)
			}
			if _, err := os.Lstat(filepath.Join(r.root, webUnitFile)); !os.IsNotExist(err) {
				t.Fatalf("unit file written: %v", err)
			}
		})
	}
}

// A directory swapped for a link between the check and the fix is not followed.
func TestDataDirSwapped(t *testing.T) {
	r, rec := dataRig(t, os.Getgid())
	data := filepath.Join(r.root, "opt/fleet/web/data")
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	os.Chmod(data, 0o750)
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.Mkdir(target, 0o755)
	os.Chmod(target, 0o755)
	hook := func(p string) {
		if p == "datadir" {
			os.Remove(data)
			os.Symlink(target, data)
		}
	}
	res, _ := r.apply(r.engine(hook), r.args(encode(t, rec), goodValues))
	if !strings.HasSuffix(statuses(res), "failed:symlink") {
		t.Fatalf("statuses %s", statuses(res))
	}
	if m, _, _ := statOwner(t, target); m != os.ModeDir|0o755 {
		t.Fatalf("link target changed: %v", m)
	}
}

// TestParseUnitFields covers the parse-time rules of data_dir, network and unit.remove. Each
// case names the message it must fail with, so a case is not passed by some other rule.
func TestParseUnitFields(t *testing.T) {
	mod := func(f func(*Recipe)) *Recipe {
		r := webRecipe(1)
		f(r)
		return r
	}
	remove := Step{ID: "rm", Action: ActUnitRemove, Name: "fleet-web.service"}
	fetch := func(p string, unpack *UnpackSpec) *Recipe {
		s := fetchStep("https://example.com/f", []byte("x"), unpack)
		s.Fetch.Path = p
		return fetchRecipe(1, s)
	}
	const inData = "only the recipe's service writes"
	for name, c := range map[string]struct {
		rec *Recipe
		msg string
	}{
		"file at data":       {mod(func(r *Recipe) { r.Steps[2].File.Path = "/opt/fleet/web/data" }), inData},
		"file under data":    {mod(func(r *Recipe) { r.Steps[2].File.Path = "/opt/fleet/web/data/x" }), inData},
		"fetch under data":   {fetch("/opt/fleet/web/data/blob", nil), inData},
		"unpack at data":     {fetch("/opt/fleet/web/blobs/a.tgz", &UnpackSpec{Format: FormatTarGz, Dir: "/opt/fleet/web/data", MaxEntries: 1, MaxBytes: 1}), inData},
		"unpack under data":  {fetch("/opt/fleet/web/blobs/a.tgz", &UnpackSpec{Format: FormatTarGz, Dir: "/opt/fleet/web/data/t", MaxEntries: 1, MaxBytes: 1}), inData},
		"exec under data":    {mod(func(r *Recipe) { r.Steps[4].Unit.Exec[0] = "/opt/fleet/web/data/web" }), "exec path is in /opt/fleet/<recipe>/data"},
		"network host":       {mod(func(r *Recipe) { r.Steps[4].Unit.Network = "host" }), "network must be"},
		"network upper case": {mod(func(r *Recipe) { r.Steps[4].Unit.Network = "LOOPBACK" }), "network must be"},
		"put then remove":    {mod(func(r *Recipe) { r.Steps = append(r.Steps[:5], remove) }), "both written and removed"},
		"remove then put": {mod(func(r *Recipe) {
			r.Steps = append([]Step{r.Steps[0], remove}, r.Steps[1:5]...)
		}), "both written and removed"},
		"enable after remove": {mod(func(r *Recipe) {
			r.Steps = []Step{remove, {ID: "en", Action: ActUnitEnable, Name: "fleet-web.service"}}
		}), "earlier unit.remove"},
		"restart after remove": {mod(func(r *Recipe) {
			r.Steps = []Step{remove, {ID: "re", Action: ActUnitRestart, Name: "fleet-web.service"}}
		}), "earlier unit.remove"},
		"removed twice": {mod(func(r *Recipe) {
			second := remove
			second.ID = "rm2"
			r.Steps = []Step{remove, second}
		}), "removed twice"},
		"remove foreign": {mod(func(r *Recipe) {
			r.Steps = []Step{{ID: "rm", Action: ActUnitRemove, Name: "fleet-other.service"}}
		}), "unit name must be"},
		"remove sshd": {mod(func(r *Recipe) {
			r.Steps = []Step{{ID: "rm", Action: ActUnitRemove, Name: "ssh.service"}}
		}), "unit name must be"},
		"data dir users differ": {mod(func(r *Recipe) {
			r.Steps[4].Unit.DataDir = true
			worker := *r.Steps[4].Unit
			worker.Name, worker.User = "fleet-web-worker.service", "fleet-web-worker"
			r.Steps = append(r.Steps[:5],
				Step{ID: "acct2", Action: ActAccountEnsure, Account: &AccountSpec{Name: "fleet-web-worker", Home: "/var/lib/fleet/web/worker"}},
				Step{ID: "unit2", Action: ActUnitPut, Unit: &worker})
		}), "data_dir run as different accounts"},
	} {
		_, err := Parse(encode(t, c.rec))
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, want %q", name, err, c.msg)
		}
	}
	for name, rec := range map[string]*Recipe{
		"loopback":       mod(func(r *Recipe) { r.Steps[4].Unit.Network = NetworkLoopback }),
		"data dir":       mod(func(r *Recipe) { r.Steps[4].Unit.DataDir = true }),
		"path like data": mod(func(r *Recipe) { r.Steps[2].File.Path = "/opt/fleet/web/database" }),
		"remove alone":   mod(func(r *Recipe) { r.Steps = []Step{remove} }),
		"remove the other": mod(func(r *Recipe) {
			r.Steps = append(r.Steps, Step{ID: "rm", Action: ActUnitRemove, Name: "fleet-web-old.service"})
		}),
		"two units share data": mod(func(r *Recipe) {
			r.Steps[4].Unit.DataDir = true
			worker := *r.Steps[4].Unit
			worker.Name = "fleet-web-worker.service"
			r.Steps = append(r.Steps, Step{ID: "unit2", Action: ActUnitPut, Unit: &worker})
		}),
	} {
		if _, err := Parse(encode(t, rec)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// removeRecipe is version v of the web recipe with its unit taken out by unit.remove, and then
// the steps in extra.
func removeRecipe(v int, extra ...Step) *Recipe {
	steps := append([]Step{{ID: "rm", Action: ActUnitRemove, Name: "fleet-web.service"}}, extra...)
	return &Recipe{Format: 1, Name: "web", Class: "gpu", OS: runtime.GOOS, Version: v, Values: []ValueDecl{}, Steps: steps}
}

func (r *rig) stateFiles() map[string]string {
	b, _ := r.dir.ReadRecipeState()
	var st stateFile
	if err := json.Unmarshal(b, &st); err != nil {
		r.t.Fatal(err)
	}
	return st.Recipes["web"].Files
}

// installed applies the web recipe with a data directory that holds one file of the service's.
func installed(t *testing.T) *rig {
	r, rec := dataRig(t, os.Getgid())
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	os.WriteFile(filepath.Join(r.root, "opt/fleet/web/data/db"), []byte("x"), 0o600)
	if _, ok := r.stateFiles()["/"+webUnitFile]; !ok {
		t.Fatal("unit file not in the state")
	}
	return r
}

// removed checks that the unit is gone and its data and account are not.
func (r *rig) removed(how string) {
	r.t.Helper()
	if _, err := os.Lstat(filepath.Join(r.root, webUnitFile)); !os.IsNotExist(err) {
		r.t.Fatalf("%s: unit file left: %v", how, err)
	}
	if _, ok := r.sys.links["fleet-web.service"]; ok || r.sys.enabled["fleet-web.service"] || r.sys.active["fleet-web.service"] ||
		r.sys.restarting["fleet-web.service"] {
		r.t.Fatalf("%s: unit still linked %v, enabled %v, running %v or restarting %v", how, r.sys.links, r.sys.enabled,
			r.sys.active, r.sys.restarting)
	}
	if _, ok := r.stateFiles()["/"+webUnitFile]; ok {
		r.t.Fatalf("%s: unit file still in the state", how)
	}
	if b, err := os.ReadFile(filepath.Join(r.root, "opt/fleet/web/data/db")); err != nil || string(b) != "x" {
		r.t.Fatalf("%s: data lost: %v", how, err)
	}
	if _, ok := r.sys.accounts["fleet-web"]; !ok {
		r.t.Fatalf("%s: account removed", how)
	}
}

func TestUnitRemove(t *testing.T) {
	r := installed(t)
	r.events = nil
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	r.removed("remove")
	// Stopped again after the reload, before the state entry goes.
	want := "stop fleet-web.service,disable fleet-web.service,reload,stop fleet-web.service"
	if got := strings.Join(r.events, ","); got != want {
		t.Fatalf("events %s, want %s", got, want)
	}
	// Again: nothing left to do, nothing stopped or disabled.
	r.events = nil
	res, rerr = r.apply(r.engine(nil), r.args(encode(t, removeRecipe(3)), nil))
	if rerr != nil || statuses(res) != "unchanged" || strings.Join(r.events, ",") != "reload" {
		t.Fatalf("re-run: %v %s %v", rerr, statuses(res), r.events)
	}
}

// A unit that is linked but not running is still stopped (stop of a stopped unit does nothing),
// then disabled and unlinked.
func TestUnitRemoveStopped(t *testing.T) {
	r := installed(t)
	r.sys.active["fleet-web.service"] = false
	r.events = nil
	res, _ := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	if statuses(res) != "changed" ||
		strings.Join(r.events, ",") != "stop fleet-web.service,disable fleet-web.service,reload,stop fleet-web.service" {
		t.Fatalf("%s %v", statuses(res), r.events)
	}
	r.removed("stopped")
}

// A crash-looping unit, waiting to be restarted, is not active, and is stopped all the same:
// otherwise systemd would start it again and it would run on with no file.
func TestUnitRemoveCrashLooping(t *testing.T) {
	r := installed(t)
	r.sys.active["fleet-web.service"] = false
	r.sys.restarting["fleet-web.service"] = true
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	r.removed("crash looping")
}

// Started again between the first stop and the file's removal (here, just before the unlink):
// the stop after the reload catches it before the state entry goes.
func TestUnitRemoveStartedAgain(t *testing.T) {
	r := installed(t)
	hook := func(p string) {
		if p == "unlink" {
			r.sys.restarting["fleet-web.service"] = true
		}
	}
	res, rerr := r.apply(r.engine(hook), r.args(encode(t, removeRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	r.removed("started again")
}

// A crash after the file went and before the last stop, with the unit started again in between:
// the link and the file are gone, but the state still names the file, so the next apply stops it.
func TestUnitRemoveCrashAfterDelete(t *testing.T) {
	r := installed(t)
	hook := func(p string) {
		if p == "reload" {
			r.sys.restarting["fleet-web.service"] = true
			panic(crash{p})
		}
	}
	func() {
		defer func() {
			if _, ok := recover().(crash); !ok {
				t.Fatal("no crash")
			}
		}()
		r.apply(r.engine(hook), r.args(encode(t, removeRecipe(2)), nil))
	}()
	if _, ok := r.sys.links["fleet-web.service"]; ok {
		t.Fatal("link not removed before the crash")
	}
	if _, err := os.Lstat(filepath.Join(r.root, webUnitFile)); !os.IsNotExist(err) {
		t.Fatalf("file not removed before the crash: %v", err)
	}
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	r.removed("crash after delete")
}

// A unit no recipe ever put: nothing to do, and nothing is asked of systemd but the reload.
func TestUnitRemoveNeverPut(t *testing.T) {
	r := newRig(t)
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(1)), nil))
	if rerr != nil || statuses(res) != "unchanged" || strings.Join(r.events, ",") != "reload" {
		t.Fatalf("%v %s %v", rerr, statuses(res), r.events)
	}
}

// A unit file left without its link (a crash after disable) is still deleted, and so is the
// temporary file a crash in its write left.
func TestUnitRemoveFileOnly(t *testing.T) {
	r := installed(t)
	delete(r.sys.links, "fleet-web.service")
	r.sys.active["fleet-web.service"] = false
	delete(r.sys.enabled, "fleet-web.service")
	tmp := filepath.Join(r.root, "etc/fleet/web/units/.fleet-web.service.fleet-tmp")
	os.WriteFile(tmp, []byte("x"), 0o600)
	r.events = nil
	res, _ := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	if statuses(res) != "changed" || strings.Join(r.events, ",") != "stop fleet-web.service,reload,stop fleet-web.service" {
		t.Fatalf("%s %v", statuses(res), r.events)
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Fatalf("temporary file left: %v", err)
	}
	r.removed("file only")
}

// The state entry goes with the file, in the save after the step: a later step failing does not
// leave it behind.
func TestUnitRemoveDropsState(t *testing.T) {
	r := installed(t)
	bad := file("/opt/fleet/web/link/x", "0644", "root", TemplateNone, "x")
	bad.ID = "bad"
	os.Symlink(t.TempDir(), filepath.Join(r.root, "opt/fleet/web/link"))
	res, _ := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2, bad)), nil))
	if statuses(res) != "changed failed:symlink" {
		t.Fatalf("statuses %s", statuses(res))
	}
	if _, ok := r.stateFiles()["/"+webUnitFile]; ok {
		t.Fatal("unit file still in the state")
	}
}

// Failures: someone else's unit of that name is not touched; a unit that does not stop, or a link
// disable left, fails the step before the file goes; a directory at the file's path is refused.
func TestUnitRemoveFails(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(r *rig)
		word string
	}{
		"foreign link": {func(r *rig) {
			r.sys.links["fleet-web.service"] = "/etc/fleet/other/units/fleet-web.service"
		}, "unit_exists"},
		"will not stop": {func(r *rig) { r.sys.stopIgnored = true }, "system"},
		"keeps restarting": {func(r *rig) {
			r.sys.stopIgnored = true
			r.sys.active["fleet-web.service"] = false
			r.sys.restarting["fleet-web.service"] = true
		}, "system"},
		"state unreadable": {func(r *rig) { r.sys.failOn = "UnitStopped" }, "system"},
		// disable would read an [Install] section fleetd did not write.
		"file changed": {func(r *rig) {
			os.WriteFile(filepath.Join(r.root, webUnitFile), []byte("[Install]\nAlso=ssh.service\n"), 0o644)
		}, "unit_changed"},
		"no fingerprint":  {func(r *rig) { r.dropFingerprint() }, "unit_changed"},
		"link kept":       {func(r *rig) { r.sys.disableKeepsLink = true }, "system"},
		"stop fails":      {func(r *rig) { r.sys.failOn = "StopUnit" }, "system"},
		"disable fails":   {func(r *rig) { r.sys.failOn = "DisableUnit" }, "system"},
		"unit file a dir": {nil, "not_regular"},
	} {
		t.Run(name, func(t *testing.T) {
			r := installed(t)
			if c.set != nil {
				c.set(r)
			} else {
				p := filepath.Join(r.root, webUnitFile)
				os.Remove(p)
				os.Mkdir(p, 0o755)
				delete(r.sys.links, "fleet-web.service")
			}
			r.events = nil
			res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
			refusedWith(t, rerr, proto.ErrCodeFailed, proto.RecipeStepFailed)
			if statuses(res) != "failed:"+c.word {
				t.Fatalf("statuses %s", statuses(res))
			}
			if c.set == nil {
				return
			}
			if _, err := os.Lstat(filepath.Join(r.root, webUnitFile)); err != nil {
				t.Fatalf("unit file gone: %v", err)
			}
			if name == "foreign link" && (len(r.events) != 0 || !r.sys.active["fleet-web.service"]) {
				t.Fatalf("other unit touched: %v", r.events)
			}
			for _, e := range r.events {
				if strings.HasPrefix(e, "disable") && (name == "file changed" || name == "no fingerprint") {
					t.Fatalf("disabled a unit file fleetd did not write: %v", r.events)
				}
			}
		})
	}
}

// leftOut applies version 2 of the web recipe without its unit steps: the apply succeeds and the
// unit stays linked, enabled and running, as no step takes it out.
func leftOut(t *testing.T, r *rig) {
	t.Helper()
	v2 := webRecipe(2)
	v2.Steps = v2.Steps[:4]
	if res, rerr := r.apply(r.engine(nil), r.args(encode(t, v2), goodValues)); rerr != nil || !res.Done {
		t.Fatalf("v2: %v %s", rerr, statuses(res))
	}
	if r.sys.links["fleet-web.service"] == "" || !r.sys.active["fleet-web.service"] {
		t.Fatalf("v2 touched the unit: %v %v", r.sys.links, r.sys.active)
	}
	if _, ok := r.stateFiles()["/"+webUnitFile]; !ok {
		t.Fatal("v2 dropped the unit file's fingerprint")
	}
}

// A unit one version puts and the next leaves out is still removed by a later unit.remove: its
// fingerprint outlives the versions that no longer write it.
func TestUnitRemoveAfterLeftOut(t *testing.T) {
	r := installed(t)
	leftOut(t, r)
	r.events = nil
	res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(3)), nil))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("v3: %v %s", rerr, statuses(res))
	}
	if !strings.Contains(strings.Join(r.events, ","), "disable fleet-web.service") {
		t.Fatalf("not disabled: %v", r.events)
	}
	r.removed("after left out")
}

// A unit file changed by hand after a version left it out is still refused.
func TestUnitRemoveAfterLeftOutEdited(t *testing.T) {
	r := installed(t)
	leftOut(t, r)
	os.WriteFile(filepath.Join(r.root, webUnitFile), []byte("[Install]\nAlso=ssh.service\n"), 0o644)
	r.events = nil
	res, _ := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(3)), nil))
	if statuses(res) != "failed:unit_changed" {
		t.Fatalf("statuses %s", statuses(res))
	}
	for _, e := range r.events {
		if strings.HasPrefix(e, "disable") {
			t.Fatalf("disabled a hand-edited unit: %v", r.events)
		}
	}
	if _, err := os.Lstat(filepath.Join(r.root, webUnitFile)); err != nil {
		t.Fatalf("unit file gone: %v", err)
	}
}

// dropFingerprint takes the unit file out of the state, as a state from before it was kept.
func (r *rig) dropFingerprint() {
	e := r.engine(nil)
	st, err := e.load()
	if err != nil {
		r.t.Fatal(err)
	}
	delete(st.Recipes["web"].Files, "/"+webUnitFile)
	if err := e.save(st); err != nil {
		r.t.Fatal(err)
	}
}

// TestUnitRemoveCrashConverges kills a removal at every point and checks that the next apply
// finishes it.
func TestUnitRemoveCrashConverges(t *testing.T) {
	for n := 1; ; n++ {
		r := installed(t)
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
			r.apply(r.engine(hook), r.args(encode(t, removeRecipe(2)), nil))
			return false
		}()
		r.sys.hook = nil
		if !crashed {
			if n < 6 {
				t.Fatalf("only %d crash points", n)
			}
			break
		}
		res, rerr := r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
		if rerr != nil || !res.Done {
			t.Fatalf("crash %d at %s: rerun %v %s", n, point, rerr, statuses(res))
		}
		r.removed(fmt.Sprintf("crash %d at %s", n, point))
		res, _ = r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
		if statuses(res) != "unchanged" {
			t.Fatalf("crash %d at %s: third apply %s", n, point, statuses(res))
		}
	}
}

// The sweeps never enter a data directory, even one the state names a path in (written by a
// recipe from before data directories): its temporary-looking names are the service's.
func TestSweepSkipsDataDir(t *testing.T) {
	r := installed(t)
	e := r.engine(nil)
	st, err := e.load()
	if err != nil {
		t.Fatal(err)
	}
	cur := st.Recipes["web"]
	cur.Files["/opt/fleet/web/data/blob"] = cur.Files["/"+webUnitFile] // any well-formed fingerprint
	st.Recipes["web"] = cur
	if err := e.save(st); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(r.root, "opt/fleet/web/data")
	names := []string{".blob.fleet-fetch", ".other.fleet-fetch", "sub/.t.fleet-unpack/f"}
	for _, n := range names {
		os.MkdirAll(filepath.Dir(filepath.Join(data, n)), 0o700)
		os.WriteFile(filepath.Join(data, n), []byte("x"), 0o600)
	}
	os.Chmod(filepath.Join(data, "sub"), 0o755)
	e.Cleanup()
	if _, err := e.load(); err != nil {
		t.Fatal(err) // a state Cleanup refused would sweep nothing
	}
	r.apply(r.engine(nil), r.args(encode(t, removeRecipe(2)), nil))
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(data, n)); err != nil {
			t.Errorf("%s swept: %v", n, err)
		}
	}
	for p, want := range map[string]bool{
		"/opt/fleet/web/data": true, "/opt/fleet/web/data/x": true, "/opt/fleet/x/data/y": true,
		"/opt/fleet/web/database": false, "/opt/fleet/web/sub/data": false, "/opt/fleet/data": false, "/etc/fleet/web/data": false,
	} {
		if inDataDir(p) != want {
			t.Errorf("inDataDir(%s) = %v", p, !want)
		}
	}
}

// TestDataDirInUse: a data directory an older daemon left, not the account's, is given to the
// account only when it is empty. The test runs unprivileged, so the account is another uid and
// the final chown fails with "io": a check passed shows as "io", a refusal as "data_in_use".
func TestDataDirInUse(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every directory")
	}
	other := os.Getuid() + 1
	gid := otherGroup(t)
	for name, c := range map[string]struct {
		set  func(t *testing.T, data string)
		word string
	}{
		"root's tree":  {func(t *testing.T, data string) { os.WriteFile(filepath.Join(data, "f"), []byte("x"), 0o644) }, "data_in_use"},
		"root's empty": {func(t *testing.T, data string) {}, "io"},
		"cannot list":  {func(t *testing.T, data string) { os.Chmod(data, 0o000) }, "data_in_use"},
		"on the way to it": { // a crash in an earlier fix left it root's, with the account's group
			func(t *testing.T, data string) {
				os.WriteFile(filepath.Join(data, "f"), []byte("x"), 0o644)
				os.Chown(data, -1, gid)
			}, "io"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, "opt/fleet/web/data")
			os.MkdirAll(data, 0o755)
			for _, d := range []string{"opt", "opt/fleet", "opt/fleet/web", "opt/fleet/web/data"} {
				os.Chmod(filepath.Join(root, d), 0o755)
			}
			c.set(t, data)
			defer os.Chmod(data, 0o755)
			tree := &fileTree{Root: root, DirUID: os.Getuid(), DirGID: os.Getgid()}
			_, err := tree.ensureDataDir("/opt/fleet/web/data", 1, other, gid)
			if word(err) != c.word {
				t.Fatalf("%v, want %s", err, c.word)
			}
			if c.word == "data_in_use" {
				if _, g := statGroup(t, data); g != os.Getgid() {
					t.Fatalf("refused directory changed: group %d", g)
				}
			}
		})
	}
	// A crash just after the first chown leaves the directory root's with the account's group, and
	// the next run goes on with it rather than refusing it.
	root := t.TempDir()
	data := filepath.Join(root, "opt/fleet/web/data")
	os.MkdirAll(data, 0o755)
	for _, d := range []string{"opt", "opt/fleet", "opt/fleet/web", "opt/fleet/web/data"} {
		os.Chmod(filepath.Join(root, d), 0o755)
	}
	tree := &fileTree{Root: root, DirUID: os.Getuid(), DirGID: os.Getgid()}
	if _, err := tree.ensureDataDir("/opt/fleet/web/data", 1, other, gid); word(err) != "io" {
		t.Fatalf("first run: %v", err) // the account is another uid: the last chown fails
	}
	os.Chmod(data, 0o755)
	os.WriteFile(filepath.Join(data, "f"), []byte("x"), 0o644)
	tree.hook = func(p string) {
		if p == "datadir-mode" {
			panic(crash{p})
		}
	}
	func() {
		defer func() { recover() }()
		tree.ensureDataDir("/opt/fleet/web/data", 1, other, gid)
	}()
	if _, g := statGroup(t, data); g != gid {
		t.Fatalf("after the crash: group %d, want the account's %d", g, gid)
	}
	tree.hook = nil
	if _, err := tree.ensureDataDir("/opt/fleet/web/data", 1, other, gid); word(err) != "io" {
		t.Fatalf("after the crash: %v, want it taken up again", err)
	}

	// The account's own directory with things in it is the service's: kept, owner and mode put back.
	r, rec := dataRig(t, gid)
	data = filepath.Join(r.root, "opt/fleet/web/data")
	if _, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	os.WriteFile(filepath.Join(data, "db"), []byte("x"), 0o600)
	os.Chmod(data, 0o750)
	if res, rerr := r.apply(r.engine(nil), r.args(encode(t, rec), goodValues)); rerr != nil || res.Steps[4].Status != proto.StepChanged {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
}

func statGroup(t *testing.T, p string) (os.FileMode, int) {
	m, _, g := statOwner(t, p)
	return m, g
}

// manyUnits is version v of the web recipe putting n units named fleet-web-<tag><i>.service.
func manyUnits(v, n int, tag string) *Recipe {
	rec := webRecipe(v)
	steps := rec.Steps[:4]
	for i := 0; i < n; i++ {
		u := *webRecipe(v).Steps[4].Unit
		u.Name = fmt.Sprintf("fleet-web-%s%d.service", tag, i)
		steps = append(steps, Step{ID: fmt.Sprintf("u%s%d", tag, i), Action: ActUnitPut, Unit: &u})
	}
	rec.Steps = steps
	return rec
}

// boundedSaves fails the test when a save, at any point of an apply, holds more fingerprints for
// one recipe than load accepts.
func (r *rig) boundedSaves() func(string) {
	return func(point string) {
		if point != "saved" && point != "step" {
			return
		}
		b, _ := r.dir.ReadRecipeState()
		var st stateFile
		if json.Unmarshal(b, &st) == nil {
			for name, rs := range st.Recipes {
				if len(rs.Files) > MaxSteps {
					r.t.Errorf("%s at %s: %d fingerprints saved", name, point, len(rs.Files))
				}
			}
		}
	}
}

// Units left out by one version stay counted while they are linked: a version that would hold
// more fingerprints than the state keeps is refused before it changes anything, and other recipes
// still apply. Once those units are unlinked their fingerprints go and the version applies.
func TestManyLeftOutUnits(t *testing.T) {
	r := newRig(t)
	if res, rerr := r.apply(r.engine(r.boundedSaves()), r.args(encode(t, manyUnits(1, 40, "a")), goodValues)); rerr != nil || !res.Done {
		t.Fatalf("v1: %v", rerr)
	}
	before, events := r.tree(), len(r.events)
	_, rerr := r.apply(r.engine(r.boundedSaves()), r.args(encode(t, manyUnits(2, 40, "b")), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeTooManyFiles)
	if !maps.Equal(before, r.tree()) || len(r.events) != events {
		t.Fatalf("refused apply changed the machine: %v", r.events[events:])
	}
	if got := len(r.stateFiles()); got != 43 {
		t.Fatalf("state holds %d fingerprints, want v1's 43", got)
	}
	other := &Recipe{Format: 1, Name: "other", Class: "gpu", OS: runtime.GOOS, Version: 1, Values: []ValueDecl{},
		Steps: []Step{file("/etc/fleet/other/x", "0644", "root", TemplateNone, "x\n")}}
	other.Steps[0].ID = "x"
	if res, rerr := r.apply(r.engine(nil), r.args(encode(t, other), nil)); rerr != nil || !res.Done {
		t.Fatalf("other recipe after the refusal: %v", rerr)
	}
	// Taken out by hand: their fingerprints are no longer needed and go.
	for i := 0; i < 40; i++ {
		delete(r.sys.links, fmt.Sprintf("fleet-web-a%d.service", i))
	}
	if res, rerr := r.apply(r.engine(r.boundedSaves()), r.args(encode(t, manyUnits(3, 40, "c")), goodValues)); rerr != nil || !res.Done {
		t.Fatalf("v3: %v", rerr)
	}
	files := r.stateFiles()
	for p := range files {
		if strings.Contains(p, "fleet-web-a") {
			t.Fatalf("unlinked unit kept: %s", p)
		}
	}
	if len(files) != 43 {
		t.Fatalf("state holds %d fingerprints, want 43", len(files))
	}
	if res, rerr := r.apply(r.engine(nil), r.args(encode(t, other), nil)); rerr != nil || !res.Done {
		t.Fatalf("other recipe after v3: %v", rerr)
	}
}

// The saves during a run hold only the fingerprints this version needs, so moving 40 files to 40
// new paths never saves more than load accepts, at any step.
func TestFingerprintsBoundedMidRun(t *testing.T) {
	r := newRig(t)
	files := func(v int, tag string) *Recipe {
		rec := webRecipe(v)
		rec.Steps = rec.Steps[:1]
		for i := 0; i < 40; i++ {
			s := file(fmt.Sprintf("/etc/fleet/web/%s%d", tag, i), "0644", "root", TemplateNone, "x\n")
			s.ID = fmt.Sprintf("%s%d", tag, i)
			rec.Steps = append(rec.Steps, s)
		}
		return rec
	}
	for v, tag := range []string{"a", "b", "c"} {
		if res, rerr := r.apply(r.engine(r.boundedSaves()), r.args(encode(t, files(v+1, tag)), goodValues)); rerr != nil || !res.Done {
			t.Fatalf("v%d: %v", v+1, rerr)
		}
		if got := len(r.stateFiles()); got != 40 {
			t.Fatalf("v%d: %d fingerprints saved", v+1, got)
		}
	}
}

// A unit left out and then unlinked by hand loses its fingerprint at the next apply.
func TestLeftOutUnitUnlinked(t *testing.T) {
	r := installed(t)
	leftOut(t, r)
	delete(r.sys.links, "fleet-web.service")
	v3 := webRecipe(3)
	v3.Steps = v3.Steps[:4]
	if res, rerr := r.apply(r.engine(nil), r.args(encode(t, v3), goodValues)); rerr != nil || !res.Done {
		t.Fatalf("v3: %v", rerr)
	}
	if _, ok := r.stateFiles()["/"+webUnitFile]; ok {
		t.Fatal("fingerprint kept after the link went")
	}
}
