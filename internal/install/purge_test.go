//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/ledger"
	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// purgeHost plays the OS tools a purge runs, over a fake root.
type purgeHost struct {
	t      *testing.T
	root   string
	ran    []string
	active map[string]bool              // units or launchd labels running
	users  map[string]map[string]string // macOS: dscl user records
	groups map[string]string            // macOS: group name to PrimaryGroupID
	fail   map[string]bool              // command prefixes that fail
}

func newPurgeHost(t *testing.T, root string) *purgeHost {
	return &purgeHost{t: t, root: root, active: map[string]bool{}, users: map[string]map[string]string{},
		groups: map[string]string{}, fail: map[string]bool{}}
}

var errNo = errors.New("exit status 1")

func (h *purgeHost) dropLine(p, name string) {
	b, _ := os.ReadFile(filepath.Join(h.root, p))
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, name+":") {
			keep = append(keep, l)
		}
	}
	os.WriteFile(filepath.Join(h.root, p), []byte(strings.Join(keep, "\n")+"\n"), 0o644)
}

func (h *purgeHost) run(_ context.Context, c Cmd) ([]byte, error) {
	key := strings.Join(c.Argv, " ")
	h.ran = append(h.ran, key)
	for p := range h.fail {
		if strings.HasPrefix(key, p) {
			return nil, errNo
		}
	}
	a := c.Argv
	switch {
	case base(c) == "systemctl" && a[1] == "is-active":
		if h.active[a[len(a)-1]] {
			return nil, nil
		}
		return nil, errNo
	case base(c) == "systemctl" && (a[1] == "disable" || a[1] == "stop"):
		for _, u := range a[2:] {
			delete(h.active, u)
		}
	case base(c) == "userdel":
		h.dropLine("/etc/passwd", a[1])
		h.dropLine("/etc/group", a[1])
	case base(c) == "groupdel":
		h.dropLine("/etc/group", a[1])
	case a[0] == launchctl && a[1] == "bootout":
		delete(h.active, strings.TrimPrefix(a[2], "system/"))
	case a[0] == launchctl && a[1] == "print":
		if h.active[strings.TrimPrefix(a[2], "system/")] {
			return []byte("state = running\n"), nil
		}
		return nil, errNo
	case a[0] == dscl && a[2] == "-list":
		var out string
		for n, u := range h.users {
			out += n + " " + u["UniqueID"] + "\n"
		}
		return []byte(out), nil
	case a[0] == dscl && a[2] == "-read" && strings.HasPrefix(a[3], "/Users/"):
		u, ok := h.users[strings.TrimPrefix(a[3], "/Users/")]
		if !ok {
			return nil, errNo
		}
		return []byte("NFSHomeDirectory:\n " + u["NFSHomeDirectory"] + "\nPrimaryGroupID: " + u["PrimaryGroupID"] +
			"\nUniqueID: " + u["UniqueID"] + "\nUserShell: " + u["UserShell"] + "\n"), nil
	case a[0] == dscl && a[2] == "-read" && strings.HasPrefix(a[3], "/Groups/"):
		g, ok := h.groups[strings.TrimPrefix(a[3], "/Groups/")]
		if !ok {
			return nil, errNo
		}
		return []byte("PrimaryGroupID: " + g + "\n"), nil
	case a[0] == dscl && a[2] == "-delete" && strings.HasPrefix(a[3], "/Users/"):
		delete(h.users, strings.TrimPrefix(a[3], "/Users/"))
	case a[0] == dscl && a[2] == "-delete" && strings.HasPrefix(a[3], "/Groups/"):
		delete(h.groups, strings.TrimPrefix(a[3], "/Groups/"))
	}
	return nil, nil
}

// changed are the commands that change the machine, as against those that only read.
func (h *purgeHost) changed() []string {
	var out []string
	for _, c := range h.ran {
		if strings.Contains(c, " is-active ") || strings.Contains(c, " print ") || strings.Contains(c, " -read ") || strings.Contains(c, " -list ") {
			continue
		}
		out = append(out, c)
	}
	return out
}

func put(t *testing.T, root, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, p), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, root, to, p string) {
	t.Helper()
	os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
	if err := os.Symlink(to, filepath.Join(root, p)); err != nil {
		t.Fatal(err)
	}
}

// tree lists everything under root, links as "p -> to".
func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel := "/" + strings.TrimPrefix(p, root+"/")
		if d.Type()&fs.ModeSymlink != 0 {
			to, _ := os.Readlink(p)
			rel += " -> " + to
		}
		out = append(out, rel)
		return nil
	})
	sort.Strings(out)
	return out
}

func addLedger(t *testing.T, root string, l Layout, es ...ledger.Entry) {
	t.Helper()
	o := Options{Layout: l, Root: root}
	d := state.Dir{Path: o.path(o.real(l.StateDir))}
	if err := (ledger.File{Path: d.LedgerPath(), Lock: d.LedgerLockPath()}).Add(es...); err != nil {
		t.Fatal(err)
	}
}

// linuxMachine is a Linux machine fleetd was installed on, with an Ollama recipe applied, and
// things that are not fleetd's around it.
func linuxMachine(t *testing.T) (Options, *purgeHost) {
	t.Helper()
	_, o, _ := setupWith(t, Linux, append(slices.Clone(defaultLinuxTools), "/usr/sbin/userdel", "/usr/sbin/groupdel"), true)
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	root := o.Root
	// The recipe, as the engine leaves it.
	put(t, root, "/etc/fleet/ollama/units/fleet-ollama.service", "[Service]\n")
	link(t, root, "/etc/fleet/ollama/units/fleet-ollama.service", "/etc/systemd/system/fleet-ollama.service")
	link(t, root, "/etc/fleet/ollama/units/fleet-ollama.service", "/etc/systemd/system/multi-user.target.wants/fleet-ollama.service")
	put(t, root, "/opt/fleet/ollama/app/bin/ollama", "ollama")
	put(t, root, "/opt/fleet/ollama/data/models/blobs/sha256-1", "weights")
	put(t, root, "/opt/fleet/ollama/data/history", "x")
	put(t, root, "/var/lib/fleet/ollama/cache", "x")
	put(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n"+
		"fleet-ollama:x:990:990::/opt/fleet/ollama/data:/usr/sbin/nologin\n"+
		"fleet-shell:x:991:991::/opt/fleet/shell:/bin/bash\n"+
		"fleet-human:x:1001:1001::/home/fleet-human:/usr/sbin/nologin\n"+
		"fleet-away:x:992:992::/home/away:/usr/sbin/nologin\n"+
		"alice:x:1000:1000::/home/alice:/bin/bash\n")
	put(t, root, "/etc/group", "root:x:0:\nfleet-ollama:x:990:\nfleet-shell:x:991:\nfleet-human:x:1001:\nfleet-away:x:992:\nalice:x:1000:\n")
	// Not fleetd's.
	link(t, root, "/usr/lib/systemd/system/ssh.service", "/etc/systemd/system/multi-user.target.wants/ssh.service")
	put(t, root, "/usr/local/bin/ollama", "someone else's ollama")
	put(t, root, "/etc/systemd/system/ollama.service", "[Service]\n")
	put(t, root, "/etc/systemd/system/fleet-mine.service", "a unit someone wrote by hand\n")
	link(t, root, "/srv/elsewhere.service", "/etc/systemd/system/fleet-other.service")
	put(t, root, "/opt/fleet/Not_A_Recipe/keep", "x")
	put(t, root, "/home/alice/notes", "x")
	put(t, root, "/srv/elsewhere.service", "x")
	// The ledger, with what the engine wrote and entries no one should honour.
	addLedger(t, root, Linux,
		ledger.Entry{Kind: ledger.KindAccount, Name: "fleet-ollama"},
		ledger.Entry{Kind: ledger.KindUnit, Name: "fleet-ollama.service"},
		ledger.Entry{Kind: ledger.KindUnit, Name: "fleet-gone.service"},
		ledger.Entry{Kind: ledger.KindPath, Name: "/opt/fleet/ollama"},
		ledger.Entry{Kind: ledger.KindPath, Name: "/home/alice"},
		ledger.Entry{Kind: ledger.KindPath, Name: "/etc/passwd"},
		ledger.Entry{Kind: ledger.KindUnit, Name: "sshd.service"},
		ledger.Entry{Kind: ledger.KindAccount, Name: "alice"},
	)
	h := newPurgeHost(t, root)
	for _, u := range []string{"fleetd.service", "fleet-ollama.service", "fleetd-update.path"} {
		h.active[u] = true
	}
	o.Run = h.run
	o.Out = &bytes.Buffer{}
	o.Source = nil
	return o, h
}

var linuxLeft = []string{
	"/etc", "/etc/group", "/etc/passwd",
	"/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/fleet-mine.service",
	"/etc/systemd/system/fleet-other.service -> /srv/elsewhere.service",
	"/etc/systemd/system/multi-user.target.wants",
	"/etc/systemd/system/multi-user.target.wants/ssh.service -> /usr/lib/systemd/system/ssh.service",
	"/etc/systemd/system/ollama.service",
	"/home", "/home/alice", "/home/alice/notes",
	"/opt", "/opt/fleet", "/opt/fleet/Not_A_Recipe", "/opt/fleet/Not_A_Recipe/keep",
	"/run", "/run/systemd", "/run/systemd/system",
	"/srv", "/srv/elsewhere.service",
	"/usr", "/usr/bin", "/usr/bin/systemctl", "/usr/local", "/usr/local/bin", "/usr/local/bin/ollama",
	"/usr/sbin", "/usr/sbin/groupdel", "/usr/sbin/nologin", "/usr/sbin/useradd", "/usr/sbin/userdel",
}

func purgeOnce(t *testing.T, o Options) *PurgeReport {
	t.Helper()
	p, err := PlanPurge(context.Background(), &o)
	if err != nil {
		t.Fatal(err)
	}
	return Purge(context.Background(), &o, p)
}

func TestPurgeLinux(t *testing.T) {
	o, h := linuxMachine(t)
	r := purgeOnce(t, o)
	if !r.OK() {
		t.Fatalf("failed: %v", r.Failed)
	}
	if got := tree(t, o.Root); !slices.Equal(got, linuxLeft) {
		t.Fatalf("left:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(linuxLeft, "\n"))
	}
	passwd := readFile(t, o.Root, "/etc/passwd")
	for _, n := range []string{"fleet-shell", "fleet-human", "fleet-away", "alice", "root"} {
		if !strings.Contains(passwd, n+":") {
			t.Errorf("account %s deleted", n)
		}
	}
	if strings.Contains(passwd, "fleet-ollama") || strings.Contains(readFile(t, o.Root, "/etc/group"), "fleet-ollama") {
		t.Error("fleet-ollama not deleted")
	}
	for _, u := range []string{"fleetd.service", "fleet-ollama.service", "fleetd-update.path"} {
		if h.active[u] {
			t.Errorf("%s still running", u)
		}
	}
	for _, c := range h.ran {
		if strings.Contains(c, "sshd") || strings.Contains(c, PurgeUnit) || strings.Contains(c, "alice") {
			t.Errorf("ran %q", c)
		}
	}
	ch := h.changed()
	idx := func(prefix string) int {
		return slices.IndexFunc(ch, func(c string) bool { return strings.HasPrefix(c, prefix) })
	}
	if a, b := idx("/usr/bin/systemctl disable --now fleetd-update.path"), idx("/usr/bin/systemctl disable --now fleetd.service"); a < 0 || b < a {
		t.Errorf("update job not stopped before the daemon: %v", ch)
	}
	if idx("/usr/bin/systemctl disable --now -- fleet-gone.service") < 0 || idx("/usr/bin/systemctl disable --now -- fleet-ollama.service") < 0 {
		t.Errorf("recipe units not stopped: %v", ch)
	}
	if !slices.Contains(r.Refused, "path /home/alice: outside what fleetd installs; not removed") ||
		!slices.ContainsFunc(r.Refused, func(s string) bool { return strings.HasPrefix(s, "unit sshd.service") }) ||
		!slices.ContainsFunc(r.Refused, func(s string) bool { return strings.HasPrefix(s, "account alice") }) {
		t.Errorf("refused: %v", r.Refused)
	}
	if !slices.ContainsFunc(r.Left, func(s string) bool { return strings.HasPrefix(s, "/usr/local/bin/ollama") }) {
		t.Errorf("left: %v", r.Left)
	}
	// The binary goes after the accounts and the state.
	out := o.Out.(*bytes.Buffer).String()
	if a, b := strings.Index(out, "account  fleet-ollama"), strings.Index(out, "remove   /usr/lib/fleetd (the binary)"); a < 0 || b < a {
		t.Errorf("order:\n%s", out)
	}

	// Again: nothing to do, nothing fails.
	o.Out = &bytes.Buffer{}
	r = purgeOnce(t, o)
	if !r.OK() {
		t.Fatalf("second run failed: %v", r.Failed)
	}
	for _, d := range r.Done {
		if strings.HasPrefix(d, StepRemove) || strings.HasPrefix(d, StepAccount) || strings.HasPrefix(d, StepRmdir) {
			t.Errorf("second run did %s", d)
		}
	}
	if got := tree(t, o.Root); !slices.Equal(got, linuxLeft) {
		t.Fatalf("second run changed the tree: %v", got)
	}
}

func TestPurgeDryRunChangesNothing(t *testing.T) {
	for _, mac := range []bool{false, true} {
		var o Options
		var h *purgeHost
		if mac {
			o, h = darwinMachine(t)
		} else {
			o, h = linuxMachine(t)
		}
		before := tree(t, o.Root)
		o.DryRun = true
		r := purgeOnce(t, o)
		if !r.OK() {
			t.Fatalf("failed: %v", r.Failed)
		}
		if got := tree(t, o.Root); !slices.Equal(got, before) {
			t.Fatalf("dry run changed the tree")
		}
		if c := h.changed(); len(c) != 0 {
			t.Fatalf("dry run ran %v", c)
		}
		if len(r.Done) != 0 {
			t.Fatalf("dry run reports done: %v", r.Done)
		}
		if !strings.Contains(o.Out.(*bytes.Buffer).String(), "remove") {
			t.Fatal("dry run said nothing")
		}
	}
}

// A purge cut off after any step is finished by the next.
func TestPurgeResumesAfterACrash(t *testing.T) {
	o, _ := linuxMachine(t)
	p, err := PlanPurge(context.Background(), &o)
	if err != nil {
		t.Fatal(err)
	}
	n := len(p.Steps)
	for cut := 1; cut < n; cut += 3 {
		t.Run("", func(t *testing.T) {
			o, h := linuxMachine(t)
			p, _ := PlanPurge(context.Background(), &o)
			p.Steps = p.Steps[:min(cut, len(p.Steps))]
			Purge(context.Background(), &o, p)
			r := purgeOnce(t, o)
			if !r.OK() {
				t.Fatalf("cut at %d: %v", cut, r.Failed)
			}
			if got := tree(t, o.Root); !slices.Equal(got, linuxLeft) {
				t.Fatalf("cut at %d, left:\n%s", cut, strings.Join(got, "\n"))
			}
			if strings.Contains(readFile(t, o.Root, "/etc/passwd"), "fleet-ollama") {
				t.Fatalf("cut at %d: account left", cut)
			}
			if h.active["fleet-ollama.service"] || h.active["fleetd.service"] {
				t.Fatalf("cut at %d: still running", cut)
			}
		})
	}
}

func TestPurgeKeepModels(t *testing.T) {
	o, _ := linuxMachine(t)
	o.KeepModels = true
	r := purgeOnce(t, o)
	if !r.OK() {
		t.Fatalf("failed: %v", r.Failed)
	}
	if readFile(t, o.Root, "/opt/fleet/ollama/data/models/blobs/sha256-1") != "weights" {
		t.Fatal("models not kept")
	}
	for _, p := range []string{"/opt/fleet/ollama/app", "/opt/fleet/ollama/data/history", "/etc/fleet/ollama", "/var/lib/fleet/ollama", "/usr/lib/fleetd"} {
		if _, err := os.Lstat(filepath.Join(o.Root, p)); err == nil {
			t.Errorf("%s kept", p)
		}
	}
	if !slices.Contains(r.Kept, ModelsDir("ollama")) {
		t.Errorf("kept: %v", r.Kept)
	}
	// Without it, the models go too.
	o.KeepModels = false
	if r := purgeOnce(t, o); !r.OK() {
		t.Fatal(r.Failed)
	}
	if _, err := os.Lstat(filepath.Join(o.Root, "/opt/fleet/ollama")); err == nil {
		t.Error("models kept without --keep-models")
	}
}

// A link where a recipe's directory should be is removed as a link; one on the way stops the
// removal. What they point to is never touched.
func TestPurgeDoesNotFollowLinks(t *testing.T) {
	o, _ := linuxMachine(t)
	put(t, o.Root, "/home/victim/precious", "x")
	link(t, o.Root, "/home/victim", "/opt/fleet/evil")
	put(t, o.Root, "/home/victim2/models/m", "x")
	if err := os.RemoveAll(filepath.Join(o.Root, "/opt/fleet/ollama/data")); err != nil {
		t.Fatal(err)
	}
	link(t, o.Root, "/home/victim2", "/opt/fleet/ollama/data")
	o.KeepModels = true
	purgeOnce(t, o)
	for _, p := range []string{"/home/victim/precious", "/home/victim2/models/m"} {
		if _, err := os.Stat(filepath.Join(o.Root, p)); err != nil {
			t.Errorf("%s removed through a link", p)
		}
	}
	if _, err := os.Lstat(filepath.Join(o.Root, "/opt/fleet/evil")); err == nil {
		t.Error("the link itself left")
	}
}

// The older installs' daemon user goes only when it is as they made it.
func TestPurgeOldLinuxUser(t *testing.T) {
	o, _ := linuxMachine(t)
	put(t, o.Root, "/etc/passwd", readFile(t, o.Root, "/etc/passwd")+"fleetd:x:980:980::/var/lib/fleetd:/usr/sbin/nologin\n")
	put(t, o.Root, "/etc/group", readFile(t, o.Root, "/etc/group")+"fleetd:x:980:\n")
	if r := purgeOnce(t, o); !r.OK() {
		t.Fatal(r.Failed)
	}
	if strings.Contains(readFile(t, o.Root, "/etc/passwd"), "fleetd:") {
		t.Error("old daemon user left")
	}
	o2, _ := linuxMachine(t)
	put(t, o2.Root, "/etc/passwd", readFile(t, o2.Root, "/etc/passwd")+"fleetd:x:1005:1005::/home/fleetd:/bin/bash\n")
	put(t, o2.Root, "/etc/group", readFile(t, o2.Root, "/etc/group")+"fleetd:x:1005:\n")
	purgeOnce(t, o2)
	if !strings.Contains(readFile(t, o2.Root, "/etc/passwd"), "fleetd:") {
		t.Error("a person's fleetd account deleted")
	}
}

// A purge of an install from before the ledger is as full.
func TestPurgeWithoutALedger(t *testing.T) {
	o, h := linuxMachine(t)
	d := state.Dir{Path: o.path(Linux.StateDir)}
	os.Remove(d.LedgerPath())
	r := purgeOnce(t, o)
	if !r.OK() {
		t.Fatal(r.Failed)
	}
	if got := tree(t, o.Root); !slices.Equal(got, linuxLeft) {
		t.Fatalf("left:\n%s", strings.Join(got, "\n"))
	}
	if h.active["fleet-ollama.service"] {
		t.Fatal("recipe unit left running")
	}
	// A ledger that does not read is said, and the purge goes on from the known list.
	o, _ = linuxMachine(t)
	d = state.Dir{Path: o.path(Linux.StateDir)}
	os.WriteFile(d.LedgerPath(), []byte("garbage"), 0o600)
	r = purgeOnce(t, o)
	if !r.OK() || len(r.Refused) != 1 || !strings.HasPrefix(r.Refused[0], "the ledger") {
		t.Fatalf("%v %v", r.Failed, r.Refused)
	}
}

func TestPurgeReportsWhatFails(t *testing.T) {
	o, h := linuxMachine(t)
	h.fail["/usr/sbin/userdel fleet-ollama"] = true
	h.fail["/usr/bin/systemctl disable --now -- fleet-ollama.service"] = true
	r := purgeOnce(t, o)
	if r.OK() {
		t.Fatal("reported OK")
	}
	if !slices.ContainsFunc(r.Failed, func(s string) bool { return strings.HasPrefix(s, "account fleet-ollama") }) ||
		!slices.ContainsFunc(r.Failed, func(s string) bool { return strings.HasPrefix(s, "check fleet-ollama.service: still running") }) {
		t.Fatalf("failed: %v", r.Failed)
	}
	// The rest went on: the binary is gone.
	if _, err := os.Lstat(filepath.Join(o.Root, "/usr/lib/fleetd")); err == nil {
		t.Fatal("stopped at the first failure")
	}
	var b bytes.Buffer
	r.Print(&b)
	if !strings.Contains(b.String(), "FAILED (2)") || !strings.Contains(b.String(), "run it again") {
		t.Fatal(b.String())
	}
	// Fixed, the next run finishes it.
	h.fail = map[string]bool{}
	if r := purgeOnce(t, o); !r.OK() {
		t.Fatal(r.Failed)
	}
}

// --- macOS ---

// darwinMachine is a Mac fleetd was installed on, with /etc and /var links to /private as macOS
// has them, an Ollama recipe applied, and things that are not fleetd's around it.
func darwinMachine(t *testing.T) (Options, *purgeHost) {
	t.Helper()
	root := t.TempDir()
	for _, top := range []string{"etc", "var", "tmp"} {
		os.MkdirAll(filepath.Join(root, "private", top), 0o755)
		os.Symlink("private/"+top, filepath.Join(root, top))
	}
	l := Darwin
	// What an install leaves, under /private where macOS has it.
	for _, p := range []string{
		l.Binary, l.LoaderBinary, l.Service, l.LoaderService,
		"/private" + l.PolicyFile, "/private" + l.StateDir + "/state.json", "/private" + l.LogDir + "/fleetd.log",
		"/private" + l.NewsysConf, l.UpdateDir + "/fleetd", l.OldUpdateDir + "/x",
		"/private" + l.LoaderQueue + "/req/1", "/private" + l.LoaderQueue + "/res/.keep",
	} {
		put(t, root, p, "x")
	}
	put(t, root, "/private"+l.PolicyDir+"/created-dirs", "/usr/local/libexec\n/opt/fleet\n")
	// The recipe.
	put(t, root, "/Library/LaunchDaemons/xyz.privatehosting.fleet-ollama.plist", "<plist/>")
	put(t, root, "/opt/fleet/ollama/app/bin/ollama", "x")
	put(t, root, "/opt/fleet/ollama/data/models/m", "weights")
	// Not fleetd's.
	put(t, root, "/Library/LaunchDaemons/com.apple.thing.plist", "<plist/>")
	put(t, root, "/Library/LaunchDaemons/xyz.privatehosting.fleetd-evil.plist", "<plist/>")
	put(t, root, "/Applications/Ollama.app/Contents/MacOS/Ollama", "x")
	put(t, root, "/private/etc/hosts", "x")
	addLedger(t, root, l, ledger.Entry{Kind: ledger.KindUnit, Name: "fleet-ollama.service"},
		ledger.Entry{Kind: ledger.KindPath, Name: "/Users/alice"})
	h := newPurgeHost(t, root)
	h.users["fleet-ollama"] = map[string]string{"UniqueID": "450", "PrimaryGroupID": "450", "NFSHomeDirectory": "/opt/fleet/ollama/data", "UserShell": "/usr/bin/false"}
	h.users["fleet-person"] = map[string]string{"UniqueID": "501", "PrimaryGroupID": "20", "NFSHomeDirectory": "/Users/fleet-person", "UserShell": "/bin/zsh"}
	h.users["fleet-odd"] = map[string]string{"UniqueID": "451", "PrimaryGroupID": "451", "NFSHomeDirectory": "/Users/odd", "UserShell": "/usr/bin/false"}
	h.users["alice"] = map[string]string{"UniqueID": "502", "PrimaryGroupID": "20", "NFSHomeDirectory": "/Users/alice", "UserShell": "/bin/zsh"}
	h.groups["fleet-ollama"] = "450"
	for _, lb := range []string{l.Label, l.LoaderLabel, "xyz.privatehosting.fleet-ollama"} {
		h.active[lb] = true
	}
	o := Options{Layout: l, Root: root, Out: &bytes.Buffer{}, Run: h.run,
		Lookup: func(string) (int, int, error) { return 0, 0, errors.New("no user") }}
	return o, h
}

var darwinLeft = []string{
	"/Applications", "/Applications/Ollama.app", "/Applications/Ollama.app/Contents", "/Applications/Ollama.app/Contents/MacOS",
	"/Applications/Ollama.app/Contents/MacOS/Ollama",
	"/Library", "/Library/LaunchDaemons", "/Library/LaunchDaemons/com.apple.thing.plist",
	"/Library/LaunchDaemons/xyz.privatehosting.fleetd-evil.plist",
	"/etc -> private/etc", "/opt",
	"/private", "/private/etc", "/private/etc/hosts", "/private/etc/newsyslog.d", "/private/tmp", "/private/var",
	"/private/var/db", "/private/var/log", "/private/var/root",
	"/tmp -> private/tmp", "/usr", "/usr/local",
	"/var -> private/var",
}

func TestPurgeDarwin(t *testing.T) {
	for _, self := range []bool{false, true} {
		o, h := darwinMachine(t)
		o.PurgeSelf = self
		r := purgeOnce(t, o)
		if !r.OK() {
			t.Fatalf("self %v: %v", self, r.Failed)
		}
		if got := tree(t, o.Root); !slices.Equal(got, darwinLeft) {
			t.Fatalf("self %v, left:\n%s", self, strings.Join(got, "\n"))
		}
		if _, ok := h.users["fleet-ollama"]; ok {
			t.Error("fleet-ollama not deleted")
		}
		if _, ok := h.groups["fleet-ollama"]; ok {
			t.Error("its group not deleted")
		}
		for _, n := range []string{"fleet-person", "fleet-odd", "alice"} {
			if _, ok := h.users[n]; !ok {
				t.Errorf("%s deleted", n)
			}
		}
		if len(h.active) != 0 {
			t.Errorf("still loaded: %v", h.active)
		}
		ch := h.changed()
		if self {
			// In the loader, its own job goes last of all.
			if last := ch[len(ch)-1]; last != launchctl+" bootout system/"+Darwin.LoaderLabel {
				t.Errorf("last %q of %v", last, ch)
			}
		} else if ch[0] != launchctl+" bootout system/"+Darwin.Label {
			t.Errorf("first %q", ch[0])
		}
		if !slices.ContainsFunc(r.Refused, func(s string) bool { return strings.HasPrefix(s, "path /Users/alice") }) {
			t.Errorf("refused %v", r.Refused)
		}
		r = purgeOnce(t, o)
		if !r.OK() {
			t.Fatalf("again: %v", r.Failed)
		}
		for _, d := range r.Done {
			if strings.HasPrefix(d, StepRemove) || strings.HasPrefix(d, StepAccount) {
				t.Errorf("second run did %s", d)
			}
		}
	}
}

func TestPurgeDarwinKeepModels(t *testing.T) {
	o, _ := darwinMachine(t)
	o.KeepModels = true
	if r := purgeOnce(t, o); !r.OK() {
		t.Fatal(r.Failed)
	}
	if readFile(t, o.Root, "/opt/fleet/ollama/data/models/m") != "weights" {
		t.Fatal("models not kept")
	}
	if _, err := os.Lstat(filepath.Join(o.Root, "/opt/fleet/ollama/app")); err == nil {
		t.Fatal("app kept")
	}
}

func TestPurgeLedgerKnown(t *testing.T) {
	pl := &purgePlanner{o: &Options{Layout: Linux}}
	for p, want := range map[string]bool{
		"/opt/fleet/ollama": true, "/opt/fleet/ollama/data": true, "/etc/fleet/x": true, "/var/lib/fleet/x/y": true,
		"/opt/fleet": true, "/usr/lib/fleetd": true, "/etc/fleetd/policy.json": true,
		"/opt/fleetx": false, "/opt/fleet/Bad": false, "/home/alice": false, "/etc": false, "/etc/passwd": false,
		"/usr/lib": false, "/var/lib/fleetdx": false, "/etc/systemd/system/sshd.service": false,
	} {
		if got := pl.known(p); got != want {
			t.Errorf("known(%s) = %v", p, got)
		}
	}
	mac := &purgePlanner{o: &Options{Layout: Darwin}}
	if mac.known("/etc/fleet/x") || !mac.known("/opt/fleet/x") || !mac.known(Darwin.LoaderQueue) {
		t.Error("darwin known")
	}
}

// TestPurgeLeavesUnrecordedWantsLink: a fleet-*.service link in a .wants directory to a unit no
// recipe installed (no unit file, not in the ledger) is left alone and its unit is not stopped.
func TestPurgeLeavesUnrecordedWantsLink(t *testing.T) {
	o, h := linuxMachine(t)
	link(t, o.Root, "../fleet-stranger.service", "/etc/systemd/system/multi-user.target.wants/fleet-stranger.service")
	r := purgeOnce(t, o)
	if !r.OK() {
		t.Fatalf("failed: %v", r.Failed)
	}
	for _, c := range h.changed() {
		if strings.Contains(c, "fleet-stranger") {
			t.Errorf("ran %q", c)
		}
	}
	got := tree(t, o.Root)
	if !slices.Contains(got, "/etc/systemd/system/multi-user.target.wants/fleet-stranger.service -> ../fleet-stranger.service") {
		t.Errorf("link removed: %v", got)
	}
}

// TestPurgeRemovesRecordedWantsLinks: the .wants link of a unit the ledger names, or whose own
// link is accepted, goes with it though the unit file is gone.
func TestPurgeRemovesRecordedWantsLinks(t *testing.T) {
	o, h := linuxMachine(t)
	// In the ledger only: no unit file, no own link.
	link(t, o.Root, "../fleet-gone.service", "/etc/systemd/system/multi-user.target.wants/fleet-gone.service")
	// Own link accepted, unit file gone, not in the ledger.
	link(t, o.Root, "/etc/fleet/lost/units/fleet-lost.service", "/etc/systemd/system/fleet-lost.service")
	link(t, o.Root, "../fleet-lost.service", "/etc/systemd/system/multi-user.target.wants/fleet-lost.service")
	r := purgeOnce(t, o)
	if !r.OK() {
		t.Fatalf("failed: %v", r.Failed)
	}
	for _, e := range tree(t, o.Root) {
		if strings.Contains(e, "fleet-gone") || strings.Contains(e, "fleet-lost") {
			t.Errorf("left %s", e)
		}
	}
	ch := h.changed()
	for _, u := range []string{"fleet-gone.service", "fleet-lost.service"} {
		if !slices.ContainsFunc(ch, func(c string) bool { return strings.Contains(c, "disable --now -- "+u) }) {
			t.Errorf("%s not stopped: %v", u, ch)
		}
	}
}
