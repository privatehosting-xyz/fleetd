package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const procMountinfo = "22 1 0:5 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n" +
	"23 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw\n"

// fakeProc is a procfs as the helper sees it, a cgroup and a status for each thread.
type fakeProc struct {
	t    *testing.T
	root string
}

func newFakeProc(t *testing.T) *fakeProc {
	p := &fakeProc{t, filepath.Join(t.TempDir(), "proc")}
	p.write("self/mountinfo", procMountinfo)
	p.write("self/cgroup", "0::/system.slice/fleetd-snapshot.service\n")
	return p
}

func (p *fakeProc) write(name, body string) {
	p.t.Helper()
	f := filepath.Join(p.root, name)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func status(uid string, prm string) string {
	return "Name:\tx\nUid:\t" + uid + "\nGid:\t0\t0\t0\t0\nCapInh:\t0000000000000000\nCapPrm:\t" + prm + "\nCapEff:\t" + prm + "\n"
}

// process adds a process in cgroup cg with one thread a status.
func (p *fakeProc) process(pid int, cg string, threads map[int]string) {
	p.write(fmt.Sprintf("%d/cgroup", pid), cg)
	for tid, st := range threads {
		p.write(fmt.Sprintf("%d/task/%d/status", pid, tid), st)
	}
}

const (
	all    = "000001ffffffffff"
	chown  = "0000000000000001"
	none   = "0000000000000000"
	marker = "0000001000000000"
)

func TestRootThreads(t *testing.T) {
	p := newFakeProc(t)
	root := "0\t0\t0\t0"
	// The daemon, holding CAP_CHOWN, and what it started, in its own cgroup: not counted.
	p.process(40, "0::/system.slice/fleetd.service\n", map[int]string{40: status(root, chown), 41: status(root, chown)})
	p.process(45, "0::/system.slice/fleetd.service\n", map[int]string{45: status(root, none)})
	// The helper and useradd hold the marker: not counted.
	p.process(50, "0::/system.slice/fleetd-snapshot.service\n", map[int]string{50: status(root, marker)})
	// A kernel thread and a root service with capabilities, an ordinary user's process: not counted.
	p.process(2, "0::/\n", map[int]string{2: status(root, all)})
	p.process(60, "0::/system.slice/x.service\n", map[int]string{60: status(root, all)})
	p.process(70, "0::/user.slice/user-1000.slice\n", map[int]string{70: status("1000\t1000\t1000\t1000", none)})
	// Root with a saved uid of another: the daemon may not ptrace it.
	p.process(75, "0::/system.slice/y.service\n", map[int]string{75: status("0\t0\t1000\t0", none)})
	n, err := RootThreads(p.root, "fleetd.service")
	if err != nil || n != 0 {
		t.Fatalf("clean: %d %v", n, err)
	}
	// A thread that dropped its capabilities in a process whose leader kept them is counted, as is
	// a root service with none (systemd-localed), and one in a cgroup only named like the daemon's
	// elsewhere.
	p.process(80, "0::/system.slice/z.service\n", map[int]string{80: status(root, all), 81: status(root, none), 82: status(root, chown)})
	p.process(90, "0::/system.slice/systemd-localed.service\n", map[int]string{90: status(root, none)})
	p.process(95, "0::/machine.slice/fleetd.service\n", map[int]string{95: status(root, none)})
	if n, err = RootThreads(p.root, "fleetd.service"); err != nil || n != 4 {
		t.Fatalf("hidden: %d %v", n, err)
	}
	// A status it cannot read counts.
	p.process(99, "0::/system.slice/w.service\n", map[int]string{99: "Name:\tx\n"})
	if n, err = RootThreads(p.root, "fleetd.service"); err != nil || n != 5 {
		t.Fatalf("unreadable status: %d %v", n, err)
	}
	// Processes and threads that ended while read are left out: a pid with no task directory, a
	// task with no status, a process whose cgroup is gone.
	os.MkdirAll(filepath.Join(p.root, "100"), 0o755)
	os.MkdirAll(filepath.Join(p.root, "101/task/102"), 0o755)
	p.write("103/task/103/status", status(root, none))
	os.MkdirAll(filepath.Join(p.root, "not-a-pid/task/1"), 0o755)
	if n, err = RootThreads(p.root, "fleetd.service"); err != nil || n != 5 {
		t.Fatalf("vanished: %d %v", n, err)
	}
}

// The legacy cgroup hierarchies name the unit in systemd's own.
func TestRootThreadsLegacyCgroups(t *testing.T) {
	p := newFakeProc(t)
	p.write("self/cgroup", "4:memory:/system.slice/fleetd-snapshot.service\n1:name=systemd:/system.slice/fleetd-snapshot.service\n")
	p.process(40, "4:memory:/system.slice\n1:name=systemd:/system.slice/fleetd.service\n", map[int]string{40: status("0\t0\t0\t0", chown)})
	p.process(80, "1:name=systemd:/system.slice/z.service\n", map[int]string{81: status("0\t0\t0\t0", none)})
	if n, err := RootThreads(p.root, "fleetd.service"); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

// Whatever would make the count short is an error, never a smaller count.
func TestRootThreadsFails(t *testing.T) {
	for name, f := range map[string]func(p *fakeProc){
		"hidepid": func(p *fakeProc) {
			p.write("self/mountinfo", strings.Replace(procMountinfo, "proc proc rw", "proc proc rw,hidepid=invisible", 1))
		},
		"hidepid=2": func(p *fakeProc) {
			p.write("self/mountinfo", strings.Replace(procMountinfo, "proc proc rw", "proc proc rw,hidepid=2", 1))
		},
		"no procfs": func(p *fakeProc) {
			p.write("self/mountinfo", strings.Replace(procMountinfo, "proc proc rw", "tmpfs tmpfs rw", 1))
		},
		"no /proc":     func(p *fakeProc) { p.write("self/mountinfo", "23 1 8:1 / / rw - ext4 /dev/root rw\n") },
		"no mountinfo": func(p *fakeProc) { os.Remove(filepath.Join(p.root, "self/mountinfo")) },
		"no cgroup":    func(p *fakeProc) { p.write("self/cgroup", "") },
		"status a dir": func(p *fakeProc) { os.MkdirAll(filepath.Join(p.root, "80/task/80/status"), 0o755) },
		"huge status":  func(p *fakeProc) { p.write("80/task/80/status", strings.Repeat("x", maxStatusFile+1)) },
		"too many": func(p *fakeProc) {
			maxTasks = 2
			p.process(80, "0::/a\n", map[int]string{80: status("1\t1\t1\t1", none), 81: status("1\t1\t1\t1", none), 82: status("1\t1\t1\t1", none)})
		},
	} {
		p := newFakeProc(t)
		f(p)
		if n, err := RootThreads(p.root, "fleetd.service"); err == nil {
			t.Errorf("%s: counted %d", name, n)
		}
		maxTasks = 1 << 16
	}
	// hidepid=0 hides nothing.
	p := newFakeProc(t)
	p.write("self/mountinfo", strings.Replace(procMountinfo, "proc proc rw", "proc proc rw,hidepid=0", 1))
	if n, err := RootThreads(p.root, "fleetd.service"); err != nil || n != 0 {
		t.Fatalf("hidepid=0: %d %v", n, err)
	}
}

// The snapshot carries the count; one the helper could not take is -1, and a snapshot without it
// (from an older helper) or with any count but 0 is not clear.
func TestSnapshotThreads(t *testing.T) {
	root := tree(t)
	s, err := Take(root, "fleetd.service", nil, nil)
	if err != nil || s.RootThreads == nil || *s.RootThreads != -1 || s.Clear() {
		t.Fatalf("no /proc: %+v %v", s, err)
	}
	p := &fakeProc{t, filepath.Join(root, "proc")}
	p.write("self/mountinfo", procMountinfo)
	p.write("self/cgroup", "0::/system.slice/fleetd-snapshot.service\n")
	if s, err = Take(root, "fleetd.service", nil, nil); err != nil || !s.Clear() {
		t.Fatalf("clean: %+v %v", s, err)
	}
	dir := filepath.Join(root, "run/fleetd")
	if err := Write(dir, s); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(dir); err != nil || !got.Clear() {
		t.Fatalf("read back: %+v %v", got, err)
	}
	os.WriteFile(filepath.Join(dir, File), []byte(`{"passwd":[],"group":[],"units":{},"disks":[]}`), 0o600)
	if got, err := Read(dir); err != nil || got.Clear() {
		t.Fatalf("old snapshot: %+v %v", got, err)
	}
	var nilSnap *Snapshot
	if nilSnap.Clear() {
		t.Fatal("no snapshot is clear")
	}
}
