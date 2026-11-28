package install

import (
	"os"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The status lines of a daemon in the full sandbox: CAP_CHOWN alone, no_new_privs and a filter.
const fullStatus = "Name:\tfleetd\nNoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\t0000000000000001\n"

// The mount tables of the daemon in the full sandbox, as it saw them on an Ubuntu VM (systemd 255)
// and in an unprivileged Arch container (systemd 262, idmapped binds and lxcfs files).
func fixtures(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, n := range []string{"vm", "lxc"} {
		b, err := os.ReadFile("testdata/mountinfo-" + n + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		out[n] = string(b)
	}
	return out
}

// onlySelf is /proc listing the daemon alone, as it does in a PID namespace of its own.
func onlySelf() (int, []Proc, error) { return 1, []Proc{{PID: 1, PPID: 0}}, nil }

// check is CheckSandbox with /proc listing the daemon alone; it returns the level.
func check(status, mountinfo []byte) string {
	level, _ := Linux.CheckSandbox(status, mountinfo, onlySelf)
	return level
}

func TestCheckSandboxFixtures(t *testing.T) {
	for name, mi := range fixtures(t) {
		if got := check([]byte(fullStatus), []byte(mi)); got != proto.SandboxFull {
			t.Fatalf("%s: %q", name, got)
		}
	}
}

// A mount line for point, read-only or not, of a given file system type.
func mountLine(point, opts, fstype string) string {
	return superLine(point, opts, fstype, "rw")
}

// superLine is mountLine with the file system's own options.
func superLine(point, opts, fstype, super string) string {
	return "9001 1 0:99 / " + point + " " + opts + " shared:1 - " + fstype + " none " + super + "\n"
}

func TestCheckSandboxMounts(t *testing.T) {
	mi := fixtures(t)["vm"]
	cases := []struct {
		name, extra, want string
	}{
		// A mount below a directory the sandbox may write, made after it started, is fine.
		{"under state", mountLine("/var/lib/fleetd/x", "rw", "tmpfs"), proto.SandboxFull},
		{"under recipe dir", mountLine("/opt/fleet/web/data", "rw", "ext4"), proto.SandboxFull},
		{"ro under usr", mountLine("/usr/share/x", "ro", "tmpfs"), proto.SandboxFull},
		// Anything else that is not on the allowlist, or is read-write where it must not be, is not.
		{"home", mountLine("/home", "ro", "ext4"), ""},
		{"container data", mountLine("/var/lib/docker", "ro", "ext4"), ""},
		{"container socket", mountLine("/run/docker.sock", "rw", "tmpfs"), ""},
		{"containerd", mountLine("/run/containerd/containerd.sock", "rw", "tmpfs"), ""},
		{"rw usr", mountLine("/usr", "rw", "ext4"), ""},
		{"late rw under usr", mountLine("/usr/share/x", "rw", "tmpfs"), ""},
		{"late rw under lib", mountLine("/lib/modules", "rw", "tmpfs"), ""},
		{"rw policy", mountLine("/etc/fleetd", "rw", "ext4"), ""},
		{"rw etc file", mountLine("/etc/hosts", "rw", "ext4"), ""},
		{"rw certs", mountLine("/etc/ssl/certs", "rw", "ext4"), ""},
		{"etc shadow", mountLine("/etc/shadow", "ro", "ext4"), ""},
		{"rw proc", mountLine("/proc", "rw", "proc"), ""},
		{"rw cgroup root", mountLine("/sys/fs/cgroup", "rw", "cgroup2"), ""},
		// /proc must be a procfs of its own that shows only the processes the daemon may trace.
		{"proc shows all", superLine("/proc", "ro", "proc", "rw"), ""},
		{"proc invisible", superLine("/proc", "ro", "proc", "rw,hidepid=invisible"), ""},
		{"proc not proc", superLine("/proc", "ro", "tmpfs", "rw,hidepid=ptraceable"), ""},
		{"proc ptraceable again", superLine("/proc", "ro", "proc", "rw,hidepid=ptraceable"), proto.SandboxFull},
		{"rw binfmt_misc", mountLine("/proc/sys/fs/binfmt_misc", "rw", "binfmt_misc"), ""},
		{"rw under proc", mountLine("/proc/sys/kernel/x", "rw", "proc"), ""},
		{"ro lxcfs under proc", mountLine("/proc/meminfo", "ro", "fuse.lxcfs"), proto.SandboxFull},
		// /sys must be the skeleton, with nothing on it but the read-only trees facts read.
		{"host sysfs", mountLine("/sys", "ro", "sysfs"), ""},
		{"rw skeleton", mountLine("/sys", "rw", "ext4"), ""},
		{"efivarfs", mountLine("/sys/firmware/efi/efivars", "ro", "efivarfs"), ""},
		{"rw efivarfs", mountLine("/sys/firmware/efi/efivars", "rw", "efivarfs"), ""},
		{"bpffs", mountLine("/sys/fs/bpf", "rw", "bpf"), ""},
		{"configfs", mountLine("/sys/kernel/config", "rw", "configfs"), ""},
		{"debugfs", mountLine("/sys/kernel/debug", "ro", "debugfs"), ""},
		{"rw under devices", mountLine("/sys/devices/virtual/x", "rw", "sysfs"), ""},
		{"rw devices", mountLine("/sys/devices", "rw", "sysfs"), ""},
		{"ro lxcfs cpus", mountLine("/sys/devices/system/cpu", "ro", "fuse.lxcfs"), proto.SandboxFull},
		{"root not tmpfs", mountLine("/", "ro", "ext4"), ""},
		{"root rw", mountLine("/", "rw", "tmpfs"), ""},
		{"space escaped", mountLine(`/srv/a\040b`, "ro", "ext4"), ""},
		{"escaped into allowed", mountLine(`/var/lib/fleetd/a\040b`, "rw", "ext4"), proto.SandboxFull},
		{"bad escape", mountLine(`/var/lib/fleetd/a\04`, "rw", "ext4"), ""},
		{"relative", mountLine("var/lib/fleetd", "rw", "ext4"), ""},
		{"short line", "1 2 3\n", ""},
		{"no separator", "1 2 0:1 / /tmp rw a b c\n", ""},
	}
	for _, c := range cases {
		if got := check([]byte(fullStatus), []byte(mi+c.extra)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The last mount at a point is the one in force.
	ro := mountLine("/", "ro", "tmpfs")
	if got := check([]byte(fullStatus), []byte(mi+mountLine("/", "ro", "ext4")+ro)); got != proto.SandboxFull {
		t.Errorf("remounted root: %q", got)
	}
	// No mount table, or one missing the read-only policy, is no sandbox.
	if got := check([]byte(fullStatus), nil); got != "" {
		t.Errorf("empty mountinfo: %q", got)
	}
	var kept []string
	for _, line := range strings.Split(mi, "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == Linux.PolicyDir {
			continue
		}
		kept = append(kept, line)
	}
	if got := check([]byte(fullStatus), []byte(strings.Join(kept, "\n"))); got != "" {
		t.Errorf("no policy mount: %q", got)
	}
}

func TestCheckSandboxStatus(t *testing.T) {
	mi := []byte(fixtures(t)["vm"])
	cases := []struct{ status, want string }{
		{fullStatus, proto.SandboxFull},
		{"NoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\t0000000000000000\n", proto.SandboxMinimal},
		// More than CAP_CHOWN, or no filter, or no no_new_privs, is neither.
		{"NoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\t0000000000000003\n", ""},
		{"NoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\t000001ffffffffff\n", ""},
		{"NoNewPrivs:\t0\nSeccomp:\t2\nCapBnd:\t0000000000000001\n", ""},
		{"NoNewPrivs:\t1\nSeccomp:\t0\nCapBnd:\t0000000000000001\n", ""},
		{"NoNewPrivs:\t1\nSeccomp:\t1\nCapBnd:\t0000000000000000\n", ""},
		// A missing or unreadable bounding set is not taken for an empty one.
		{"NoNewPrivs:\t1\nSeccomp:\t2\n", ""},
		{"NoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\tzz\n", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := check([]byte(c.status), mi); got != c.want {
			t.Errorf("%q: %q, want %q", c.status, got, c.want)
		}
	}
}

// TestCheckSandboxWhy: each way the sandbox falls short is named by its own word.
func TestCheckSandboxWhy(t *testing.T) {
	mi := fixtures(t)["vm"]
	for _, c := range []struct {
		status, mi, why string
	}{
		{fullStatus, mi, ""},
		{strings.Replace(fullStatus, "Seccomp:\t2", "Seccomp:\t0", 1), mi, NotFullFilter},
		{strings.Replace(fullStatus, "0000000000000001", "0000000000000003", 1), mi, NotFullCapabilities},
		{fullStatus, mi + mountLine("/home", "rw", "ext4"), NotFullMounts},
		{fullStatus, strings.Replace(mi, "hidepid=ptraceable", "hidepid=invisible", 1), NotFullProc},
		{fullStatus, mi + mountLine("/sys", "ro", "sysfs"), NotFullSys},
	} {
		if _, why := Linux.CheckSandbox([]byte(c.status), []byte(c.mi), onlySelf); why != c.why {
			t.Errorf("%q: why %q, want %q", c.why, why, c.why)
		}
	}
	// The minimal sandbox needs no word: its level says it.
	if level, why := Linux.CheckSandbox([]byte(strings.Replace(fullStatus, "0000000000000001", "0000000000000000", 1)), []byte(mi), onlySelf); level != proto.SandboxMinimal || why != "" {
		t.Errorf("minimal: %q %q", level, why)
	}
}

// TestCheckSandboxProcesses: the sandbox is full only while /proc lists no process but the
// daemon and what descends from it. A process in a container on the machine is listed, and the
// sandbox is not full while it runs.
func TestCheckSandboxProcesses(t *testing.T) {
	mi := []byte(fixtures(t)["vm"])
	listing := func(self int, procs []Proc, err error) func() (int, []Proc, error) {
		return func() (int, []Proc, error) { return self, procs, err }
	}
	for name, c := range map[string]struct {
		procs func() (int, []Proc, error)
		full  bool
	}{
		// A PID namespace of its own: the daemon is PID 1, with what it runs below it.
		"own namespace":            {listing(1, []Proc{{1, 0}, {7, 1}, {8, 7}}, nil), true},
		"own namespace, an orphan": {listing(1, []Proc{{1, 0}, {9, 1}}, nil), true},
		// No namespace: the host's pids, the daemon and its children only (a plain VM).
		"host pids, alone":    {listing(812, []Proc{{812, 1}}, nil), true},
		"host pids, children": {listing(812, []Proc{{812, 1}, {900, 812}, {901, 900}}, nil), true},
		// A process in an unprivileged container, its parent (the container's init) hidden.
		"container process": {listing(812, []Proc{{812, 1}, {4021, 4000}}, nil), false},
		// The container's init and all below it.
		"container tree": {listing(812, []Proc{{812, 1}, {4000, 3990}, {4021, 4000}}, nil), false},
		// A grandchild that left the daemon (double fork) is reparented away from it.
		"reparented": {listing(812, []Proc{{812, 1}, {950, 1}}, nil), false},
		// The daemon's own parent shown (systemd, were it reachable).
		"parent listed": {listing(812, []Proc{{1, 0}, {812, 1}}, nil), false},
		// A loop of parents never reaches the daemon.
		"loop":              {listing(812, []Proc{{812, 1}, {5, 6}, {6, 5}}, nil), false},
		"the daemon absent": {listing(812, []Proc{{900, 812}}, nil), true},
		"cannot list":       {listing(812, nil, os.ErrPermission), false},
		"no pid":            {listing(0, []Proc{{0, 0}}, nil), false},
		"no listing":        {nil, false},
	} {
		level, why := Linux.CheckSandbox([]byte(fullStatus), mi, c.procs)
		if (level == proto.SandboxFull) != c.full || (!c.full && why != NotFullProcesses) {
			t.Errorf("%s: %q %q", name, level, why)
		}
	}
	// /proc is listed only once the rest holds.
	called := false
	if _, why := Linux.CheckSandbox([]byte(fullStatus), nil, func() (int, []Proc, error) { called = true; return 1, nil, nil }); why != NotFullMounts || called {
		t.Errorf("listed before the mounts were checked: %q %v", why, called)
	}
}

// TestReadProcs reads a procfs laid out in a directory: numeric entries only, the parent from the
// field after the last ")", processes that end while read left out, a bad stat refused.
func TestReadProcs(t *testing.T) {
	dir := t.TempDir()
	put := func(name, stat string) {
		t.Helper()
		if err := os.MkdirAll(dir+"/"+name, 0o755); err != nil {
			t.Fatal(err)
		}
		if stat != "" {
			if err := os.WriteFile(dir+"/"+name+"/stat", []byte(stat), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	put("1", "1 (fleetd) S 0 1 1 0 -1 4194560 0 0\n")
	put("17", "17 (a) b) (c) R 1 17 1 0\n") // comm with spaces and parentheses
	put("18", "")                           // ended while read: no stat
	put("self", "1 (fleetd) S 0\n")
	put("sys", "")
	put("017", "17 (x) S 99\n")
	got, err := ReadProcs(dir)
	if err != nil || len(got) != 2 || got[0] != (Proc{1, 0}) || got[1] != (Proc{17, 1}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "19 (x)\n", "20 (x) S\n", "19 x S 1\n", "21 (x) S 1\n", "19 (x) S -1\n", "19 (x) S y\n"} {
		d := t.TempDir()
		if err := os.MkdirAll(d+"/19", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d+"/19/stat", []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadProcs(d); err == nil {
			t.Errorf("stat %q read", bad)
		}
	}
	if _, err := ReadProcs(dir + "/none"); err == nil {
		t.Error("a missing /proc read")
	}
}
