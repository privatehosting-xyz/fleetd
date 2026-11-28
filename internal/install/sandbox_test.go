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

func TestCheckSandboxFixtures(t *testing.T) {
	for name, mi := range fixtures(t) {
		if got := Linux.CheckSandbox([]byte(fullStatus), []byte(mi)); got != proto.SandboxFull {
			t.Fatalf("%s: %q", name, got)
		}
	}
}

// A mount line for point, read-only or not, of a given file system type.
func mountLine(point, opts, fstype string) string {
	return "9001 1 0:99 / " + point + " " + opts + " shared:1 - " + fstype + " none rw\n"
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
		if got := Linux.CheckSandbox([]byte(fullStatus), []byte(mi+c.extra)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The last mount at a point is the one in force.
	ro := mountLine("/", "ro", "tmpfs")
	if got := Linux.CheckSandbox([]byte(fullStatus), []byte(mi+mountLine("/", "ro", "ext4")+ro)); got != proto.SandboxFull {
		t.Errorf("remounted root: %q", got)
	}
	// No mount table, or one missing the read-only policy, is no sandbox.
	if got := Linux.CheckSandbox([]byte(fullStatus), nil); got != "" {
		t.Errorf("empty mountinfo: %q", got)
	}
	var kept []string
	for _, line := range strings.Split(mi, "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == Linux.PolicyDir {
			continue
		}
		kept = append(kept, line)
	}
	if got := Linux.CheckSandbox([]byte(fullStatus), []byte(strings.Join(kept, "\n"))); got != "" {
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
		if got := Linux.CheckSandbox([]byte(c.status), mi); got != c.want {
			t.Errorf("%q: %q, want %q", c.status, got, c.want)
		}
	}
}
