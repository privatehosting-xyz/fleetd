package install

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// On Linux the daemon runs as root in a systemd sandbox that is an allowlist: its file system
// starts empty (a read-only tmpfs at /) and holds only what is bound into it (see sandboxConf).
// A directory nobody named, wherever it is and whenever it was made, is not there.
//
// The sandbox is in a drop-in, not the unit itself, named to sort after any drop-in a container
// adds (LXC's turns NoNewPrivileges off for every service). The two transient units the daemon
// starts, for useradd and for the snapshot helper, get drop-ins too, for the same reason.

// DropInName is the name of each drop-in install writes.
const DropInName = "zzzz-fleetd-sandbox.conf"

// dropIn is one drop-in file and what it holds.
type dropIn struct {
	path, data string
}

// unitDir is where the unit files are.
func (l Layout) unitDir() string { return filepath.Dir(l.Service) }

// dropIns are the drop-ins install writes: the daemon's sandbox, full or minimal, then those of
// the transient units.
func (l Layout) dropIns(full bool) []dropIn {
	return []dropIn{
		{filepath.Join(l.Service+".d", DropInName), sandboxConf(l, full)},
		{filepath.Join(l.unitDir(), recipe.AccountUnitPrefix+".service.d", DropInName), transientConf("useradd for recipes (see fleetd)", recipe.AccountUnitSandbox)},
		{filepath.Join(l.unitDir(), snapshot.Unit+".d", DropInName), transientConf("the snapshot helper (see fleetd)", snapshot.Sandbox)},
	}
}

// transientConf is a drop-in that sets the sandbox of a transient unit again.
func transientConf(what string, directives []string) string {
	return "# Written by fleetd install: the sandbox of " + what + ".\n[Service]\n" + strings.Join(directives, "\n") + "\n"
}

// SystemdUnit returns the unit file. It holds no sandbox; that is in the drop-in sandboxConf
// returns. Started without it, the daemon finds no sandbox in /proc and refuses every recipe.
func SystemdUnit(l Layout) string {
	return fmt.Sprintf(`[Unit]
Description=fleetd, the Fleet daemon
Documentation=https://github.com/privatehosting-xyz/fleetd
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
# Root, so recipes can make accounts, write under %[4]s and manage fleet-* units.
# What that root may do is cut down by the drop-in %[5]s.
User=%[1]s
Group=%[1]s
ExecStart=%[2]s run
Restart=on-failure
RestartSec=5s
RestartPreventExitStatus=%[3]d

[Install]
WantedBy=multi-user.target
`, l.User, l.Binary, ExitConfig, strings.Join(l.RecipeDirs, " and "), filepath.Join(l.Service+".d", DropInName))
}

// Paths bound into the full sandbox. A path starting with "-" may be missing.
var (
	// boundOS are the programs and libraries, read-only. /usr/local is hidden again below: other
	// software is often installed there.
	boundOS = []string{"/usr", "-/bin", "-/sbin", "-/lib", "-/lib64", "-/lib32", "-/libx32"}
	// boundEtc are the only files of /etc the daemon sees, read-only besides the policy directory:
	// name resolution, the time zone, the OS name, the loader cache and the TLS roots. A file is
	// bound as the file it is when the daemon starts; one that is later replaced (a new
	// resolv.conf) is seen at the next start.
	boundEtc = []string{
		"-/etc/os-release", "-/etc/resolv.conf", "-/etc/hosts", "-/etc/nsswitch.conf", "-/etc/host.conf",
		"-/etc/gai.conf", "-/etc/localtime", "-/etc/ld.so.cache",
		"-/etc/ssl/certs", "-/etc/pki/tls/certs", "-/etc/pki/ca-trust/extracted", "-/etc/ca-certificates",
		"-/etc/ssl/ca-bundle.pem", "-/etc/ssl/cert.pem",
	}
	// boundRun is what of /run the daemon reads: whether it is in a container, and the resolver.
	boundRun = []string{"-/run/systemd/container", "-/run/systemd/resolve", "-/run/resolvconf"}
	// systemdSocket is systemd's own socket, through which systemctl and systemd-run reach it as
	// root. The D-Bus system bus is not bound, nor any other socket.
	systemdSocket = "/run/systemd/private"
	// nvidiaNodes are the devices nvidia-smi opens for the GPU facts.
	nvidiaNodes = func() []string {
		out := []string{"-/dev/nvidiactl", "-/dev/nvidia-uvm", "-/dev/nvidia-uvm-tools", "-/dev/nvidia-caps"}
		for i := range 16 {
			out = append(out, "-/dev/nvidia"+strconv.Itoa(i))
		}
		return out
	}()
)

// sandboxConf is the daemon's drop-in. Each list setting is first reset, so the drop-in alone
// says what the sandbox is, whatever unit it is joined to.
//
// full is the sandbox the daemon needs to apply recipes. Without it (--sandbox minimal, for a
// machine whose systemd cannot set up the namespaces) the daemon has no capability and no
// namespace of its own: it can read whatever root can, so it refuses every recipe, and it is not
// the sandbox the rule for root daemons asks for.
func sandboxConf(l Layout, full bool) string {
	var b strings.Builder
	b.WriteString("# Written by fleetd install: the sandbox of the fleetd daemon. Do not edit; install writes it again.\n[Service]\n")
	b.WriteString(`CapabilityBoundingSet=
SystemCallFilter=
RestrictAddressFamilies=
DeviceAllow=
ReadWritePaths=
ReadOnlyPaths=
InaccessiblePaths=
TemporaryFileSystem=
BindPaths=
BindReadOnlyPaths=
UMask=0077
NoNewPrivileges=yes
AmbientCapabilities=
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# A call the filter refuses fails with EPERM rather than killing the daemon or a program it ran.
SystemCallErrorNumber=EPERM
`)
	if !full {
		b.WriteString(`# The minimal sandbox: no capability, no namespace. fleetd refuses every recipe under it.
CapabilityBoundingSet=
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
PrivateDevices=no
`)
		return b.String()
	}
	fmt.Fprintf(&b, `# The one capability kept: CAP_CHOWN, to give the files and directories a recipe writes to the
# account the recipe names. Each is made by the daemon and given its mode first, while it is
# still root's, so no capability to change the mode of another's file, or to pass file
# permissions, is needed.
CapabilityBoundingSet=CAP_CHOWN
# @privileged holds the chown calls.
SystemCallFilter=@chown
RestrictNamespaces=yes
# The file system starts empty and read-only; only what is named here is in it.
ProtectSystem=no
ProtectHome=no
PrivateTmp=no
TemporaryFileSystem=/:ro
BindReadOnlyPaths=%s
BindReadOnlyPaths=%s %s
BindReadOnlyPaths=%s
BindReadOnlyPaths=/proc /sys
# Written by the daemon: its state, and the directories recipes write to.
BindPaths=%s %s
BindPaths=%s
TemporaryFileSystem=/tmp /run/systemd/system:ro /usr/local:ro
# The snapshot helper writes here (root's, mode 0700, made at start and removed at stop).
RuntimeDirectory=fleetd
RuntimeDirectoryMode=0700
PrivateDevices=yes
BindPaths=%s
DeviceAllow=char-nvidia-frontend rw
DeviceAllow=char-nvidia-uvm rw
DeviceAllow=char-nvidia-caps rw
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
# systemctl, run from inside the sandbox, checks whether it runs in a chroot; it does not.
Environment=SYSTEMD_IN_CHROOT=0
`, strings.Join(boundOS, " "), l.PolicyDir, strings.Join(boundEtc, " "), strings.Join(boundRun, " "),
		l.StateDir, strings.Join(l.RecipeDirs, " "), systemdSocket, strings.Join(nvidiaNodes, " "))
	return b.String()
}

// The mount points the full sandbox may have, as /proc/self/mountinfo shows them: the binds above,
// what systemd mounts itself (/dev, /tmp, /run for the runtime directory) and what a container
// mounts within those (LXC binds files of /proc, /sys and /dev). allowedTrees may also have mounts
// below them.
var (
	allowedExact = []string{
		"/", "/run", "/run/systemd/private", "/run/systemd/container", "/run/systemd/system", "/run/systemd/incoming",
		"/etc/os-release", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
		"/etc/localtime", "/etc/ld.so.cache", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem",
	}
	allowedTrees = []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/proc", "/sys", "/dev", "/tmp",
		snapshot.Dir, "/run/systemd/resolve", "/run/resolvconf",
		"/etc/ssl/certs", "/etc/pki/tls/certs", "/etc/pki/ca-trust/extracted", "/etc/ca-certificates",
	}
	// readOnlyPoints must be mounted read-only; optionalReadOnly too, when they are mount points.
	readOnlyPoints   = []string{"/", "/usr", "/proc", "/sys"}
	optionalReadOnly = []string{"/proc/sys", "/sys/fs/cgroup"}
	// readOnlyTrees are bound read-only, so every mount at or below them must be read-only too: a
	// file system mounted there later, read-write, would come into the sandbox read-write.
	readOnlyTrees = []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/etc/ssl/certs", "/etc/pki/tls/certs",
		"/etc/pki/ca-trust/extracted", "/etc/ca-certificates",
	}
)

// mustBeReadOnly reports whether a mount at p must be read-only in the full sandbox of layout l:
// those in the read-only trees, the policy directory and the files of /etc.
func (l Layout) mustBeReadOnly(p string) bool {
	under := func(t string) bool { return p == t || strings.HasPrefix(p, t+"/") }
	if slices.ContainsFunc(l.RecipeDirs, under) {
		return false
	}
	return strings.HasPrefix(p, "/etc/") || under(l.PolicyDir) || slices.ContainsFunc(readOnlyTrees, under)
}

// allowedMount reports whether p may be a mount point of the full sandbox of layout l.
func (l Layout) allowedMount(p string) bool {
	if slices.Contains(allowedExact, p) {
		return true
	}
	trees := append([]string{l.PolicyDir, l.StateDir}, l.RecipeDirs...)
	for _, t := range append(trees, allowedTrees...) {
		if p == t || strings.HasPrefix(p, t+"/") {
			return true
		}
	}
	return false
}

// sandboxCap is the one capability the full sandbox keeps: CAP_CHOWN.
const sandboxCap = 1 << 0

// CheckSandbox returns the sandbox /proc/self shows the daemon of layout l in: proto.SandboxFull,
// proto.SandboxMinimal or "". It believes nothing the unit says; it reads what is in force.
//
// Both sandboxes have no_new_privs set and a seccomp filter. The minimal one has no capability.
// The full one keeps no capability but CAP_CHOWN, has a read-only tmpfs at /, has the system and
// fleetd's policy read-only, and has no mount point outside the allowlist: a mount made later
// under a directory the sandbox hides is not there, and one under a bound directory shows up here,
// so the daemon stops applying recipes when one appears where none may be.
func (l Layout) CheckSandbox(status, mountinfo []byte) string {
	nnp, seccomp, bnd := false, false, uint64(1<<63)
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "NoNewPrivs":
			nnp = v == "1"
		case "Seccomp":
			seccomp = v == "2"
		case "CapBnd":
			if n, err := strconv.ParseUint(v, 16, 64); err == nil {
				bnd = n
			}
		}
	}
	switch {
	case !nnp || !seccomp:
		return ""
	case bnd == 0:
		return proto.SandboxMinimal
	case bnd&^sandboxCap != 0:
		return ""
	}
	mounts, ok := parseMountinfo(mountinfo)
	if !ok || len(mounts) == 0 {
		return ""
	}
	last := map[string]mount{}
	for _, m := range mounts {
		if !l.allowedMount(m.point) || (!m.ro && l.mustBeReadOnly(m.point)) {
			return ""
		}
		last[m.point] = m
	}
	if root := last["/"]; root.fstype != "tmpfs" || !root.ro {
		return ""
	}
	for _, p := range append(slices.Clone(readOnlyPoints), l.PolicyDir) {
		if m, ok := last[p]; !ok || !m.ro {
			return ""
		}
	}
	for _, p := range optionalReadOnly {
		if m, ok := last[p]; ok && !m.ro {
			return ""
		}
	}
	return proto.SandboxFull
}

// mount is one line of /proc/self/mountinfo.
type mount struct {
	point  string
	fstype string
	ro     bool // the mount itself is read-only
}

// parseMountinfo reads /proc/self/mountinfo: "id parent major:minor root point options [optional
// fields] - fstype source super-options". ok is false for a line it cannot read.
func parseMountinfo(b []byte) ([]mount, bool) {
	var out []mount
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, " ")
		sep := slices.Index(f, "-")
		if len(f) < 6 || sep < 6 || sep+1 >= len(f) {
			return nil, false
		}
		point, ok := unescapeMount(f[4])
		if !ok || !strings.HasPrefix(point, "/") {
			return nil, false
		}
		out = append(out, mount{point: point, fstype: f[sep+1], ro: slices.Contains(strings.Split(f[5], ","), "ro")})
	}
	return out, true
}

// unescapeMount undoes the octal escapes (\040 for a space and so on) of a mountinfo path.
func unescapeMount(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", false
		}
		n, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", false
		}
		b.WriteByte(byte(n))
		i += 3
	}
	return b.String(), true
}
