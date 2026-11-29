package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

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

// SysSkeleton is the directory bound read-only at /sys in the full sandbox: empty directories,
// one for each part of sysfs bound into it (sysTrees), installed in the program directory.
func (l Layout) SysSkeleton() string { return filepath.Join(l.ProgramDir, "sys") }

// sysSkeletonDirs are the directories of the skeleton, parents first.
var sysSkeletonDirs = []string{"devices", "class", "bus", "module", "hypervisor", "firmware", "firmware/devicetree",
	"firmware/dmi", "kernel", "kernel/mm"}

// unitDir is where the unit files are.
func (l Layout) unitDir() string { return filepath.Dir(l.Service) }

// dropIns are the drop-ins install writes: the daemon's sandbox, full or minimal, then those of
// the transient units.
func (l Layout) dropIns(full bool) []dropIn {
	return []dropIn{
		{filepath.Join(l.Service+".d", DropInName), sandboxConf(l, full)},
		{filepath.Join(l.unitDir(), recipe.AccountUnitPrefix+".service.d", DropInName), transientConf("useradd for recipes (see fleetd)", recipe.AccountUnitSandbox)},
		{filepath.Join(l.unitDir(), snapshot.Unit+".d", DropInName), transientConf("the snapshot helper (see fleetd)", snapshot.Sandbox)},
		{filepath.Join(l.unitDir(), UpdateServiceUnit+".d", DropInName), updateSandboxConf(l)},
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
# A daemon that fails for good starts the update job, which rolls back an update not yet confirmed.
OnFailure=%[6]s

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
`, l.User, l.Binary, ExitConfig, strings.Join(l.RecipeDirs, " and "), filepath.Join(l.Service+".d", DropInName),
		UpdateServiceUnit)
}

// The update job (Linux): a oneshot service, run by root outside the daemon's sandbox, that
// applies the update the daemon asks for, confirms or rolls it back, and writes the result (see
// internal/updater and docs/updates.md). A path unit starts it when the daemon writes a request or
// a confirmation, a timer every minute so a deadline is kept, and the daemon's OnFailure when the
// daemon fails for good.
const (
	UpdateServiceUnit = "fleetd-update.service"
	UpdatePathUnit    = "fleetd-update.path"
	UpdateTimerUnit   = "fleetd-update.timer"
)

// SelfBinary is the update job's own copy of fleetd, which it runs from, so a broken build in
// current cannot stop the job that rolls it back.
func (l Layout) SelfBinary() string { return filepath.Join(l.ProgramDir, "updater", "fleetd") }

// unitFile is one unit file install writes.
type unitFile struct {
	path, data string
}

// updateUnits are the update job's unit files.
func (l Layout) updateUnits() []unitFile {
	return []unitFile{
		{filepath.Join(l.unitDir(), UpdateServiceUnit), UpdateServiceFile(l)},
		{filepath.Join(l.unitDir(), UpdatePathUnit), UpdatePathFile(l)},
		{filepath.Join(l.unitDir(), UpdateTimerUnit), UpdateTimerFile()},
	}
}

// UpdateServiceFile is the update job's service. Its sandbox is in a drop-in (updateSandboxConf).
func UpdateServiceFile(l Layout) string {
	return fmt.Sprintf(`[Unit]
Description=fleetd update job: applies, confirms and rolls back daemon updates
Documentation=https://github.com/privatehosting-xyz/fleetd/blob/master/docs/updates.md

[Service]
Type=oneshot
ExecStart=%s apply-update
TimeoutStartSec=5min
`, l.SelfBinary())
}

// UpdatePathFile starts the update job when the daemon writes a request or a confirmation.
func UpdatePathFile(l Layout) string {
	return fmt.Sprintf(`[Unit]
Description=fleetd update job: watches for the daemon's update requests and confirmations

[Path]
PathExists=%[1]s
PathExists=%[2]s
Unit=%[3]s

[Install]
WantedBy=paths.target
`, filepath.Join(l.Exchange(), "request"), filepath.Join(l.Exchange(), "confirmed"), UpdateServiceUnit)
}

// UpdateTimerFile starts the update job every minute, so an update the daemon never confirms is
// rolled back at its deadline.
func UpdateTimerFile() string {
	return fmt.Sprintf(`[Unit]
Description=fleetd update job: keeps the deadline of a pending update

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s
Unit=%s

[Install]
WantedBy=timers.target
`, UpdateServiceUnit)
}

// updateSandboxConf is the update job's drop-in. The job is root with no capability: it writes
// only root's own directories (the programs, its own state and the daemon's state directory, which
// holds the exchange directory), has no network, and reaches systemd only through its private
// socket. The exchange directory itself is not named: systemd follows links in the paths it binds,
// and the daemon can replace that directory with a link to anywhere. The state directory it cannot
// replace (its parent is not the daemon's to write), and the job opens the exchange directory below
// it without following a link (see internal/updater).
func updateSandboxConf(l Layout) string {
	return fmt.Sprintf(`# Written by fleetd install: the sandbox of the fleetd update job. Do not edit; install writes it again.
[Service]
CapabilityBoundingSet=
SystemCallFilter=
RestrictAddressFamilies=
DeviceAllow=
ReadWritePaths=
ReadOnlyPaths=
InaccessiblePaths=
TemporaryFileSystem=
BindPaths=
BindReadOnlyPaths=
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
AmbientCapabilities=
PrivateNetwork=yes
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
ProtectSystem=strict
ReadWritePaths=%s %s -%s
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
`, l.ProgramDir, l.UpdateDir, l.StateDir)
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
	// sysTrees are the parts of sysfs bound onto the skeleton at /sys, read-only: what
	// systemd-detect-virt, the CPU, memory and GPU facts and nvidia-smi read. Each is a directory of
	// the skeleton (sysSkeletonDirs), so it may be mounted on.
	sysTrees = []string{"-/sys/devices", "-/sys/class", "-/sys/bus", "-/sys/module", "-/sys/hypervisor",
		"-/sys/firmware/devicetree", "-/sys/firmware/dmi", "-/sys/kernel/mm"}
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
# A procfs of its own, read-only, listing only the processes the daemon may ptrace: those of its
# own uid whose capabilities are a subset of its own. The snapshot helper and useradd hold a
# capability the daemon lacks (see snapshot.MarkerCap), so they are not among them.
ProtectProc=ptraceable
ReadOnlyPaths=/proc
# No PrivatePIDs: in a PID namespace of its own, PID 1 has no pid there, so systemctl and
# systemd-run refuse the private socket (its peer credentials carry no pid) and the daemon could
# not manage a unit. CheckSandbox instead says the sandbox is not full while /proc lists any
# process that is not the daemon's own.
InaccessiblePaths=-/proc/kallsyms -/proc/kcore
# /sys is an empty skeleton of directories, read-only, with only the parts of sysfs the facts read
# bound onto it. Without the skeleton systemd binds all of /sys, and CheckSandbox says so.
BindReadOnlyPaths=-%s:/sys
BindReadOnlyPaths=%s
# Nothing to watch: /sys/fs/cgroup is not in the sandbox.
MemoryPressureWatch=off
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
# ProtectKernelTunables and ProtectControlGroups are not set: /proc is read-only as a whole and
# /sys has no cgroup or kernel tunable in it (they would need /sys/fs/cgroup to be there).
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
# systemctl, run from inside the sandbox, checks whether it runs in a chroot; it does not.
Environment=SYSTEMD_IN_CHROOT=0
`, strings.Join(boundOS, " "), l.PolicyDir, strings.Join(boundEtc, " "), strings.Join(boundRun, " "),
		l.SysSkeleton(), strings.Join(sysTrees, " "), l.StateDir, strings.Join(l.RecipeDirs, " "), systemdSocket, strings.Join(nvidiaNodes, " "))
	return b.String()
}

// The mount points the full sandbox may have, as /proc/self/mountinfo shows them: the binds above,
// what systemd mounts itself (/dev, /tmp, /run for the runtime directory, the files of /proc it
// hides) and what a container mounts within those (LXC binds files of /proc, /sys and /dev).
// allowedTrees may also have mounts below them.
var (
	allowedExact = []string{
		"/", "/run", "/run/systemd/private", "/run/systemd/container", "/run/systemd/system", "/run/systemd/incoming",
		"/etc/os-release", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
		"/etc/localtime", "/etc/ld.so.cache", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/sys",
	}
	allowedTrees = append([]string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/proc", "/dev", "/tmp",
		snapshot.Dir, "/run/systemd/resolve", "/run/resolvconf",
		"/etc/ssl/certs", "/etc/pki/tls/certs", "/etc/pki/ca-trust/extracted", "/etc/ca-certificates",
	}, sysPoints()...)
	// readOnlyPoints must be mount points, mounted read-only.
	readOnlyPoints = []string{"/", "/usr", "/proc", "/sys"}
	// readOnlyTrees are bound read-only, so every mount at or below them must be read-only too: a
	// file system mounted there later, read-write, would come into the sandbox read-write. That
	// holds for /proc and /sys as well (binfmt_misc, efivarfs, bpffs, configfs and the like).
	readOnlyTrees = []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32", "/etc/ssl/certs", "/etc/pki/tls/certs",
		"/etc/pki/ca-trust/extracted", "/etc/ca-certificates", "/proc", "/sys",
	}
)

// sysPoints are the parts of sysfs bound onto the skeleton, as mount points.
func sysPoints() []string {
	out := make([]string, len(sysTrees))
	for i, t := range sysTrees {
		out[i] = strings.TrimPrefix(t, "-")
	}
	return out
}

// procHidePid is the procfs option ProtectProc=ptraceable sets.
const procHidePid = "hidepid=ptraceable"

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

// Why the full sandbox is not in force, as CheckSandbox says it: a fixed word the facts report.
const (
	NotFullFilter       = "filter"       // no_new_privs or the seccomp filter is missing
	NotFullCapabilities = "capabilities" // the bounding set is not CAP_CHOWN alone
	NotFullMounts       = "mounts"       // a mount point outside the allowlist, read-write where it may not be, or / not a read-only tmpfs
	NotFullProc         = "proc"         // /proc is not a procfs of its own with hidepid=ptraceable
	NotFullSys          = "sys"          // /sys is sysfs, not the skeleton
	NotFullProcesses    = "processes"    // /proc lists a process that is not the daemon's own
	// The daemon's own word, not CheckSandbox's: the snapshot helper failed or could not count the
	// root threads the daemon could reach (a /proc with hidepid, too many threads, an old or broken
	// helper), so the daemon cannot tell whether NotFullProcesses holds.
	NotFullHelper = "helper"
)

// Proc is a process /proc lists: its pid and its parent's.
type Proc struct{ PID, PPID int }

// CheckSandbox returns the sandbox /proc shows the daemon of layout l in: proto.SandboxFull,
// proto.SandboxMinimal or "", and for "" one of the NotFull words. It believes nothing the unit
// says; it reads what is in force. procs returns the daemon's pid and the processes /proc shows
// (ReadProcs); it is called only when everything else holds.
//
// Both sandboxes have no_new_privs set and a seccomp filter. The minimal one has no capability.
// The full one keeps no capability but CAP_CHOWN, has a read-only tmpfs at /, has the system and
// fleetd's policy read-only, and has no mount point outside the allowlist: a mount made later
// under a directory the sandbox hides is not there, and one under a bound directory shows up here,
// so the daemon stops applying recipes when one appears where none may be. /proc must be a procfs
// of its own with hidepid=ptraceable, and it and every mount below it read-only; /sys must be the
// skeleton, with read-only sysfs mounts only at the parts bound onto it.
//
// Last, /proc must list no process but the daemon and those it started (and theirs). Under
// hidepid=ptraceable it lists what the daemon could ptrace, so a process listed is one whose
// files the daemon could reach through /proc/<pid>/root. A process in a container on the machine
// (a user namespace root owns) is listed, and while there is one the sandbox is not full.
func (l Layout) CheckSandbox(status, mountinfo []byte, procs func() (self int, list []Proc, err error)) (level, why string) {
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
		return "", NotFullFilter
	case bnd == 0:
		return proto.SandboxMinimal, ""
	case bnd&^sandboxCap != 0:
		return "", NotFullCapabilities
	}
	mounts, ok := parseMountinfo(mountinfo)
	if !ok || len(mounts) == 0 {
		return "", NotFullMounts
	}
	last := map[string]mount{}
	for _, m := range mounts {
		if !l.allowedMount(m.point) || (!m.ro && l.mustBeReadOnly(m.point)) {
			return "", NotFullMounts
		}
		last[m.point] = m
	}
	if root := last["/"]; root.fstype != "tmpfs" || !root.ro {
		return "", NotFullMounts
	}
	for _, p := range append(slices.Clone(readOnlyPoints), l.PolicyDir) {
		if m, ok := last[p]; !ok || !m.ro {
			return "", NotFullMounts
		}
	}
	// /proc is a procfs of the sandbox's own that hides the processes the daemon may not ptrace.
	// Where systemd could not mount one (a container that forbids it), it binds the host's /proc,
	// which hides nothing.
	if m := last["/proc"]; m.fstype != "proc" || !slices.Contains(m.super, procHidePid) {
		return "", NotFullProc
	}
	// /sys is the skeleton, not sysfs: where it is missing, systemd binds all of the host's /sys.
	if last["/sys"].fstype == "sysfs" {
		return "", NotFullSys
	}
	if procs == nil {
		return "", NotFullProcesses
	}
	self, list, err := procs()
	if err != nil || self <= 0 || !onlyOwn(self, list) {
		return "", NotFullProcesses
	}
	return proto.SandboxFull, ""
}

// onlyOwn reports whether every process in list is self or descends from it.
func onlyOwn(self int, list []Proc) bool {
	parent := make(map[int]int, len(list))
	for _, p := range list {
		parent[p.PID] = p.PPID
	}
	for _, p := range list {
		pid := p.PID
		for steps := 0; pid != self; steps++ {
			pp, ok := parent[pid]
			if !ok || steps > len(list) {
				return false
			}
			pid = pp
		}
	}
	return true
}

// ReadProcs lists the processes in the procfs at dir, with their parents, from each
// <pid>/stat. A process that ends while it is read is left out; any other error is returned.
func ReadProcs(dir string) ([]Proc, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 || strconv.Itoa(pid) != e.Name() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "stat"))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ppid, ok := parseStatPPID(b, pid)
		if !ok {
			return nil, fmt.Errorf("install: cannot read %s/%d/stat", dir, pid)
		}
		out = append(out, Proc{PID: pid, PPID: ppid})
	}
	return out, nil
}

// parseStatPPID reads the parent from a /proc/<pid>/stat line, "pid (comm) state ppid ...". comm
// may hold spaces and parentheses, so the fields are counted from the last ")".
func parseStatPPID(b []byte, pid int) (int, bool) {
	s := string(b)
	open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if open < 1 || end < open || strings.TrimSpace(s[:open]) != strconv.Itoa(pid) {
		return 0, false
	}
	f := strings.Fields(s[end+1:])
	if len(f) < 2 {
		return 0, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil || ppid < 0 {
		return 0, false
	}
	return ppid, true
}

// mount is one line of /proc/self/mountinfo.
type mount struct {
	point  string
	fstype string
	ro     bool     // the mount itself is read-only
	super  []string // the options of the file system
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
		if len(f) < 6 || sep < 6 || sep+3 >= len(f) {
			return nil, false
		}
		point, ok := unescapeMount(f[4])
		if !ok || !strings.HasPrefix(point, "/") {
			return nil, false
		}
		out = append(out, mount{point: point, fstype: f[sep+1], ro: slices.Contains(strings.Split(f[5], ","), "ro"),
			super: strings.Split(f[sep+3], ",")})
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
