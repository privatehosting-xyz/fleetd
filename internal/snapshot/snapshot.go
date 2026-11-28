// Package snapshot is how the root daemon learns what its sandbox hides from it: the account
// files in /etc, the fleet-* names in /etc/systemd/system, the size of the mounts the policy
// names and how many root threads it could reach (RootThreads). The daemon cannot see any of
// these itself. A helper, "fleetd snapshot", reads them in a
// transient unit of its own and writes the result to Dir, where the daemon reads it.
//
// The helper's command line is fixed: it takes no argument from the daemon. It copies only the
// fields the daemon needs and never a password field, so the daemon learns nothing from it that
// any local user could not read.
package snapshot

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

const (
	// Dir is where the helper writes the snapshot: the daemon's runtime directory, which systemd
	// makes (root's, mode 0700) when the daemon starts and removes when it stops.
	Dir = "/run/fleetd"
	// File is the snapshot's name in Dir.
	File = "snapshot.json"
	// Unit is the transient unit the helper runs in.
	Unit = "fleetd-snapshot.service"
	// UnitPrefix starts every name in /etc/systemd/system the snapshot lists.
	UnitPrefix = "fleet-"
)

// MarkerCap is a capability the daemon's sandbox does not keep, held by the snapshot helper and
// by useradd's unit so that the daemon cannot reach them. Both run as root, the daemon's uid, so
// the kernel's ptrace access check, which guards /proc/<pid>/root, /proc/<pid>/environ, the
// open files and the listing of the process in a procfs mounted hidepid=ptraceable, would let the
// daemon in were their capabilities a subset of its own (CAP_CHOWN alone). A process holding a
// capability the daemon lacks needs CAP_SYS_PTRACE to reach, which the daemon does not have.
// CAP_BLOCK_SUSPEND lets a process keep the machine from suspending and nothing more. It must be
// one no directive of the two sandboxes takes out of the bounding set: ProtectClock takes
// CAP_SYS_TIME and CAP_WAKE_ALARM, ProtectKernelModules CAP_SYS_MODULE, ProtectKernelLogs
// CAP_SYSLOG and PrivateDevices CAP_MKNOD and CAP_SYS_RAWIO.
const (
	MarkerCap = "CAP_BLOCK_SUSPEND"
	markerBit = 36
)

// CheckHelper checks the helper's own /proc/self/status: it must hold MarkerCap alone, and
// no_new_privs. Where the bounding set it was started with lacks the marker (a container that
// drops it) or holds more (a drop-in that adds to it), the daemon could reach it, or it could do
// more than it needs, so it refuses to run.
func CheckHelper(status []byte) error {
	var prm, eff string
	nnp := false
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "CapPrm":
			prm = v
		case "CapEff":
			eff = v
		case "NoNewPrivs":
			nnp = v == "1"
		}
	}
	want := fmt.Sprintf("%016x", uint64(1)<<markerBit)
	if prm != want || eff != want || !nnp {
		return fmt.Errorf("snapshot: the helper must hold %s alone, with no_new_privs (it holds %q)", MarkerCap, prm)
	}
	return nil
}

// Limits on what is read and written.
const (
	maxAccountFile = 4 << 20
	maxUnits       = 4096
	maxFile        = 16 << 20
)

// Snapshot is what the helper saw.
type Snapshot struct {
	// Passwd and Group are the lines of /etc/passwd and /etc/group split at ':', with the password
	// field always "x". Lines with the wrong number of fields are left out.
	Passwd [][]string `json:"passwd"`
	Group  [][]string `json:"group"`
	// Units maps every fleet-* name in /etc/systemd/system to the target of the symbolic link it
	// is, or to "" when it is something else.
	Units map[string]string `json:"units"`
	// Disks are the mounts the policy names, in its order.
	Disks []proto.Disk `json:"disks"`
	// RootThreads is how many threads the daemon could reach that are not its own (see
	// RootThreads), or -1 when the helper could not count them. A snapshot without it, as from a
	// helper of an older fleetd, is taken as -1 (see Clear).
	RootThreads *int `json:"root_threads"`
}

// Clear reports whether the snapshot shows no thread the daemon could reach but its own.
func (s *Snapshot) Clear() bool { return s != nil && s.RootThreads != nil && *s.RootThreads == 0 }

// Sandbox is the sandbox of the helper's unit, one directive a line. The daemon passes it as
// properties of the unit; fleetd install also writes it as a drop-in for the unit, named to sort
// after a container's own drop-ins, which would otherwise turn some of it off.
//
// The helper reads the account files, lists /etc/systemd/system and measures the policy's mounts;
// it writes only to Dir. It needs no capability: root owns what it reads. It keeps MarkerCap alone,
// which it never uses, so that the daemon may not reach it through /proc (see MarkerCap).
var Sandbox = []string{
	"ProtectSystem=strict",
	"ReadWritePaths=" + Dir,
	"ProtectHome=read-only",
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"NoNewPrivileges=yes",
	"CapabilityBoundingSet=" + MarkerCap,
	"AmbientCapabilities=",
	"RestrictAddressFamilies=AF_UNIX",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	"MemoryDenyWriteExecute=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
	"SystemCallFilter=~@privileged @resources",
	"SystemCallErrorNumber=EPERM",
	"UMask=0077",
	// A oneshot has no start timeout of its own: a helper stuck on a dead network mount would stay
	// active under the fixed name, and every later run would fail. systemd kills it after
	// TimeoutStartSec, and kills it hard TimeoutStopSec after that, so it is gone well before the
	// daemon gives up on systemd-run (a minute for the facts) and inside the 30 seconds Stop has.
	"TimeoutStartSec=" + Seconds(Timeout),
	"TimeoutStopSec=" + Seconds(StopTimeout),
}

const (
	// Timeout is how long systemd lets the helper run.
	Timeout = 35 * time.Second
	// StopTimeout is how long systemd waits for a transient unit of the daemon's to end, once
	// for SIGTERM and once more for SIGKILL: a unit that ran out of time is gone within twice
	// this, unless the kernel cannot kill it (a process stuck on a dead network mount).
	StopTimeout = 5 * time.Second
)

// Worst is the longest a transient unit with start limit limit can keep systemd-run waiting:
// the limit, then the wait for SIGTERM and the wait for SIGKILL.
func Worst(limit time.Duration) time.Duration { return limit + 2*StopTimeout }

// Seconds writes d as a systemd time span in whole seconds.
func Seconds(d time.Duration) string { return strconv.Itoa(int(d/time.Second)) + "s" }

// Take reads the snapshot under root ("/" in the helper, a temporary directory in tests). The
// daemon runs as unit daemonUnit. measure sizes one mount.
func Take(root, daemonUnit string, mounts []string, measure func(string) proto.Disk) (*Snapshot, error) {
	s := &Snapshot{Units: map[string]string{}, Disks: []proto.Disk{}}
	n, err := RootThreads(filepath.Join(root, "proc"), daemonUnit)
	if err != nil {
		n = -1
	}
	s.RootThreads = &n
	if s.Passwd, err = accountLines(filepath.Join(root, "etc/passwd"), 7); err != nil {
		return nil, err
	}
	if s.Group, err = accountLines(filepath.Join(root, "etc/group"), 4); err != nil {
		return nil, err
	}
	if s.Units, err = units(filepath.Join(root, "etc/systemd/system")); err != nil {
		return nil, err
	}
	for _, m := range mounts {
		s.Disks = append(s.Disks, measure(m))
	}
	return s, nil
}

// accountLines reads an account file, keeping the lines with n fields, the password field
// replaced.
func accountLines(p string, n int) ([][]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := [][]string{}
	sc := bufio.NewScanner(io.LimitReader(f, maxAccountFile))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != n {
			continue
		}
		fields[1] = "x"
		out = append(out, fields)
	}
	return out, sc.Err()
}

// units lists the fleet-* names in dir.
func units(dir string) (map[string]string, error) {
	out := map[string]string{}
	list, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, de := range list {
		name := de.Name()
		if !strings.HasPrefix(name, UnitPrefix) {
			continue
		}
		if len(out) >= maxUnits {
			return nil, errors.New("snapshot: too many fleet-* units")
		}
		target := ""
		if de.Type()&os.ModeSymlink != 0 {
			if target, err = os.Readlink(filepath.Join(dir, name)); err != nil {
				return nil, err
			}
		}
		out[name] = target
	}
	return out, nil
}

// Write replaces dir/File with s atomically: a temporary file in dir, written and synced, renamed
// over it, then dir synced. dir must be a directory, not a link, that only its owner may write.
func Write(dir string, s *Snapshot) error {
	if err := checkDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(b) > maxFile {
		return errors.New("snapshot: too large")
	}
	tmp := filepath.Join(dir, "."+File+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, File))
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("snapshot: %s is not a directory only its owner may write", dir)
	}
	return nil
}

// Read reads dir/File, without following a link.
func Read(dir string) (*Snapshot, error) {
	f, err := os.OpenFile(filepath.Join(dir, File), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("snapshot: not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, errors.New("snapshot: too large")
	}
	var s Snapshot
	if err := proto.UnmarshalStrict(b, &s); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if s.Units == nil {
		s.Units = map[string]string{}
	}
	return &s, nil
}

// Runner runs one command and returns its exit status.
type Runner func(ctx context.Context, argv []string) (exit int, err error)

// Argv is the command the daemon runs to take a snapshot: systemd-run starts the helper in Unit
// and waits for it, since the unit is a oneshot, and exits non-zero if it fails. --wait is not
// used: it needs the D-Bus system bus, which the daemon does not see.
func Argv(sdrun, binary string) []string {
	argv := []string{sdrun, "--quiet", "--collect", "--no-ask-password", "--service-type=oneshot",
		"--unit=" + Unit, "--description=fleetd: snapshot of accounts, units and disks"}
	for _, p := range Sandbox {
		argv = append(argv, "--property="+p)
	}
	return append(argv, "--", binary, "snapshot")
}

// StopArgv are the commands that stop unit and clear a failed state, so a run that went wrong
// (systemd-run killed while the unit runs on, or the unit failed) leaves nothing that blocks the
// next run under the same name. Both may fail: the unit is often gone already.
func StopArgv(systemctl, unit string) [][]string {
	return [][]string{{systemctl, "stop", "--", unit}, {systemctl, "reset-failed", "--", unit}}
}

// Stop runs StopArgv for unit with a context of its own, so it runs when ctx has already ended.
func Stop(ctx context.Context, run Runner, systemctl, unit string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	for _, argv := range StopArgv(systemctl, unit) {
		_, _ = run(ctx, argv)
	}
}

// mu keeps to one helper at a time in this process: the unit has a fixed name.
var mu sync.Mutex

// Refresh runs the helper and reads what it wrote to dir. The old snapshot is removed first, so a
// helper that wrote nothing is never taken for one that did.
//
// When the helper does not finish well, the unit is stopped and its failed state cleared.
func Refresh(ctx context.Context, run Runner, sdrun, systemctl, binary, dir string) (*Snapshot, error) {
	mu.Lock()
	defer mu.Unlock()
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(dir, File)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	code, err := run(ctx, Argv(sdrun, binary))
	if err == nil && code != 0 {
		err = errors.New("snapshot: the helper exited " + strconv.Itoa(code))
	}
	if err != nil {
		Stop(ctx, run, systemctl, Unit)
		return nil, err
	}
	return Read(dir)
}

// Linked reports whether name in /etc/systemd/system is a symbolic link to path; ok is false
// when nothing of that name is there.
func (s *Snapshot) Linked(name, path string) (linked, ok bool) {
	t, ok := s.Units[name]
	return ok && t == path, ok
}
