package snapshot

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// The daemon's own check of /proc (install.CheckSandbox) sees each process by its leader: its
// procfs lists a pid only when the daemon may ptrace the leader. A thread that dropped its
// capabilities on its own in a process whose leader kept them is not listed there, and the
// process's task directory cannot be read, yet the daemon could reach that thread through
// /proc/<tid>. The helper sees the host's whole /proc, so it counts such threads for the daemon.

// Limits on the thread scan: past them the scan gives up, and the daemon takes the sandbox for
// not full.
var maxTasks = 1 << 16

const (
	maxStatusFile = 16 << 10
	maxCgroupFile = 64 << 10
)

var errProcHidden = errors.New("snapshot: /proc hides processes from the helper")

// RootThreads counts the threads in the procfs at proc that the daemon could reach through
// /proc/<tid>: those whose real, effective and saved uid are 0 and whose permitted capabilities
// are CAP_CHOWN or none (a subset of the daemon's), outside the daemon's own cgroup. The daemon
// is unit daemonUnit, in the same slice as the helper; what it starts (systemctl, systemd-run)
// stays in its cgroup. The helper's and useradd's units hold MarkerCap, so they are never counted.
//
// It returns a count only: no pid, name or command line leaves the helper. A process or thread
// that ends while it is read is left out. Any other error, or a /proc that hides processes
// (hidepid), is an error: the count would be short.
func RootThreads(proc, daemonUnit string) (int, error) {
	mi, err := readLimited(filepath.Join(proc, "self/mountinfo"), 4<<20)
	if err != nil {
		return 0, err
	}
	if procHides(mi) {
		return 0, errProcHidden
	}
	self, err := readLimited(filepath.Join(proc, "self/cgroup"), maxCgroupFile)
	if err != nil {
		return 0, err
	}
	own := cgroupPath(self)
	if own == "" {
		return 0, errors.New("snapshot: no cgroup of the helper's own")
	}
	daemon := path.Join(path.Dir(own), daemonUnit)

	entries, err := os.ReadDir(proc)
	if err != nil {
		return 0, err
	}
	n, tasks := 0, 0
	for _, e := range entries {
		pid := e.Name()
		if !numeric(pid) {
			continue
		}
		list, err := os.ReadDir(filepath.Join(proc, pid, "task"))
		if gone(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		inDaemon := -1 // not read yet
	threads:
		for _, t := range list {
			if !numeric(t.Name()) {
				continue
			}
			if tasks++; tasks > maxTasks {
				return 0, errors.New("snapshot: too many threads")
			}
			st, err := readLimited(filepath.Join(proc, pid, "task", t.Name(), "status"), maxStatusFile)
			if gone(err) {
				continue
			}
			if err != nil {
				return 0, err
			}
			if !reachable(st) {
				continue
			}
			if inDaemon < 0 {
				cg, err := readLimited(filepath.Join(proc, pid, "cgroup"), maxCgroupFile)
				if gone(err) {
					break threads
				}
				if err != nil {
					return 0, err
				}
				inDaemon = 0
				if cgroupPath(cg) == daemon {
					inDaemon = 1
				}
			}
			if inDaemon == 1 {
				break threads
			}
			n++
		}
	}
	return n, nil
}

// reachable reports whether a /proc/<pid>/status shows a thread the daemon (uid 0, CAP_CHOWN)
// could ptrace: uid 0 throughout and no permitted capability but CAP_CHOWN. A status it cannot
// read counts as reachable.
func reachable(status []byte) bool {
	uid, prm := "", ""
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch k {
		case "Uid":
			uid = v
		case "CapPrm":
			prm = strings.TrimSpace(v)
		}
	}
	f := strings.Fields(uid)
	caps, err := strconv.ParseUint(prm, 16, 64)
	if len(f) < 3 || err != nil {
		return true
	}
	return f[0] == "0" && f[1] == "0" && f[2] == "0" && caps&^1 == 0
}

// procHides reports whether the last procfs mounted at /proc in a mountinfo hides processes
// (hidepid other than 0), or whether there is none.
func procHides(mountinfo []byte) bool {
	hides := true
	for _, line := range strings.Split(string(mountinfo), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		f, g := strings.Fields(pre), strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 3 || f[4] != "/proc" {
			continue
		}
		hides = g[0] != "proc"
		for _, o := range strings.Split(g[2], ",") {
			if v, ok := strings.CutPrefix(o, "hidepid="); ok && v != "0" && v != "off" {
				hides = true
			}
		}
	}
	return hides
}

// cgroupPath reads the path of a /proc/<pid>/cgroup: the unified hierarchy's ("0::"), or else
// systemd's own on a host with the legacy hierarchies only.
func cgroupPath(b []byte) string {
	legacy := ""
	for _, line := range strings.Split(string(b), "\n") {
		id, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		ctl, p, ok := strings.Cut(rest, ":")
		if !ok || !strings.HasPrefix(p, "/") {
			continue
		}
		switch {
		case id == "0" && ctl == "":
			return p
		case ctl == "name=systemd":
			legacy = p
		}
	}
	return legacy
}

func numeric(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && strconv.Itoa(n) == s
}

// gone reports whether err says the process or thread ended while it was read.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func readLimited(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("snapshot: %s is too large", p)
	}
	return b, nil
}
