//go:build darwin

package audiomit

import (
	"bytes"
	"context"
	"errors"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Console is the device whose owner is the user signed in at the screen: root while the login
// window shows, the user once someone signs in.
const Console = "/dev/console"

// sstop is the kernel's p_stat for a process stopped by a signal.
const sstop = 4

// NewSystem returns the real System. Every call reads the kernel's process table with sysctl,
// or a process's CPU time with proc_info. No program is run: ps is set-user-id, and a sandboxed
// process may not run one.
func NewSystem() System { return darwinSystem{} }

type darwinSystem struct{}

// Headless reports whether /dev/console belongs to root, which it does while no one is signed
// in at the screen.
func (darwinSystem) Headless() (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(Console, &st); err != nil {
		return false, err
	}
	return st.Uid == 0, nil
}

func (s darwinSystem) Find() ([]Proc, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	var out []Proc
	for i := range all {
		if comm(&all[i]) != TargetName {
			continue
		}
		p, err := s.Lookup(int(all[i].Proc.P_pid))
		if errors.Is(err, ErrGone) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func comm(k *unix.KinfoProc) string {
	b := k.Proc.P_comm[:]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func kinfo(pid int) (*unix.KinfoProc, error) {
	ks, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	if len(ks) != 1 || int(ks[0].Proc.P_pid) != pid {
		return nil, ErrGone
	}
	return &ks[0], nil
}

func start(k *unix.KinfoProc) int64 {
	return k.Proc.P_starttime.Sec*1_000_000 + int64(k.Proc.P_starttime.Usec)
}

// Lookup reads pid's entry, then the executable path the kernel recorded at exec
// (kern.procargs2), then the entry again: a path read between two entries with the same start
// time belongs to that instance.
func (darwinSystem) Lookup(pid int) (Proc, error) {
	if pid <= 0 {
		return Proc{}, ErrGone
	}
	k, err := kinfo(pid)
	if err != nil {
		return Proc{}, err
	}
	path := execPath(pid)
	k2, err := kinfo(pid)
	if err != nil {
		return Proc{}, err
	}
	if start(k2) != start(k) {
		return Proc{}, errors.New("audiomit: the process changed while it was read")
	}
	return Proc{
		Identity: Identity{PID: pid, Start: start(k2)},
		Path:     path,
		PPID:     int(k2.Eproc.Ppid),
		Stopped:  k2.Proc.P_stat == sstop,
	}, nil
}

// execPath returns the path from kern.procargs2, which is the argument count, then the
// executable path ending in a NUL. It is "" when that cannot be read (a zombie, say), which no
// check accepts.
func execPath(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 5 {
		return ""
	}
	rest := b[4:]
	i := bytes.IndexByte(rest, 0)
	if i <= 0 || i > 1024 {
		return ""
	}
	return string(rest[:i])
}

// proc_info's call and flavor for a process's task information (sys/proc_info.h).
const (
	procInfoCallPIDInfo = 2
	procPIDTaskInfo     = 4
)

// taskInfo is struct proc_taskinfo.
type taskInfo struct {
	VirtualSize, ResidentSize, TotalUser, TotalSystem, ThreadsUser, ThreadsSystem uint64
	Policy, Faults, Pageins, CowFaults, MessagesSent, MessagesReceived            int32
	SyscallsMach, SyscallsUnix, Csw, Threadnum, Numrunning, Priority              int32
}

// CPUTime returns the user and system time pid has used, from proc_info's task information. Its
// times are in the timebase's ticks (nanoseconds on Intel, not on Apple silicon), which
// hw.tbfrequency gives per second.
func (darwinSystem) CPUTime(_ context.Context, pid int) (time.Duration, error) {
	if pid <= 0 {
		return 0, ErrGone
	}
	var ti taskInfo
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDTaskInfo, 0,
		uintptr(unsafe.Pointer(&ti)), unsafe.Sizeof(ti))
	switch {
	case errno == unix.ESRCH:
		return 0, ErrGone
	case errno != 0:
		return 0, errno
	case n != unsafe.Sizeof(ti):
		return 0, errors.New("audiomit: short task information")
	}
	hz, err := tbFrequency()
	if err != nil {
		return 0, err
	}
	return ticks(ti.TotalUser+ti.TotalSystem, hz), nil
}

// tbFrequency is the timebase's ticks per second.
func tbFrequency() (uint64, error) {
	if v, err := unix.SysctlUint64("hw.tbfrequency"); err == nil && v > 0 {
		return v, nil
	}
	v, err := unix.SysctlUint32("hw.tbfrequency")
	if err != nil {
		return 0, err
	}
	if v == 0 {
		return 0, errors.New("audiomit: no timebase frequency")
	}
	return uint64(v), nil
}

func (darwinSystem) Signal(pid int, sig syscall.Signal) error {
	if pid <= 1 {
		return errors.New("audiomit: refusing to signal pid 0 or 1")
	}
	return unix.Kill(pid, sig)
}
