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
// or a process's executable path or CPU time with proc_info. No program is run: ps is set-user-id, and a sandboxed
// process may not run one.
func NewSystem() System { return darwinSystem{} }

type darwinSystem struct{}

// Headless reports whether no one has a graphical session: /dev/console belongs to root, which
// it does while the login window shows, and no loginwindow runs as anyone but root, which one
// does for each session fast user switching keeps in the background.
func (darwinSystem) Headless() (bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(Console, &st); err != nil {
		return false, err
	}
	if st.Uid != 0 {
		return false, nil
	}
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return false, err
	}
	var users []Proc
	for i := range all {
		if comm(&all[i]) != "loginwindow" {
			continue
		}
		p, err := darwinSystem{}.Lookup(int(all[i].Proc.P_pid))
		if errors.Is(err, ErrGone) {
			continue
		}
		if err != nil {
			return false, err
		}
		users = append(users, p)
	}
	return !guiSession(users), nil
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

// Lookup reads pid's entry, then the path of its executable file, then the entry again: a path
// read between two entries with the same start time belongs to that instance.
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
		UID:      uid(k2),
		PPID:     int(k2.Eproc.Ppid),
		Stopped:  k2.Proc.P_stat == sstop,
	}, nil
}

// uid is the process's user id when its real, effective and saved ids agree, else -1.
func uid(k *unix.KinfoProc) int {
	r, sv, e := k.Eproc.Pcred.P_ruid, k.Eproc.Pcred.P_svuid, k.Eproc.Ucred.Uid
	if r != sv || r != e {
		return -1
	}
	return int(r)
}

// proc_info's flavor for the path of a process's executable file, and the size of its buffer
// (sys/proc_info.h: PROC_PIDPATHINFO, PROC_PIDPATHINFO_MAXSIZE).
const (
	procPIDPathInfo        = 11
	procPIDPathInfoMaxSize = 4 * 1024
)

// execPath returns the path of pid's executable file, as libproc's proc_pidpath does: the kernel
// builds it from the file's vnode, so the process cannot change it, unlike the path among its
// arguments (kern.procargs2), which lives on its own stack. It is "" when that cannot be read (a
// zombie, say), which no check accepts.
func execPath(pid int) string {
	var buf [procPIDPathInfoMaxSize]byte
	// The kernel copies out the path with its NUL; the count it returns is not the length (libproc
	// takes strlen of the buffer), so the NUL is what ends it.
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return ""
	}
	i := bytes.IndexByte(buf[:], 0)
	if i <= 0 || buf[0] != '/' {
		return ""
	}
	return string(buf[:i])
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
