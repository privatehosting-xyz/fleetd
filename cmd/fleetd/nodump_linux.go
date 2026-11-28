package main

import "golang.org/x/sys/unix"

// noDump makes this process not dumpable. Reaching a process that is not dumpable through /proc or
// ptrace needs CAP_SYS_PTRACE, whatever the uid and capabilities, so the snapshot helper calls it
// before it reads anything: a second wall, beside snapshot.MarkerCap, between it and the daemon.
func noDump() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }
