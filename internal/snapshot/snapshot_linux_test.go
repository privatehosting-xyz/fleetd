//go:build linux

package snapshot

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func realTests(t *testing.T) {
	if os.Getenv("FLEETD_SYSTEMD_TESTS") != "1" || os.Geteuid() != 0 {
		t.Skip("set FLEETD_SYSTEMD_TESTS=1 and run as root on a systemd test machine")
	}
}

// TestRealRootThreads drops every capability in one thread of this (root) process and checks
// that the scan of the real /proc counts it: a thread of a process whose leader kept them.
func TestRealRootThreads(t *testing.T) {
	realTests(t)
	before, err := RootThreads("/proc", "fleetd.service")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	dropped, done := make(chan error), make(chan struct{})
	go func() {
		// The thread stays locked when this returns, so the runtime ends it.
		runtime.LockOSThread()
		hdr := struct {
			version uint32
			pid     int32
		}{0x20080522, 0} // _LINUX_CAPABILITY_VERSION_3, this thread
		var data [2]struct{ effective, permitted, inheritable uint32 }
		_, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)), 0)
		if e != 0 {
			dropped <- e
			return
		}
		dropped <- nil
		<-done
	}()
	if err := <-dropped; err != nil {
		t.Fatal(err)
	}
	during, err := RootThreads("/proc", "fleetd.service")
	took := time.Since(start)
	close(done)
	if err != nil || during != before+1 {
		t.Fatalf("with a thread that dropped its capabilities: %d, before %d, %v", during, before, err)
	}
	t.Logf("%d threads counted before, a scan took at most %v", before, took)
}

// TestRealStopTimeout runs a program that ignores SIGTERM in a unit with the helper's sandbox and
// a short start limit: systemd must kill it hard StopTimeout after the limit, so systemd-run
// returns and the fixed name is free again.
func TestRealStopTimeout(t *testing.T) {
	realTests(t)
	const unit = "fleetd-test-stoptimeout.service"
	argv := []string{"systemd-run", "--quiet", "--collect", "--no-ask-password", "--service-type=oneshot", "--unit=" + unit}
	for _, p := range append(append([]string{}, Sandbox...), "TimeoutStartSec=2s") {
		// The test machine may have no daemon, so no runtime directory.
		argv = append(argv, "--property="+strings.Replace(p, "ReadWritePaths=", "ReadWritePaths=-", 1))
	}
	argv = append(argv, "--", "/bin/sh", "-c", `trap "" TERM; while :; do sleep 1; done`)
	start := time.Now()
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	took := time.Since(start)
	if err == nil {
		t.Fatalf("a unit that ran out of time succeeded: %s", out)
	}
	if took < 2*time.Second || took > 2*time.Second+2*StopTimeout+3*time.Second {
		t.Fatalf("systemd-run took %v", took)
	}
	t.Logf("systemd-run returned after %v", took)
	for _, a := range StopArgv("systemctl", unit) {
		exec.Command(a[0], a[1:]...).Run()
	}
	st, _ := exec.Command("systemctl", "is-active", "--", unit).Output()
	if s := strings.TrimSpace(string(st)); s != "inactive" && s != "unknown" {
		t.Fatalf("unit left %s", s)
	}
}
