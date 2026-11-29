//go:build darwin

package audiomit

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
)

// TestSystemUnderDaemonProfile runs TestSystemChild under the daemon's own sandbox profile, so
// that reading, stopping and resuming a process is shown to work inside it. The only process
// signalled is a sleep the child starts itself.
func TestSystemUnderDaemonProfile(t *testing.T) {
	if _, err := os.Stat(seatbelt.SandboxExec); err != nil {
		if os.Getenv("FLEETD_DARWIN_TESTS") == "1" {
			t.Fatal("no sandbox-exec")
		}
		t.Skip("no sandbox-exec")
	}
	cmd := exec.Command(seatbelt.SandboxExec, "-p", seatbelt.DaemonProfile, os.Args[0], "-test.run=^TestSystemChild$", "-test.v")
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "AUDIOMIT_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("under the daemon profile: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}

func TestSystemChild(t *testing.T) {
	if os.Getenv("AUDIOMIT_CHILD") != "1" {
		t.Skip("run by TestSystemUnderDaemonProfile")
	}
	checkSystem(t)
}

// TestSystemOwnChild is the same check outside the sandbox.
func TestSystemOwnChild(t *testing.T) { checkSystem(t) }

func checkSystem(t *testing.T) {
	sys := NewSystem()
	if _, err := sys.Headless(); err != nil {
		t.Fatalf("Headless: %v", err)
	}
	if _, err := sys.Find(); err != nil {
		t.Fatalf("Find: %v", err)
	}

	child := exec.Command("/bin/sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	defer func() {
		child.Process.Signal(syscall.SIGCONT)
		child.Process.Kill()
		child.Wait()
	}()

	p, err := sys.Lookup(pid)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if p.PID != pid || p.Path != "/bin/sleep" || p.PPID != os.Getpid() || p.Stopped || p.Start <= 0 {
		t.Fatalf("Lookup = %+v", p)
	}
	if again, err := sys.Lookup(pid); err != nil || again.Identity != p.Identity {
		t.Fatalf("second Lookup = %+v, %v", again, err)
	}
	if _, err := sys.CPUTime(context.Background(), pid); err != nil {
		t.Fatalf("CPUTime: %v", err)
	}
	checkOwnCPUTime(t, sys)

	if err := sys.Signal(pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP: %v", err)
	}
	waitStopped(t, sys, pid, true)
	if err := sys.Signal(pid, syscall.SIGCONT); err != nil {
		t.Fatalf("SIGCONT: %v", err)
	}
	waitStopped(t, sys, pid, false)

	if err := sys.Signal(1, syscall.SIGCONT); err == nil {
		t.Fatal("signalled launchd")
	}

	child.Process.Kill()
	child.Wait()
	if _, err := sys.Lookup(pid); !errors.Is(err, ErrGone) {
		t.Fatalf("Lookup of a reaped child = %v", err)
	}
}

func waitStopped(t *testing.T, sys System, pid int, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p, err := sys.Lookup(pid)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if p.Stopped == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stopped = %v, want %v", p.Stopped, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// checkOwnCPUTime burns CPU in this process and compares CPUTime of it with getrusage, which
// proves the timebase conversion.
func checkOwnCPUTime(t *testing.T, sys System) {
	t.Helper()
	usage := func() time.Duration {
		var ru unix.Rusage
		if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
			t.Fatal(err)
		}
		return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	}
	for x, end := 0, time.Now().Add(300*time.Millisecond); time.Now().Before(end); x++ {
		_ = x * x
	}
	before := usage()
	got, err := sys.CPUTime(context.Background(), os.Getpid())
	after := usage()
	if err != nil {
		t.Fatalf("CPUTime of self: %v", err)
	}
	if got < before*8/10 || got > after*12/10+50*time.Millisecond {
		t.Fatalf("CPUTime of self = %v, getrusage %v..%v", got, before, after)
	}
}
