//go:build darwin

package audiomit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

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
	if p.PID != pid || p.Path != "/bin/sleep" || p.UID != os.Getuid() || p.PPID != os.Getpid() || p.Stopped || p.Start <= 0 {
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

// TestSpoofedArgsPathIsRefused starts a copy of this test binary named audiomxd, which rewrites
// the executable path among its own arguments (what kern.procargs2 reads) to Target. Lookup must
// still give the path of the file it runs, and the copy must be neither a target nor counted
// toward ReasonAmbiguous, even as launchd's child. The only process involved is that copy.
func TestSpoofedArgsPathIsRefused(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, TargetName)
	if len(fake) <= len(Target) {
		t.Fatalf("temporary path %q too short to hold %q", fake, Target)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fake, self, 0o700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(fake, "-test.run=^TestSpoofChild$")
	child.Env = append(os.Environ(), "AUDIOMIT_SPOOF=1")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	defer func() {
		stdin.Close()
		child.Process.Kill()
		child.Wait()
	}()
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(stdout).ReadString('\n')
		line <- l
		io.Copy(io.Discard, stdout)
	}()
	select {
	case l := <-line:
		if l != "spoofed\n" {
			t.Fatalf("child said %q", l)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("child did not report")
	}

	// The spoof took: procargs2 now names Target.
	if got := procargsPath(t, pid); got != Target {
		t.Fatalf("procargs2 path = %q, want the spoofed %q", got, Target)
	}

	sys := NewSystem()
	p, err := sys.Lookup(pid)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if p.Path != fake || p.UID != os.Getuid() {
		t.Fatalf("Lookup = %+v, want path %q uid %d", p, fake, os.Getuid())
	}
	p.PPID = 1 // as if it had double-forked away to launchd
	if isTarget(p) {
		t.Fatal("spoofed process taken for the target")
	}
	procs, err := sys.Find()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, q := range procs {
		if q.PID != pid {
			continue
		}
		found = true
		q.PPID = 1
		if isTarget(q) {
			t.Fatal("Find gave the spoofed process as a target")
		}
	}
	if !found {
		t.Fatal("Find did not list the process named audiomxd")
	}
}

// procargsPath is the executable path among pid's arguments, as kern.procargs2 gives it.
func procargsPath(t *testing.T, pid int) string {
	t.Helper()
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 5 {
		t.Fatalf("procargs2: %v", err)
	}
	rest := b[4:]
	return string(rest[:bytes.IndexByte(rest, 0)])
}

// TestSpoofChild is the process TestSpoofedArgsPathIsRefused starts. It finds the executable path
// on its own stack (just below argv[0], whose bytes os.Args[0] shares), writes Target over it,
// reports, and waits for its stdin to close.
func TestSpoofChild(t *testing.T) {
	if os.Getenv("AUDIOMIT_SPOOF") != "1" {
		t.Skip("run by TestSpoofedArgsPathIsRefused")
	}
	if err := spoof(); err != nil {
		fmt.Println("error:", err)
		t.Fatal(err)
	}
	fmt.Println("spoofed")
	io.Copy(io.Discard, os.Stdin)
}

func spoof() error {
	b, err := unix.SysctlRaw("kern.procargs2", os.Getpid())
	if err != nil || len(b) < 5 {
		return fmt.Errorf("procargs2: %v", err)
	}
	rest := b[4:]
	n := bytes.IndexByte(rest, 0)
	if n <= len(Target) {
		return fmt.Errorf("executable path %q too short", rest[:max(n, 0)])
	}
	execPath := string(rest[:n])
	k := n
	for k < len(rest) && rest[k] == 0 {
		k++
	}
	if !strings.HasPrefix(string(rest[k:]), os.Args[0]+"\x00") {
		return errors.New("argv[0] does not follow the executable path")
	}
	argv0 := unsafe.StringData(os.Args[0])
	at := unsafe.Add(unsafe.Pointer(argv0), -k)
	mem := unsafe.Slice((*byte)(at), n)
	if string(mem) != execPath {
		return errors.New("the executable path is not where procargs2 puts it")
	}
	copy(mem, Target)
	clear(mem[len(Target):])
	return nil
}
