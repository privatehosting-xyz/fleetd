package seatbelt

import (
	"os"
	"os/exec"
	"testing"
)

// TestProfileOnMac runs ls under the real sandbox-exec: the profile must parse, and must refuse
// listing home folders and volumes that are listed fine without it.
func TestProfileOnMac(t *testing.T) {
	if _, err := os.Stat(SandboxExec); err != nil {
		t.Skip("no sandbox-exec")
	}
	for _, d := range []string{"/Users", "/Volumes"} {
		if out, err := exec.Command("/bin/ls", d).CombinedOutput(); err != nil {
			t.Fatalf("ls %s without the sandbox: %v %s", d, err, out)
		}
		sb := exec.Command(SandboxExec, "-p", Profile, "/bin/ls", d)
		sb.Dir = "/" // the checkout may be under /Users
		out, err := sb.CombinedOutput()
		if err == nil {
			t.Fatalf("ls %s under the sandbox worked: %s", d, out)
		}
	}
	// The profile allows the rest: a program runs and reads system files.
	ok := exec.Command(SandboxExec, "-p", Profile, "/bin/ls", "/usr/bin")
	ok.Dir = "/"
	if out, err := ok.CombinedOutput(); err != nil {
		t.Fatalf("ls /usr/bin under the sandbox: %v %s", err, out)
	}
	if level, _ := Check(os.ReadDir); level != "" {
		t.Fatal("the test itself passes the check outside the sandbox")
	}
	// The check itself, run under the profile in a copy of this test binary. As an ordinary user
	// /private/var/root is refused by its mode too, so the child probes the other two only.
	cmd := exec.Command(SandboxExec, "-p", Profile, os.Args[0], "-test.run=^TestCheckChild$")
	cmd.Env = append(os.Environ(), "SEATBELT_CHILD=1")
	cmd.Dir = "/"
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("check under the sandbox: %v %s", err, out)
	}
}

func TestCheckChild(t *testing.T) {
	if os.Getenv("SEATBELT_CHILD") != "1" {
		t.Skip("run by TestProfileOnMac")
	}
	probe := Probed
	if os.Geteuid() != 0 {
		probe = []string{"/Users", "/Volumes"}
	}
	defer func(p []string) { Probed = p }(Probed)
	Probed = probe
	if level, why := Check(os.ReadDir); level != Level {
		t.Fatalf("under the sandbox: %q %q", level, why)
	}
}
