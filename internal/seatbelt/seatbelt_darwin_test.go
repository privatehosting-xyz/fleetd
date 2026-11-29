package seatbelt

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func needSandbox(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(SandboxExec); err != nil {
		if os.Getenv("FLEETD_DARWIN_TESTS") == "1" {
			t.Fatal("no sandbox-exec")
		}
		t.Skip("no sandbox-exec")
	}
}

// sandboxed runs argv under profile from /, as the checkout may be under /Users.
func sandboxed(profile string, argv ...string) *exec.Cmd {
	c := exec.Command(SandboxExec, append([]string{"-p", profile}, argv...)...)
	c.Dir = "/"
	return c
}

// TestProfileOnMac runs ls under the real sandbox-exec with each profile: it must parse, and must
// refuse listing home folders and volumes that are listed fine without it.
func TestProfileOnMac(t *testing.T) {
	needSandbox(t)
	for name, p := range map[string]string{"daemon": DaemonProfile, "service": ServiceProfile} {
		if out, err := sandboxed(p, "/usr/bin/true").CombinedOutput(); err != nil {
			t.Fatalf("%s profile does not load: %v %s", name, err, out)
		}
		for _, d := range []string{"/Users", "/Volumes"} {
			if out, err := exec.Command("/bin/ls", d).CombinedOutput(); err != nil {
				t.Fatalf("ls %s without the sandbox: %v %s", d, err, out)
			}
			if out, err := sandboxed(p, "/bin/ls", d).CombinedOutput(); err == nil {
				t.Fatalf("%s: ls %s under the sandbox worked: %s", name, d, out)
			}
		}
		// The profile allows the rest: a program runs and reads system files.
		if out, err := sandboxed(p, "/bin/ls", "/usr/bin").CombinedOutput(); err != nil {
			t.Fatalf("%s: ls /usr/bin under the sandbox: %v %s", name, err, out)
		}
		// The check itself, run under the profile in a copy of this test binary. As an ordinary
		// user /private/var/root is refused by its mode too, so the child probes the other two only.
		cmd := sandboxed(p, os.Args[0], "-test.run=^TestCheckChild$")
		cmd.Env = append(os.Environ(), "SEATBELT_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: check under the sandbox: %v %s", name, err, out)
		}
	}
	if level, _ := Check(os.ReadDir); level != "" {
		t.Fatal("the test itself passes the check outside the sandbox")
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

// TestServiceCannotRunSpawners: under ServiceProfile none of the Spawners can be run, directly or
// from a shell, while the daemon's profile still runs launchctl.
func TestServiceCannotRunSpawners(t *testing.T) {
	needSandbox(t)
	for _, p := range Spawners {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		out, err := sandboxed(ServiceProfile, p).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Operation not permitted") {
			t.Errorf("%s under the service profile: %v %s", p, err, out)
		}
		out, err = sandboxed(ServiceProfile, "/bin/sh", "-c", p+" </dev/null").CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Operation not permitted") {
			t.Errorf("%s from a shell under the service profile: %v %s", p, err, out)
		}
	}
	if out, err := sandboxed(DaemonProfile, "/bin/launchctl", "version").CombinedOutput(); err != nil {
		t.Fatalf("launchctl under the daemon profile: %v %s", err, out)
	}
}

// TestServiceCannotSubmitJobs: a service cannot have launchd run a program for it, even through a
// copy of launchctl the exec rule does not name, nor queue one with crontab or at.
func TestServiceCannotSubmitJobs(t *testing.T) {
	needSandbox(t)
	lc := filepath.Join(t.TempDir(), "lc")
	b, err := os.ReadFile("/bin/launchctl")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lc, b, 0o755); err != nil {
		t.Fatal(err)
	}
	base := "xyz.privatehosting.fleetd-test." + strconv.Itoa(os.Getpid())
	listed := func(label string) bool { return exec.Command("/bin/launchctl", "list", label).Run() == nil }
	submit := []string{"submit", "-l", "", "--", "/bin/sleep", "600"}
	for _, l := range []string{base + ".plain", base + ".sandboxed"} {
		t.Cleanup(func() { exec.Command("/bin/launchctl", "remove", l).Run() })
	}

	// Without the profile the copy submits a job, so the test means something.
	submit[2] = base + ".plain"
	if out, err := exec.Command(lc, submit...).CombinedOutput(); err != nil || !listed(base+".plain") {
		t.Fatalf("launchctl submit without the sandbox: %v %s", err, out)
	}
	submit[2] = base + ".sandboxed"
	out, err := sandboxed(ServiceProfile, append([]string{lc}, submit...)...).CombinedOutput()
	if listed(base + ".sandboxed") {
		t.Fatalf("launchctl submit under the service profile made a job: %v %s", err, out)
	}
	t.Logf("launchctl submit under the service profile: %v %s", err, out)

	// crontab and at are refused before they run, so neither queue is touched.
	for _, script := range []string{
		"echo '* * * * * /usr/bin/true' | /usr/bin/crontab -",
		"echo /usr/bin/true | /usr/bin/at now",
	} {
		out, err := sandboxed(ServiceProfile, "/bin/sh", "-c", script).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Operation not permitted") {
			t.Errorf("%q under the service profile: %v %s", script, err, out)
		}
	}
	if out, _ := exec.Command("/usr/bin/crontab", "-l").CombinedOutput(); strings.Contains(string(out), "/usr/bin/true") {
		t.Fatalf("crontab changed: %s", out)
	}
}

// TestDaemonCannotWriteSchedules: as root, under either profile, nothing can be written in
// fleetd's policy directory, the cron and at queues, the periodic scripts, the SSH, PAM and sudo
// configuration, the shells' startup files or the security agent plugins, though root writes them
// fine without it; reading the policy directory still works; and the directories above them can
// be neither renamed nor replaced. It needs root, so it runs on the CI runner only, through
// sudo -n, and removes what its control writes made.
func TestDaemonCannotWriteSchedules(t *testing.T) {
	needSandbox(t)
	if os.Getenv("FLEETD_DARWIN_TESTS") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("writes as root in system directories: CI only")
	}
	if exec.Command("/usr/bin/sudo", "-n", "/usr/bin/true").Run() != nil {
		t.Fatal("no passwordless sudo on the runner")
	}
	sudo := func(argv ...string) ([]byte, error) {
		return exec.Command("/usr/bin/sudo", append([]string{"-n"}, argv...)...).CombinedOutput()
	}
	profiles := map[string]string{"daemon": DaemonProfile, "service": ServiceProfile}
	refused := func(out []byte, err error) bool {
		return err != nil && strings.Contains(string(out), "Operation not permitted")
	}
	// The policy directory may not be there on the runner; it is made, and removed after.
	if _, err := os.Lstat("/private/etc/fleetd"); os.IsNotExist(err) {
		if out, err := sudo("/bin/mkdir", "-m", "755", "/private/etc/fleetd"); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		t.Cleanup(func() { sudo("/bin/rm", "-rf", "/private/etc/fleetd") })
	}
	probe := "fleetd-seatbelt-probe-" + strconv.Itoa(os.Getpid())
	// Directories get a new file in them.
	for _, d := range []string{"/private/etc/fleetd", "/etc/fleetd", "/private/var/at", "/usr/lib/cron",
		"/private/etc/periodic/daily", "/private/etc/ssh", "/private/etc/pam.d", "/private/etc/sudoers.d",
		"/Library/Security/SecurityAgentPlugins", "/System/Volumes/Data/private/etc/sudoers.d",
		"/private/etc/paths.d", "/usr/local/bin", "/System/Volumes/Data/usr/local/bin", "/usr/local/sbin",
		"/opt/homebrew/bin", "/opt/homebrew/sbin"} {
		// A file is made in d; where d is not there (a runner may lack /etc/periodic/daily),
		// the first missing directory on the way is made instead, whose parent is there.
		cmd, target := []string{"/usr/bin/touch"}, filepath.Join(d, probe)
		if d == "/etc/fleetd" {
			target = filepath.Join(d, "development-mode")
		}
		if _, err := os.Stat(d); err != nil {
			for target = d; ; target = filepath.Dir(target) {
				if _, err := os.Stat(filepath.Dir(target)); err == nil {
					break
				}
			}
			cmd = []string{"/bin/mkdir"}
		}
		undo := func() { sudo("/bin/rm", "-rf", target) }
		for name, p := range profiles {
			if out, err := sudo(append([]string{SandboxExec, "-p", p}, append(cmd, target)...)...); !refused(out, err) {
				undo()
				t.Errorf("%s: wrote %s: %v %s", name, target, err, out)
			}
		}
		// Without the profile root writes there, so the refusal is the profile's.
		if out, err := sudo(append(cmd, target)...); err != nil {
			t.Errorf("%s without the sandbox: %v %s", target, err, out)
		}
		undo()
	}
	// Files are touched, which changes only their times; one that is not there would be made,
	// so it is removed after only then.
	for _, f := range []string{"/private/etc/zshrc", "/private/etc/zprofile", "/private/etc/zshenv", "/private/etc/profile",
		"/private/etc/bashrc", "/private/etc/sudoers", "/etc/sudoers", "/System/Volumes/Data/private/etc/zshrc",
		"/private/etc/paths", "/private/var/db/auth.db"} {
		_, err := os.Lstat(f)
		if os.IsNotExist(err) && f == "/private/var/db/auth.db" {
			// Never made: authd would find an empty database there.
			continue
		}
		made := os.IsNotExist(err)
		undo := func() {
			if made {
				sudo("/bin/rm", "-f", f)
			}
		}
		for name, p := range profiles {
			if out, err := sudo(SandboxExec, "-p", p, "/usr/bin/touch", f); !refused(out, err) {
				undo()
				t.Errorf("%s: wrote %s: %v %s", name, f, err, out)
			}
		}
		if out, err := sudo("/usr/bin/touch", f); err != nil {
			t.Errorf("%s without the sandbox: %v %s", f, err, out)
		}
		undo()
	}
	// /private/etc/defaults may not be there on the runner either; it is made, and removed after.
	if _, err := os.Lstat("/private/etc/defaults"); os.IsNotExist(err) {
		if out, err := sudo("/bin/mkdir", "-m", "755", "/private/etc/defaults"); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		t.Cleanup(func() { sudo("/bin/rmdir", "/private/etc/defaults") })
	}
	// The directories above them cannot be renamed, so no denied path can be moved to a name no
	// rule matches. A rename that goes through is put back at once. /private, /private/etc and
	// /private/var are not tried: if one did move, sudo could not read its rules to put it back
	// and the runner would be lost. TestProfile checks every Ancestor is in the profile.
	for _, d := range []string{"/private/etc/defaults", "/Library/Security", "/System/Volumes/Data/private/etc/defaults"} {
		moved := d + "." + probe
		for name, p := range profiles {
			if out, err := sudo(SandboxExec, "-p", p, "/bin/mv", d, moved); !refused(out, err) {
				sudo("/bin/mv", moved, d)
				t.Errorf("%s: renamed %s: %v %s", name, d, err, out)
			}
		}
	}
	// Without the profile root renames one of them (the least used, put straight back), so the
	// refusal is the profile's.
	if out, err := sudo("/bin/mv", "/private/etc/defaults", "/private/etc/defaults."+probe); err != nil {
		t.Errorf("renaming without the sandbox: %v %s", err, out)
	} else if out, err := sudo("/bin/mv", "/private/etc/defaults."+probe, "/private/etc/defaults"); err != nil {
		t.Fatalf("putting /private/etc/defaults back: %v %s", err, out)
	}
	// The daemon still writes in /usr/local, where its program directory is, outside bin.
	if _, err := os.Stat("/usr/local"); err == nil {
		f := filepath.Join("/usr/local", probe)
		if out, err := sudo(SandboxExec, "-p", DaemonProfile, "/usr/bin/touch", f); err != nil {
			t.Errorf("daemon: cannot write in /usr/local: %v %s", err, out)
		}
		sudo("/bin/rm", "-f", f)
	}
	// And in /opt, where install makes /opt/fleet for recipes, outside homebrew.
	if _, err := os.Stat("/opt"); err == nil {
		f := filepath.Join("/opt", probe)
		if out, err := sudo(SandboxExec, "-p", DaemonProfile, "/usr/bin/touch", f); err != nil {
			t.Errorf("daemon: cannot write in /opt: %v %s", err, out)
		}
		sudo("/bin/rm", "-f", f)
	}
	for _, p := range []string{DaemonProfile, ServiceProfile} {
		if out, err := sudo(SandboxExec, "-p", p, "/bin/ls", "/private/etc/fleetd"); err != nil {
			t.Errorf("reading the policy directory: %v %s", err, out)
		}
	}
}
