// Package install puts fleetd on a machine and takes it off again, as a systemd service on Linux
// and a launchd daemon on macOS. Each run builds a plan of steps and then carries it out, or only
// prints it with DryRun. Every step can be run again safely, so an install that stopped part way
// is finished by running it again, and uninstall removes whatever is there.
package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Layout is where things go on one OS. Programs live in a directory of their own (Binary's
// parent) so later helpers can sit beside the daemon and go with it on uninstall.
type Layout struct {
	OS         string
	User       string // daemon user and group
	Binary     string
	PolicyDir  string
	PolicyFile string
	StateDir   string
	LogDir     string // macOS only
	Service    string // unit file or plist
	Label      string // systemd unit name or launchd label
	NewsysConf string // macOS log rotation
	Sysusers   string // linux: systemd-sysusers entry for the daemon user
}

// Linux is the layout on Linux.
var Linux = Layout{
	OS: "linux", User: "fleetd",
	Binary:    "/usr/lib/fleetd/fleetd",
	PolicyDir: "/etc/fleetd", PolicyFile: "/etc/fleetd/policy.json",
	StateDir: "/var/lib/fleetd",
	Service:  "/etc/systemd/system/fleetd.service", Label: "fleetd.service",
	Sysusers: "/etc/sysusers.d/fleetd.conf",
}

// Darwin is the layout on macOS.
var Darwin = Layout{
	OS: "darwin", User: "_fleetd",
	Binary:    "/usr/local/libexec/fleetd/fleetd",
	PolicyDir: "/etc/fleetd", PolicyFile: "/etc/fleetd/policy.json",
	StateDir: "/var/db/fleetd",
	LogDir:   "/var/log/fleetd",
	Service:  "/Library/LaunchDaemons/xyz.privatehosting.fleetd.plist", Label: "xyz.privatehosting.fleetd",
	NewsysConf: "/etc/newsyslog.d/fleetd.conf",
}

// LayoutFor returns the layout for goos.
func LayoutFor(goos string) (Layout, error) {
	switch goos {
	case "linux":
		return Linux, nil
	case "darwin":
		return Darwin, nil
	}
	return Layout{}, fmt.Errorf("install: %s is not supported", goos)
}

// Cmd is one program to run.
type Cmd struct {
	Argv   []string
	AsUser string // run with this user's uid and gid and no extra groups; "" means as is
	Stdin  string
	// MayFail marks a command whose failure is expected when there is nothing to undo.
	MayFail bool

	// cred is AsUser's uid and gid, filled in by Options.run from Options.Lookup just before the
	// command runs, so the Runner never looks a user up itself.
	cred *credential
}

type credential struct{ uid, gid int }

func (c Cmd) String() string {
	s := strings.Join(c.Argv, " ")
	if c.AsUser != "" {
		s = "(as " + c.AsUser + ") " + s
	}
	if c.Stdin != "" {
		s += " < (enrollment code)"
	}
	return s
}

// Runner runs a command and returns its standard output.
type Runner func(ctx context.Context, c Cmd) ([]byte, error)

// Options for Install and Uninstall.
type Options struct {
	Layout Layout
	// Root is prefixed to every path written or removed; "" means "/". Tests use a temporary
	// directory. Commands are given the unprefixed paths.
	Root   string
	DryRun bool
	Out    io.Writer
	Run    Runner
	// Lookup finds the daemon user; nil means os/user.
	Lookup func(name string) (uid, gid int, err error)
	Sleep  func(time.Duration)

	// Install only.
	Source   io.Reader // the fleetd binary to install, read once from an already open file
	Code     string    // the enrollment code, as given
	Mounts   []string
	Services []string
	Sandbox  string // linux: auto, full or minimal

	// made are the directories this run made on the way to install's own (see parents).
	made []string
	// saving is set while saveDirs writes the list, whose own parents may be recorded meanwhile.
	saving bool
}

func (o *Options) path(p string) string {
	if o.Root == "" {
		return p
	}
	return filepath.Join(o.Root, p)
}

func (o *Options) say(format string, args ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, format+"\n", args...)
	}
}

func (o *Options) lookup(name string) (int, int, error) {
	if o.Lookup != nil {
		return o.Lookup(name)
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, errors.New("install: bad uid or gid")
	}
	return uid, gid, nil
}

func (o *Options) run(ctx context.Context, c Cmd) ([]byte, error) {
	o.say("  run   %s", c)
	if o.DryRun {
		return nil, nil
	}
	if c.AsUser != "" {
		uid, gid, err := o.lookup(c.AsUser)
		if err != nil {
			return nil, fmt.Errorf("install: user %s: %w", c.AsUser, err)
		}
		c.cred = &credential{uid: uid, gid: gid}
	}
	out, err := o.Run(ctx, c)
	if err != nil && !c.MayFail {
		return out, fmt.Errorf("%s: %w", c.Argv[0], err)
	}
	return out, nil
}

// owner is "root" or the daemon user.
func (o *Options) chown(path, owner string) error {
	if owner == "root" {
		if o.Root != "" {
			return nil // a test tree: files stay with the user running the tests
		}
		return os.Lchown(path, 0, 0)
	}
	uid, gid, err := o.lookup(owner)
	if err != nil {
		return fmt.Errorf("install: user %s: %w", owner, err)
	}
	return os.Lchown(path, uid, gid)
}

// fchown is chown through an open file.
func (o *Options) fchown(f *os.File, owner string) error {
	if owner == "root" {
		if o.Root != "" {
			return nil
		}
		return f.Chown(0, 0)
	}
	uid, gid, err := o.lookup(owner)
	if err != nil {
		return fmt.Errorf("install: user %s: %w", owner, err)
	}
	return f.Chown(uid, gid)
}

// mkdir makes p, one of install's own directories, with mode and owner set explicitly; the
// directories above it are made or checked by parents.
func (o *Options) mkdir(p string, mode fs.FileMode, owner string) error {
	if err := o.parents(filepath.Dir(p), filepath.Base(p)); err != nil {
		return err
	}
	o.say("  dir   %s %o %s", p, mode, owner)
	if o.DryRun {
		return nil
	}
	full := o.path(p)
	if err := os.Mkdir(full, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("install: %s is not a directory", p)
	}
	if err := os.Chmod(full, mode); err != nil {
		return err
	}
	return o.chown(full, owner)
}

// write puts data at p atomically.
func (o *Options) write(p string, data []byte, mode fs.FileMode, owner string) error {
	if err := o.parents(filepath.Dir(p), filepath.Base(p)); err != nil {
		return err
	}
	o.say("  file  %s %o %s", p, mode, owner)
	if o.DryRun {
		return nil
	}
	full := o.path(p)
	tmp, err := os.CreateTemp(filepath.Dir(full), "."+filepath.Base(full)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := o.chown(tmp.Name(), owner); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), full)
}

func (o *Options) remove(p string) error {
	o.say("  rm    %s", p)
	if o.DryRun {
		return nil
	}
	err := os.RemoveAll(o.path(p))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// PolicyJSON builds the policy file for these options.
func PolicyJSON(code proto.Code, mounts, services []string) ([]byte, error) {
	if mounts == nil {
		mounts = []string{}
	}
	if services == nil {
		services = []string{}
	}
	p := policy.Policy{
		Version: 1,
		Fleet:   policy.Fleet{URL: code.URL, Identity: code.Fingerprint},
		Report:  policy.Report{Mounts: mounts, Services: services},
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Install installs, enrolls and starts fleetd.
func Install(ctx context.Context, o Options) error {
	l := o.Layout
	if o.Run == nil && !o.DryRun {
		return errors.New("install: no runner")
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	if l.OS == "linux" {
		if err := o.checkSystemd(); err != nil {
			return err
		}
	}
	// An enrolled machine, or one Fleet removed, is never enrolled over: the old machine key and
	// the policy that names its server stay as they are until uninstall takes them away.
	if err := o.checkNotEnrolled(); err != nil {
		return err
	}
	code, err := proto.ParseCode(o.Code)
	if err != nil {
		return err
	}
	pol, err := PolicyJSON(code, o.Mounts, o.Services)
	if err != nil {
		return err
	}
	if o.Source == nil {
		return errors.New("install: no fleetd binary to install")
	}
	if sk, ok := o.Source.(io.Seeker); ok {
		// An install run again in the same process reads the same file from the start.
		if _, err := sk.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("install: reading the fleetd binary: %w", err)
		}
	}
	src, err := io.ReadAll(io.LimitReader(o.Source, maxBinary+1))
	if err != nil {
		return fmt.Errorf("install: reading the fleetd binary: %w", err)
	}
	if len(src) == 0 || len(src) > maxBinary {
		return errors.New("install: the fleetd binary is empty or too large")
	}

	o.say("installing fleetd")
	if err := o.checkAllParents(); err != nil {
		return err
	}
	if err := o.mkdir(l.PolicyDir, 0o755, "root"); err != nil {
		return err
	}
	// Any directory made above the policy directory is recorded now that it can hold the list.
	if err := o.saveDirs(); err != nil {
		return err
	}
	if err := o.write(l.PolicyFile, pol, 0o644, "root"); err != nil {
		return err
	}
	if err := o.mkdir(filepath.Dir(l.Binary), 0o755, "root"); err != nil {
		return err
	}
	if err := o.write(l.Binary, src, 0o755, "root"); err != nil {
		return err
	}
	if err := o.ensureUser(ctx); err != nil {
		return err
	}
	if err := o.mkdir(l.StateDir, 0o700, l.User); err != nil {
		return err
	}
	if l.LogDir != "" {
		// The directory stays root's, so the daemon user cannot put links in it for newsyslog, which
		// runs as root, to follow; only the log file itself is the daemon's.
		if err := o.mkdir(l.LogDir, 0o755, "root"); err != nil {
			return err
		}
		if err := o.logFile(filepath.Join(l.LogDir, "fleetd.log"), l.User); err != nil {
			return err
		}
	}
	if err := o.checkDaemonReach(); err != nil {
		return err
	}
	// Enrollment runs as the daemon user, so the machine key is made by and for that user only.
	out, err := o.run(ctx, Cmd{
		Argv:   []string{l.Binary, "enroll", "--policy", l.PolicyFile, "--state", l.StateDir},
		AsUser: l.User,
		Stdin:  code.String() + "\n",
	})
	if err != nil {
		return fmt.Errorf("install: enrollment failed (run install again to retry): %w", err)
	}
	// What enroll printed: the machine's name and its key fingerprint, to compare with Fleet.
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			o.say("  %s", line)
		}
	}
	switch l.OS {
	case "linux":
		return o.startSystemd(ctx)
	case "darwin":
		return o.startLaunchd(ctx)
	}
	return nil
}

// maxBinary caps the size of the binary install copies.
const maxBinary = 256 << 20

// checkNotEnrolled refuses to install over an enrollment, current or removed. A state directory
// without state.json is an install that stopped before enrollment finished, and is carried on.
func (o *Options) checkNotEnrolled() error {
	_, err := os.Lstat(filepath.Join(o.path(o.Layout.StateDir), "state.json"))
	switch {
	case err == nil:
		return errors.New("install: this machine is already enrolled, or was removed from Fleet; run fleetd uninstall first, then install with a new code")
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case o.DryRun:
		o.say("  note  cannot tell whether this machine is enrolled (%v)", err)
		return nil
	}
	return fmt.Errorf("install: checking for an enrollment: %w", err)
}

// logFile makes the daemon's log file, owned by user, in a root-owned directory. Whatever is at
// the path and is not a regular file is removed first, and the file is opened without following
// links.
func (o *Options) logFile(p, owner string) error {
	o.say("  file  %s 640 %s", p, owner)
	if o.DryRun {
		return nil
	}
	full := o.path(p)
	if fi, err := os.Lstat(full); err == nil && !fi.Mode().IsRegular() {
		if err := os.Remove(full); err != nil {
			return err
		}
	}
	f, err := openNoFollow(full)
	if err != nil {
		return err
	}
	defer f.Close()
	// Checked and changed through the open descriptor, so a swap of the path after the open
	// cannot redirect the chmod or chown. A hard link would let a chown reach another file.
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("install: %s is not a regular file", p)
	}
	if n := linkCount(fi); n != 1 {
		return fmt.Errorf("install: %s has %d hard links; remove it and run install again", p, n)
	}
	if err := f.Chmod(0o640); err != nil {
		return err
	}
	return o.fchown(f, owner)
}

// Uninstall stops and removes fleetd and everything it wrote, and the daemon user when install
// made it. The machine stays listed in Fleet until it is removed there.
func Uninstall(ctx context.Context, o Options) error {
	l := o.Layout
	if o.Run == nil && !o.DryRun {
		return errors.New("uninstall: no runner")
	}
	o.say("removing fleetd")
	// Read before the policy directory, which holds the marker, goes.
	created := o.userCreated()
	made := o.madeDirs()
	var errs []error
	switch l.OS {
	case "linux":
		if sc := o.tool("systemctl"); sc != "" {
			o.run(ctx, Cmd{Argv: []string{sc, "disable", "--now", l.Label}, MayFail: true})
			errs = append(errs, o.remove(l.Service))
			o.run(ctx, Cmd{Argv: []string{sc, "daemon-reload"}, MayFail: true})
		} else {
			errs = append(errs, o.remove(l.Service))
		}
		errs = append(errs, o.remove(filepath.Dir(l.Binary)), o.remove(l.Sysusers))
	case "darwin":
		o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.Label}, MayFail: true})
		errs = append(errs, o.remove(l.Service), o.remove(filepath.Dir(l.Binary)), o.remove(l.LogDir), o.remove(l.NewsysConf))
	}
	errs = append(errs, o.remove(l.StateDir), o.remove(l.PolicyDir))
	// Then the directories install made above those, only if nothing else is in them now.
	errs = append(errs, o.removeMadeDirs(made))
	if created {
		errs = append(errs, o.removeUser(ctx))
	} else if o.DryRun || o.userExists() {
		o.say("  keep  user %s: install did not create it", l.User)
	}
	return errors.Join(errs...)
}

// userMarker records that install created the daemon user, so uninstall removes only a user that
// install made. It lives in the root-owned policy directory.
func (o *Options) userMarker() string { return filepath.Join(o.Layout.PolicyDir, "created-user") }

func (o *Options) userCreated() bool {
	if o.DryRun {
		return true
	}
	b, err := os.ReadFile(o.path(o.userMarker()))
	return err == nil && strings.TrimSpace(string(b)) == o.Layout.User
}

func (o *Options) userExists() bool {
	if o.DryRun {
		return false
	}
	_, _, err := o.lookup(o.Layout.User)
	return err == nil
}

func (o *Options) ensureUser(ctx context.Context) error {
	if o.userExists() {
		if err := o.checkUser(ctx); err != nil {
			return err
		}
		o.say("  skip  user %s exists", o.Layout.User)
		return nil
	}
	// The marker goes first: if making the user fails part way, uninstall still cleans it up.
	if err := o.write(o.userMarker(), []byte(o.Layout.User+"\n"), 0o644, "root"); err != nil {
		return err
	}
	switch o.Layout.OS {
	case "linux":
		return o.createLinuxUser(ctx)
	case "darwin":
		return o.createMacUser(ctx)
	}
	return nil
}

func (o *Options) removeUser(ctx context.Context) error {
	if !o.DryRun && !o.userExists() {
		return nil
	}
	switch o.Layout.OS {
	case "linux":
		del := o.tool("userdel")
		if del == "" {
			del = o.tool("deluser")
		}
		if del == "" {
			o.say("  note  no userdel or deluser here; the user %s is left in place", o.Layout.User)
			return nil
		}
		_, err := o.run(ctx, Cmd{Argv: []string{del, o.Layout.User}})
		return err
	case "darwin":
		_, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Users/" + o.Layout.User}})
		o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Groups/" + o.Layout.User}, MayFail: true})
		return err
	}
	return nil
}

// macOS program paths, which are the same on every release.
const (
	launchctl = "/bin/launchctl"
	dscl      = "/usr/bin/dscl"
)

// toolDirs are where Linux programs are looked for, in order. PATH is never used. Distributions
// with a merged /usr have every program in /usr/bin; others split them between these.
var toolDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// tool finds a Linux program in toolDirs and returns its path, or "" when it is not there. In a
// dry run a missing program is shown at /usr/bin.
func (o *Options) tool(name string) string {
	for _, d := range toolDirs {
		p := d + "/" + name
		if fi, err := os.Stat(o.path(p)); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	if o.DryRun {
		return "/usr/bin/" + name
	}
	return ""
}

// checkSystemd stops a Linux install unless systemd is the running service manager, the same test
// systemd uses itself (sd_booted).
func (o *Options) checkSystemd() error {
	_, err := os.Stat(o.path("/run/systemd/system"))
	if err == nil && o.tool("systemctl") != "" {
		return nil
	}
	if o.DryRun {
		o.say("  note  systemd is not running here; a real install would stop")
		return nil
	}
	return errors.New("install: systemd is not running on this machine; fleetd needs systemd on Linux")
}

// SysusersConf is the systemd-sysusers entry for the daemon user: a system user and group of the
// same name, no login shell and no home directory of its own.
func SysusersConf(l Layout) string {
	return fmt.Sprintf("# fleetd daemon user\nu %s - \"fleetd daemon\" %s\n", l.User, l.StateDir)
}

// createLinuxUser makes the daemon user with whatever this distribution has: systemd-sysusers
// first, as it is part of systemd and behaves the same everywhere, then useradd, then adduser.
func (o *Options) createLinuxUser(ctx context.Context) error {
	l := o.Layout
	if p := o.tool("systemd-sysusers"); p != "" {
		if err := o.write(l.Sysusers, []byte(SysusersConf(l)), 0o644, "root"); err != nil {
			return err
		}
		_, err := o.run(ctx, Cmd{Argv: []string{p, l.Sysusers}})
		return err
	}
	shell := o.tool("nologin")
	if shell == "" {
		shell = "/bin/false"
	}
	if p := o.tool("useradd"); p != "" {
		_, err := o.run(ctx, Cmd{Argv: []string{p, "--system", "--user-group", "--no-create-home",
			"--home-dir", l.StateDir, "--shell", shell, l.User}})
		return err
	}
	if p := o.tool("adduser"); p != "" {
		// Debian's adduser; BusyBox adduser takes other options and is not supported.
		_, err := o.run(ctx, Cmd{Argv: []string{p, "--system", "--group", "--no-create-home",
			"--home", l.StateDir, "--shell", shell, l.User}})
		return err
	}
	return errors.New("install: found none of systemd-sysusers, useradd or adduser to create the user " + l.User)
}

// Exit statuses of "fleetd run".
const (
	// ExitConfig means bad policy or state: restarting will not help. systemd is told not to
	// restart on it. launchd cannot be told that, so under launchd (run --launchd) the same errors
	// exit 0, which KeepAlive leaves alone.
	ExitConfig = 3
)

func (o *Options) startSystemd(ctx context.Context) error {
	l := o.Layout
	mode := o.Sandbox
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "full" && mode != "minimal" {
		return errors.New("install: --sandbox must be auto, full or minimal")
	}
	systemctl := o.tool("systemctl")
	if err := o.writeUnit(ctx, mode != "minimal"); err != nil {
		return err
	}
	if _, err := o.run(ctx, Cmd{Argv: []string{systemctl, "enable", l.Label}}); err != nil {
		return err
	}
	st, startErr := o.restart(ctx)
	if o.DryRun {
		return nil
	}
	// Some containers cannot set up the namespaces the full sandbox asks for; systemd then fails
	// the start with status 226 (NAMESPACE). Fall back to the minimal sandbox in that case only.
	if mode == "auto" && st["ExecMainStatus"] == "226" {
		o.say("  note  the full sandbox is not available here (status 226); using the minimal sandbox")
		if err := o.writeUnit(ctx, false); err != nil {
			return err
		}
		st, startErr = o.restart(ctx)
	}
	if st["ActiveState"] != "active" {
		why := "state " + strconv.Quote(st["ActiveState"])
		if startErr != nil {
			why += ", " + startErr.Error()
		}
		return fmt.Errorf("install: fleetd is enrolled but did not start (%s); see systemctl status %s and journalctl -u %s, fix the cause and run systemctl restart %s",
			why, l.Label, l.Label, l.Label)
	}
	return nil
}

func (o *Options) writeUnit(ctx context.Context, full bool) error {
	if err := o.write(o.Layout.Service, []byte(SystemdUnit(o.Layout, full)), 0o644, "root"); err != nil {
		return err
	}
	_, err := o.run(ctx, Cmd{Argv: []string{o.tool("systemctl"), "daemon-reload"}})
	return err
}

// restart restarts the service, waits a moment and returns its state as systemctl shows it. A
// failed restart is not returned as such: the state says whether the daemon runs.
func (o *Options) restart(ctx context.Context) (map[string]string, error) {
	systemctl := o.tool("systemctl")
	_, err := o.run(ctx, Cmd{Argv: []string{systemctl, "restart", o.Layout.Label}})
	if o.DryRun {
		return nil, nil
	}
	o.Sleep(2 * time.Second)
	out, _ := o.run(ctx, Cmd{Argv: []string{systemctl, "show", "--property=ExecMainStatus,ActiveState", o.Layout.Label}, MayFail: true})
	return ParseSystemctlShow(out), err
}

// ParseSystemctlShow reads the Key=Value lines of systemctl show.
func ParseSystemctlShow(out []byte) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = v
		}
	}
	return m
}

func (o *Options) startLaunchd(ctx context.Context) error {
	l := o.Layout
	if err := o.write(l.Service, []byte(LaunchdPlist(l)), 0o644, "root"); err != nil {
		return err
	}
	if err := o.write(l.NewsysConf, []byte(NewsyslogConf(l)), 0o644, "root"); err != nil {
		return err
	}
	// bootout first so an install that stopped part way loads the new plist; it fails when nothing
	// is loaded.
	o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.Label}, MayFail: true})
	if _, err := o.run(ctx, Cmd{Argv: []string{launchctl, "enable", "system/" + l.Label}}); err != nil {
		return err
	}
	if _, err := o.run(ctx, Cmd{Argv: []string{launchctl, "bootstrap", "system", l.Service}}); err != nil {
		return err
	}
	if o.DryRun {
		return nil
	}
	// bootstrap succeeds once the job is loaded, whether or not the daemon then stays up. Give it a
	// moment and ask launchd for the job's own state.
	o.Sleep(2 * time.Second)
	out, perr := o.run(ctx, Cmd{Argv: []string{launchctl, "print", "system/" + l.Label}})
	if st := facts.ParseLaunchctlPrint(out); st != "running" {
		why := "state " + strconv.Quote(st)
		if perr != nil {
			why += ", " + perr.Error()
		}
		return fmt.Errorf("install: fleetd is enrolled but did not start (%s); see launchctl print system/%s and %s/fleetd.log, fix the cause and run launchctl kickstart -k system/%s",
			why, l.Label, l.LogDir, l.Label)
	}
	return nil
}

// inaccessible are the paths the full sandbox hides from the daemon. ProtectHome covers them
// too; they are listed so the unit says so plainly. The mounts fleetd reports on are not listed:
// systemd hides a path by mounting an empty node over it, and statfs would then measure that node
// instead of the mount.
var inaccessible = []string{"/home", "/root"}

// SystemdUnit returns the unit file. full turns on the namespace-based sandbox. The unit tells
// the daemon which one it runs under, and the daemon reports that to Fleet.
func SystemdUnit(l Layout, full bool) string {
	sandbox := proto.SandboxMinimal
	if full {
		sandbox = proto.SandboxFull
	}
	var b strings.Builder
	fmt.Fprintf(&b, `[Unit]
Description=fleetd, the Fleet daemon
Documentation=https://github.com/privatehosting-xyz/fleetd
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=%[1]s
Group=%[1]s
ExecStart=%[2]s run
Restart=on-failure
RestartSec=5s
RestartPreventExitStatus=%[3]d
Environment=FLEETD_SANDBOX=%[5]s
StateDirectory=%[4]s
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
`, l.User, l.Binary, ExitConfig, filepath.Base(l.StateDir), sandbox)
	// These work by seccomp alone and need no namespaces, so the minimal sandbox keeps them.
	b.WriteString(`RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
`)
	if full {
		// Devices are left visible: nvidia-smi needs /dev/nvidia*.
		b.WriteString(`ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
`)
		for _, p := range inaccessible {
			// "-" ignores a path that is not there.
			fmt.Fprintf(&b, "InaccessiblePaths=-%s\n", p)
		}
	}
	b.WriteString(`
[Install]
WantedBy=multi-user.target
`)
	return b.String()
}

// LaunchdPlist returns the launchd property list.
func LaunchdPlist(l Layout) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[1]s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[2]s</string>
		<string>run</string>
		<string>--launchd</string>
	</array>
	<key>UserName</key>
	<string>%[3]s</string>
	<key>GroupName</key>
	<string>%[3]s</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>30</integer>
	<key>ProcessType</key>
	<string>Background</string>
	<key>Umask</key>
	<integer>63</integer>
	<key>WorkingDirectory</key>
	<string>%[4]s</string>
	<key>StandardOutPath</key>
	<string>%[5]s/fleetd.log</string>
	<key>StandardErrorPath</key>
	<string>%[5]s/fleetd.log</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
</dict>
</plist>
`, l.Label, l.Binary, l.User, l.StateDir, l.LogDir)
}

// NewsyslogConf rotates the macOS log at 1 MB, keeping five. newsyslog runs as root and makes the
// new file owned by the daemon user, in the root-owned log directory.
func NewsyslogConf(l Layout) string {
	return fmt.Sprintf("# logfilename\t[owner:group]\tmode\tcount\tsize\twhen\tflags\n%s/fleetd.log\t%s:%s\t640\t5\t1024\t*\tJ\n", l.LogDir, l.User, l.User)
}
