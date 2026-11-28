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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Layout is where things go on one OS. Programs live in a directory of their own (Binary's
// parent) so later helpers can sit beside the daemon and go with it on uninstall.
type Layout struct {
	OS         string
	User       string // daemon user and group: root on Linux
	OldUser    string // linux: the daemon user of older installs, whose state an upgrade moves to root
	Binary     string
	PolicyDir  string
	PolicyFile string
	StateDir   string
	LogDir     string // macOS only
	Service    string // unit file or plist
	Label      string // systemd unit name or launchd label
	NewsysConf string // macOS log rotation
	Sysusers   string // linux: the systemd-sysusers entry older installs wrote for OldUser
	// RecipeDirs are made, empty and root's, for recipes to write into (linux). The full sandbox
	// can only let the daemon write to a directory that is there when it starts.
	RecipeDirs []string
}

// Linux is the layout on Linux. The daemon runs as root so recipes can change the machine; the
// systemd unit cuts down what that root may do (see SystemdUnit).
var Linux = Layout{
	OS: "linux", User: "root", OldUser: "fleetd",
	Binary:    "/usr/lib/fleetd/fleetd",
	PolicyDir: "/etc/fleetd", PolicyFile: "/etc/fleetd/policy.json",
	StateDir: "/var/lib/fleetd",
	Service:  "/etc/systemd/system/fleetd.service", Label: "fleetd.service",
	Sysusers:   "/etc/sysusers.d/fleetd.conf",
	RecipeDirs: []string{"/etc/fleet", "/opt/fleet"},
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
	// unitMounts are the mounts the daemon reports on, which the full sandbox must leave visible.
	unitMounts []string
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
			chowned(path)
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

// chowned is told of each file given to root in a test tree, where no chown is done; tests that
// fake owners use it.
var chowned = func(path string) {}

// fchown is chown through an open file.
func (o *Options) fchown(f *os.File, owner string) error {
	if owner == "root" {
		if o.Root != "" {
			chowned(f.Name())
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

// Install installs, enrolls and starts fleetd. On Linux, run over an enrollment with no code, it
// upgrades instead (see upgrade).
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
		enr, err := o.existingEnrollment()
		if err != nil {
			return err
		}
		if enr != nil {
			// An enrolled machine, or one Fleet removed, is never enrolled over: the old machine key
			// and the policy that names its server stay until uninstall takes them away.
			switch {
			case enr.Removed:
				return errors.New("install: this machine was removed from Fleet; run fleetd uninstall first, then install with a new code")
			case strings.TrimSpace(o.Code) != "":
				return errors.New("install: this machine is already enrolled; to upgrade fleetd, run install again with no code; to enroll it again, run fleetd uninstall first")
			}
			src, err := o.readSource()
			if err != nil {
				return err
			}
			return o.upgrade(ctx, enr, src)
		}
	} else if err := o.checkNotEnrolled(); err != nil {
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
	src, err := o.readSource()
	if err != nil {
		return err
	}
	o.unitMounts = o.Mounts

	o.say("installing fleetd")
	if err := o.checkAllParents(); err != nil {
		return err
	}
	if l.OS == "linux" {
		// A state directory that cannot be moved to root stops the install before anything is
		// written.
		if _, err := o.planMigrate(); err != nil {
			return err
		}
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
	if err := o.writeBinary(src); err != nil {
		return err
	}
	switch l.OS {
	case "linux":
		if err := o.makeRecipeDirs(); err != nil {
			return err
		}
		// A state directory an earlier run left (an install that stopped before enrollment
		// finished, perhaps by an older fleetd as its own user) is moved to root, so a pending key
		// in it is used again; otherwise it is made.
		if err := o.migrateState(); err != nil {
			return err
		}
	case "darwin":
		if err := o.ensureUser(ctx); err != nil {
			return err
		}
		if err := o.mkdir(l.StateDir, 0o700, l.User); err != nil {
			return err
		}
		// The directory stays root's, so the daemon user cannot put links in it for newsyslog, which
		// runs as root, to follow; only the log file itself is the daemon's.
		if err := o.mkdir(l.LogDir, 0o755, "root"); err != nil {
			return err
		}
		if err := o.logFile(filepath.Join(l.LogDir, "fleetd.log"), l.User); err != nil {
			return err
		}
		if err := o.checkDaemonReach(); err != nil {
			return err
		}
	}
	// Enrollment runs as the daemon user, so the machine key is made by and for that user only: on
	// macOS its own user, on Linux root (AsUser "" runs it as install itself runs).
	as := l.User
	if as == "root" {
		as = ""
	}
	out, err := o.run(ctx, Cmd{
		Argv:   []string{l.Binary, "enroll", "--policy", l.PolicyFile, "--state", l.StateDir},
		AsUser: as,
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

// readSource reads the binary to install.
func (o *Options) readSource() ([]byte, error) {
	if o.Source == nil {
		return nil, errors.New("install: no fleetd binary to install")
	}
	if sk, ok := o.Source.(io.Seeker); ok {
		// An install run again in the same process reads the same file from the start.
		if _, err := sk.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("install: reading the fleetd binary: %w", err)
		}
	}
	src, err := io.ReadAll(io.LimitReader(o.Source, maxBinary+1))
	if err != nil {
		return nil, fmt.Errorf("install: reading the fleetd binary: %w", err)
	}
	if len(src) == 0 || len(src) > maxBinary {
		return nil, errors.New("install: the fleetd binary is empty or too large")
	}
	return src, nil
}

func (o *Options) writeBinary(src []byte) error {
	if err := o.mkdir(filepath.Dir(o.Layout.Binary), 0o755, "root"); err != nil {
		return err
	}
	return o.write(o.Layout.Binary, src, 0o755, "root")
}

// makeRecipeDirs makes the directories recipes write into, 0755 root, recording each one it
// makes so uninstall removes it again if it is empty by then.
func (o *Options) makeRecipeDirs() error {
	for _, d := range o.Layout.RecipeDirs {
		_, err := os.Lstat(o.path(d))
		made := errors.Is(err, fs.ErrNotExist)
		if made && !o.DryRun {
			if err := o.recordDir(d); err != nil {
				return err
			}
		}
		if err := o.mkdir(d, 0o755, "root"); err != nil {
			return err
		}
	}
	return nil
}

// upgrade replaces the binary and the unit of an enrolled Linux machine and moves its state to
// root, keeping the machine key, the enrollment and the policy: the machine stays the same one in
// Fleet. It also finishes an install that stopped after enrollment. A run that stops part way
// leaves the daemon stopped (an older unit with the new binary refuses to run as its own user, and
// the new unit refuses state that is not yet root's) until install is run again.
func (o *Options) upgrade(ctx context.Context, enr *state.Enrollment, src []byte) error {
	l := o.Layout
	if len(o.Mounts) > 0 || len(o.Services) > 0 {
		return errors.New("install: --mount and --service cannot be changed by an upgrade, which keeps the policy; run fleetd uninstall, then install with a new code, to change them")
	}
	pol, err := policy.Load(o.path(l.PolicyFile), policy.Options{SkipOwnerCheck: o.Root != ""})
	if err != nil {
		return fmt.Errorf("install: upgrading needs the policy of the enrollment: %w; run fleetd uninstall, then install with a new code", err)
	}
	if proto.Fingerprint(enr.IdentityKey()) != pol.Fleet.Identity || enr.URL != pol.Fleet.URL {
		return fmt.Errorf("install: the enrollment in %s does not match the server in %s; run fleetd uninstall, then install with a new code", l.StateDir, l.PolicyFile)
	}
	o.unitMounts = pol.Report.Mounts
	o.say("upgrading fleetd (enrolled as %s; the machine key, enrollment and policy are kept)", enr.Name)
	if err := o.checkAllParents(); err != nil {
		return err
	}
	// Everything that would stop the move of the state directory is found before the daemon is
	// stopped or anything is changed.
	if _, err := o.planMigrate(); err != nil {
		return err
	}
	o.run(ctx, Cmd{Argv: []string{o.tool("systemctl"), "stop", l.Label}, MayFail: true})
	if err := o.writeBinary(src); err != nil {
		return err
	}
	if err := o.makeRecipeDirs(); err != nil {
		return err
	}
	if err := o.migrateState(); err != nil {
		return err
	}
	if !o.DryRun {
		// Read again as the daemon will: root's, and still the same machine and server.
		b, err := o.readStateFile(state.StateFile, -1)
		if err != nil {
			return fmt.Errorf("install: reading the moved enrollment: %w", err)
		}
		now, err := state.ParseEnrollment(b)
		if err != nil {
			return fmt.Errorf("install: reading the moved enrollment: %w", err)
		}
		if now.Removed || now.Machine != enr.Machine || proto.Fingerprint(now.IdentityKey()) != pol.Fleet.Identity || now.URL != pol.Fleet.URL {
			return errors.New("install: the enrollment changed while install moved it; run install again")
		}
	}
	return o.startSystemd(ctx)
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

// Uninstall stops and removes fleetd and everything it wrote, and on macOS the daemon user when
// install made it. On Linux the account older installs ran the daemon as is left in place, as is
// whatever recipes made (files under the recipe directories, which then stay, fleet-* units and
// accounts). The machine stays listed in Fleet until it is removed there.
func Uninstall(ctx context.Context, o Options) error {
	l := o.Layout
	if o.Run == nil && !o.DryRun {
		return errors.New("uninstall: no runner")
	}
	o.say("removing fleetd")
	// Read before the policy directory, which holds the marker, goes.
	created := l.OS == "darwin" && o.userCreated()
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
	switch {
	case created:
		errs = append(errs, o.removeUser(ctx))
	case l.OS == "linux":
		if _, _, err := o.lookup(l.OldUser); o.DryRun || err == nil {
			o.say("  keep  user %s, if there: older installs ran the daemon as it; remove it with userdel %s once nothing else uses it", l.OldUser, l.OldUser)
		}
	case o.DryRun || o.userExists():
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
	return o.createMacUser(ctx)
}

func (o *Options) removeUser(ctx context.Context) error {
	if !o.DryRun && !o.userExists() {
		return nil
	}
	_, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Users/" + o.Layout.User}})
	o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Groups/" + o.Layout.User}, MayFail: true})
	return err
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
	if err := o.write(o.Layout.Service, []byte(SystemdUnit(o.Layout, full, o.unitMounts)), 0o644, "root"); err != nil {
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

// hidden are the paths the full sandbox makes inaccessible: where client and proprietary data
// usually lives (homes, served sites, mail, backups, databases, containers and virtual machines)
// and the host's own secrets (SSH, TLS and VPN keys, saved network logins, the Proxmox cluster
// files). Recipes write nowhere under them. "-" in the unit ignores a path that is not there.
var hidden = []string{
	"/home", "/root", "/run/user", "/srv", "/mnt", "/media",
	"/var/www", "/var/mail", "/var/spool/mail", "/var/backups",
	"/var/lib/docker", "/var/lib/containers", "/var/lib/mysql", "/var/lib/postgresql",
	"/var/lib/libvirt", "/var/lib/lxc", "/var/lib/machines", "/var/lib/vz",
	"/etc/ssh", "/etc/ssl/private", "/etc/pki/tls/private", "/etc/letsencrypt", "/etc/wireguard",
	"/etc/NetworkManager/system-connections", "/etc/pve",
}

// homeDirs are what ProtectHome=yes hides.
var homeDirs = []string{"/home", "/root", "/run/user"}

// covers reports whether hiding p would hide one of the mounts fleetd reports on: p is the mount
// or above it. systemd hides a path by mounting an empty node over it, and statfs would then
// measure that node instead of the mount. The mounts are only compared here, never written into
// the unit.
func covers(p string, mounts []string) bool {
	for _, m := range mounts {
		if m == p || strings.HasPrefix(m, p+"/") {
			return true
		}
	}
	return false
}

// SystemdUnit returns the unit file. The daemon runs as root, with only the capabilities recipes
// need and a system call filter, in both sandboxes; full adds the namespace-based sandbox, which
// makes the system read-only except where fleetd and recipes write and hides user data. mounts
// are the mounts fleetd reports on, which stay visible. The unit tells the daemon which sandbox it
// runs under; the daemon checks that against /proc and reports it to Fleet.
//
// The sandbox limits what a bug in the daemon can do; it does not contain a daemon an attacker
// controls (root may still ask systemd to start any unit). That rests on the signatures: the
// daemon runs only what the server identity signs, and applies only recipes the owner key signs.
func SystemdUnit(l Layout, full bool, mounts []string) string {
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
# Root, so recipes can make accounts, write under %[5]s and manage fleet-* units; what that
# root may do is cut down below.
User=%[1]s
Group=%[1]s
ExecStart=%[2]s run
Restart=on-failure
RestartSec=5s
RestartPreventExitStatus=%[3]d
Environment=FLEETD_SANDBOX=%[4]s
UMask=0077
NoNewPrivileges=yes
# The only capabilities kept, for recipes:
#   CAP_CHOWN         give the files and directories a recipe writes to the account it names
#   CAP_DAC_OVERRIDE  let useradd update /etc/shadow and /etc/gshadow, which some distributions
#                     keep at mode 0000
#   CAP_FOWNER        set the mode of a file once it belongs to that account
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
AmbientCapabilities=
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# @privileged holds the chown calls, which CAP_CHOWN is kept for.
SystemCallFilter=@chown
# A call the filter refuses fails with EPERM rather than killing the daemon or the program it ran.
SystemCallErrorNumber=EPERM
# No devices but the standard ones (/dev/null and the like) and those nvidia-smi opens for the
# GPU facts: with CAP_DAC_OVERRIDE, root could otherwise read disks directly.
DevicePolicy=closed
DeviceAllow=char-nvidia-frontend rw
DeviceAllow=char-nvidia-uvm rw
DeviceAllow=char-nvidia-caps rw
`, l.User, l.Binary, ExitConfig, sandbox, strings.Join(l.RecipeDirs, " and "))
	if full {
		// /etc stays writable as a whole: useradd writes its lock, temporary and backup files
		// beside the account files and renames them over. fleetd's own policy and unit stay
		// read-only within it.
		b.WriteString(`ProtectSystem=strict
ReadWritePaths=/etc
`)
		for _, d := range l.RecipeDirs {
			if !strings.HasPrefix(d, "/etc/") {
				fmt.Fprintf(&b, "ReadWritePaths=-%s\n", d)
			}
		}
		fmt.Fprintf(&b, `ReadWritePaths=%s
ReadOnlyPaths=%s
ReadOnlyPaths=%s
PrivateTmp=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
`, l.StateDir, l.PolicyDir, l.Service)
		if !slices.ContainsFunc(homeDirs, func(p string) bool { return covers(p, mounts) }) {
			b.WriteString("ProtectHome=yes\n")
		}
		for _, p := range hidden {
			if !covers(p, mounts) {
				fmt.Fprintf(&b, "InaccessiblePaths=-%s\n", p)
			}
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
