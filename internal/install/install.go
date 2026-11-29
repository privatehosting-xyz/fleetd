// Package install puts fleetd on a machine and takes it off again, as a systemd service on Linux
// and a launchd daemon on macOS. Each run builds a plan of steps and then carries it out, or only
// prints it with DryRun. Every step can be run again safely, so an install that stopped part way
// is finished by running it again, and uninstall removes whatever is there.
package install

import (
	"context"
	"encoding/json"
	"encoding/xml"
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
	"github.com/privatehosting-xyz/fleetd/internal/loader"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Layout is where things go on one OS. Programs live in a directory of their own, ProgramDir, so
// helpers sit beside the daemon and go with it on uninstall. Builds are kept there by content
// (see internal/updater): Binary is in the build the link current names, which the service
// manager runs.
type Layout struct {
	OS         string
	User       string // daemon user and group: root
	OldUser    string // the daemon user of older installs, whose state an upgrade moves to root
	ProgramDir string
	Binary     string // ProgramDir/current/fleetd
	// OldBinary is where older installs put the binary, removed once the service manager runs Binary.
	OldBinary string
	// UpdateDir is the updater's own: the pending update, the installed sequence and the refused
	// builds. Root's and 0700, and outside the daemon's sandbox: on macOS it is in root's home
	// folder, which the daemon's profile denies it. OldUpdateDir is where older macOS installs
	// kept it, where the daemon could write; install removes it without following a link (see
	// removeNoFollow), so it is the real path, without the link /var.
	UpdateDir    string
	OldUpdateDir string
	PolicyDir    string
	PolicyFile   string
	StateDir     string
	LogDir       string // macOS only
	Service      string // unit file or plist
	Label        string // systemd unit name or launchd label
	NewsysConf   string // macOS log rotation
	// The macOS loader job (see internal/loader and LoaderPlist): its label and property list,
	// its request queue, where it keeps the copies it loads, and its own copy of the binary,
	// which is in that directory too.
	LoaderLabel   string
	LoaderService string
	LoaderQueue   string
	LoaderCopies  string
	LoaderBinary  string
	Sysusers      string // linux: the systemd-sysusers entry older installs wrote for OldUser
	// RecipeDirs are made, empty and root's, for recipes to write into. The full Linux sandbox
	// can only let the daemon write to a directory that is there when it starts.
	RecipeDirs []string
	// DevelopmentFile, while root keeps it there, turns development mode on (see
	// policy.DevelopmentMode). Install never writes it; uninstall removes it with PolicyDir.
	DevelopmentFile string
	// AudioOffFile, while anything is at that path, switches the macOS audio daemon mitigation
	// off (see internal/audiomit). Install never writes it; uninstall removes it with PolicyDir.
	AudioOffFile string
}

// Linux is the layout on Linux. The daemon runs as root so recipes can change the machine; the
// systemd unit cuts down what that root may do (see SystemdUnit).
var Linux = Layout{
	OS: "linux", User: "root", OldUser: "fleetd",
	ProgramDir: "/usr/lib/fleetd", Binary: "/usr/lib/fleetd/current/fleetd", OldBinary: "/usr/lib/fleetd/fleetd",
	UpdateDir: "/var/lib/fleetd-update",
	PolicyDir: "/etc/fleetd", PolicyFile: "/etc/fleetd/policy.json", DevelopmentFile: "/etc/fleetd/development-mode",
	StateDir: "/var/lib/fleetd",
	Service:  "/etc/systemd/system/fleetd.service", Label: "fleetd.service",
	Sysusers:   "/etc/sysusers.d/fleetd.conf",
	RecipeDirs: []string{"/etc/fleet", "/opt/fleet"},
}

// Darwin is the layout on macOS. The daemon runs as root, as on Linux, from a LaunchDaemon that
// starts it under a Seatbelt profile (see LaunchdPlist and internal/seatbelt). Older installs ran
// it as the hidden user _fleetd; an upgrade moves its state to root and keeps that user until
// uninstall.
var Darwin = Layout{
	OS: "darwin", User: "root", OldUser: "_fleetd",
	ProgramDir: "/usr/local/libexec/fleetd", Binary: "/usr/local/libexec/fleetd/current/fleetd",
	OldBinary: "/usr/local/libexec/fleetd/fleetd",
	UpdateDir: loader.UpdateDir, OldUpdateDir: "/private/var/db/fleetd-update",
	PolicyDir: "/etc/fleetd", PolicyFile: "/etc/fleetd/policy.json", DevelopmentFile: "/etc/fleetd/development-mode",
	AudioOffFile: "/etc/fleetd/audio-mitigation-off",
	StateDir:     "/var/db/fleetd",
	LogDir:       "/var/log/fleetd",
	Service:      "/Library/LaunchDaemons/xyz.privatehosting.fleetd.plist", Label: "xyz.privatehosting.fleetd",
	NewsysConf:  "/etc/newsyslog.d/fleetd.conf",
	RecipeDirs:  []string{"/opt/fleet"},
	LoaderLabel: loader.Label, LoaderService: loader.Plist, LoaderQueue: loader.Queue, LoaderCopies: loader.CopyDir,
	LoaderBinary: loader.Binary,
}

// ExchangeName is the directory in StateDir the daemon and the update job share (Linux only).
const ExchangeName = "update"

// Exchange is the directory the daemon writes update requests and confirmations to, and the
// update job its results (see internal/updater). Only Linux has the update job.
func (l Layout) Exchange() string { return filepath.Join(l.StateDir, ExchangeName) }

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
	Argv  []string
	Stdin string
	// MayFail marks a command whose failure is expected when there is nothing to undo.
	MayFail bool
}

func (c Cmd) String() string {
	s := strings.Join(c.Argv, " ")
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
	// Sandbox is the daemon's sandbox on Linux: "full" (the default) or "minimal". Only the
	// full one lets the daemon apply recipes (see sandboxConf).
	Sandbox string

	// Uninstall only. ResumeAudio, on macOS, resumes the stops the audio daemon mitigation
	// recorded, once the daemon's job is gone and before its state directory is: the daemon
	// resumes them as it stops, but one killed first leaves only the record. nil skips it.
	ResumeAudio func() error

	// Purge only. KeepModels keeps each recipe's model files (see ModelsDir). PurgeSelf is set
	// when the purge runs in the macOS loader's job, which then goes last of all.
	KeepModels bool
	PurgeSelf  bool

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
	out, err := o.Run(ctx, c)
	if err != nil && !c.MayFail {
		return out, fmt.Errorf("%s: %w", c.Argv[0], err)
	}
	return out, nil
}

// chown gives path to root, the owner of everything install writes; any other owner is refused.
func (o *Options) chown(path, owner string) error {
	if owner != "root" {
		return fmt.Errorf("install: %s was to be given to %s; install gives everything to root", path, owner)
	}
	if o.Root != "" {
		chowned(path)
		return nil // a test tree: files stay with the user running the tests
	}
	return os.Lchown(path, 0, 0)
}

// chowned is told of each file given to root in a test tree, where no chown is done; tests that
// fake owners use it.
var chowned = func(path string) {}

// fchown is chown through an open file.
func (o *Options) fchown(f *os.File, owner string) error {
	if owner != "root" {
		return fmt.Errorf("install: %s was to be given to %s; install gives everything to root", f.Name(), owner)
	}
	if o.Root != "" {
		chowned(f.Name())
		return nil
	}
	return f.Chown(0, 0)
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

// mkdirPrivate makes p, a directory inside parent, mode 0700 and root's. parent is root's and 0700,
// made by mkdir, so no one else can reach p; it is checked again here, and p is refused if it is
// a link or not a directory.
func (o *Options) mkdirPrivate(parent, p string) error {
	o.say("  dir   %s 700 root", p)
	if o.DryRun {
		return nil
	}
	fi, err := os.Lstat(o.path(parent))
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("install: %s is not a directory of mode 700", parent)
	}
	if err := o.checkOwned(parent, fi); err != nil {
		return err
	}
	full := o.path(p)
	if err := os.Mkdir(full, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if fi, err = os.Lstat(full); err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("install: %s is not a directory", p)
	}
	if err := os.Chmod(full, 0o700); err != nil {
		return err
	}
	return o.chown(full, "root")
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
	return o.writeFile(p, data, mode, owner)
}

// writeFile is write without its checks of p's parents, for a directory the caller checked.
func (o *Options) writeFile(p string, data []byte, mode fs.FileMode, owner string) error {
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

// removeNoFollow removes p, and all in it, in a directory the daemon may be able to write: each
// directory on the way is opened from / one name at a time, and a link at any of them stops it
// with an error, so it never removes what a link points to. A link at p itself is removed as a
// link. p is a clean absolute path; nothing there is fine.
func (o *Options) removeNoFollow(p string) error {
	o.say("  rm    %s", p)
	if o.DryRun {
		return nil
	}
	return o.removeNoFollowQuiet(p)
}

// removeNoFollowQuiet is removeNoFollow without the saying, in a dry run too.
func (o *Options) removeNoFollowQuiet(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return fmt.Errorf("install: %s is not a clean absolute path", p)
	}
	r, err := os.OpenRoot(o.path("/"))
	if err != nil {
		return err
	}
	names := strings.Split(p[1:], "/")
	for _, n := range names[:len(names)-1] {
		fi, err := r.Lstat(n)
		if errors.Is(err, fs.ErrNotExist) {
			r.Close()
			return nil
		}
		if err != nil {
			r.Close()
			return err
		}
		if !fi.IsDir() {
			r.Close()
			return fmt.Errorf("install: not removing %s: %s on the way is a link or not a directory", p, n)
		}
		next, err := r.OpenRoot(n)
		r.Close()
		if err != nil {
			return err
		}
		nfi, err := next.Stat(".")
		if err != nil || !os.SameFile(fi, nfi) {
			next.Close()
			return fmt.Errorf("install: not removing %s: %s changed while it was opened", p, n)
		}
		r = next
	}
	defer r.Close()
	if err := r.RemoveAll(names[len(names)-1]); err != nil && !errors.Is(err, fs.ErrNotExist) {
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

// Install installs, enrolls and starts fleetd. Run over an enrollment with no code, it upgrades
// instead (see upgrade).
func Install(ctx context.Context, o Options) error {
	l := o.Layout
	if o.Run == nil && !o.DryRun {
		return errors.New("install: no runner")
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	// A wrong --sandbox is refused before anything is touched.
	if _, err := o.fullSandbox(); err != nil {
		return err
	}
	if l.OS == "linux" {
		if err := o.checkSystemd(); err != nil {
			return err
		}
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

	o.say("installing fleetd")
	if err := o.checkAllParents(); err != nil {
		return err
	}
	// A state directory that cannot be moved to root stops the install before anything is written.
	if _, err := o.planMigrate(); err != nil {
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
	if err := o.writeBinary(ctx, src); err != nil {
		return err
	}
	if err := o.makeRecipeDirs(); err != nil {
		return err
	}
	// A state directory an earlier run left (an install that stopped before enrollment finished,
	// perhaps by an older fleetd as its own user) is moved to root, so a pending key in it is used
	// again; otherwise it is made.
	if err := o.migrateState(); err != nil {
		return err
	}
	// What install owns goes in the ledger before more of it is made (see Purge).
	if err := o.recordLedger(); err != nil {
		return fmt.Errorf("install: recording the ledger: %w", err)
	}
	if err := o.makeExchange(); err != nil {
		return err
	}
	if err := o.makeLog(); err != nil {
		return err
	}
	// Enrollment runs as root, as install itself runs, so the machine key is made by and for root.
	out, err := o.run(ctx, Cmd{
		Argv:  []string{l.Binary, "enroll", "--policy", l.PolicyFile, "--state", l.StateDir},
		Stdin: code.String() + "\n",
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

// writeBinary installs src as the current build, through the updater, as an update would. A
// pending update is taken over: the build a person installs is the one that runs.
func (o *Options) writeBinary(ctx context.Context, src []byte) error {
	if err := o.mkdir(o.Layout.ProgramDir, 0o755, "root"); err != nil {
		return err
	}
	if err := o.mkdirUpdate(); err != nil {
		return err
	}
	if err := o.installBuild(ctx, src); err != nil {
		return err
	}
	if o.Layout.OS == "darwin" {
		// What older installs kept where the daemon could write is not carried over: the build
		// just installed is the one that runs, and its sequence starts the record again.
		if err := o.removeNoFollow(o.Layout.OldUpdateDir); err != nil {
			return err
		}
		return o.writeLoaderBinary(src)
	}
	if o.Layout.OS != "linux" {
		return nil
	}
	// The skeleton the full sandbox binds at /sys (see sandboxConf). Uninstall removes it with
	// the binary's directory.
	sk := o.Layout.SysSkeleton()
	if err := o.mkdir(sk, 0o755, "root"); err != nil {
		return err
	}
	for _, d := range sysSkeletonDirs {
		if err := o.mkdir(filepath.Join(sk, d), 0o755, "root"); err != nil {
			return err
		}
	}
	return nil
}

// mkdirUpdate makes UpdateDir, root's and 0700: on macOS in root's home folder (see
// mkdirRootHome), checked not to be a link.
func (o *Options) mkdirUpdate() error {
	l := o.Layout
	if l.OS != "darwin" {
		return o.mkdir(l.UpdateDir, 0o700, "root")
	}
	if err := o.mkdirRootHome(l.UpdateDir); err != nil {
		return err
	}
	if o.DryRun {
		return nil
	}
	return o.checkPrivate(l.UpdateDir)
}

// writeLoaderBinary writes the loader's own copy of the binary into LoaderCopies, root's and
// 0700, in root's home folder, which the daemon's profile denies it: the daemon can replace its
// own binary, but not the one the loader runs as root with no sandbox. The copy is replaced
// atomically, so a loader started meanwhile runs the old binary or the new one.
func (o *Options) writeLoaderBinary(src []byte) error {
	l := o.Layout
	if err := o.mkdirRootHome(l.LoaderCopies); err != nil {
		return err
	}
	o.say("  file  %s 500 root", l.LoaderBinary)
	if o.DryRun {
		return nil
	}
	if err := o.checkPrivate(l.LoaderCopies); err != nil {
		return err
	}
	return o.writeFile(l.LoaderBinary, src, 0o500, "root")
}

// mkdirRootHome makes p, a directory in root's home folder, 0700 and root's. Root's home folder
// (/private/var/root, 0750 on macOS) is not one every user can pass through, so it is not checked
// as parents checks a directory, only to be root's and writable by root alone, and never made.
func (o *Options) mkdirRootHome(p string) error {
	home := filepath.Dir(p)
	if err := o.parents(filepath.Dir(home), filepath.Base(home)); err != nil {
		return err
	}
	o.say("  dir   %s 700 root", p)
	if o.DryRun {
		return nil
	}
	fi, err := os.Lstat(o.path(home))
	if err != nil {
		return fmt.Errorf("install: root's home folder %s: %w", home, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("install: %s is not a directory", home)
	}
	if err := o.checkOwned(home, fi); err != nil {
		return err
	}
	full := o.path(p)
	if err := os.Mkdir(full, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if fi, err = os.Lstat(full); err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("install: %s is not a directory", p)
	}
	if err := os.Chmod(full, 0o700); err != nil {
		return err
	}
	return o.chown(full, "root")
}

// checkPrivate checks that p is a directory, not a link, root's and mode 0700.
func (o *Options) checkPrivate(p string) error {
	fi, err := os.Lstat(o.path(p))
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("install: %s is not a directory of mode 700", p)
	}
	return o.checkOwned(p, fi)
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

// upgrade replaces the binary and the unit or plist of an enrolled machine and moves its state to
// root, keeping the machine key, the enrollment and the policy: the machine stays the same one in
// Fleet. It also finishes an install that stopped after enrollment. A run that stops part way
// leaves the daemon stopped until install is run again: an older unit or plist with the new binary
// starts it as the old user, which it refuses (under launchd with exit 0, so it is not restarted),
// and the new unit or plist, written last, refuses state that is not yet root's.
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
	o.say("upgrading fleetd (enrolled as %s; the machine key, enrollment and policy are kept)", enr.Name)
	if err := o.checkAllParents(); err != nil {
		return err
	}
	// Everything that would stop the move of the state directory is found before the daemon is
	// stopped or anything is changed.
	if _, err := o.planMigrate(); err != nil {
		return err
	}
	// A stop that fails (no such unit yet, nothing loaded, or the tool itself failing) is safe to
	// carry on from. A daemon left running is the older one, as the old user: once migrateState
	// locks the state directory (root's, mode 0700) it can neither read nor write anything there,
	// and the binary replaced under it is a new file, so the running one is untouched. The start at
	// the end then replaces it, or fails and install reports that the daemon did not start.
	switch l.OS {
	case "linux":
		o.run(ctx, Cmd{Argv: []string{o.tool("systemctl"), "stop", l.Label}, MayFail: true})
	case "darwin":
		o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.Label}, MayFail: true})
	}
	if err := o.writeBinary(ctx, src); err != nil {
		return err
	}
	if err := o.makeRecipeDirs(); err != nil {
		return err
	}
	if err := o.migrateState(); err != nil {
		return err
	}
	// What install owns goes in the ledger before more of it is made (see Purge).
	if err := o.recordLedger(); err != nil {
		return fmt.Errorf("install: recording the ledger: %w", err)
	}
	if err := o.makeExchange(); err != nil {
		return err
	}
	if err := o.makeLog(); err != nil {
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
	if l.OS == "darwin" {
		return o.startLaunchd(ctx)
	}
	return o.startSystemd(ctx)
}

// makeLog makes the macOS log directory and file, both root's: the directory 0755, the file 0640.
// A log file an older install gave to its daemon user is given back to root and kept. What is in it
// from before was written by that user, and so by anything that ran as it: those lines are not
// evidence. Its ACL, which that user could have set, is not stripped as the state's is; the
// directory is root's and not writable by others, and the daemon only appends to the file.
func (o *Options) makeLog() error {
	l := o.Layout
	if l.LogDir == "" {
		return nil
	}
	if err := o.mkdir(l.LogDir, 0o755, "root"); err != nil {
		return err
	}
	return o.logFile(filepath.Join(l.LogDir, "fleetd.log"), "root")
}

// maxBinary caps the size of the binary install copies.
const maxBinary = 256 << 20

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

// resumeAudio runs ResumeAudio, or says it would.
func (o *Options) resumeAudio() error {
	if o.ResumeAudio == nil {
		return nil
	}
	o.say("  resume the audio daemon if the daemon left it stopped (%s)", filepath.Join(o.Layout.StateDir, state.AudioFile))
	if o.DryRun {
		return nil
	}
	if err := o.ResumeAudio(); err != nil {
		return fmt.Errorf("uninstall: resuming the audio daemon: %w; it stays stopped until it is sent SIGCONT or the Mac restarts", err)
	}
	return nil
}

// Uninstall stops and removes fleetd and everything it wrote, and on macOS the user _fleetd when an
// older install made it (a marker in the policy directory says so). On Linux the account older
// installs ran the daemon as is left in place, as is, everywhere, whatever recipes made (files
// under the recipe directories, which then stay, fleet-* units or jobs, and accounts). The machine
// stays listed in Fleet until it is removed there.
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
			o.run(ctx, Cmd{Argv: []string{sc, "disable", "--now", UpdatePathUnit, UpdateTimerUnit}, MayFail: true})
			o.run(ctx, Cmd{Argv: []string{sc, "disable", "--now", l.Label}, MayFail: true})
			errs = append(errs, o.removeUnits()...)
			o.run(ctx, Cmd{Argv: []string{sc, "daemon-reload"}, MayFail: true})
		} else {
			errs = append(errs, o.removeUnits()...)
		}
		errs = append(errs, o.remove(l.ProgramDir), o.remove(l.UpdateDir), o.remove(l.Sysusers))
	case "darwin":
		// The daemon first, which asks the loader, then the loader. The jobs recipes made stay
		// loaded until the next boot, and their files stay; the loader's copies of them go.
		o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.Label}, MayFail: true})
		o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.LoaderLabel}, MayFail: true})
		errs = append(errs, o.resumeAudio())
		errs = append(errs, o.remove(l.Service), o.remove(l.LoaderService), o.remove(l.LoaderQueue), o.remove(l.LoaderCopies),
			o.remove(l.ProgramDir), o.remove(l.UpdateDir), o.removeNoFollow(l.OldUpdateDir), o.remove(l.LogDir), o.remove(l.NewsysConf))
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
	case o.userExists():
		o.say("  keep  user %s: install did not create it", l.OldUser)
	}
	return errors.Join(errs...)
}

// userMarker records that an older macOS install created its daemon user (OldUser), so uninstall
// removes only a user that install made. It lives in the root-owned policy directory. Install no
// longer makes a user; an upgrade keeps the marker for uninstall.
func (o *Options) userMarker() string { return filepath.Join(o.Layout.PolicyDir, "created-user") }

func (o *Options) userCreated() bool {
	if o.DryRun {
		return true
	}
	b, err := os.ReadFile(o.path(o.userMarker()))
	old := o.Layout.OldUser
	return err == nil && old != "" && old != "root" && strings.TrimSpace(string(b)) == old
}

// userExists reports whether the older installs' daemon user is there.
func (o *Options) userExists() bool {
	if o.DryRun || o.Layout.OldUser == "" {
		return false
	}
	_, _, err := o.lookup(o.Layout.OldUser)
	return err == nil
}

// removeUser removes the user and group an older macOS install made.
func (o *Options) removeUser(ctx context.Context) error {
	if !o.DryRun && !o.userExists() {
		return nil
	}
	u := o.Layout.OldUser
	_, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Users/" + u}})
	o.run(ctx, Cmd{Argv: []string{dscl, ".", "-delete", "/Groups/" + u}, MayFail: true})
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
	full, err := o.fullSandbox()
	if err != nil {
		return err
	}
	if !full {
		o.say("  note  the minimal sandbox does not keep the daemon from reading client data; fleetd refuses every recipe under it")
	}
	systemctl := o.tool("systemctl")
	if err := o.writeUnit(ctx, full); err != nil {
		return err
	}
	// The unit systemd has now runs Binary, so the binary older installs ran is not needed.
	if err := o.remove(l.OldBinary); err != nil {
		return err
	}
	if _, err := o.run(ctx, Cmd{Argv: []string{systemctl, "enable", l.Label}}); err != nil {
		return err
	}
	// The update job: started when the daemon asks or confirms, every minute for the deadline,
	// and when the daemon fails.
	if _, err := o.run(ctx, Cmd{Argv: []string{systemctl, "enable", "--now", UpdatePathUnit, UpdateTimerUnit}}); err != nil {
		return err
	}
	st, startErr := o.restart(ctx)
	if o.DryRun {
		return nil
	}
	if st["ActiveState"] != "active" {
		why := "state " + strconv.Quote(st["ActiveState"])
		if s := st["ExecMainStatus"]; s != "" && s != "0" {
			why += ", exit status " + s
		}
		if startErr != nil {
			why += ", " + startErr.Error()
		}
		hint := ""
		if full {
			// No silent fallback: the minimal sandbox is only ever asked for.
			hint = "; if systemd here cannot set up the full sandbox (exit status 226), install again with --sandbox minimal, which does not keep the daemon from reading client data and under which fleetd refuses every recipe"
		}
		return fmt.Errorf("install: fleetd is enrolled but did not start (%s); see systemctl status %s and journalctl -u %s, fix the cause and run systemctl restart %s%s",
			why, l.Label, l.Label, l.Label, hint)
	}
	return nil
}

// fullSandbox reports whether --sandbox asks for the full sandbox, the default. On macOS there is
// one sandbox (the Seatbelt profile), so only the default is taken.
func (o *Options) fullSandbox() (bool, error) {
	if o.Layout.OS == "darwin" {
		if o.Sandbox != "" && o.Sandbox != proto.SandboxFull {
			return false, errors.New("install: --sandbox is for Linux; macOS has one sandbox")
		}
		return true, nil
	}
	switch o.Sandbox {
	case "", proto.SandboxFull:
		return true, nil
	case proto.SandboxMinimal:
		return false, nil
	}
	return false, errors.New("install: --sandbox must be full or minimal")
}

// writeUnit writes the drop-ins, then the unit, then has systemd read them. The drop-ins go first:
// a unit is never there with an older drop-in, and the daemon checks its sandbox in /proc anyway.
func (o *Options) writeUnit(ctx context.Context, full bool) error {
	for _, d := range o.Layout.dropIns(full) {
		if err := o.mkdir(filepath.Dir(d.path), 0o755, "root"); err != nil {
			return err
		}
		if err := o.write(d.path, []byte(d.data), 0o644, "root"); err != nil {
			return err
		}
	}
	for _, u := range o.Layout.updateUnits() {
		if err := o.write(u.path, []byte(u.data), 0o644, "root"); err != nil {
			return err
		}
	}
	if err := o.write(o.Layout.Service, []byte(SystemdUnit(o.Layout)), 0o644, "root"); err != nil {
		return err
	}
	_, err := o.run(ctx, Cmd{Argv: []string{o.tool("systemctl"), "daemon-reload"}})
	return err
}

// removeUnits removes the unit, then the drop-ins and their directories once empty. A drop-in
// left by a run that stopped part way is harmless without the unit.
func (o *Options) removeUnits() []error {
	errs := []error{o.remove(o.Layout.Service)}
	for _, u := range o.Layout.updateUnits() {
		errs = append(errs, o.remove(u.path))
	}
	for _, d := range o.Layout.dropIns(true) {
		errs = append(errs, o.remove(d.path), o.removeMadeDirs([]string{filepath.Dir(d.path)}))
	}
	return errs
}

// restart restarts the service, waits a moment and returns its state as systemctl shows it. A
// failed restart is not returned as such: the state says whether the daemon runs.
func (o *Options) restart(ctx context.Context) (map[string]string, error) {
	systemctl := o.tool("systemctl")
	// An install run again soon after one that was stopped part way, or after a failed start,
	// would otherwise meet systemd's start limit and not start the daemon at all.
	o.run(ctx, Cmd{Argv: []string{systemctl, "reset-failed", o.Layout.Label}, MayFail: true})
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

// startLoader writes the loader job and its queue and loads it, before the daemon that uses it.
// launchd starts it when a request is in the queue, and at load and every StartInterval seconds
// to finish a pending update. bootout first so an install that stopped
// part way, or an upgrade, loads the new plist; it fails when nothing is loaded.
func (o *Options) startLoader(ctx context.Context) error {
	l := o.Layout
	if err := o.mkdir(l.LoaderQueue, 0o700, "root"); err != nil {
		return err
	}
	for _, d := range []string{"req", "res", "tmp"} {
		if err := o.mkdirPrivate(l.LoaderQueue, l.LoaderQueue+"/"+d); err != nil {
			return err
		}
	}
	if err := o.write(l.LoaderService, []byte(LoaderPlist(l)), 0o644, "root"); err != nil {
		return err
	}
	o.run(ctx, Cmd{Argv: []string{launchctl, "bootout", "system/" + l.LoaderLabel}, MayFail: true})
	if _, err := o.run(ctx, Cmd{Argv: []string{launchctl, "enable", "system/" + l.LoaderLabel}}); err != nil {
		return err
	}
	_, err := o.run(ctx, Cmd{Argv: []string{launchctl, "bootstrap", "system", l.LoaderService}})
	return err
}

func (o *Options) startLaunchd(ctx context.Context) error {
	l := o.Layout
	if err := o.startLoader(ctx); err != nil {
		return err
	}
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
	// The job launchd has now runs Binary, so the binary older installs ran is not needed.
	if err := o.remove(l.OldBinary); err != nil {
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

// LaunchdPlist returns the launchd property list. The job runs as root (no UserName), from /, with
// the daemon started under sandbox-exec and the Seatbelt profile that keeps it, and every program
// it runs, out of the users' data (see internal/seatbelt). The daemon checks that profile itself
// and applies no recipe without it.
func LaunchdPlist(l Layout) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[1]s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[4]s</string>
		<string>-p</string>
		<string>%[5]s</string>
		<string>%[2]s</string>
		<string>run</string>
		<string>--launchd</string>
	</array>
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
	<string>/</string>
	<key>StandardOutPath</key>
	<string>%[3]s/fleetd.log</string>
	<key>StandardErrorPath</key>
	<string>%[3]s/fleetd.log</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
</dict>
</plist>
`, l.Label, l.Binary, l.LogDir, seatbelt.SandboxExec, xmlEscape(seatbelt.DaemonProfile))
}

// LoaderPlist returns the loader job's property list. It runs its own copy of the binary
// (LoaderBinary, where the daemon cannot write) as root (no UserName) with no sandbox, since launchd loads no job for a caller in one, while its
// request queue is not empty (QueueDirectories): it exits once the queue is empty, and launchd
// starts it again for the next request. launchd also starts it when it is loaded (RunAtLoad, at
// boot too) and every StartInterval seconds, to commit or roll back a pending update.
func LoaderPlist(l Layout) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%[1]s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%[2]s</string>
		<string>loader</string>
		<string>--launchd</string>
	</array>
	<key>QueueDirectories</key>
	<array>
		<string>%[3]s/req</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StartInterval</key>
	<integer>%[5]d</integer>
	<key>ThrottleInterval</key>
	<integer>1</integer>
	<key>Umask</key>
	<integer>63</integer>
	<key>WorkingDirectory</key>
	<string>/</string>
	<key>StandardOutPath</key>
	<string>%[4]s/loader.log</string>
	<key>StandardErrorPath</key>
	<string>%[4]s/loader.log</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
</dict>
</plist>
`, l.LoaderLabel, l.LoaderBinary, l.LoaderQueue, l.LogDir, loader.StartInterval)
}

// xmlEscape escapes the five characters XML gives meaning to.
func xmlEscape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// NewsyslogConf rotates the macOS log at 1 MB, keeping five. newsyslog runs as root and makes the
// new file root's, in the root-owned log directory.
func NewsyslogConf(l Layout) string {
	return fmt.Sprintf("# logfilename\t[owner:group]\tmode\tcount\tsize\twhen\tflags\n%[1]s/fleetd.log\troot:wheel\t640\t5\t1024\t*\tJ\n%[1]s/loader.log\troot:wheel\t640\t5\t1024\t*\tJ\n", l.LogDir)
}
