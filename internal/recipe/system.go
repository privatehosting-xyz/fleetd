package recipe

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
)

// ErrUnsupported is returned where recipes are not applied (every system but Linux and macOS).
var ErrUnsupported = errors.New("recipes are applied on Linux and macOS only")

// Account is a system account as the machine has it.
type Account struct {
	Name   string
	UID    int
	GID    int // primary group
	Home   string
	Shell  string
	Group  string   // the name of the primary group, or "" when no single group has that gid
	Groups []string // supplementary groups
}

// System is every change to the machine other than file writes, and the lookups they need. The
// daemon uses the real one; tests use a fake, so they run as an ordinary user and change nothing.
// No method takes a value Fleet supplied: every argument comes from the signed recipe and was
// checked by Parse.
type System interface {
	// Privileged reports whether this process may change the machine: it runs as root. Applying
	// needs the root daemon; until then every apply is refused as unsupported.
	Privileged() bool
	// Refresh reads the accounts and unit links again, which the daemon sees only through a
	// snapshot (see internal/snapshot). An apply starts with it.
	Refresh(ctx context.Context) error
	// LookupAccount finds an account by name, as of the last Refresh. "root" must resolve to the
	// owner of system files.
	LookupAccount(name string) (Account, bool, error)
	// CreateAccount makes a system account with its own group, a no-login shell, the given home
	// (not created) and no other group, and refreshes the accounts.
	CreateAccount(ctx context.Context, name, home string) error
	// UnitLinked reports whether /etc/systemd/system/<unit> was a link to path at the last
	// Refresh. It is an error (errUnitExists) when something else is there.
	UnitLinked(unit, path string) (bool, error)
	// LinkUnit asks systemd to link the unit file at path into /etc/systemd/system/.
	LinkUnit(ctx context.Context, path string) error
	// NologinShell reports whether shell refuses logins.
	NologinShell(shell string) bool
	DaemonReload(ctx context.Context) error
	UnitEnabled(ctx context.Context, unit string) (bool, error)
	EnableUnit(ctx context.Context, unit string) error
	UnitActive(ctx context.Context, unit string) (bool, error)
	RestartUnit(ctx context.Context, unit string) error
	// StopUnit stops the unit, and with it a restart systemd has queued. A unit systemd has not
	// loaded is already stopped: that is no error.
	StopUnit(ctx context.Context, unit string) error
	// UnitStopped reports whether the unit is inactive or failed: not running, not starting (a
	// unit waiting to be restarted is starting) and not stopping. UnitActive is true for a
	// running unit only.
	UnitStopped(ctx context.Context, unit string) (bool, error)
	// DisableUnit removes every link to the unit's file from /etc/systemd/system: the ones
	// enabling it and the one LinkUnit asked for. systemctl has no separate unlink; disable is it.
	DisableUnit(ctx context.Context, unit string) error
}

// Launchd is what the unit steps need on macOS, where launchd runs the services. The System the
// daemon uses there has it too; there the systemd methods of System fail. Each method takes a
// label or a property list path from unitPath, never a value Fleet supplied.
type Launchd interface {
	// JobDisabled reports whether the system domain holds a disabled override for the label,
	// which keeps launchd from loading the job, at boot or when asked.
	JobDisabled(ctx context.Context, label string) (bool, error)
	DisableJob(ctx context.Context, label string) error
	EnableJob(ctx context.Context, label string) error
	// JobState reports whether the job is loaded in the system domain and whether it runs now.
	JobState(ctx context.Context, label string) (loaded, running bool, err error)
	// BootstrapJob loads the job from its property list, which starts it (RunAtLoad).
	BootstrapJob(ctx context.Context, label string) error
	// BootoutJob unloads the job, stopping it, and returns once launchd no longer has it. A job
	// that is not loaded is no error.
	BootoutJob(ctx context.Context, label string) error
}

// runner runs one command with a fixed argument list and returns its standard output and exit
// status. A status other than 0 may come with a *cmdrun.ExitError, which holds what the command
// wrote to standard error; callers that read the status take it through exitOnly.
type runner func(ctx context.Context, argv []string) (stdout []byte, exit int, err error)

// exitOnly drops err when it only says the command exited other than 0, for the callers that
// read the status themselves.
func exitOnly(err error) error {
	var ee *cmdrun.ExitError
	if errors.As(err, &ee) {
		return nil
	}
	return err
}

// hostSystem is the real System for a systemd Linux host. Root is "/" in the daemon, a temporary
// directory in tests; the programs and the snapshot directory are found under it.
//
// The daemon's sandbox hides /etc but for the few files it needs, so the account files and the
// unit links are read from a snapshot the fleetd binary takes in a transient unit of its own.
type hostSystem struct {
	root    string
	run     runner
	binary  string // fleetd, which takes the snapshot
	useradd string
	nologin string
	systemd string // systemctl
	sdrun   string // systemd-run
	euid    func() int
	snap    *snapshot.Snapshot
}

// firstExisting returns the first of paths (under root) that exists, or "".
func firstExisting(root string, paths ...string) string {
	for _, p := range paths {
		if fi, err := os.Stat(filepath.Join(root, p)); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

func newHostSystem(root, binary string, run runner) (*hostSystem, error) {
	s := &hostSystem{
		root:    root,
		run:     run,
		binary:  binary,
		useradd: firstExisting(root, "/usr/sbin/useradd", "/sbin/useradd", "/usr/bin/useradd"),
		nologin: firstExisting(root, "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"),
		systemd: firstExisting(root, "/usr/bin/systemctl", "/bin/systemctl"),
		sdrun:   firstExisting(root, "/usr/bin/systemd-run", "/bin/systemd-run"),
		euid:    os.Geteuid,
	}
	if s.systemd == "" || s.sdrun == "" || s.useradd == "" || s.nologin == "" {
		return nil, errors.New("recipe: systemctl, systemd-run, useradd or nologin not found")
	}
	return s, nil
}

// Refresh takes a new snapshot. It is kept only when it is whole: an error leaves none, so every
// lookup fails until a Refresh succeeds.
func (s *hostSystem) Refresh(ctx context.Context) error {
	s.snap = nil
	snap, err := snapshot.Refresh(ctx, s.runCode, s.sdrun, s.systemd, s.binary, filepath.Join(s.root, snapshot.Dir))
	if err != nil {
		return err
	}
	s.snap = snap
	return nil
}

var errNoSnapshot = errors.New("recipe: no snapshot of the accounts")

func (s *hostSystem) LookupAccount(name string) (Account, bool, error) {
	if s.snap == nil {
		return Account{}, false, errNoSnapshot
	}
	var a Account
	found := false
	for _, f := range s.snap.Passwd {
		if len(f) == 7 && f[0] == name {
			uid, err1 := strconv.Atoi(f[2])
			gid, err2 := strconv.Atoi(f[3])
			if err1 != nil || err2 != nil {
				return Account{}, false, errors.New("recipe: bad passwd entry")
			}
			a = Account{Name: name, UID: uid, GID: gid, Home: f[5], Shell: f[6]}
			found = true
			break
		}
	}
	if !found {
		return Account{}, false, nil
	}
	gr := s.snap.Group
	primary := 0
	for _, f := range gr {
		if len(f) == 4 && f[2] == strconv.Itoa(a.GID) {
			a.Group = f[0]
			primary++
		}
	}
	if primary != 1 {
		a.Group = "" // two groups sharing a gid share its files too
	}
	for _, f := range gr {
		if len(f) != 4 || f[3] == "" {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m == name {
				a.Groups = append(a.Groups, f[0])
			}
		}
	}
	return a, true, nil
}

func (s *hostSystem) Privileged() bool { return s.euid() == 0 }

func (s *hostSystem) NologinShell(shell string) bool {
	switch shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false":
		return true
	}
	return false
}

// runCode runs argv and returns its exit status only.
func (s *hostSystem) runCode(ctx context.Context, argv []string) (int, error) {
	_, code, err := s.run(ctx, argv)
	return code, exitOnly(err)
}

// exec runs argv for its output and exit status: a status other than 0 is no error here.
func (s *hostSystem) exec(ctx context.Context, argv ...string) ([]byte, int, error) {
	out, code, err := s.run(ctx, argv)
	return out, code, exitOnly(err)
}

func (s *hostSystem) mustRun(ctx context.Context, argv ...string) error {
	_, code, err := s.run(ctx, argv)
	if err != nil {
		return err
	}
	if code != 0 {
		return errors.New("recipe: " + filepath.Base(argv[0]) + " exited " + strconv.Itoa(code))
	}
	return nil
}

// AccountUnitPrefix starts the name of the transient unit useradd runs in.
const AccountUnitPrefix = "fleetd-account-"

// AccountUnitSandbox is the sandbox of the transient unit useradd runs in, one directive a line.
// The daemon passes it as properties of the unit; fleetd install also writes it as a drop-in for
// every fleetd-account-*.service, named to sort after a container's own drop-ins, which would
// otherwise turn some of it off (LXC's turns off NoNewPrivileges for every service).
//
// useradd may write /etc only: it writes the account files there under lock, temporary and
// backup names and renames them over. It keeps CAP_CHOWN alone, to give the new files the owner
// and group of the old ones (/etc/shadow and /etc/gshadow are root:shadow on the Debian family).
// It also holds snapshot.MarkerCap, which it never uses: with a capability the daemon lacks, the
// daemon may not reach it through /proc while it writes /etc. It needs nothing more where root
// owns the account files with an owner write bit, as on the Debian family and Arch (0640 and
// 0600). Where they are mode 0000, as on the Red Hat family, useradd fails here: that would need
// CAP_DAC_OVERRIDE, which is not given.
//
// It has no network namespace of its own (containers often cannot make one, and LXC turns
// PrivateNetwork off for every service); RestrictAddressFamilies leaves it only local sockets.
var AccountUnitSandbox = []string{
	"ProtectSystem=strict",
	"ReadWritePaths=/etc",
	"ProtectHome=yes",
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"NoNewPrivileges=yes",
	"CapabilityBoundingSet=CAP_CHOWN " + snapshot.MarkerCap,
	"AmbientCapabilities=",
	"RestrictAddressFamilies=AF_UNIX",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	"MemoryDenyWriteExecute=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
	"SystemCallErrorNumber=EPERM",
	"UMask=0022",
	// A oneshot has no start timeout of its own: useradd stuck on a lock or a dead name service
	// would stay active under the account's unit name. systemd kills it after TimeoutStartSec,
	// and kills it hard TimeoutStopSec after that.
	"TimeoutStartSec=" + snapshot.Seconds(AccountUnitTimeout),
	"TimeoutStopSec=" + snapshot.Seconds(snapshot.StopTimeout),
}

// AccountUnitTimeout is how long systemd lets useradd run. An account step runs useradd and
// then the snapshot helper, so both at their worst (snapshot.Worst) must end inside the step's
// two minutes, with time to spare; past them the step fails with "timeout".
const AccountUnitTimeout = 55 * time.Second

// CreateAccount runs useradd in a transient unit of its own: the daemon's sandbox cannot write
// /etc. systemd-run starts the oneshot unit and waits for it to finish, and exits non-zero if
// useradd fails. --wait is not used: it needs the D-Bus system bus, which the daemon does not see.
// useradd runs with --no-log-init, so it writes nothing to /var/log, which its sandbox keeps
// read-only, and the lastlog and faillog entries are not needed for an account with no login.
//
// When it does not finish well, the unit is stopped and its failed state cleared, so a retry is
// not blocked by a unit of the same name.
func (s *hostSystem) CreateAccount(ctx context.Context, name, home string) error {
	if err := s.mustRun(ctx, accountArgv(s.sdrun, s.useradd, s.nologin, name, home)...); err != nil {
		snapshot.Stop(ctx, s.runCode, s.systemd, AccountUnitPrefix+name+".service")
		return err
	}
	return s.Refresh(ctx)
}

func accountArgv(sdrun, useradd, nologin, name, home string) []string {
	argv := []string{sdrun, "--quiet", "--collect", "--no-ask-password", "--service-type=oneshot",
		"--unit=" + AccountUnitPrefix + name + ".service", "--description=fleetd: make account " + name}
	for _, p := range AccountUnitSandbox {
		argv = append(argv, "--property="+p)
	}
	return append(argv, "--", useradd, "--system", "--user-group", "--no-create-home", "--no-log-init",
		"--home-dir", home, "--shell", nologin, "--", name)
}

func (s *hostSystem) UnitLinked(unit, path string) (bool, error) {
	if s.snap == nil {
		return false, errNoSnapshot
	}
	linked, there := s.snap.Linked(unit, path)
	if there && !linked {
		return false, errUnitExists
	}
	return linked, nil
}

func (s *hostSystem) LinkUnit(ctx context.Context, path string) error {
	return s.mustRun(ctx, s.systemd, "link", "--", path)
}

func (s *hostSystem) DaemonReload(ctx context.Context) error {
	return s.mustRun(ctx, s.systemd, "daemon-reload")
}

func (s *hostSystem) UnitEnabled(ctx context.Context, unit string) (bool, error) {
	out, _, err := s.exec(ctx, s.systemd, "is-enabled", "--", unit)
	if err != nil {
		return false, err
	}
	return string(bytes.TrimSpace(out)) == "enabled", nil
}

func (s *hostSystem) EnableUnit(ctx context.Context, unit string) error {
	return s.mustRun(ctx, s.systemd, "enable", "--", unit)
}

func (s *hostSystem) UnitActive(ctx context.Context, unit string) (bool, error) {
	_, code, err := s.exec(ctx, s.systemd, "is-active", "--quiet", "--", unit)
	if err != nil {
		return false, err
	}
	return code == 0, nil
}

func (s *hostSystem) RestartUnit(ctx context.Context, unit string) error {
	return s.mustRun(ctx, s.systemd, "restart", "--", unit)
}

// systemctlNotLoaded is the exit status of systemctl stop for a unit systemd has not loaded.
const systemctlNotLoaded = 5

func (s *hostSystem) StopUnit(ctx context.Context, unit string) error {
	_, code, err := s.run(ctx, []string{s.systemd, "stop", "--", unit})
	if code == systemctlNotLoaded && exitOnly(err) == nil {
		return nil
	}
	if err != nil {
		return err
	}
	if code != 0 {
		return errors.New("recipe: systemctl exited " + strconv.Itoa(code))
	}
	return nil
}

// UnitStopped reads the unit's state from systemctl is-active, which prints it whatever its exit
// status. A unit systemd has not loaded is "inactive" ("unknown" on older systemd).
func (s *hostSystem) UnitStopped(ctx context.Context, unit string) (bool, error) {
	out, code, err := s.exec(ctx, s.systemd, "is-active", "--", unit)
	if err != nil {
		return false, err
	}
	switch string(bytes.TrimSpace(out)) {
	case "inactive", "failed":
		return true, nil
	case "unknown":
		// Only as is-active's own answer for a unit it does not know: not running (3) or no such
		// unit (4).
		return code == 3 || code == 4, nil
	}
	return false, nil
}

func (s *hostSystem) DisableUnit(ctx context.Context, unit string) error {
	return s.mustRun(ctx, s.systemd, "disable", "--", unit)
}
