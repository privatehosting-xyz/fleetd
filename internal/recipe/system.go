package recipe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrUnsupported is returned where recipes are not applied (every system but Linux).
var ErrUnsupported = errors.New("recipes are applied on Linux only")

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
	// LookupAccount finds an account by name. "root" must resolve to the owner of system files.
	LookupAccount(name string) (Account, bool, error)
	// CreateAccount makes a system account with its own group, a no-login shell, the given home
	// (not created) and no other group.
	CreateAccount(ctx context.Context, name, home string) error
	// UnitLinked reports whether /etc/systemd/system/<unit> is a link to path. It is an error
	// (errUnitExists) when something else is there.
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
}

// runner runs one command with a fixed argument list and returns its standard output and exit
// status.
type runner func(ctx context.Context, argv []string) (stdout []byte, exit int, err error)

// hostSystem is the real System for a systemd Linux host. Root is "/" in the daemon; the account
// files are read under it.
type hostSystem struct {
	root    string
	run     runner
	useradd string
	nologin string
	systemd string // systemctl
	sdrun   string // systemd-run
	euid    func() int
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

func newHostSystem(root string, run runner) (*hostSystem, error) {
	s := &hostSystem{
		root:    root,
		run:     run,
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

const maxAccountFile = 4 << 20

func (s *hostSystem) readLines(name string) ([][]string, error) {
	f, err := os.Open(filepath.Join(s.root, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out [][]string
	sc := bufio.NewScanner(io.LimitReader(f, maxAccountFile))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Split(line, ":"))
	}
	return out, sc.Err()
}

func (s *hostSystem) LookupAccount(name string) (Account, bool, error) {
	pw, err := s.readLines("/etc/passwd")
	if err != nil {
		return Account{}, false, err
	}
	var a Account
	found := false
	for _, f := range pw {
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
	gr, err := s.readLines("/etc/group")
	if err != nil {
		return Account{}, false, err
	}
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

func (s *hostSystem) exec(ctx context.Context, argv ...string) ([]byte, int, error) {
	return s.run(ctx, argv)
}

func (s *hostSystem) mustRun(ctx context.Context, argv ...string) error {
	_, code, err := s.exec(ctx, argv...)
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
// backup names and renames them over. It keeps:
//   - CAP_CHOWN, to give the new files the owner of the old ones (/etc/shadow is root:shadow on
//     some distributions);
//   - CAP_DAC_OVERRIDE, to read and write /etc/shadow and /etc/gshadow, which some distributions
//     keep at mode 0000;
//   - CAP_FOWNER, to set the mode of those files.
var AccountUnitSandbox = []string{
	"ProtectSystem=strict",
	"ReadWritePaths=/etc",
	"ProtectHome=yes",
	"PrivateTmp=yes",
	"PrivateDevices=yes",
	"PrivateNetwork=yes",
	"NoNewPrivileges=yes",
	"CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER",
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
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
	"SystemCallErrorNumber=EPERM",
	"UMask=0022",
}

// CreateAccount runs useradd in a transient unit of its own: the daemon's sandbox cannot write
// /etc. systemd-run starts the oneshot unit and waits for it to finish, and exits non-zero if
// useradd fails. --wait is not used: it needs the D-Bus system bus, which the daemon does not see.
// useradd runs with --no-log-init, so it writes nothing to /var/log, which its sandbox keeps
// read-only, and the lastlog and faillog entries are not needed for an account with no login.
func (s *hostSystem) CreateAccount(ctx context.Context, name, home string) error {
	return s.mustRun(ctx, accountArgv(s.sdrun, s.useradd, s.nologin, name, home)...)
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
	fi, err := os.Lstat(filepath.Join(s.root, rootSystemd, unit))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return false, errUnitExists
	}
	target, err := os.Readlink(filepath.Join(s.root, rootSystemd, unit))
	if err != nil {
		return false, err
	}
	if target != path {
		return false, errUnitExists
	}
	return true, nil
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
