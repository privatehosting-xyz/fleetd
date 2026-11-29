package recipe

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/loader"
)

// The programs macSystem runs. Both ship with macOS at these paths.
const (
	dsclPath      = "/usr/bin/dscl"
	launchctlPath = "/bin/launchctl"
)

// macFalse is the shell of the accounts macSystem makes: it refuses every login.
const macFalse = "/usr/bin/false"

// The ids macSystem gives the accounts it makes. macOS keeps ids below 500 for system accounts
// and hides them from the login window. Apple's own accounts are spread through that range, some
// of them in the 400s, and a new macOS release can add one at any id: freeID takes the highest id
// nothing has, and LookupAccount refuses an account whose id anything else also has.
const (
	macMinID = 400
	macMaxID = 499
)

// macSystem is the real System on macOS: accounts in the local directory through dscl, services
// through launchctl in the system domain. The daemon runs as root there, under a seatbelt
// profile that leaves the directory service and launchd reachable.
type macSystem struct {
	run    runner
	loader jobLoader
	euid   func() int
	users  []dsRecord // as of the last Refresh; nil before
	group  []dsRecord
}

// jobLoader is the loader job, as loader.Client asks it.
type jobLoader interface {
	Do(ctx context.Context, op, unit string) error
}

func newMacSystem(run runner, l jobLoader) *macSystem {
	return &macSystem{run: run, loader: l, euid: os.Geteuid}
}

// dsRecord is one directory record as dscl -plist gives it: each attribute, without its
// dsAttrTypeStandard: prefix, with its values.
type dsRecord map[string][]string

func (r dsRecord) one(attr string) (string, bool) {
	v := r[attr]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

func (r dsRecord) name() string {
	if v := r["RecordName"]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (r dsRecord) id(attr string) (int, bool) {
	v, ok := r.one(attr)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || strconv.Itoa(n) != v {
		return 0, false
	}
	return n, true
}

var errDirectory = errors.New("recipe: bad directory listing")

// parseDscl reads the property list dscl -plist -readall prints: an array of dictionaries, each
// mapping an attribute name to an array of strings. Anything else is an error.
func parseDscl(b []byte) ([]dsRecord, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	// next returns the next start or end element, skipping white space, comments and the
	// declarations; any other text is an error.
	next := func() (xml.Token, error) {
		for {
			t, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch v := t.(type) {
			case xml.StartElement, xml.EndElement:
				return v, nil
			case xml.CharData:
				if len(bytes.TrimSpace(v)) != 0 {
					return nil, errDirectory
				}
			}
		}
	}
	start := func(name string) error {
		t, err := next()
		if err != nil {
			return err
		}
		if s, ok := t.(xml.StartElement); !ok || s.Name.Local != name {
			return errDirectory
		}
		return nil
	}
	// text reads the text of an element just started, up to its end; an element inside is an error.
	text := func(name string) (string, error) {
		var s []byte
		for {
			t, err := d.Token()
			if err != nil {
				return "", errDirectory
			}
			switch v := t.(type) {
			case xml.CharData:
				s = append(s, v...)
			case xml.EndElement:
				if v.Name.Local != name {
					return "", errDirectory
				}
				return string(s), nil
			case xml.Comment:
			default:
				return "", errDirectory
			}
		}
	}
	if err := start("plist"); err != nil {
		return nil, errDirectory
	}
	if err := start("array"); err != nil {
		return nil, errDirectory
	}
	var out []dsRecord
	for {
		t, err := next()
		if err != nil {
			return nil, errDirectory
		}
		if e, ok := t.(xml.EndElement); ok && e.Name.Local == "array" {
			break
		}
		if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "dict" {
			return nil, errDirectory
		}
		rec := dsRecord{}
		for {
			t, err := next()
			if err != nil {
				return nil, errDirectory
			}
			if e, ok := t.(xml.EndElement); ok && e.Name.Local == "dict" {
				break
			}
			s, ok := t.(xml.StartElement)
			if !ok || s.Name.Local != "key" {
				return nil, errDirectory
			}
			k, err := text("key")
			if err != nil {
				return nil, err
			}
			k = strings.TrimPrefix(k, "dsAttrTypeStandard:")
			if err := start("array"); err != nil {
				return nil, errDirectory
			}
			vals := []string{}
			for {
				t, err := next()
				if err != nil {
					return nil, errDirectory
				}
				if e, ok := t.(xml.EndElement); ok && e.Name.Local == "array" {
					break
				}
				if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "string" {
					return nil, errDirectory
				}
				v, err := text("string")
				if err != nil {
					return nil, err
				}
				vals = append(vals, v)
			}
			if _, dup := rec[k]; dup {
				return nil, errDirectory
			}
			rec[k] = vals
		}
		out = append(out, rec)
	}
	t, err := next()
	if e, ok := t.(xml.EndElement); err != nil || !ok || e.Name.Local != "plist" {
		return nil, errDirectory
	}
	if _, err := next(); err != io.EOF {
		return nil, errDirectory
	}
	return out, nil
}

func (s *macSystem) Privileged() bool { return s.euid() == 0 }

func (s *macSystem) mustRun(ctx context.Context, argv ...string) error {
	_, code, err := s.run(ctx, argv)
	if err != nil {
		return err
	}
	if code != 0 {
		return errors.New("recipe: " + argv[0] + " " + argv[1] + " exited " + strconv.Itoa(code))
	}
	return nil
}

func (s *macSystem) readAll(ctx context.Context, argv ...string) ([]dsRecord, error) {
	out, code, err := s.run(ctx, argv)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New("recipe: dscl exited " + strconv.Itoa(code))
	}
	return parseDscl(out)
}

// Refresh reads every user and group of the local directory. A failure leaves none, so every
// lookup fails until a Refresh succeeds.
func (s *macSystem) Refresh(ctx context.Context) error {
	s.users, s.group = nil, nil
	users, err := s.readAll(ctx, dsclPath, "-plist", ".", "-readall", "/Users",
		"RecordName", "UniqueID", "PrimaryGroupID", "NFSHomeDirectory", "UserShell")
	if err != nil {
		return err
	}
	groups, err := s.readAll(ctx, dsclPath, "-plist", ".", "-readall", "/Groups",
		"RecordName", "PrimaryGroupID", "GroupMembership")
	if err != nil {
		return err
	}
	if users == nil {
		users = []dsRecord{}
	}
	s.users, s.group = users, groups
	return nil
}

func (s *macSystem) findUser(name string) (dsRecord, bool) {
	for _, r := range s.users {
		if r.name() == name {
			return r, true
		}
	}
	return nil, false
}

func (s *macSystem) findGroup(name string) (dsRecord, bool) {
	for _, r := range s.group {
		if r.name() == name {
			return r, true
		}
	}
	return nil, false
}

// LookupAccount finds a user by its first record name. A record with no UniqueID is not an
// account yet: CreateAccount sets it last, and a crash before then leaves such a record.
func (s *macSystem) LookupAccount(name string) (Account, bool, error) {
	if s.users == nil {
		return Account{}, false, errNoSnapshot
	}
	r, ok := s.findUser(name)
	if !ok {
		return Account{}, false, nil
	}
	if _, has := r["UniqueID"]; !has {
		return Account{}, false, nil
	}
	uid, ok1 := r.id("UniqueID")
	gid, ok2 := r.id("PrimaryGroupID")
	home, _ := r.one("NFSHomeDirectory")
	shell, _ := r.one("UserShell")
	if !ok1 || !ok2 || uid < 0 || gid < 0 {
		return Account{}, false, errors.New("recipe: bad user record")
	}
	// An id another user or group also has would give this account their files, or them its own:
	// say an Apple account an update added at the id an earlier apply took. root is left out, as
	// it shares group 0 with wheel.
	if uid != 0 && (s.idTaken(uid, name) || s.idTaken(gid, name)) {
		return Account{}, false, errAccountMismatch
	}
	a := Account{Name: name, UID: uid, GID: gid, Home: home, Shell: shell}
	primary := 0
	for _, g := range s.group {
		if id, ok := g.id("PrimaryGroupID"); ok && id == gid {
			a.Group = g.name()
			primary++
		}
	}
	if primary != 1 {
		a.Group = ""
	}
	for _, g := range s.group {
		for _, m := range g["GroupMembership"] {
			if m == name {
				a.Groups = append(a.Groups, g.name())
				break
			}
		}
	}
	return a, true, nil
}

// freeID returns an id in macMinID..macMaxID that no user has as its id or primary group and no
// group has as its id.
func (s *macSystem) freeID() (int, error) {
	used := map[int]bool{}
	for _, r := range s.users {
		for _, a := range []string{"UniqueID", "PrimaryGroupID"} {
			for _, v := range r[a] {
				if n, err := strconv.Atoi(v); err == nil {
					used[n] = true
				}
			}
		}
	}
	for _, r := range s.group {
		for _, v := range r["PrimaryGroupID"] {
			if n, err := strconv.Atoi(v); err == nil {
				used[n] = true
			}
		}
	}
	for id := macMaxID; id >= macMinID; id-- {
		if !used[id] {
			return id, nil
		}
	}
	return 0, errors.New("recipe: no free system account id")
}

// idTaken reports whether id belongs to anything but the user and group called name.
func (s *macSystem) idTaken(id int, name string) bool {
	for _, r := range s.users {
		if r.name() == name {
			continue
		}
		for _, a := range []string{"UniqueID", "PrimaryGroupID"} {
			if n, ok := r.id(a); ok && n == id {
				return true
			}
		}
	}
	for _, r := range s.group {
		if n, ok := r.id("PrimaryGroupID"); ok && n == id && r.name() != name {
			return true
		}
	}
	return false
}

// CreateAccount makes a hidden user with no login and no password, its own group of the same
// name and id, and home as its home folder (not created; never under /Users). It writes the
// user's UniqueID last, so until then LookupAccount does not see it, and a run after a crash at
// any point finishes the same user with the same id. A group of that name with no user record
// beside it is someone else's, and the step fails.
func (s *macSystem) CreateAccount(ctx context.Context, name, home string) error {
	if s.users == nil {
		return errNoSnapshot
	}
	u, partial := s.findUser(name)
	g, hasGroup := s.findGroup(name)
	if hasGroup && !partial {
		return errAccountMismatch
	}
	if _, has := u["UniqueID"]; partial && has {
		return errAccountMismatch // a whole account LookupAccount could not read
	}
	id := 0
	if _, has := u["PrimaryGroupID"]; partial && has {
		// A crash after the id was written: finish with the same one.
		var ok bool
		if id, ok = u.id("PrimaryGroupID"); !ok || id < macMinID || id > macMaxID || s.idTaken(id, name) {
			return errAccountMismatch
		}
	} else {
		var err error
		if id, err = s.freeID(); err != nil {
			return err
		}
	}
	if hasGroup {
		if gid, ok := g.id("PrimaryGroupID"); ok && gid != id {
			return errAccountMismatch
		}
	}
	ids := strconv.Itoa(id)
	user, group := "/Users/"+name, "/Groups/"+name
	steps := [][]string{
		{"-create", user},
		{"-create", user, "PrimaryGroupID", ids},
		{"-create", user, "RealName", name},
		{"-create", user, "UserShell", macFalse},
		{"-create", user, "NFSHomeDirectory", home},
		{"-create", user, "Password", "*"},
		{"-create", user, "IsHidden", "1"},
		{"-create", group},
		{"-create", group, "PrimaryGroupID", ids},
		{"-create", group, "RealName", name},
		{"-create", group, "Password", "*"},
		{"-create", user, "UniqueID", ids},
	}
	for _, st := range steps {
		if err := s.mustRun(ctx, append([]string{dsclPath, "."}, st...)...); err != nil {
			return err
		}
	}
	return s.Refresh(ctx)
}

// NologinShell reports whether shell refuses logins.
func (s *macSystem) NologinShell(shell string) bool {
	switch shell {
	case macFalse, "/bin/false", "/sbin/nologin", "/usr/sbin/nologin":
		return true
	}
	return false
}

// The systemd methods of System have no meaning on macOS; the unit steps use Launchd there.
func (s *macSystem) UnitLinked(string, string) (bool, error)           { return false, errSystem }
func (s *macSystem) LinkUnit(context.Context, string) error            { return errSystem }
func (s *macSystem) DaemonReload(context.Context) error                { return errSystem }
func (s *macSystem) UnitEnabled(context.Context, string) (bool, error) { return false, errSystem }
func (s *macSystem) EnableUnit(context.Context, string) error          { return errSystem }
func (s *macSystem) UnitActive(context.Context, string) (bool, error)  { return false, errSystem }
func (s *macSystem) RestartUnit(context.Context, string) error         { return errSystem }
func (s *macSystem) StopUnit(context.Context, string) error            { return errSystem }
func (s *macSystem) UnitStopped(context.Context, string) (bool, error) { return false, errSystem }
func (s *macSystem) DisableUnit(context.Context, string) error         { return errSystem }

// JobDisabled reads the overrides of the system domain: lines such as
// "xyz.privatehosting.fleet-app" => disabled (older releases print true and false).
func (s *macSystem) JobDisabled(ctx context.Context, label string) (bool, error) {
	out, code, err := s.run(ctx, []string{launchctlPath, "print-disabled", "system"})
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, errors.New("recipe: launchctl print-disabled exited " + strconv.Itoa(code))
	}
	return parseDisabled(out, label), nil
}

func parseDisabled(out []byte, label string) bool {
	want := `"` + label + `"`
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=>")
		if !ok || strings.TrimSpace(k) != want {
			continue
		}
		switch strings.TrimSpace(v) {
		case "disabled", "true":
			return true
		}
		return false
	}
	return false
}

func (s *macSystem) DisableJob(ctx context.Context, label string) error {
	return s.mustRun(ctx, launchctlPath, "disable", "system/"+label)
}

func (s *macSystem) EnableJob(ctx context.Context, label string) error {
	return s.mustRun(ctx, launchctlPath, "enable", "system/"+label)
}

// launchctlNoService is the status launchctl print exits with for a job it does not have.
const launchctlNoService = 113

func (s *macSystem) JobState(ctx context.Context, label string) (bool, bool, error) {
	out, code, err := s.run(ctx, []string{launchctlPath, "print", "system/" + label})
	if code == launchctlNoService {
		err = exitOnly(err)
	}
	switch {
	case err != nil:
		return false, false, err
	case code == launchctlNoService:
		return false, false, nil
	case code != 0:
		return false, false, errors.New("recipe: launchctl print exited " + strconv.Itoa(code))
	}
	return true, facts.ParseLaunchctlPrint(out) == "running", nil
}

// BootstrapJob and BootoutJob go through the loader job: launchd loads no job for a caller in a
// sandbox. The loader checks the job's property list itself before it loads it.
func (s *macSystem) BootstrapJob(ctx context.Context, label string) error {
	return s.loader.Do(ctx, loader.OpLoad, unitOfLabel(label))
}

// BootoutJob has the loader unload the job; it answers once launchd no longer has it. A job that
// is not loaded is no error.
func (s *macSystem) BootoutJob(ctx context.Context, label string) error {
	return s.loader.Do(ctx, loader.OpUnload, unitOfLabel(label))
}

// unitOfLabel is the unit name of a recipe's job label.
func unitOfLabel(label string) string { return strings.TrimPrefix(label, launchdPrefix) + ".service" }
