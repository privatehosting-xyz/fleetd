// Package loader is the macOS loader job and the daemon's side of it.
//
// launchd refuses to load a job for a caller in a sandbox, and the daemon runs under
// seatbelt.DaemonProfile. The loader is a second launchd job, the same fleetd binary run as
// "fleetd loader --launchd", as root and with no sandbox. For a unit a recipe wrote, it loads,
// unloads or reloads the job in the system domain; it is also the macOS update job (below). It
// uses no network.
//
// Requests go through a queue directory only root can write (Queue, root's and mode 0700). The daemon writes a request to tmp/ and renames it into req/;
// launchd starts the loader when req/ is not empty (QueueDirectories), and the loader exits once
// it is empty; launchd also starts it at load and every StartInterval seconds, for updates. For each request the loader
// writes its answer to tmp/ and renames it into res/<id>, then removes req/<id>. A request is
// an operation from a fixed set and a unit name, never a path or a command. Every operation can
// be run again with the same result, so a loader killed at any point is started again by launchd
// for the request still in req/ and finishes it, and a daemon killed while it waits leaves files
// it removes before its next request.
//
// Before it loads a job the loader reads its property list, /Library/LaunchDaemons/<label>.plist,
// through a descriptor opened without following a symbolic link, and checks that descriptor's
// file (regular, root:wheel, writable by root only) and the property list in it: only the keys
// fleetd writes for a recipe's unit, its own label, a user that is not root, and a program that
// starts with sandbox-exec and the exact seatbelt.ServiceProfile. It then writes the property list
// again from what it parsed, into a directory of root's (CopyDir) the daemon's profile denies it,
// and loads that file. launchd so reads exactly what was checked, however the daemon changes the
// file in /Library/LaunchDaemons meanwhile.
//
// The loader is also the macOS update job. An update request names no path and no unit: it runs
// the updater (internal/updater) on the request the daemon left in the exchange directory, with
// the same checks as on Linux, and with every directory opened without following a link at any
// name of its path. The pending update and the installed sequence are kept in UpdateDir, in
// root's home folder, so the daemon cannot forge them. Each time launchd starts the loader, at
// least once a minute (StartInterval), it first commits or rolls back a pending update (Check).
// The loader's own copy of fleetd is replaced with the new build only once the daemon running it
// confirmed.
package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The loader job and where it works.
const (
	// Label is the loader's launchd label; Plist is its property list.
	Label = "xyz.privatehosting.fleetd-loader"
	Plist = JobDir + "/" + Label + ".plist"
	// DaemonLabel is the daemon's own job, which the loader never touches.
	DaemonLabel = "xyz.privatehosting.fleetd"
	// Prefix starts the label of every job a recipe writes.
	Prefix = "xyz.privatehosting."
	// JobDir holds the property lists of the recipes' jobs.
	JobDir = "/Library/LaunchDaemons"
	// Queue is the request queue, root's and 0700: req/, res/ and tmp/.
	Queue = "/var/db/fleetd-loader"
	// CopyDir holds the checked copies the loader loads. It is in root's home folder, which
	// seatbelt.DaemonProfile keeps the daemon out of.
	CopyDir = "/private/var/root/.fleetd-loader"
	// Binary is the loader's own copy of fleetd, which the installer writes into CopyDir: the
	// daemon can replace its own binary, but not this one, so it cannot change what the loader
	// runs. The updater replaces it with a build once that build is committed.
	Binary = CopyDir + "/fleetd"
	// BinaryMode is its mode.
	BinaryMode = 0o500
)

// Where the loader runs the updater on macOS: install.Darwin agrees (its tests check). Every path
// is the real one, without a link in it: /var and /etc are links on macOS, to /private/var and
// /private/etc.
const (
	// ProgramDir holds the builds and current, which the daemon's job runs.
	ProgramDir = "/usr/local/libexec/fleetd"
	// UpdateDir holds the pending update, the installed sequence and the lock. It is in root's
	// home folder, which seatbelt.DaemonProfile keeps the daemon out of.
	UpdateDir = "/private/var/root/.fleetd-update"
	// Exchange is the directory the daemon and the updater share, in the daemon's state directory.
	Exchange = "/private/var/db/fleetd/update"
	// DevelopmentFile is the development mode file, the daemon's.
	DevelopmentFile = "/private/etc/fleetd/development-mode"
	// StartInterval is how often, in seconds, launchd starts the loader with no request, to commit
	// or roll back a pending update.
	StartInterval = 60
)

// The rules the recipe package checks a macOS unit by (internal/recipe), checked again here, since
// the daemon that writes the property list may be the one the loader guards against. The recipe
// package's tests check that both agree.
const (
	// OptRoot holds each recipe's own files: a job's program is under OptRoot/<recipe>/, but not in
	// its data directory, which the job itself writes.
	OptRoot      = "/opt/fleet"
	DataName     = "data"
	MaxPathLen   = 512
	MaxPathDepth = 16
	// MaxAccountLen bounds a job's user name, fleet-<recipe> or fleet-<recipe>-<suffix>.
	MaxAccountLen = 32
	// MinAccountID and MaxAccountID bound the ids of the accounts recipes make on macOS.
	MinAccountID = 400
	MaxAccountID = 499
)

// The operations a request may ask for.
const (
	OpLoad   = "load"   // load the job unless launchd has it
	OpUnload = "unload" // unload the job and wait until launchd no longer has it
	OpReload = "reload" // unload, then load
	// OpUpdate runs the updater on the daemon's request in Exchange; it takes no unit.
	OpUpdate = "update"
	// OpPurge and OpPurgeKeepModels run fleetd purge, for a daemon.purge the daemon accepted, and
	// OpPurgeKeepModels keeps the recipes' model files; they take no unit. The purge boots the
	// daemon out first, and the loader itself last: nobody waits for its answer.
	OpPurge           = "purge"
	OpPurgeKeepModels = "purge-keep-models"
)

// The words the loader refuses a request with.
const (
	RefuseRequest      = "bad_request"
	RefuseUnit         = "bad_unit"
	RefuseOwnLabel     = "own_label"
	RefuseNoPlist      = "no_plist"
	RefuseSymlink      = "plist_symlink"
	RefuseNotRegular   = "plist_not_regular"
	RefuseOwner        = "plist_owner"
	RefuseMode         = "plist_mode"
	RefuseSize         = "plist_size"
	RefuseParse        = "plist_parse"
	RefuseKey          = "plist_key"
	RefuseLabel        = "plist_label"
	RefuseProgram      = "plist_program"
	RefuseProfile      = "plist_profile"
	RefuseUser         = "plist_user"
	RefuseEnv          = "plist_env"
	RefuseNoUpdater    = "no_updater"
	RefuseNoPurge      = "no_purge"
	maxRequest         = 512
	maxResponse        = 16 << 10
	maxPlist           = 64 << 10
	maxUnitLen         = 64
	reqDir, resDir     = "req", "res"
	tmpDir             = "tmp"
	launchctlPath      = "/bin/launchctl"
	idPath             = "/usr/bin/id"
	launchctlNoService = 113
)

// Errors of Client.Do. Their texts are the step words a recipe fails with.
var (
	ErrMissing = errors.New("loader_missing") // the loader job is not installed
	ErrRefused = errors.New("loader_refused") // the loader refused the request
	ErrTimeout = errors.New("timeout")        // no answer in time
)

// Request is one request, as the daemon writes it.
type Request struct {
	Op   string `json:"op"`
	Unit string `json:"unit"`
}

// Response is the loader's answer. Refused is one of the Refuse words; Error is a failure of
// launchctl, with what it wrote to standard error, for the daemon's local log.
type Response struct {
	OK      bool   `json:"ok"`
	Refused string `json:"refused,omitempty"`
	Error   string `json:"error,omitempty"`
}

var (
	idRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	suffixRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// componentRe is one component of a program's path; envRe an environment name.
	componentRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	envRe       = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

// recipeOf returns the recipe a label from UnitLabel belongs to.
func recipeOf(label string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(label, Prefix), "fleet-")
	name, _, _ := strings.Cut(rest, "-")
	return name
}

// ProgramOK reports whether p may be the program of a job of recipe: an absolute, clean path of
// plain components under OptRoot/<recipe>/, and not at or under its data directory.
func ProgramOK(recipe, p string) bool {
	if len(p) > MaxPathLen || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	comps := strings.Split(p[1:], "/")
	if len(comps) > MaxPathDepth {
		return false
	}
	for _, c := range comps {
		if !componentRe.MatchString(c) {
			return false
		}
	}
	base := OptRoot + "/" + recipe
	data := base + "/" + DataName
	return strings.HasPrefix(p, base+"/") && p != data && !strings.HasPrefix(p, data+"/")
}

// AccountOK reports whether n may be the user of a job of recipe: fleet-<recipe> or
// fleet-<recipe>-<suffix>, at most MaxAccountLen bytes.
func AccountOK(recipe, n string) bool {
	base := "fleet-" + recipe
	if len(n) > MaxAccountLen {
		return false
	}
	if n == base {
		return true
	}
	rest, ok := strings.CutPrefix(n, base+"-")
	return ok && suffixRe.MatchString(rest)
}

// EnvOK reports whether name may be set in a job's environment: dyld reads DYLD_ names to load
// other code into the program.
func EnvOK(name string) bool {
	return envRe.MatchString(name) && !strings.HasPrefix(name, "DYLD_")
}

// UnitLabel returns the label of unit, a recipe's unit name: fleet-<recipe>.service or
// fleet-<recipe>-<suffix>.service, as the recipe package allows them, under Prefix. Anything
// else, and the daemon's and the loader's own labels, is refused.
func UnitLabel(unit string) (string, bool) {
	base, ok := strings.CutSuffix(unit, ".service")
	if !ok || len(base) > maxUnitLen {
		return "", false
	}
	rest, ok := strings.CutPrefix(base, "fleet-")
	if !ok {
		return "", false
	}
	name, suffix, hasSuffix := strings.Cut(rest, "-")
	if !proto.ValidRecipeName(name) || (hasSuffix && !suffixRe.MatchString(suffix)) {
		return "", false
	}
	label := Prefix + base
	if label == DaemonLabel || label == Label {
		return "", false
	}
	return label, true
}

// parseRequest reads one request: an object with exactly op and unit, and nothing after it. It
// returns the job's label, or the word it is refused with. An update or a purge takes no unit: it
// has none, or an empty one.
func parseRequest(b []byte) (Request, string, string) {
	var r Request
	if len(b) > maxRequest {
		return r, "", RefuseRequest
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || len(bytes.TrimSpace(b[d.InputOffset():])) != 0 {
		return r, "", RefuseRequest
	}
	switch r.Op {
	case OpLoad, OpUnload, OpReload:
	case OpUpdate, OpPurge, OpPurgeKeepModels:
		if r.Unit != "" {
			return r, "", RefuseRequest
		}
		return r, "", ""
	default:
		return r, "", RefuseRequest
	}
	if base, _ := strings.CutSuffix(r.Unit, ".service"); Prefix+base == DaemonLabel || Prefix+base == Label {
		return r, "", RefuseOwnLabel
	}
	label, ok := UnitLabel(r.Unit)
	if !ok {
		return r, "", RefuseUnit
	}
	return r, label, ""
}
