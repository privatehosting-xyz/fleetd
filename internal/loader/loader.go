// Package loader is the macOS loader job and the daemon's side of it.
//
// launchd refuses to load a job for a caller in a sandbox, and the daemon runs under
// seatbelt.DaemonProfile. The loader is a second launchd job, the same fleetd binary run as
// "fleetd loader --launchd", as root and with no sandbox. It does one thing: for a unit a recipe
// wrote, it loads, unloads or reloads the job in the system domain. It uses no network.
//
// Requests go through a queue directory only root can write (Queue, root's and mode 0700). The daemon writes a request to tmp/ and renames it into req/;
// launchd starts the loader when req/ is not empty (QueueDirectories), and the loader exits once
// it is empty, so nothing runs or polls while there is no work. For each request the loader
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
package loader

import (
	"bytes"
	"encoding/json"
	"errors"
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
)

// The operations a request may ask for.
const (
	OpLoad   = "load"   // load the job unless launchd has it
	OpUnload = "unload" // unload the job and wait until launchd no longer has it
	OpReload = "reload" // unload, then load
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
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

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
// returns the job's label, or the word it is refused with.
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
