package proto

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ActionDaemonUpdate replaces the daemon with another build. Its args name the build, and carry
// the one-time token Fleet made for its download; nothing in them is a URL, a path or a command.
// The daemon downloads the build from the server it is enrolled with, at BuildsPath, checks it
// against the size and SHA-256 given and hands it to the update job (see docs/updates.md). It
// carries no seq: the build's Sequence, which must be above every one this daemon has seen
// committed, and the update job's own record of it, keep an old command from being replayed.
const ActionDaemonUpdate = "daemon.update"

// BuildsPath is where on the server a build is downloaded from: BuildsPath + <sha256>, with the
// header "Authorization: " + BuildAuthScheme + " " + the token.
const (
	BuildsPath      = "/fleetd/builds/"
	BuildAuthScheme = "Fleetd-Build"
)

// MaxDaemonBuildBytes caps the size of a build the daemon downloads: the server's own cap.
const MaxDaemonBuildBytes = 128 << 20

// TypeDaemonUpdate is the message, signed by the machine, that says how an update the server
// asked for with daemon.update@1 is going. One is sent as it moves on and, until the server has
// read it, again after each welcome: the result of an update is known only to the daemon the
// update job restarted, which reports it on its first session.
const TypeDaemonUpdate = "daemon_update"

// DaemonUpdateArgs are the args of a daemon.update@1 command.
type DaemonUpdateArgs struct {
	Platform string `json:"platform"` // GOOS/GOARCH, such as "linux/amd64"
	SHA256   string `json:"sha256"`   // of the binary, 64 lower-case hex digits
	Size     int64  `json:"size"`     // of the binary, in bytes
	Sequence uint64 `json:"sequence"` // the pin's sequence; above every one before it
	Commit   string `json:"commit"`   // the commit it was built from, 40 or 64 lower-case hex digits
	// Token is the download token as the server made it: "<machine id>.<secret>", the secret
	// the unpadded base64url of 32 bytes. It is good once, for a few minutes.
	Token string `json:"token"`
}

var (
	machineHexRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	commitRe     = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	platformRe   = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}$`)
)

// buildTokenSecretLen is the length of the secret's encoding: 32 bytes, unpadded base64url.
const buildTokenSecretLen = 43

// Check reports whether a is well formed and its token was made for machine.
func (a DaemonUpdateArgs) Check(machine string) error {
	switch {
	case !platformRe.MatchString(a.Platform):
		return errors.New("daemon update: bad platform")
	case !ValidHexHash(a.SHA256):
		return errors.New("daemon update: bad sha256")
	case a.Size <= 0 || a.Size > MaxDaemonBuildBytes:
		return errors.New("daemon update: bad size")
	case a.Sequence == 0 || a.Sequence > 1<<53:
		return errors.New("daemon update: bad sequence")
	case !commitRe.MatchString(a.Commit):
		return errors.New("daemon update: bad commit")
	}
	id, secret, ok := strings.Cut(a.Token, ".")
	if !ok || !machineHexRe.MatchString(id) || id != machine || len(secret) != buildTokenSecretLen {
		return errors.New("daemon update: bad token")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	if err != nil || len(b) != 32 {
		return errors.New("daemon update: bad token")
	}
	return nil
}

// DaemonUpdateResult is the data of a daemon.update@1 result that succeeded: the build was
// downloaded, checked and handed to the update job. What the job then does comes in
// DaemonUpdateReports.
type DaemonUpdateResult struct {
	SHA256    string `json:"sha256"`
	Sequence  uint64 `json:"sequence"`
	Phase     string `json:"phase"` // UpdateHandedOver
	Bytes     int64  `json:"bytes"`
	StartedMS int64  `json:"started_ms"` // Unix milliseconds
	ElapsedMS int64  `json:"elapsed_ms"`
}

// Phases of an update, as reported. The first three are on the way; the rest are final.
const (
	UpdateDownloading    = "downloading"     // the daemon is downloading the build
	UpdateHandedOver     = "handed_over"     // the build is staged and the update job asked
	UpdatePending        = "pending"         // the update job restarted the daemon on the new build
	UpdateCommitted      = "committed"       // the new build came up and reached Fleet; it stays
	UpdateRolledBack     = "rolled_back"     // the new build did not confirm in time; the old one runs
	UpdateRollbackFailed = "rollback_failed" // the old build could not be used, so the new one stays
	UpdateRefused        = "refused"         // the update job refused the request; Reason says why
	UpdateInterrupted    = "interrupted"     // stopped before the running build was changed
	UpdateSuperseded     = "superseded"      // fleetd install, or someone, put another build in place
	UpdateFailed         = "failed"          // the daemon could not finish its part; Reason says why
)

var updatePhases = map[string]bool{
	UpdateDownloading: true, UpdateHandedOver: true, UpdatePending: true, UpdateCommitted: true,
	UpdateRolledBack: true, UpdateRollbackFailed: true, UpdateRefused: true, UpdateInterrupted: true,
	UpdateSuperseded: true, UpdateFailed: true,
}

// UpdateFinal reports whether phase is one an update ends in.
func UpdateFinal(phase string) bool {
	return updatePhases[phase] && phase != UpdateDownloading && phase != UpdateHandedOver && phase != UpdatePending
}

// Words of a daemon.update@1 refusal or failure, and of a report's Reason when the daemon's part
// failed. A refusal has code ErrCodeRefused, or ErrCodeBusy for UpdateBusy, UpdateApplyRunning and
// UpdateModelRunning; a failure once the download started has code ErrCodeFailed. The update
// job's own reasons (see internal/updater) come only in reports.
const (
	UpdateUnsupported    = "unsupported"     // no update job here, or not root on Linux or macOS
	UpdateBadArgs        = "bad_args"        // the args are malformed, or the token is not this machine's
	UpdateWrongPlatform  = "wrong_platform"  // the build is for another OS or architecture
	UpdateSequence       = "sequence"        // the sequence is not above the last one committed
	UpdateAlreadyCurrent = "already_current" // the build is the one running
	UpdateUnsigned       = "unsigned"        // development mode is off, and builds are not signed yet
	UpdateBusy           = "update_pending"  // another update is in progress
	UpdateApplyRunning   = "apply_running"   // a recipe is being applied
	UpdateModelRunning   = "model_running"   // a model.fetch or model.remove is running
	UpdateNoSpace        = "no_space"        // too little free space to stage and install the build
	UpdateNotServed      = "not_served"      // the server answered 404: a used, expired or wrong token
	UpdateDownload       = "download"        // the download failed, or the server stayed busy
	UpdateSizeMismatch   = "size_mismatch"   // the server sent another size
	UpdateHashMismatch   = "hash_mismatch"   // the bytes do not have the SHA-256 given
	UpdateTimeout        = "timeout"         // the download stalled or ran out of time
	UpdateIO             = "io"              // the exchange directory could not be written
	UpdateStateError     = "state_error"     // the daemon's update record could not be read or written
	UpdateHandover       = "handover"        // the update job could not be asked
	UpdateNoResult       = "no_result"       // the update job wrote no result in time
	UpdateRestarted      = "restarted"       // the daemon was stopped while it downloaded
	// UpdateRunning is the busy word recipe.apply, model.fetch and model.remove get while an
	// update is in progress.
	UpdateRunning = "update_running"
)

// DaemonUpdateReport says how one update is going. Session is the session it is sent in, which
// after a restart is not the one the command came in; Command is the daemon.update command's id.
type DaemonUpdateReport struct {
	Machine  string `json:"machine"`
	Session  string `json:"session"`
	Command  string `json:"command"`
	SHA256   string `json:"sha256"`
	Sequence uint64 `json:"sequence"`
	Phase    string `json:"phase"`
	Reason   string `json:"reason,omitempty"` // a fixed word
	From     string `json:"from,omitempty"`   // the build the update started from, when known
	AtMS     int64  `json:"at_ms"`            // when the phase was reached, Unix milliseconds
}

// SignedDaemonUpdateReport is the body of a TypeDaemonUpdate message.
type SignedDaemonUpdateReport struct {
	Report DaemonUpdateReport `json:"report"`
	Sig    []byte             `json:"sig"`
}

func (r DaemonUpdateReport) check() error {
	switch {
	case !ValidID(r.Machine) || !ValidID(r.Session) || !ValidID(r.Command):
		return errors.New("daemon update report: bad id")
	case !ValidHexHash(r.SHA256) || r.Sequence == 0:
		return errors.New("daemon update report: bad build")
	case !updatePhases[r.Phase]:
		return errors.New("daemon update report: bad phase")
	case r.Reason != "" && !ValidWord(r.Reason):
		return errors.New("daemon update report: bad reason")
	case r.From != "" && !ValidHexHash(r.From):
		return errors.New("daemon update report: bad from")
	case r.AtMS <= 0:
		return errors.New("daemon update report: bad time")
	}
	return nil
}

// SignDaemonUpdateReport signs r with the machine key.
func SignDaemonUpdateReport(machineKey ed25519.PrivateKey, r DaemonUpdateReport) (SignedDaemonUpdateReport, error) {
	if err := r.check(); err != nil {
		return SignedDaemonUpdateReport{}, err
	}
	sig, err := Sign(machineKey, PurposeDaemonUpdate, r)
	return SignedDaemonUpdateReport{Report: r, Sig: sig}, err
}

// VerifyDaemonUpdateReport checks a report with the machine's pinned key, for the session it was
// sent in.
func VerifyDaemonUpdateReport(machinePub ed25519.PublicKey, machine, session string, sr SignedDaemonUpdateReport) error {
	r := sr.Report
	if err := r.check(); err != nil {
		return err
	}
	if r.Machine != machine || r.Session != session {
		return errors.New("daemon update report: not for this machine and session")
	}
	if err := Verify(machinePub, PurposeDaemonUpdate, r, sr.Sig); err != nil {
		return fmt.Errorf("daemon update report: %w", err)
	}
	return nil
}
