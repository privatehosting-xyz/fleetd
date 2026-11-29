// Package updater replaces the fleetd binary on a machine, and puts the previous one back when the
// new one does not come up. It is the one place a build is installed: fleetd install goes through
// it, and so does the privileged, network-less update job (fleetd apply-update on Linux).
//
// Programs are kept by content: each build is builds/<sha256>/fleetd in the program directory,
// and the symbolic link current names the one the service manager runs. A change of build is the
// atomic rename of a new link over current, so at any instant current names a whole build that
// was checked against its hash before it was linked. Rolling back is pointing current back.
//
// An update is asked for by the daemon with a request (a manifest, see Manifest) and a staged
// file in its exchange directory. Both are hostile input: the request is parsed strictly and
// always consumed, the staged file is opened without following links and must be a regular file
// of exactly the size the manifest gives, and what is hashed is the copy in the root-only build
// directory, not the file the daemon can still change. The update is then pending until the new
// daemon says it came up ("confirmed <sha256>" in its exchange directory) or a deadline passes;
// with no confirmation by then current is pointed back and that build is refused until forced.
// Every run first finishes or undoes whatever an earlier run left part way, so the process may be
// killed at any instant.
package updater

import (
	"errors"
	"strings"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Manifest names one build of fleetd for one platform. A signature over it will be checked once
// signed builds exist; until then only development mode takes a manifest (see checkClaims and
// verifySignature).
type Manifest struct {
	Platform  string `json:"platform"` // GOOS/GOARCH, such as "linux/amd64"
	SHA256    string `json:"sha256"`   // of the binary, 64 lower-case hex digits
	Size      int64  `json:"size"`     // of the binary, in bytes
	Sequence  uint64 `json:"sequence"` // increases with each build Fleet pins; never goes down
	Commit    string `json:"commit"`   // the commit it was built from
	Expiry    string `json:"expiry"`   // RFC 3339; the manifest is refused after it
	Signature string `json:"signature"`
	// Rollback is reserved for a signed manifest that may go below the installed sequence. It is
	// refused until signatures are checked.
	Rollback bool `json:"rollback,omitempty"`
}

// Request is what the daemon writes to ask for an update.
type Request struct {
	Manifest Manifest `json:"manifest"`
	// Force takes a build that was rolled back once more. It never lowers the sequence.
	Force bool `json:"force,omitempty"`
}

// MaxBinary caps the size of a build.
const MaxBinary = 256 << 20

// maxRequest caps the size of a request file.
const maxRequest = 4 << 10

// Refusal is why an update was not done, as a fixed word: it never holds anything from the
// request or the staged file.
type Refusal string

func (r Refusal) Error() string { return "updater: " + string(r) }

// The refusals.
const (
	BadRequest          Refusal = "bad_request"          // not a request
	BadManifest         Refusal = "bad_manifest"         // a field out of range
	WrongPlatform       Refusal = "wrong_platform"       // for another OS or architecture
	Expired             Refusal = "expired"              // past its expiry
	Unsigned            Refusal = "unsigned"             // no checked signature, outside development mode
	RollbackUnsupported Refusal = "rollback_unsupported" // the reserved rollback flag
	LowSequence         Refusal = "sequence"             // below the installed sequence
	RefusedBuild        Refusal = "refused_build"        // rolled back before, and not forced
	Busy                Refusal = "busy"                 // another update is pending
	NotInstalled        Refusal = "not_installed"        // no current build to update from
	AlreadyCurrent      Refusal = "already_current"      // the build is the current one
	StagingMissing      Refusal = "staging_missing"      // no staged file
	StagingNotRegular   Refusal = "staging_not_regular"  // a link, a directory, a device or a file with other links
	StagingOwner        Refusal = "staging_owner"        // not root's, or writable by others
	StagingSize         Refusal = "staging_size"         // not the size of the manifest
	HashMismatch        Refusal = "hash_mismatch"        // the copy does not have the manifest's hash
	IOError             Refusal = "io"                   // reading or writing failed
)

// ParseRequest decodes a request strictly: no unknown or repeated field, no trailing data, and
// every field of the manifest in range (see Manifest.check). The error is a Refusal.
func ParseRequest(b []byte) (Request, error) {
	var r Request
	if len(b) == 0 || len(b) > maxRequest {
		return Request{}, BadRequest
	}
	if err := proto.UnmarshalStrict(b, &r); err != nil {
		return Request{}, BadRequest
	}
	if err := r.Manifest.check(); err != nil {
		return Request{}, err
	}
	return r, nil
}

// check checks the form of each field; checkClaims checks what they say.
func (m Manifest) check() error {
	goos, arch, ok := strings.Cut(m.Platform, "/")
	switch {
	case !ok || !proto.ValidWord(goos) || !proto.ValidWord(arch):
		return BadManifest
	case !ValidSHA256(m.SHA256):
		return BadManifest
	case m.Size <= 0 || m.Size > MaxBinary:
		return BadManifest
	case m.Sequence == 0:
		return BadManifest
	case !isHex(m.Commit) || (len(m.Commit) != 40 && len(m.Commit) != 64):
		return BadManifest
	case len(m.Signature) > 1024:
		return BadManifest
	}
	if _, err := time.Parse(time.RFC3339, m.Expiry); err != nil {
		return BadManifest
	}
	return nil
}

// checkClaims checks what a manifest says, all but its signature: it is for this platform, not
// expired and not the reserved rollback. It does not check the signature, so it is not a
// verification on its own and is not exported: the signature is checked after it
// (verifySignature), and only development mode, which the updater reads itself from root's
// development mode file and never from the request, lets a manifest through without one.
func checkClaims(m Manifest, platform string, now time.Time) error {
	if err := m.check(); err != nil {
		return err
	}
	if m.Platform != platform {
		return WrongPlatform
	}
	exp, _ := time.Parse(time.RFC3339, m.Expiry)
	if !now.Before(exp) {
		return Expired
	}
	if m.Rollback {
		return RollbackUnsupported
	}
	return nil
}

// verifySignature will check the owner's signature over m. Until signed builds exist it refuses
// every manifest.
func verifySignature(Manifest) error { return Unsigned }

// ValidSHA256 reports whether s is a SHA-256 as the updater writes them: 64 lower-case hex digits.
func ValidSHA256(s string) bool { return len(s) == 64 && isHex(s) }

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// errRefusal returns err's Refusal, or IOError for any other error.
func errRefusal(err error) Refusal {
	var r Refusal
	if errors.As(err, &r) {
		return r
	}
	return IOError
}
