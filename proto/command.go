package proto

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Clock and lifetime limits for commands.
const (
	// MaxClockSkew is how far the two clocks may disagree before a command is refused.
	MaxClockSkew = 5 * time.Minute
	// MaxCommandLifetime caps NotAfter - Issued.
	MaxCommandLifetime = 10 * time.Minute
	// maxUnixSeconds bounds Issued, far beyond any real clock, so time arithmetic never overflows.
	maxUnixSeconds = 1 << 40
)

var actionRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

// ValidAction reports whether s is a well-formed action name, such as "facts.report".
func ValidAction(s string) bool { return len(s) <= 64 && actionRe.MatchString(s) }

// ActionRef prints an action and its version as "name@version".
func ActionRef(name string, version int) string { return name + "@" + strconv.Itoa(version) }

// ParseActionRef reads "name@version".
func ParseActionRef(s string) (string, int, error) {
	name, v, ok := strings.Cut(s, "@")
	if !ok || !ValidAction(name) {
		return "", 0, fmt.Errorf("bad action %q", s)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1000 || strconv.Itoa(n) != v {
		return "", 0, fmt.Errorf("bad action version in %q", s)
	}
	return name, n, nil
}

// Command asks the daemon to run one action. Seq 0 marks a read-only command, valid only in the
// session it names. A command that changes the machine (recipe.apply) carries Seq above 0: the
// daemon accepts it only if Seq is above every Seq it accepted before, on any session, and at
// most 2^20 above the last, and keeps the last one across restarts. Issued and NotAfter are Unix seconds.
type Command struct {
	Machine  string          `json:"machine"`
	Session  string          `json:"session"`
	ID       string          `json:"id"`
	Action   string          `json:"action"`
	Version  int             `json:"version"`
	Args     json.RawMessage `json:"args,omitempty"`
	Seq      int64           `json:"seq"`
	Issued   int64           `json:"issued"`
	NotAfter int64           `json:"not_after"`
}

// SignedCommand is the body of a TypeCommand message.
type SignedCommand struct {
	Command Command `json:"command"`
	Sig     []byte  `json:"sig"`
}

// SignCommand signs c with the identity key.
func SignCommand(identity ed25519.PrivateKey, c Command) (SignedCommand, error) {
	if err := c.checkShape(); err != nil {
		return SignedCommand{}, err
	}
	sig, err := Sign(identity, PurposeCommand, c)
	return SignedCommand{Command: c, Sig: sig}, err
}

func (c Command) checkShape() error {
	switch {
	case !ValidID(c.Machine) || !ValidID(c.Session) || !ValidID(c.ID):
		return errors.New("command: bad id")
	case !ValidAction(c.Action) || c.Version < 1:
		return errors.New("command: bad action")
	case c.Seq < 0:
		return errors.New("command: bad seq")
	case c.Issued <= 0 || c.Issued > maxUnixSeconds:
		return errors.New("command: bad issue time")
	case c.NotAfter < c.Issued || c.NotAfter-c.Issued > int64(MaxCommandLifetime/time.Second):
		// Both are positive and bounded here, so the subtraction cannot overflow.
		return errors.New("command: bad lifetime")
	}
	return nil
}

// Command refusal errors, so callers can tell them apart.
var (
	ErrWrongMachine = errors.New("command: for another machine")
	ErrWrongSession = errors.New("command: for another session")
	ErrExpired      = errors.New("command: expired or not yet valid")
)

// VerifyCommand checks a command for this machine and session at time now: its shape, its
// signature by the identity key, and its time window.
func VerifyCommand(identityPub ed25519.PublicKey, machine, session string, now time.Time, sc SignedCommand) error {
	c := sc.Command
	if err := c.checkShape(); err != nil {
		return err
	}
	if err := Verify(identityPub, PurposeCommand, c, sc.Sig); err != nil {
		return fmt.Errorf("command: %w", err)
	}
	if c.Machine != machine {
		return ErrWrongMachine
	}
	if c.Session != session {
		return ErrWrongSession
	}
	t := now.Unix()
	skew := int64(MaxClockSkew / time.Second)
	if c.Issued > t+skew || c.NotAfter+skew < t {
		return ErrExpired
	}
	return nil
}

// Result error codes.
const (
	ErrCodeUnknownAction = "unknown_action"
	ErrCodeBadArgs       = "bad_args"
	ErrCodeRefused       = "refused"
	ErrCodeFailed        = "failed"
	ErrCodeBusy          = "busy"
	ErrCodeTooLarge      = "too_large"
)

// ResultError says why a command did not succeed. Message is short and never holds secrets.
type ResultError struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// Result answers one Command.
type Result struct {
	Machine string          `json:"machine"`
	Session string          `json:"session"`
	ID      string          `json:"id"`
	OK      bool            `json:"ok"`
	Error   *ResultError    `json:"error,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// SignedResult is the body of a TypeResult message.
type SignedResult struct {
	Result Result `json:"result"`
	Sig    []byte `json:"sig"`
}

// SignResult signs r with the machine key.
func SignResult(machineKey ed25519.PrivateKey, r Result) (SignedResult, error) {
	sig, err := Sign(machineKey, PurposeResult, r)
	return SignedResult{Result: r, Sig: sig}, err
}

// VerifyResult checks a result with the machine's pinned key, for the session it was sent in.
func VerifyResult(machinePub ed25519.PublicKey, machine, session string, sr SignedResult) error {
	r := sr.Result
	if r.Machine != machine || r.Session != session || !ValidID(r.ID) {
		return errors.New("result: not for this machine and session")
	}
	if r.OK == (r.Error != nil) {
		return errors.New("result: must hold either ok or an error")
	}
	if err := Verify(machinePub, PurposeResult, r, sr.Sig); err != nil {
		return fmt.Errorf("result: %w", err)
	}
	return nil
}
