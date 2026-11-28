package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
)

var versionRe = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)

// ValidVersion reports whether s is a well-formed daemon version.
func ValidVersion(s string) bool { return versionRe.MatchString(s) }

// NewNonce returns NonceSize random bytes.
func NewNonce() ([]byte, error) {
	b := make([]byte, NonceSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// MaxActions caps how many actions a hello may list.
const MaxActions = 64

// Hello opens a session. Actions lists the "name@version" actions this daemon runs.
type Hello struct {
	Protocol int      `json:"protocol"`
	Machine  string   `json:"machine"`
	Nonce    []byte   `json:"nonce"`
	Platform Platform `json:"platform"`
	Actions  []string `json:"actions"`
}

// Check reports whether h is well formed. The server calls it before doing any other work.
func (h Hello) Check() error {
	switch {
	case h.Protocol != Version:
		return fmt.Errorf("hello: protocol %d not supported", h.Protocol)
	case !ValidID(h.Machine):
		return errors.New("hello: bad machine id")
	case len(h.Nonce) != NonceSize:
		return errors.New("hello: bad nonce")
	case !h.Platform.valid():
		return errors.New("hello: bad platform")
	case len(h.Actions) > MaxActions:
		return errors.New("hello: too many actions")
	}
	for _, a := range h.Actions {
		if _, _, err := ParseActionRef(a); err != nil {
			return fmt.Errorf("hello: %w", err)
		}
	}
	return nil
}

// Challenge answers a well-formed Hello.
type Challenge struct {
	Nonce []byte `json:"nonce"`
}

// Proof is the machine's signature over the hello and the server's nonce.
type Proof struct {
	Sig []byte `json:"sig"`
}

// Welcome ends the handshake. Sig is the identity key's signature over the whole exchange.
type Welcome struct {
	Session     string `json:"session"`
	HeartbeatMS int64  `json:"heartbeat_ms"`
	Sig         []byte `json:"sig"`
}

// Heartbeat limits accepted from a Welcome, in milliseconds.
const (
	MinHeartbeatMS = 1_000
	MaxHeartbeatMS = 300_000
)

type clientProofInput struct {
	Hello       Hello  `json:"hello"`
	ServerNonce []byte `json:"server_nonce"`
}

type welcomeInput struct {
	Hello       Hello  `json:"hello"`
	ServerNonce []byte `json:"server_nonce"`
	ClientSig   []byte `json:"client_sig"`
	Session     string `json:"session"`
	HeartbeatMS int64  `json:"heartbeat_ms"`
}

// SignClientProof signs the proof that the daemon holds the machine key.
func SignClientProof(machineKey ed25519.PrivateKey, h Hello, ch Challenge) (Proof, error) {
	if len(ch.Nonce) != NonceSize {
		return Proof{}, errors.New("challenge: bad nonce")
	}
	sig, err := Sign(machineKey, PurposeClientProof, clientProofInput{h, ch.Nonce})
	return Proof{Sig: sig}, err
}

// VerifyClientProof checks a Proof against the machine's pinned key.
func VerifyClientProof(machinePub ed25519.PublicKey, h Hello, ch Challenge, p Proof) error {
	return Verify(machinePub, PurposeClientProof, clientProofInput{h, ch.Nonce}, p.Sig)
}

// SignWelcome builds the server's Welcome.
func SignWelcome(identity ed25519.PrivateKey, h Hello, ch Challenge, p Proof, session string, heartbeatMS int64) (Welcome, error) {
	if !ValidID(session) {
		return Welcome{}, errors.New("welcome: bad session id")
	}
	sig, err := Sign(identity, PurposeWelcome, welcomeInput{h, ch.Nonce, p.Sig, session, heartbeatMS})
	return Welcome{Session: session, HeartbeatMS: heartbeatMS, Sig: sig}, err
}

// VerifyWelcome checks a Welcome against the pinned identity key and the exchange the daemon took
// part in.
func VerifyWelcome(identityPub ed25519.PublicKey, h Hello, ch Challenge, p Proof, w Welcome) error {
	if !ValidID(w.Session) {
		return errors.New("welcome: bad session id")
	}
	if w.HeartbeatMS < MinHeartbeatMS || w.HeartbeatMS > MaxHeartbeatMS {
		return errors.New("welcome: heartbeat out of range")
	}
	return Verify(identityPub, PurposeWelcome, welcomeInput{h, ch.Nonce, p.Sig, w.Session, w.HeartbeatMS}, w.Sig)
}

// Refusal reasons.
const (
	ReasonRemoved     = "removed"      // the machine was removed; the daemon stops for good
	ReasonUnknown     = "unknown"      // the server does not know this machine
	ReasonBadProof    = "bad_proof"    // the proof did not check
	ReasonProtocol    = "protocol"     // protocol version or message not acceptable
	ReasonRateLimited = "rate_limited" // try again later
	ReasonBusy        = "busy"         // try again later
	ReasonBadCode     = "bad_code"     // the enrollment code is unknown, used or expired
	ReasonReplaced    = "replaced"     // a newer session for this machine took over
	ReasonShutdown    = "shutdown"     // the server is going down
)

// Refused tells the daemon why the server will not go on. Only the identity key can make a valid
// Sig, so a signed ReasonRemoved cannot be forged by anyone in the network path.
type Refused struct {
	Reason string `json:"reason"`
	Sig    []byte `json:"sig,omitempty"`
}

type refusedInput struct {
	Machine string `json:"machine"`
	Nonce   []byte `json:"nonce"`
	Reason  string `json:"reason"`
}

// SignRefused signs a refusal bound to the machine and the nonce of its hello.
func SignRefused(identity ed25519.PrivateKey, machine string, helloNonce []byte, reason string) (Refused, error) {
	if !ValidWord(reason) {
		return Refused{}, errors.New("refused: bad reason")
	}
	sig, err := Sign(identity, PurposeRefused, refusedInput{machine, helloNonce, reason})
	return Refused{Reason: reason, Sig: sig}, err
}

// VerifyRefused checks a signed refusal.
func VerifyRefused(identityPub ed25519.PublicKey, machine string, helloNonce []byte, r Refused) error {
	if !ValidWord(r.Reason) {
		return errors.New("refused: bad reason")
	}
	return Verify(identityPub, PurposeRefused, refusedInput{machine, helloNonce, r.Reason}, r.Sig)
}

// Goodbye ends an established session. Sig is required for ReasonRemoved.
type Goodbye struct {
	Reason string `json:"reason"`
	Sig    []byte `json:"sig,omitempty"`
}

type goodbyeInput struct {
	Machine string `json:"machine"`
	Session string `json:"session"`
	Reason  string `json:"reason"`
}

// SignGoodbye signs a goodbye bound to the machine and session.
func SignGoodbye(identity ed25519.PrivateKey, machine, session, reason string) (Goodbye, error) {
	if !ValidWord(reason) {
		return Goodbye{}, errors.New("goodbye: bad reason")
	}
	sig, err := Sign(identity, PurposeGoodbye, goodbyeInput{machine, session, reason})
	return Goodbye{Reason: reason, Sig: sig}, err
}

// VerifyGoodbye checks a signed goodbye.
func VerifyGoodbye(identityPub ed25519.PublicKey, machine, session string, g Goodbye) error {
	if !ValidWord(g.Reason) {
		return errors.New("goodbye: bad reason")
	}
	return Verify(identityPub, PurposeGoodbye, goodbyeInput{machine, session, g.Reason}, g.Sig)
}

// Heartbeat is sent by the daemon every heartbeat interval. N counts up from 1 in each session.
type Heartbeat struct {
	N int64 `json:"n"`
}

// HeartbeatAck answers a Heartbeat with the same N.
type HeartbeatAck struct {
	N int64 `json:"n"`
}
