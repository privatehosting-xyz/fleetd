package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Version is the protocol version this package speaks.
const Version = 1

// Size limits. A peer that sends more is closed, not answered.
const (
	// MaxMessageBytes caps any one websocket message after the handshake.
	MaxMessageBytes = 64 << 10
	// MaxHandshakeBytes caps every message before the session is established. The server should
	// set this read limit on a new socket before reading anything.
	MaxHandshakeBytes = 4 << 10
	// MaxEnrollBytes caps the enrollment request, which carries the first facts report.
	MaxEnrollBytes = MaxMessageBytes
)

// Websocket paths on the server.
const (
	PathConnect = "/agent/v1/connect"
	PathEnroll  = "/agent/v1/enroll"
)

// Subprotocol is the websocket subprotocol both sides ask for.
const Subprotocol = "fleetd.v1"

// NonceSize is the length of every handshake nonce.
const NonceSize = 32

// Message types.
const (
	TypeEnrollHello     = "enroll_hello"
	TypeEnrollChallenge = "enroll_challenge"
	TypeEnrollRequest   = "enroll_request"
	TypeEnrolled        = "enrolled"
	TypeHello           = "hello"
	TypeChallenge       = "challenge"
	TypeProof           = "proof"
	TypeWelcome         = "welcome"
	TypeRefused         = "refused"
	TypeCommand         = "command"
	TypeResult          = "result"
	TypeHeartbeat       = "heartbeat"
	TypeHeartbeatAck    = "heartbeat_ack"
	TypeGoodbye         = "goodbye"
)

// Message is the envelope of every websocket message.
type Message struct {
	Type string          `json:"type"`
	Body json.RawMessage `json:"body"`
}

// Encode builds the envelope for body.
func Encode(typ string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Message{Type: typ, Body: b})
}

// Decode parses an envelope of at most max bytes. Unknown envelope fields are refused.
func Decode(data []byte, max int) (Message, error) {
	var m Message
	if len(data) > max {
		return m, fmt.Errorf("message of %d bytes is over the %d byte limit", len(data), max)
	}
	if err := strictUnmarshal(data, &m); err != nil {
		return m, fmt.Errorf("message: %w", err)
	}
	if m.Type == "" {
		return m, errors.New("message: no type")
	}
	return m, nil
}

// DecodeBody parses m's body into v, refusing unknown fields and trailing data, after checking that
// m has type want.
func DecodeBody(m Message, want string, v any) error {
	if m.Type != want {
		return fmt.Errorf("expected %s, got %q", want, m.Type)
	}
	if err := strictUnmarshal(m.Body, v); err != nil {
		return fmt.Errorf("%s: %w", want, err)
	}
	return nil
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// UnmarshalStrict decodes data into v, refusing unknown fields and trailing data.
func UnmarshalStrict(data []byte, v any) error { return strictUnmarshal(data, v) }

// Formats of ids and names.
var (
	idRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	nameRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	classRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
	roleRe  = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	wordRe  = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
)

// ValidID reports whether s is a well-formed machine, session or command id.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ValidName reports whether s is a well-formed machine name.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// ValidClass reports whether s is a well-formed machine class, such as "worker" or "desk".
func ValidClass(s string) bool { return classRe.MatchString(s) }

// ValidRole reports whether s is a well-formed role, such as "worker-node" or "server". Roles are
// chosen in Fleet and tied to the enrollment code; a daemon never claims one.
func ValidRole(s string) bool { return len(s) <= 32 && roleRe.MatchString(s) }

// ValidWord reports whether s is a short fixed word, as used for reasons, error codes, versions
// and platform names.
func ValidWord(s string) bool { return wordRe.MatchString(s) }

// Fingerprint is the printable fingerprint of a public key: "SHA256:" and the unpadded standard
// base64 of the SHA-256 of the key bytes.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Platform says what the daemon is and where it runs. It is sent in every hello so the server can
// tell which build a machine needs.
type Platform struct {
	Daemon string `json:"daemon"` // daemon version, such as "0.1.0"
	OS     string `json:"os"`     // GOOS, such as "linux" or "darwin"
	Arch   string `json:"arch"`   // GOARCH, such as "amd64" or "arm64"
}

func (p Platform) valid() bool {
	return ValidVersion(p.Daemon) && ValidWord(p.OS) && ValidWord(p.Arch)
}
