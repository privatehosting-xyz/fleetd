package proto

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// CodePrefix starts every enrollment code.
const CodePrefix = "fleetd1-"

// SecretSize is the length of the secret in an enrollment code.
const SecretSize = 32

// maxCodeLen caps the length of an enrollment code as typed or pasted.
const maxCodeLen = 1024

// Code is what an administrator hands to a new machine: where the server is, which identity key it
// must have, and a single-use secret. It is printed as CodePrefix plus unpadded base64url of its
// canonical JSON. The server keeps only values derived from the secret (see EnrollVerifier), and
// the code expires.
type Code struct {
	URL         string `json:"url"` // https://fleet.example.com, no path beyond "/"
	Fingerprint string `json:"fp"`  // Fingerprint of the server identity key
	Secret      []byte `json:"secret"`
}

// String prints the code.
func (c Code) String() string {
	b, err := Canonical(c)
	if err != nil {
		return ""
	}
	return CodePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Check reports whether c is well formed.
func (c Code) Check() error {
	if err := CheckServerURL(c.URL); err != nil {
		return err
	}
	if !strings.HasPrefix(c.Fingerprint, "SHA256:") || len(c.Fingerprint) != len("SHA256:")+43 {
		return errors.New("code: bad fingerprint")
	}
	if len(c.Secret) != SecretSize {
		return errors.New("code: bad secret")
	}
	return nil
}

// ParseCode reads a printed code. Surrounding white space is ignored.
func ParseCode(s string) (Code, error) {
	var c Code
	s = strings.TrimSpace(s)
	if len(s) > maxCodeLen || !strings.HasPrefix(s, CodePrefix) {
		return c, errors.New("code: not a fleetd enrollment code")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(CodePrefix):])
	if err != nil {
		return c, errors.New("code: not a fleetd enrollment code")
	}
	if err := UnmarshalStrict(raw, &c); err != nil {
		return c, fmt.Errorf("code: %w", err)
	}
	if err := c.Check(); err != nil {
		return c, err
	}
	return c, nil
}

// CheckServerURL reports whether u is acceptable as the server address: https, a host, no user
// name or password, no query or fragment, and no path beyond "/".
func CheckServerURL(u string) error {
	p, err := url.Parse(u)
	if err != nil {
		return errors.New("server url: does not parse")
	}
	switch {
	case p.Scheme != "https":
		return errors.New("server url: must be https")
	case p.Host == "" || p.Hostname() == "":
		return errors.New("server url: no host")
	case p.User != nil:
		return errors.New("server url: must not hold a user name or password")
	case p.RawQuery != "" || p.ForceQuery || p.Fragment != "":
		return errors.New("server url: must not hold a query or fragment")
	case p.Path != "" && p.Path != "/":
		return errors.New("server url: must not hold a path")
	case p.Opaque != "":
		return errors.New("server url: does not parse")
	}
	return nil
}

// WebsocketURL returns the wss URL for path on the server at base.
func WebsocketURL(base, path string) (string, error) {
	if err := CheckServerURL(base); err != nil {
		return "", err
	}
	p, _ := url.Parse(base)
	p.Scheme = "wss"
	p.Path = path
	return p.String(), nil
}

// EnrollHello opens an enrollment.
type EnrollHello struct {
	Protocol int      `json:"protocol"`
	Nonce    []byte   `json:"nonce"`
	Platform Platform `json:"platform"`
}

// Check reports whether h is well formed.
func (h EnrollHello) Check() error {
	switch {
	case h.Protocol != Version:
		return fmt.Errorf("enroll hello: protocol %d not supported", h.Protocol)
	case len(h.Nonce) != NonceSize:
		return errors.New("enroll hello: bad nonce")
	case !h.Platform.valid():
		return errors.New("enroll hello: bad platform")
	}
	return nil
}

// EnrollChallenge shows the server's identity key, signed by it over both nonces, so the daemon
// can check it against the code before it answers.
type EnrollChallenge struct {
	Nonce    []byte `json:"nonce"`
	Identity []byte `json:"identity"`
	Sig      []byte `json:"sig"`
}

type enrollChallengeInput struct {
	ClientNonce []byte `json:"client_nonce"`
	ServerNonce []byte `json:"server_nonce"`
	Identity    []byte `json:"identity"`
}

// SignEnrollChallenge builds the server's EnrollChallenge.
func SignEnrollChallenge(identity ed25519.PrivateKey, h EnrollHello, serverNonce []byte) (EnrollChallenge, error) {
	pub := identity.Public().(ed25519.PublicKey)
	sig, err := Sign(identity, PurposeEnrollChallenge, enrollChallengeInput{h.Nonce, serverNonce, pub})
	return EnrollChallenge{Nonce: serverNonce, Identity: pub, Sig: sig}, err
}

// VerifyEnrollChallenge checks that the challenge comes from the server the code names and returns
// its identity key.
func VerifyEnrollChallenge(c Code, h EnrollHello, ch EnrollChallenge) (ed25519.PublicKey, error) {
	if len(ch.Nonce) != NonceSize || len(ch.Identity) != ed25519.PublicKeySize {
		return nil, errors.New("enroll challenge: malformed")
	}
	pub := ed25519.PublicKey(ch.Identity)
	if Fingerprint(pub) != c.Fingerprint {
		return nil, errors.New("enroll challenge: server identity does not match the code")
	}
	if err := Verify(pub, PurposeEnrollChallenge, enrollChallengeInput{h.Nonce, ch.Nonce, ch.Identity}, ch.Sig); err != nil {
		return nil, fmt.Errorf("enroll challenge: %w", err)
	}
	return pub, nil
}

// The code secret itself never leaves the machine. Both sides derive two values from it, each under
// its own label: CodeID, which names the code, and an Ed25519 code key. The server stores only CodeID
// and the code key's public half, so what it holds cannot make a request; only the secret can. The
// daemon sends CodeID and a signature by the code key over the whole exchange: both nonces, the
// server identity, the server URL from the code, the code id, the machine key and the facts. Anyone
// in the middle (a TLS terminator, a relay) learns nothing that lets it enroll another key, and
// cannot swap the machine key or facts in a request it relays.

// deriveEnroll returns HMAC-SHA256 of the domain-separated label under the code secret.
func deriveEnroll(secret []byte, label string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(signingPrefix + label))
	return m.Sum(nil)
}

// EnrollKeys derives the code id and the code key from a code secret. Only the daemon needs the
// private key; the server keeps the id and the public key (see EnrollVerifier).
func EnrollKeys(secret []byte) (codeID []byte, codeKey ed25519.PrivateKey) {
	return deriveEnroll(secret, "enroll-code-id"), ed25519.NewKeyFromSeed(deriveEnroll(secret, "enroll-code-key"))
}

// EnrollVerifier returns what the server stores when it issues a code: the code id and the public
// half of the code key.
func EnrollVerifier(secret []byte) (codeID []byte, codePub ed25519.PublicKey) {
	id, k := EnrollKeys(secret)
	return id, k.Public().(ed25519.PublicKey)
}

// EnrollRequest sends the code id, the code key's signature that proves the daemon holds the code
// secret, and the new machine key. Sig is made with the machine key, to prove the daemon holds it,
// over the same exchange under another purpose. The request claims no role or class: Fleet tied
// those to the code when it was issued.
type EnrollRequest struct {
	CodeID     []byte          `json:"code_id"`
	MachineKey []byte          `json:"machine_key"`
	Facts      json.RawMessage `json:"facts"`
	CodeSig    []byte          `json:"code_sig"`
	Sig        []byte          `json:"sig"`
}

type enrollTranscript struct {
	ClientNonce []byte `json:"client_nonce"`
	ServerNonce []byte `json:"server_nonce"`
	Identity    []byte `json:"identity"`
	URL         string `json:"url"`
	CodeID      []byte `json:"code_id"`
	MachineKey  []byte `json:"machine_key"`
	FactsHash   []byte `json:"facts_hash"`
}

func enrollRequestTranscript(h EnrollHello, ch EnrollChallenge, codeURL string, r EnrollRequest) (enrollTranscript, error) {
	facts, err := CanonicalizeJSON(r.Facts)
	if err != nil {
		return enrollTranscript{}, fmt.Errorf("enroll request: facts: %w", err)
	}
	fh := sha256.Sum256(facts)
	return enrollTranscript{h.Nonce, ch.Nonce, ch.Identity, codeURL, r.CodeID, r.MachineKey, fh[:]}, nil
}

// SignEnrollRequest builds the daemon's EnrollRequest for the server the code names.
func SignEnrollRequest(machineKey ed25519.PrivateKey, c Code, h EnrollHello, ch EnrollChallenge, facts json.RawMessage) (EnrollRequest, error) {
	codeID, codeKey := EnrollKeys(c.Secret)
	r := EnrollRequest{
		CodeID:     codeID,
		MachineKey: machineKey.Public().(ed25519.PublicKey),
		Facts:      facts,
	}
	t, err := enrollRequestTranscript(h, ch, c.URL, r)
	if err != nil {
		return r, err
	}
	if r.CodeSig, err = Sign(codeKey, PurposeEnrollCode, t); err != nil {
		return r, err
	}
	r.Sig, err = Sign(machineKey, PurposeEnrollRequest, t)
	return r, err
}

// VerifyEnrollRequest checks a request against what the server stored when it issued the code
// r.CodeID names: the URL the code was issued under and the code's public key. It checks the
// request's shape, the code key's signature and the machine key's signature. The server looks the
// code up by r.CodeID first; an unknown id is refused without calling this.
func VerifyEnrollRequest(h EnrollHello, ch EnrollChallenge, codeURL string, codePub ed25519.PublicKey, r EnrollRequest) error {
	if len(r.CodeID) != sha256.Size || len(r.MachineKey) != ed25519.PublicKeySize || len(codePub) != ed25519.PublicKeySize {
		return errors.New("enroll request: malformed")
	}
	if err := CheckServerURL(codeURL); err != nil {
		return fmt.Errorf("enroll request: %w", err)
	}
	t, err := enrollRequestTranscript(h, ch, codeURL, r)
	if err != nil {
		return err
	}
	if Verify(codePub, PurposeEnrollCode, t, r.CodeSig) != nil {
		return errors.New("enroll request: code does not check")
	}
	return Verify(ed25519.PublicKey(r.MachineKey), PurposeEnrollRequest, t, r.Sig)
}

// Enrolled tells the daemon its machine id, name, class and role, all assigned by Fleet from the
// code. Name and class are independent: a machine named "box3" may be of class "inference". Sig is the identity key's signature over them, the exchange and the machine key.
type Enrolled struct {
	Machine string `json:"machine"`
	Name    string `json:"name"`
	Class   string `json:"class"`
	Role    string `json:"role"`
	Sig     []byte `json:"sig"`
}

type enrolledInput struct {
	ClientNonce []byte `json:"client_nonce"`
	ServerNonce []byte `json:"server_nonce"`
	MachineKey  []byte `json:"machine_key"`
	Machine     string `json:"machine"`
	Name        string `json:"name"`
	Class       string `json:"class"`
	Role        string `json:"role"`
}

// SignEnrolled builds the server's Enrolled.
func SignEnrolled(identity ed25519.PrivateKey, h EnrollHello, ch EnrollChallenge, r EnrollRequest, machine, name, class, role string) (Enrolled, error) {
	e := Enrolled{Machine: machine, Name: name, Class: class, Role: role}
	if err := e.check(); err != nil {
		return e, err
	}
	var err error
	e.Sig, err = Sign(identity, PurposeEnrolled, enrolledInput{h.Nonce, ch.Nonce, r.MachineKey, machine, name, class, role})
	return e, err
}

func (e Enrolled) check() error {
	switch {
	case !ValidID(e.Machine):
		return errors.New("enrolled: bad machine id")
	case !ValidClass(e.Class):
		return errors.New("enrolled: bad class")
	case !ValidRole(e.Role):
		return errors.New("enrolled: bad role")
	case !ValidName(e.Name):
		return errors.New("enrolled: bad name")
	}
	return nil
}

// VerifyEnrolled checks the server's answer against the identity key the challenge showed and the
// request the daemon sent.
func VerifyEnrolled(identityPub ed25519.PublicKey, h EnrollHello, ch EnrollChallenge, r EnrollRequest, e Enrolled) error {
	if err := e.check(); err != nil {
		return err
	}
	return Verify(identityPub, PurposeEnrolled, enrolledInput{h.Nonce, ch.Nonce, r.MachineKey, e.Machine, e.Name, e.Class, e.Role}, e.Sig)
}
