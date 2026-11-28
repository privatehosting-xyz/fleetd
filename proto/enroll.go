package proto

import (
	"crypto/ed25519"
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
// canonical JSON. The server keeps only a hash of the secret, and the secret expires.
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
// can check it against the code before it sends the secret.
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

// EnrollRequest sends the code secret and the new machine key. Sig is made with the machine key, to
// prove the daemon holds it, over the exchange, the hash of the secret, the class and the facts.
type EnrollRequest struct {
	Secret     []byte          `json:"secret"`
	MachineKey []byte          `json:"machine_key"`
	Class      string          `json:"class"`
	Facts      json.RawMessage `json:"facts"`
	Sig        []byte          `json:"sig"`
}

type enrollRequestInput struct {
	ClientNonce []byte `json:"client_nonce"`
	ServerNonce []byte `json:"server_nonce"`
	Identity    []byte `json:"identity"`
	SecretHash  []byte `json:"secret_hash"`
	MachineKey  []byte `json:"machine_key"`
	Class       string `json:"class"`
	FactsHash   []byte `json:"facts_hash"`
}

func enrollRequestSigInput(h EnrollHello, ch EnrollChallenge, r EnrollRequest) (enrollRequestInput, error) {
	facts, err := CanonicalizeJSON(r.Facts)
	if err != nil {
		return enrollRequestInput{}, fmt.Errorf("enroll request: facts: %w", err)
	}
	sh := sha256.Sum256(r.Secret)
	fh := sha256.Sum256(facts)
	return enrollRequestInput{h.Nonce, ch.Nonce, ch.Identity, sh[:], r.MachineKey, r.Class, fh[:]}, nil
}

// SignEnrollRequest builds the daemon's EnrollRequest.
func SignEnrollRequest(machineKey ed25519.PrivateKey, c Code, h EnrollHello, ch EnrollChallenge, class string, facts json.RawMessage) (EnrollRequest, error) {
	if !ValidClass(class) {
		return EnrollRequest{}, errors.New("enroll request: bad class")
	}
	r := EnrollRequest{
		Secret:     c.Secret,
		MachineKey: machineKey.Public().(ed25519.PublicKey),
		Class:      class,
		Facts:      facts,
	}
	in, err := enrollRequestSigInput(h, ch, r)
	if err != nil {
		return r, err
	}
	r.Sig, err = Sign(machineKey, PurposeEnrollRequest, in)
	return r, err
}

// VerifyEnrollRequest checks the shape of the request and the machine key's signature. The server
// then checks the secret against the codes it issued.
func VerifyEnrollRequest(h EnrollHello, ch EnrollChallenge, r EnrollRequest) error {
	if len(r.Secret) != SecretSize || len(r.MachineKey) != ed25519.PublicKeySize || !ValidClass(r.Class) {
		return errors.New("enroll request: malformed")
	}
	in, err := enrollRequestSigInput(h, ch, r)
	if err != nil {
		return err
	}
	return Verify(ed25519.PublicKey(r.MachineKey), PurposeEnrollRequest, in, r.Sig)
}

// Enrolled tells the daemon its machine id, name and class. Sig is the identity key's signature
// over them, the exchange and the machine key.
type Enrolled struct {
	Machine string `json:"machine"`
	Name    string `json:"name"`
	Class   string `json:"class"`
	Sig     []byte `json:"sig"`
}

type enrolledInput struct {
	ClientNonce []byte `json:"client_nonce"`
	ServerNonce []byte `json:"server_nonce"`
	MachineKey  []byte `json:"machine_key"`
	Machine     string `json:"machine"`
	Name        string `json:"name"`
	Class       string `json:"class"`
}

// SignEnrolled builds the server's Enrolled.
func SignEnrolled(identity ed25519.PrivateKey, h EnrollHello, ch EnrollChallenge, r EnrollRequest, machine, name, class string) (Enrolled, error) {
	e := Enrolled{Machine: machine, Name: name, Class: class}
	if err := e.check(); err != nil {
		return e, err
	}
	var err error
	e.Sig, err = Sign(identity, PurposeEnrolled, enrolledInput{h.Nonce, ch.Nonce, r.MachineKey, machine, name, class})
	return e, err
}

func (e Enrolled) check() error {
	switch {
	case !ValidID(e.Machine):
		return errors.New("enrolled: bad machine id")
	case !ValidClass(e.Class):
		return errors.New("enrolled: bad class")
	case !ValidName(e.Name) || !strings.HasPrefix(e.Name, e.Class):
		return errors.New("enrolled: name must start with the class")
	}
	return nil
}

// VerifyEnrolled checks the server's answer against the identity key the challenge showed and the
// request the daemon sent, including that the class is the one asked for.
func VerifyEnrolled(identityPub ed25519.PublicKey, h EnrollHello, ch EnrollChallenge, r EnrollRequest, e Enrolled) error {
	if err := e.check(); err != nil {
		return err
	}
	if e.Class != r.Class {
		return errors.New("enrolled: class is not the one asked for")
	}
	return Verify(identityPub, PurposeEnrolled, enrolledInput{h.Nonce, ch.Nonce, r.MachineKey, e.Machine, e.Name, e.Class}, e.Sig)
}
