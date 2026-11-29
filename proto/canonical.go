package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// maxCanonicalDepth bounds how deeply objects and arrays may nest in anything that is signed.
const maxCanonicalDepth = 32

// signingPrefix starts every signed byte string, so a fleetd signature is never valid for anything
// else that uses the same key format.
const signingPrefix = "fleetd-v1\x00"

// Canonical returns the canonical JSON form of v: v is marshalled, then reparsed and written back
// with object keys sorted by their UTF-8 bytes, no insignificant whitespace, strings escaped the
// way encoding/json escapes them without HTML escaping, and numbers written as integers. A value
// that holds invalid UTF-8, a lone surrogate escape, a duplicate key, a number with a fraction or exponent, or more than 32 levels of
// nesting is refused, so two different inputs can never canonicalise to the same bytes.
func Canonical(v any) ([]byte, error) {
	var raw []byte
	switch x := v.(type) {
	case json.RawMessage:
		raw = x
	case []byte:
		raw = x
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, fmt.Errorf("canonical: %w", err)
		}
		raw = buf.Bytes()
	}
	return CanonicalizeJSON(raw)
}

// CanonicalizeJSON rewrites one JSON document into canonical form (see Canonical).
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if err := checkText(raw); err != nil {
		return nil, fmt.Errorf("canonical: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out bytes.Buffer
	if err := canonValue(dec, &out, 0); err != nil {
		return nil, fmt.Errorf("canonical: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("canonical: trailing data after the value")
	}
	return out.Bytes(), nil
}

func canonValue(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return canonToken(dec, out, tok, depth)
}

func canonToken(dec *json.Decoder, out *bytes.Buffer, tok json.Token, depth int) error {
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxCanonicalDepth {
			return errors.New("nested too deeply")
		}
		switch t {
		case '{':
			return canonObject(dec, out, depth+1)
		case '[':
			return canonArray(dec, out, depth+1)
		default:
			return fmt.Errorf("unexpected %q", rune(t))
		}
	case string:
		writeString(out, t)
	case json.Number:
		s := string(t)
		if strings.ContainsAny(s, ".eE") {
			return fmt.Errorf("number %s is not an integer", s)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("number %s out of range", s)
		}
		out.WriteString(strconv.FormatInt(n, 10))
	case bool:
		if t {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	default:
		return fmt.Errorf("unexpected token %v", tok)
	}
	return nil
}

func canonObject(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	type member struct {
		key string
		val []byte
	}
	var members []member
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kt.(string)
		if !ok {
			return errors.New("object key is not a string")
		}
		if seen[key] {
			return fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		var vb bytes.Buffer
		if err := canonValue(dec, &vb, depth); err != nil {
			return err
		}
		members = append(members, member{key, vb.Bytes()})
	}
	if _, err := dec.Token(); err != nil { // the closing '}'
		return err
	}
	sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key })
	out.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			out.WriteByte(',')
		}
		writeString(out, m.key)
		out.WriteByte(':')
		out.Write(m.val)
	}
	out.WriteByte('}')
	return nil
}

func canonArray(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	out.WriteByte('[')
	first := true
	for dec.More() {
		if !first {
			out.WriteByte(',')
		}
		first = false
		if err := canonValue(dec, out, depth); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing ']'
		return err
	}
	out.WriteByte(']')
	return nil
}

func writeString(out *bytes.Buffer, s string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a Go string always encodes
	out.Write(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

// Purposes name what a signature is for. Each is part of the signed bytes.
const (
	PurposeEnrollChallenge = "enroll-challenge"
	PurposeEnrollRequest   = "enroll-request"
	PurposeEnrollCode      = "enroll-code"
	PurposeEnrolled        = "enrolled"
	PurposeClientProof     = "client-proof"
	PurposeWelcome         = "welcome"
	PurposeRefused         = "refused"
	PurposeCommand         = "command"
	PurposeResult          = "result"
	PurposeGoodbye         = "goodbye"
	PurposeRecipeStep      = "recipe-step"
	PurposeInferenceDone   = "inference-done"
	PurposeDaemonUpdate    = "daemon-update"
)

// SigningInput returns the bytes that are signed for purpose over v: the prefix, the purpose, a NUL
// and the canonical JSON of v.
func SigningInput(purpose string, v any) ([]byte, error) {
	if purpose == "" || strings.ContainsRune(purpose, 0) {
		return nil, errors.New("signing: bad purpose")
	}
	c, err := Canonical(v)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, len(signingPrefix)+len(purpose)+1+len(c))
	b = append(b, signingPrefix...)
	b = append(b, purpose...)
	b = append(b, 0)
	b = append(b, c...)
	return b, nil
}

// Sign signs v for purpose with key.
func Sign(key ed25519.PrivateKey, purpose string, v any) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing: bad private key")
	}
	msg, err := SigningInput(purpose, v)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, msg), nil
}

// ErrBadSignature is returned when a signature does not check.
var ErrBadSignature = errors.New("bad signature")

// Verify checks sig over v for purpose with pub.
func Verify(pub ed25519.PublicKey, purpose string, v any, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	msg, err := SigningInput(purpose, v)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
