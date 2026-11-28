// Package sshsig verifies detached SSH signatures, the format ssh-keygen -Y sign writes
// (PROTOCOL.sshsig in OpenSSH), for Ed25519 keys only. It is a small verifier written against the
// format rather than a dependency: it needs only crypto/ed25519 and crypto/sha256/sha512 from the
// standard library, it refuses every key and signature type other than ssh-ed25519, and it refuses
// any trailing or unexpected byte, so there is little parsing to get wrong.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	magic      = "SSHSIG"
	sigVersion = 1
	keyType    = "ssh-ed25519"
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
	// MaxArmoredBytes caps an armored signature. An Ed25519 one is under 300 bytes.
	MaxArmoredBytes = 4 << 10
)

// ErrBadSignature is returned for every signature that does not verify, whatever the reason.
var ErrBadSignature = errors.New("sshsig: bad signature")

// ParsePublicKey reads one OpenSSH public key line, "ssh-ed25519 <base64> [comment]".
func ParsePublicKey(line string) (ed25519.PublicKey, error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != keyType {
		return nil, errors.New("sshsig: not an ssh-ed25519 public key line")
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil {
		return nil, errors.New("sshsig: bad public key encoding")
	}
	return parseKeyBlob(blob)
}

func parseKeyBlob(blob []byte) (ed25519.PublicKey, error) {
	r := reader{b: blob}
	typ := r.str()
	pk := r.str()
	if r.err || len(r.b) != 0 || string(typ) != keyType || len(pk) != ed25519.PublicKeySize {
		return nil, errors.New("sshsig: bad ssh-ed25519 public key")
	}
	return ed25519.PublicKey(bytes.Clone(pk)), nil
}

// Verify checks that armored is a signature over message, in namespace, by one of keys. It returns
// the key that signed. Any failure, including a key not in keys, is ErrBadSignature.
func Verify(armored []byte, message []byte, namespace string, keys []ed25519.PublicKey) (ed25519.PublicKey, error) {
	if namespace == "" || len(armored) > MaxArmoredBytes {
		return nil, ErrBadSignature
	}
	blob, ok := unarmor(armored)
	if !ok {
		return nil, ErrBadSignature
	}
	r := reader{b: blob}
	if string(r.raw(len(magic))) != magic || r.u32() != sigVersion {
		return nil, ErrBadSignature
	}
	pkBlob := r.str()
	ns := r.str()
	reserved := r.str()
	hashAlg := r.str()
	sigBlob := r.str()
	if r.err || len(r.b) != 0 || string(ns) != namespace || len(reserved) != 0 {
		return nil, ErrBadSignature
	}
	pk, err := parseKeyBlob(pkBlob)
	if err != nil {
		return nil, ErrBadSignature
	}
	var known ed25519.PublicKey
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && subtle.ConstantTimeCompare(k, pk) == 1 {
			known = k
			break
		}
	}
	if known == nil {
		return nil, ErrBadSignature
	}
	var digest []byte
	switch string(hashAlg) {
	case "sha512":
		h := sha512.Sum512(message)
		digest = h[:]
	case "sha256":
		h := sha256.Sum256(message)
		digest = h[:]
	default:
		return nil, ErrBadSignature
	}
	sr := reader{b: sigBlob}
	st := sr.str()
	sig := sr.str()
	if sr.err || len(sr.b) != 0 || string(st) != keyType || len(sig) != ed25519.SignatureSize {
		return nil, ErrBadSignature
	}
	if !ed25519.Verify(known, SignedData(namespace, string(hashAlg), digest), sig) {
		return nil, ErrBadSignature
	}
	return known, nil
}

// SignedData is the byte string an SSH signature signs: the magic preamble, the namespace, an
// empty reserved field, the hash algorithm and the hash of the message.
func SignedData(namespace, hashAlg string, digest []byte) []byte {
	var b []byte
	b = append(b, magic...)
	b = putString(b, []byte(namespace))
	b = putString(b, nil)
	b = putString(b, []byte(hashAlg))
	b = putString(b, digest)
	return b
}

func putString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// unarmor reads the PEM-like armor ssh-keygen writes: the begin line, base64 lines, the end line,
// with "\n" line ends and nothing else around them but one optional final newline.
func unarmor(a []byte) ([]byte, bool) {
	s := string(a)
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) < 3 || lines[0] != armorBegin || lines[len(lines)-1] != armorEnd {
		return nil, false
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	for _, l := range lines[1 : len(lines)-1] {
		if l == "" || len(l) > 76 {
			return nil, false
		}
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(body)
	if err != nil {
		return nil, false
	}
	return blob, true
}

// reader reads SSH wire encoding. After any short read, err is set and every later read returns
// nothing.
type reader struct {
	b   []byte
	err bool
}

func (r *reader) raw(n int) []byte {
	if r.err || n < 0 || len(r.b) < n {
		r.err = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u32() uint32 {
	b := r.raw(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) str() []byte {
	n := r.u32()
	if r.err || uint64(n) > uint64(len(r.b)) {
		r.err = true
		return nil
	}
	return r.raw(int(n))
}
