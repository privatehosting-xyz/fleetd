// Package sshsigtest makes SSH signatures the way ssh-keygen -Y sign does, for tests. Only test
// files import it.
package sshsigtest

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
)

func putString(b, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// KeyBlob is the SSH wire encoding of an Ed25519 public key.
func KeyBlob(pub ed25519.PublicKey) []byte {
	return putString(putString(nil, []byte("ssh-ed25519")), pub)
}

// AuthorizedKey is the OpenSSH public key line for pub.
func AuthorizedKey(pub ed25519.PublicKey, comment string) string {
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(KeyBlob(pub)) + " " + comment
}

// Blob builds the raw signature blob with every field given, so tests can make malformed ones.
func Blob(pub ed25519.PublicKey, namespace, reserved, hashAlg, sigType string, sig []byte) []byte {
	b := []byte("SSHSIG")
	b = binary.BigEndian.AppendUint32(b, 1)
	b = putString(b, KeyBlob(pub))
	b = putString(b, []byte(namespace))
	b = putString(b, []byte(reserved))
	b = putString(b, []byte(hashAlg))
	b = putString(b, putString(putString(nil, []byte(sigType)), sig))
	return b
}

// Armor wraps a blob the way ssh-keygen does: 70 base64 characters a line.
func Armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var sb strings.Builder
	sb.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > 70 {
		sb.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	sb.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(sb.String())
}

// Sign returns an armored sha512 signature of msg in namespace by key.
func Sign(key ed25519.PrivateKey, namespace string, msg []byte) []byte {
	h := sha512.Sum512(msg)
	sig := ed25519.Sign(key, sshsig.SignedData(namespace, "sha512", h[:]))
	return Armor(Blob(key.Public().(ed25519.PublicKey), namespace, "", "sha512", "ssh-ed25519", sig))
}
