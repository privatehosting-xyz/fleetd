package sshsig_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
)

func TestMain(m *testing.M) { testguard.Main(m) }

const ns = "fleet-recipe"

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestVerify(t *testing.T) {
	pub, priv := newKey(t)
	other, _ := newKey(t)
	msg := []byte(`{"name":"x"}`)
	sig := sshsigtest.Sign(priv, ns, msg)
	got, err := sshsig.Verify(sig, msg, ns, []ed25519.PublicKey{other, pub})
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("verify: %v", err)
	}
}

// TestVerifySHA256 checks a signature whose message hash is sha256 rather than sha512.
func TestVerifySHA256(t *testing.T) {
	pub, priv := newKey(t)
	msg := []byte(`{"name":"x"}`)
	h := sha256.Sum256(msg)
	raw := ed25519.Sign(priv, sshsig.SignedData(ns, "sha256", h[:]))
	sig := sshsigtest.Armor(sshsigtest.Blob(pub, ns, "", "sha256", "ssh-ed25519", raw))
	got, err := sshsig.Verify(sig, msg, ns, []ed25519.PublicKey{pub})
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("verify sha256: %v", err)
	}
	if _, err := sshsig.Verify(sig, []byte(`{"name":"y"}`), ns, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("sha256 signature verified a different message")
	}
}

func TestVerifyRefuses(t *testing.T) {
	pub, priv := newKey(t)
	other, otherPriv := newKey(t)
	msg := []byte("recipe bytes")
	good := sshsigtest.Sign(priv, ns, msg)
	h := sha512.Sum512(msg)
	rawSig := ed25519.Sign(priv, sshsig.SignedData(ns, "sha512", h[:]))
	keys := []ed25519.PublicKey{pub}
	cases := map[string]struct {
		sig  []byte
		msg  []byte
		ns   string
		keys []ed25519.PublicKey
	}{
		"tampered message": {good, []byte("recipe bytez"), ns, keys},
		"other namespace":  {good, msg, "file", keys},
		"no keys":          {good, msg, ns, nil},
		"unknown key":      {good, msg, ns, []ed25519.PublicKey{other}},
		"signed by other":  {sshsigtest.Sign(otherPriv, ns, msg), msg, ns, keys},
		"signed in other namespace": {
			sshsigtest.Sign(priv, "git", msg), msg, ns, keys},
		"reserved set": {
			sshsigtest.Armor(sshsigtest.Blob(pub, ns, "x", "sha512", "ssh-ed25519", rawSig)), msg, ns, keys},
		"sha1": {
			sshsigtest.Armor(sshsigtest.Blob(pub, ns, "", "sha1", "ssh-ed25519", rawSig)), msg, ns, keys},
		"rsa sig type": {
			sshsigtest.Armor(sshsigtest.Blob(pub, ns, "", "sha512", "rsa-sha2-512", rawSig)), msg, ns, keys},
		"short sig": {
			sshsigtest.Armor(sshsigtest.Blob(pub, ns, "", "sha512", "ssh-ed25519", rawSig[:63])), msg, ns, keys},
		"trailing byte": {
			sshsigtest.Armor(append(sshsigtest.Blob(pub, ns, "", "sha512", "ssh-ed25519", rawSig), 0)), msg, ns, keys},
		"truncated": {
			sshsigtest.Armor(sshsigtest.Blob(pub, ns, "", "sha512", "ssh-ed25519", rawSig)[:40]), msg, ns, keys},
		"no armor":       {[]byte("U1NIU0lH"), msg, ns, keys},
		"text after end": {append(bytes.Clone(good), "x\n"...), msg, ns, keys},
		"crlf":           {bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")), msg, ns, keys},
		"empty":          {nil, msg, ns, keys},
		"huge":           {bytes.Repeat([]byte("A"), sshsig.MaxArmoredBytes+1), msg, ns, keys},
	}
	for name, c := range cases {
		if _, err := sshsig.Verify(c.sig, c.msg, c.ns, c.keys); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	pub, _ := newKey(t)
	got, err := sshsig.ParsePublicKey(sshsigtest.AuthorizedKey(pub, "owner@example.com"))
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("parse: %v", err)
	}
	for _, bad := range []string{
		"", "ssh-ed25519", "ssh-rsa AAAAB3NzaC1yc2E", "ssh-ed25519 !!!",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA==",
	} {
		if _, err := sshsig.ParsePublicKey(bad); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

// TestOpenSSHInterop checks the verifier against ssh-keygen itself, both ways, when it is
// installed. It runs offline, on files in a temporary directory.
func TestOpenSSHInterop(t *testing.T) {
	kg, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "owner")
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command(kg, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
		return out
	}
	run("-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", keyPath)
	pubLine, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sshsig.ParsePublicKey(string(pubLine))
	if err != nil {
		t.Fatal(err)
	}
	msgPath := filepath.Join(dir, "recipe.json")
	msg := []byte("{\"name\":\"demo\"}\n")
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	run("-Y", "sign", "-n", ns, "-f", keyPath, msgPath)
	sig, err := os.ReadFile(msgPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sshsig.Verify(sig, msg, ns, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("ssh-keygen signature did not verify: %v", err)
	}
	if _, err := sshsig.Verify(sig, msg, "other", []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("verified in the wrong namespace")
	}

	// And a signature made here checks with ssh-keygen.
	_, priv := newKey(t)
	ours := sshsigtest.Sign(priv, ns, msg)
	if err := os.WriteFile(msgPath+".ours", ours, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(kg, "-Y", "check-novalidate", "-n", ns, "-s", msgPath+".ours")
	cmd.Stdin = bytes.NewReader(msg)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Good") {
		t.Fatalf("ssh-keygen refused our signature: %v\n%s", err, out)
	}
}
