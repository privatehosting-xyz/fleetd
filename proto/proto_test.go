package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func key(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func nonce(b byte) []byte { return bytes.Repeat([]byte{b}, NonceSize) }

func TestCanonical(t *testing.T) {
	cases := []struct{ in, want string }{
		{`{"b":1,"a":[true,false,null],"c":{"z":"x","y":""}}`, `{"a":[true,false,null],"b":1,"c":{"y":"","z":"x"}}`},
		{` { "a" : -0 } `, `{"a":0}`},
		{`"<&>"`, `"<&>"`},
		{`"é\n"`, `"é\n"`},
		{`[]`, `[]`},
		{`{}`, `{}`},
		{`{"é":1,"e":2,"z":3}`, `{"e":2,"z":3,"é":1}`},
	}
	for _, c := range cases {
		got, err := CanonicalizeJSON([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("%s: got %s, want %s", c.in, got, c.want)
		}
	}
}

func TestCanonicalRefuses(t *testing.T) {
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	for _, in := range []string{
		`{"a":1,"a":2}`,
		`{"a":{"b":1,"b":1}}`,
		`1.5`,
		`1e3`,
		`99999999999999999999`,
		`{"a":1} {}`,
		`{"a":1`,
		``,
		deep,
	} {
		if _, err := CanonicalizeJSON([]byte(in)); err == nil {
			t.Errorf("%q: canonicalised, want refusal", in)
		}
	}
	ok := strings.Repeat("[", 32) + strings.Repeat("]", 32)
	if _, err := CanonicalizeJSON([]byte(ok)); err != nil {
		t.Errorf("32 levels: %v", err)
	}
}

func TestPurposeSeparation(t *testing.T) {
	k := key(t, 1)
	v := map[string]string{"a": "b"}
	sig, err := Sign(k, PurposeCommand, v)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public().(ed25519.PublicKey)
	if err := Verify(pub, PurposeCommand, v, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, PurposeResult, v, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("cross-purpose signature accepted: %v", err)
	}
	if err := Verify(pub, PurposeCommand, map[string]string{"a": "c"}, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed value accepted: %v", err)
	}
	if err := Verify(pub, PurposeCommand, v, sig[:10]); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("short signature accepted: %v", err)
	}
}

func TestDecode(t *testing.T) {
	b, err := Encode(TypeHeartbeat, Heartbeat{N: 3})
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b, MaxMessageBytes)
	if err != nil {
		t.Fatal(err)
	}
	var hb Heartbeat
	if err := DecodeBody(m, TypeHeartbeat, &hb); err != nil || hb.N != 3 {
		t.Fatalf("got %v %v", hb, err)
	}
	if err := DecodeBody(m, TypeHeartbeatAck, &hb); err == nil {
		t.Fatal("wrong type accepted")
	}
	for name, in := range map[string]string{
		"unknown envelope field": `{"type":"heartbeat","body":{"n":1},"x":1}`,
		"no type":                `{"body":{}}`,
		"trailing":               `{"type":"heartbeat","body":{"n":1}}{}`,
		"not json":               `hello`,
	} {
		if _, err := Decode([]byte(in), MaxMessageBytes); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Decode(bytes.Repeat([]byte(" "), MaxHandshakeBytes+1), MaxHandshakeBytes); err == nil {
		t.Error("oversized accepted")
	}
	m = Message{Type: TypeHeartbeat, Body: json.RawMessage(`{"n":1,"extra":2}`)}
	if err := DecodeBody(m, TypeHeartbeat, &hb); err == nil {
		t.Error("unknown body field accepted")
	}
}

func hello() Hello {
	return Hello{
		Protocol: Version, Machine: "m0123456789abcdef0123456789abcdef", Nonce: nonce(7),
		Platform: Platform{Daemon: "0.1.0+dev", OS: "linux", Arch: "amd64"},
		Actions:  []string{ActionRef(ActionPing, 1), ActionRef(ActionFacts, 1)},
	}
}

func TestHandshake(t *testing.T) {
	mk, ik := key(t, 1), key(t, 2)
	mpub, ipub := mk.Public().(ed25519.PublicKey), ik.Public().(ed25519.PublicKey)
	h := hello()
	if err := h.Check(); err != nil {
		t.Fatal(err)
	}
	ch := Challenge{Nonce: nonce(9)}
	p, err := SignClientProof(mk, h, ch)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyClientProof(mpub, h, ch, p); err != nil {
		t.Fatal(err)
	}
	w, err := SignWelcome(ik, h, ch, p, "s1", 25000)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyWelcome(ipub, h, ch, p, w); err != nil {
		t.Fatal(err)
	}

	// A proof replayed against a new challenge fails.
	if err := VerifyClientProof(mpub, h, Challenge{Nonce: nonce(10)}, p); err == nil {
		t.Error("proof replayed on a new challenge accepted")
	}
	// A proof from another key fails.
	other, _ := SignClientProof(key(t, 3), h, ch)
	if err := VerifyClientProof(mpub, h, ch, other); err == nil {
		t.Error("proof by another key accepted")
	}
	// A welcome recorded from an earlier handshake (other client nonce) fails.
	h2 := hello()
	h2.Nonce = nonce(8)
	if err := VerifyWelcome(ipub, h2, ch, p, w); err == nil {
		t.Error("replayed welcome accepted")
	}
	// A welcome signed by anyone but the identity key fails.
	forged, _ := SignWelcome(key(t, 4), h, ch, p, "s1", 25000)
	if err := VerifyWelcome(ipub, h, ch, p, forged); err == nil {
		t.Error("forged welcome accepted")
	}
	// The session and heartbeat are covered by the signature.
	w2 := w
	w2.Session = "s2"
	if err := VerifyWelcome(ipub, h, ch, p, w2); err == nil {
		t.Error("changed session accepted")
	}
	w3 := w
	w3.HeartbeatMS = 30000
	if err := VerifyWelcome(ipub, h, ch, p, w3); err == nil {
		t.Error("changed heartbeat accepted")
	}
	w4, _ := SignWelcome(ik, h, ch, p, "s1", 10)
	if err := VerifyWelcome(ipub, h, ch, p, w4); err == nil {
		t.Error("tiny heartbeat accepted")
	}
	// Changing what the daemon said about itself breaks the welcome.
	h3 := hello()
	h3.Platform.Daemon = "9.9.9"
	if err := VerifyWelcome(ipub, h3, ch, p, w); err == nil {
		t.Error("changed hello accepted")
	}
}

func TestHelloCheck(t *testing.T) {
	bad := []func(*Hello){
		func(h *Hello) { h.Protocol = 2 },
		func(h *Hello) { h.Machine = "../etc" },
		func(h *Hello) { h.Machine = strings.Repeat("a", 65) },
		func(h *Hello) { h.Nonce = h.Nonce[:8] },
		func(h *Hello) { h.Platform.OS = "Linux OS" },
		func(h *Hello) { h.Platform.Daemon = "" },
		func(h *Hello) { h.Actions = []string{"ping"} },
		func(h *Hello) { h.Actions = []string{"daemon.ping@0"} },
		func(h *Hello) { h.Actions = []string{"daemon.ping@01"} },
		func(h *Hello) { h.Actions = make([]string, MaxActions+1) },
	}
	for i, f := range bad {
		h := hello()
		f(&h)
		if err := h.Check(); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestRefusedAndGoodbye(t *testing.T) {
	ik := key(t, 2)
	ipub := ik.Public().(ed25519.PublicKey)
	r, err := SignRefused(ik, "m1", nonce(1), ReasonRemoved)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRefused(ipub, "m1", nonce(1), r); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRefused(ipub, "m1", nonce(2), r); err == nil {
		t.Error("refusal replayed on another hello accepted")
	}
	if err := VerifyRefused(ipub, "m2", nonce(1), r); err == nil {
		t.Error("refusal for another machine accepted")
	}
	if err := VerifyRefused(ipub, "m1", nonce(1), Refused{Reason: ReasonRemoved}); err == nil {
		t.Error("unsigned removal accepted")
	}
	g, _ := SignGoodbye(ik, "m1", "s1", ReasonRemoved)
	if err := VerifyGoodbye(ipub, "m1", "s1", g); err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoodbye(ipub, "m1", "s2", g); err == nil {
		t.Error("goodbye from another session accepted")
	}
}

func testCode(t *testing.T, ik ed25519.PrivateKey) Code {
	t.Helper()
	return Code{URL: "https://fleet.example.com", Fingerprint: Fingerprint(ik.Public().(ed25519.PublicKey)), Secret: nonce(5)}
}

func TestCode(t *testing.T) {
	c := testCode(t, key(t, 2))
	s := c.String()
	if !strings.HasPrefix(s, CodePrefix) {
		t.Fatal(s)
	}
	got, err := ParseCode("  " + s + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != c.URL || got.Fingerprint != c.Fingerprint || !bytes.Equal(got.Secret, c.Secret) {
		t.Fatalf("round trip: %+v", got)
	}
	for _, s := range []string{
		"",
		"fleetd2-abc",
		CodePrefix + "!!!",
		CodePrefix + strings.Repeat("A", 2000),
	} {
		if _, err := ParseCode(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, u := range []string{
		"http://fleet.example.com",
		"https://user:pw@fleet.example.com",
		"https://fleet.example.com/?a=1",
		"https://fleet.example.com/#x",
		"https://fleet.example.com/path",
		"https://",
		"wss://fleet.example.com",
		"https:fleet.example.com",
	} {
		bad := c
		bad.URL = u
		if _, err := ParseCode(bad.String()); err == nil {
			t.Errorf("url %q accepted", u)
		}
	}
	bad := c
	bad.Secret = bad.Secret[:5]
	if _, err := ParseCode(bad.String()); err == nil {
		t.Error("short secret accepted")
	}
	// A code with an extra field is refused.
	raw := []byte(`{"fp":"` + c.Fingerprint + `","secret":"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU","url":"https://fleet.example.com","x":1}`)
	if _, err := ParseCode(CodePrefix + b64(raw)); err == nil {
		t.Error("unknown field accepted")
	}
	ws, err := WebsocketURL("https://fleet.example.com:8443/", PathConnect)
	if err != nil || ws != "wss://fleet.example.com:8443/agent/v1/connect" {
		t.Fatalf("%s %v", ws, err)
	}
}

func enrollExchange(t *testing.T, ik, mk ed25519.PrivateKey) (Code, EnrollHello, EnrollChallenge, EnrollRequest) {
	t.Helper()
	c := testCode(t, ik)
	h := EnrollHello{Protocol: Version, Nonce: nonce(1), Platform: Platform{Daemon: "0.1.0", OS: "darwin", Arch: "arm64"}}
	if err := h.Check(); err != nil {
		t.Fatal(err)
	}
	ch, err := SignEnrollChallenge(ik, h, nonce(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnrollChallenge(c, h, ch); err != nil {
		t.Fatal(err)
	}
	r, err := SignEnrollRequest(mk, c, h, ch, json.RawMessage(`{"hostname":"x", "os":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, codePub := EnrollVerifier(c.Secret)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, r); err != nil {
		t.Fatal(err)
	}
	return c, h, ch, r
}

func TestEnroll(t *testing.T) {
	ik, mk := key(t, 2), key(t, 1)
	ipub := ik.Public().(ed25519.PublicKey)
	c, h, ch, r := enrollExchange(t, ik, mk)
	e, err := SignEnrolled(ik, h, ch, r, "m1", "desk0", "desk", "worker-node")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnrolled(ipub, h, ch, r, e); err != nil {
		t.Fatal(err)
	}
	// The request carries no role or class: an unknown field such as a role claim is refused.
	if err := UnmarshalStrict([]byte(`{"code_id":"","machine_key":"","facts":{},"code_sig":"","sig":"","role":"server"}`), new(EnrollRequest)); err == nil {
		t.Error("role claim in enroll request accepted")
	}

	// An impostor server with another key is caught before the secret is sent.
	evil := key(t, 9)
	ech, _ := SignEnrollChallenge(evil, h, nonce(2))
	if _, err := VerifyEnrollChallenge(c, h, ech); err == nil {
		t.Error("impostor identity accepted")
	}
	// An impostor that shows the right public key but cannot sign is caught too.
	ech.Identity = ipub
	if _, err := VerifyEnrollChallenge(c, h, ech); err == nil {
		t.Error("stolen public key without signature accepted")
	}
	// A challenge recorded from another enrollment is refused.
	h2 := h
	h2.Nonce = nonce(3)
	if _, err := VerifyEnrollChallenge(c, h2, ch); err == nil {
		t.Error("replayed challenge accepted")
	}
	// A request whose facts were changed in transit is refused.
	r2 := r
	r2.Facts = json.RawMessage(`{"hostname":"y"}`)
	_, codePub := EnrollVerifier(c.Secret)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, r2); err == nil {
		t.Error("changed facts accepted")
	}
	r4 := r
	r4.Facts = json.RawMessage(`{"a":1,"a":2}`)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, r4); err == nil {
		t.Error("duplicate key in facts accepted")
	}
	// Name and class are independent: a name need not start with the class. Each must be well
	// formed.
	for _, name := range []string{"worker0", "box3", "node7"} {
		e2, err := SignEnrolled(ik, h, ch, r, "m1", name, "inference", "server")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := VerifyEnrolled(ipub, h, ch, r, e2); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"", "Box", "-x", "a b", strings.Repeat("a", 64)} {
		if _, err := SignEnrolled(ik, h, ch, r, "m1", name, "desk", "server"); err == nil {
			t.Errorf("name %q signed", name)
		}
	}
	for _, class := range []string{"", "Desk", "a-b", strings.Repeat("a", 17)} {
		if _, err := SignEnrolled(ik, h, ch, r, "m1", "desk0", class, "server"); err == nil {
			t.Errorf("class %q signed", class)
		}
	}
	for _, role := range []string{"", "GPU", "-x", "x-", "a b", strings.Repeat("a", 33)} {
		if _, err := SignEnrolled(ik, h, ch, r, "m1", "desk0", "desk", role); err == nil {
			t.Errorf("role %q signed", role)
		}
	}
	// A role or class changed in transit breaks the signature.
	moved := e
	moved.Role = "server"
	if err := VerifyEnrolled(ipub, h, ch, r, moved); err == nil {
		t.Error("changed role accepted")
	}
	moved = e
	moved.Class, moved.Name = "worker", "worker0"
	if err := VerifyEnrolled(ipub, h, ch, r, moved); err == nil {
		t.Error("changed class accepted")
	}
	forged, _ := SignEnrolled(evil, h, ch, r, "m1", "desk0", "desk", "worker-node")
	if err := VerifyEnrolled(ipub, h, ch, r, forged); err == nil {
		t.Error("forged enrolled accepted")
	}
}

// TestEnrollRelay plays a man in the middle that terminates TLS for the real server and relays the
// exchange. It sees everything the daemon sends, yet cannot enroll a key of its own.
func TestEnrollRelay(t *testing.T) {
	ik, mk, relayKey := key(t, 2), key(t, 1), key(t, 7)
	c, h, ch, r := enrollExchange(t, ik, mk)
	codeID, codeKey := EnrollKeys(c.Secret)
	_, codePub := EnrollVerifier(c.Secret)

	// The secret and the code key never appear in what the daemon sends.
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{c.Secret, codeKey.Seed()} {
		if bytes.Contains(wire, b) || bytes.Contains(wire, []byte(base64.StdEncoding.EncodeToString(b))) {
			t.Fatal("secret material on the wire")
		}
	}
	if !bytes.Equal(r.CodeID, codeID) {
		t.Fatal("code id")
	}
	// The id and the key are derived under different labels.
	if bytes.Equal(codeID, codeKey.Seed()) || bytes.Equal(codeID, codePub) {
		t.Fatal("code id and code key not separated")
	}

	// Swap in the relay's machine key, signed by the relay, keeping the daemon's code signature.
	swapped := r
	swapped.MachineKey = relayKey.Public().(ed25519.PublicKey)
	tr, _ := enrollRequestTranscript(h, ch, c.URL, swapped)
	swapped.Sig, _ = Sign(relayKey, PurposeEnrollRequest, tr)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, swapped); err == nil {
		t.Error("relay enrolled its own key")
	}
	// The machine key's signature cannot stand in for the code signature: the purposes differ.
	mixed := r
	mixed.CodeSig = r.Sig
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, mixed); err == nil {
		t.Error("machine signature accepted as code signature")
	}
	// Nor can a code signature made by the code key under the machine purpose.
	t0, _ := enrollRequestTranscript(h, ch, c.URL, r)
	mixed.CodeSig, _ = Sign(codeKey, PurposeEnrollRequest, t0)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, mixed); err == nil {
		t.Error("code signature under another purpose accepted")
	}
	// Replay the daemon's request into a fresh exchange the relay opened with the server.
	h2 := h
	h2.Nonce = nonce(4)
	ch2, _ := SignEnrollChallenge(ik, h2, nonce(5))
	if err := VerifyEnrollRequest(h2, ch2, c.URL, codePub, r); err == nil {
		t.Error("replayed request accepted in another exchange")
	}
	// A request made for one URL does not check against a code issued under another.
	if err := VerifyEnrollRequest(h, ch, "https://other.example.com", codePub, r); err == nil {
		t.Error("request for another URL accepted")
	}
	if err := VerifyEnrollRequest(h, ch, "http://fleet.example.com", codePub, r); err == nil {
		t.Error("bad issue URL accepted")
	}
	// A wrong code (another code key) does not check.
	_, otherPub := EnrollVerifier(bytes.Repeat([]byte{9}, SecretSize))
	if err := VerifyEnrollRequest(h, ch, c.URL, otherPub, r); err == nil {
		t.Error("wrong code accepted")
	}
	// What the server stores (the id and the public key) cannot make a request for another key:
	// the best it can do is sign with some other key, which does not check.
	forged := swapped
	forged.CodeSig, _ = Sign(relayKey, PurposeEnrollCode, tr)
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, forged); err == nil {
		t.Error("code signature by another key accepted")
	}
	// Missing or short fields are refused.
	for _, f := range []func(*EnrollRequest){
		func(x *EnrollRequest) { x.CodeSig = nil },
		func(x *EnrollRequest) { x.CodeID = x.CodeID[:8] },
		func(x *EnrollRequest) { x.MachineKey = nil },
	} {
		bad := r
		f(&bad)
		if err := VerifyEnrollRequest(h, ch, c.URL, codePub, bad); err == nil {
			t.Error("malformed request accepted")
		}
	}
	if err := VerifyEnrollRequest(h, ch, c.URL, nil, r); err == nil {
		t.Error("empty code key accepted")
	}
	// The relay may forward the request unchanged; that enrolls the daemon's own key, which the
	// relay cannot use.
	if err := VerifyEnrollRequest(h, ch, c.URL, codePub, r); err != nil {
		t.Fatal(err)
	}
}

func TestStrictDecoding(t *testing.T) {
	var m Message
	for name, in := range map[string]string{
		"duplicate key":         `{"type":"a","type":"b","body":{}}`,
		"wrong case key":        `{"Type":"a","body":{}}`,
		"invalid UTF-8":         "{\"type\":\"a\xff\",\"body\":{}}",
		"lone high surrogate":   `{"type":"a\ud800","body":{}}`,
		"lone low surrogate":    `{"type":"a\udc00","body":{}}`,
		"unknown field":         `{"type":"a","body":{},"x":1}`,
		"trailing data":         `{"type":"a","body":{}} {}`,
		"duplicate in raw body": `{"type":"a","body":{"k":1,"k":2}}`,
	} {
		if err := UnmarshalStrict([]byte(in), &m); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := UnmarshalStrict([]byte(`{"type":"a\ud83d\ude00","body":{"k":[{"a":1},{"a":1}]}}`), &m); err != nil {
		t.Errorf("valid message refused: %v", err)
	}
	var sc SignedCommand
	if err := UnmarshalStrict([]byte(`{"command":{"Machine":"m"},"sig":""}`), &sc); err == nil {
		t.Error("wrong case nested key accepted")
	}
	for _, in := range []string{"\"\xff\"", `"\udfff"`, `{"a":"\ud800x"}`} {
		if _, err := CanonicalizeJSON([]byte(in)); err == nil {
			t.Errorf("canonical accepted %q", in)
		}
	}
	// A real U+FFFD is still fine: only the inputs that would turn into one are refused.
	if _, err := CanonicalizeJSON([]byte(`"\ufffd"`)); err != nil {
		t.Error(err)
	}
}

func cmd() Command {
	return Command{Machine: "m1", Session: "s1", ID: "c1", Action: ActionPing, Version: 1, Issued: 1000, NotAfter: 1060}
}

func TestCommand(t *testing.T) {
	ik := key(t, 2)
	ipub := ik.Public().(ed25519.PublicKey)
	now := time.Unix(1010, 0)
	sc, err := SignCommand(ik, cmd())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCommand(ipub, "m1", "s1", now, sc); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCommand(ipub, "m2", "s1", now, sc); !errors.Is(err, ErrWrongMachine) {
		t.Errorf("other machine: %v", err)
	}
	if err := VerifyCommand(ipub, "m1", "s0", now, sc); !errors.Is(err, ErrWrongSession) {
		t.Errorf("other session (replay): %v", err)
	}
	if err := VerifyCommand(ipub, "m1", "s1", time.Unix(1060+301, 0), sc); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	if err := VerifyCommand(ipub, "m1", "s1", time.Unix(1000-301, 0), sc); !errors.Is(err, ErrExpired) {
		t.Errorf("from the future: %v", err)
	}
	forged, _ := SignCommand(key(t, 3), cmd())
	if err := VerifyCommand(ipub, "m1", "s1", now, forged); err == nil {
		t.Error("forged command accepted")
	}
	tampered := sc
	tampered.Command.Action = ActionFacts
	if err := VerifyCommand(ipub, "m1", "s1", now, tampered); err == nil {
		t.Error("tampered action accepted")
	}
	// Args are signed in canonical form: re-spacing is fine, changing them is not.
	c := cmd()
	c.Args = json.RawMessage(`{"b":1,"a":2}`)
	sc2, err := SignCommand(ik, c)
	if err != nil {
		t.Fatal(err)
	}
	sc2.Command.Args = json.RawMessage(`{ "a": 2, "b": 1 }`)
	if err := VerifyCommand(ipub, "m1", "s1", now, sc2); err != nil {
		t.Errorf("re-spaced args refused: %v", err)
	}
	sc2.Command.Args = json.RawMessage(`{"a":2,"b":1,"b":1}`)
	if err := VerifyCommand(ipub, "m1", "s1", now, sc2); err == nil {
		t.Error("duplicate-key args accepted")
	}
	long := cmd()
	long.NotAfter = long.Issued + 3600
	// A lifetime long enough to overflow time.Duration arithmetic is refused too.
	huge := cmd()
	huge.Issued, huge.NotAfter = 1000, 1000+295*365*24*3600
	if _, err := SignCommand(ik, huge); err == nil {
		t.Error("295-year command signed")
	}
	for _, issued := range []int64{0, -1, 1 << 62} {
		bad := cmd()
		bad.Issued, bad.NotAfter = issued, issued+60
		if _, err := SignCommand(ik, bad); err == nil {
			t.Errorf("issued %d signed", issued)
		}
	}
	if _, err := SignCommand(ik, long); err == nil {
		t.Error("over-long lifetime signed")
	}
	// The wire round trip keeps the signature good.
	b, _ := Encode(TypeCommand, sc)
	m, err := Decode(b, MaxMessageBytes)
	if err != nil {
		t.Fatal(err)
	}
	var back SignedCommand
	if err := DecodeBody(m, TypeCommand, &back); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCommand(ipub, "m1", "s1", now, back); err != nil {
		t.Fatal(err)
	}
}

func TestResult(t *testing.T) {
	mk := key(t, 1)
	mpub := mk.Public().(ed25519.PublicKey)
	sr, err := SignResult(mk, Result{Machine: "m1", Session: "s1", ID: "c1", OK: true, Data: json.RawMessage(`{"x":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyResult(mpub, "m1", "s1", sr); err != nil {
		t.Fatal(err)
	}
	if err := VerifyResult(mpub, "m1", "s2", sr); err == nil {
		t.Error("result for another session accepted")
	}
	sr.Result.Data = json.RawMessage(`{"x":2}`)
	if err := VerifyResult(mpub, "m1", "s1", sr); err == nil {
		t.Error("tampered data accepted")
	}
	both, _ := SignResult(mk, Result{Machine: "m1", Session: "s1", ID: "c1", OK: true, Error: &ResultError{Code: ErrCodeFailed}})
	if err := VerifyResult(mpub, "m1", "s1", both); err == nil {
		t.Error("ok with error accepted")
	}
}

func TestFactsCanonical(t *testing.T) {
	f := Facts{Hostname: "h", OS: OSFacts{Family: "linux"}, Memory: MemFacts{Total: 1 << 40}}
	if _, err := Canonical(f); err != nil {
		t.Fatal(err)
	}
	if _, err := Canonical(PingResult{Daemon: "x"}); err != nil {
		t.Fatal(err)
	}
}
