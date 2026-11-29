package model

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// devEngine is the rig's engine with development mode read from on, logging to log.
func (r *rig) devEngine(on *atomic.Bool, log *bytes.Buffer) *Engine {
	e := r.engine()
	e.cfg.Development = on.Load
	if log != nil {
		e.cfg.Logger = slog.New(slog.NewTextHandler(log, nil))
	}
	return e
}

// argsSig is a model.fetch with the signature given as it is.
func argsSig(data []byte, sig, name, tag string) json.RawMessage {
	b, _ := json.Marshal(proto.ModelFetchArgs{List: data, Signature: sig, Name: name, Tag: tag})
	return b
}

const devTaken = "development mode: taking a model list without a valid owner signature"

// With development mode off, the switch being there but false changes nothing: a list with no
// signature, or one signed by another key, is refused as before and no state is written.
func TestDevelopmentModeOffRefusesUnsigned(t *testing.T) {
	r := newRig(t)
	var on atomic.Bool
	var log bytes.Buffer
	e := r.devEngine(&on, &log)
	data := encodeList(t, r.list(1, "plain"))
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		raw  json.RawMessage
		want string
	}{
		"unsigned":  {argsSig(data, "", "llama", "8b"), proto.ModelBadArgs},
		"other key": {argsSig(data, string(sshsigtest.Sign(other, Namespace, data)), "llama", "8b"), proto.ModelBadSig},
		"garbage":   {argsSig(data, "not a signature", "llama", "8b"), proto.ModelBadSig},
	} {
		if _, rerr := r.fetchRaw(e, c.raw); word(rerr) != "refused/"+c.want {
			t.Fatalf("%s: got %s, want %s", name, word(rerr), c.want)
		}
	}
	if b, _ := r.dir.ReadModelState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	if r.reg.total() != 0 || len(r.srv.models) != 0 {
		t.Fatal("a refused list reached a server")
	}
	if strings.Contains(log.String(), "development mode") {
		t.Fatalf("logged %q", log.String())
	}
}

// With development mode on, a list with no signature, or one that does not verify, is taken and
// its model loaded; each such list is logged. A list the owner signed is not logged.
func TestDevelopmentModeTakesUnsignedList(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for name, sig := range map[string]func([]byte) string{
		"unsigned":  func([]byte) string { return "" },
		"other key": func(d []byte) string { return string(sshsigtest.Sign(other, Namespace, d)) },
		"garbage":   func([]byte) string { return "not a signature" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			var on atomic.Bool
			on.Store(true)
			var log bytes.Buffer
			data := encodeList(t, r.list(1, "plain"))
			res, rerr := r.fetchRaw(r.devEngine(&on, &log), argsSig(data, sig(data), "llama", "8b"))
			if rerr != nil || res.ListVersion != 1 {
				t.Fatalf("%s %+v", word(rerr), res)
			}
			r.loaded()
			if n := strings.Count(log.String(), devTaken); n != 1 {
				t.Fatalf("logged %d times: %q", n, log.String())
			}
			// Present again: the held list is used while the mode is on.
			if res, rerr := r.fetchRaw(r.devEngine(&on, nil), argsSig(data, sig(data), "llama", "8b")); rerr != nil || !res.Present {
				t.Fatalf("%s %+v", word(rerr), res)
			}
		})
	}
	r := newRig(t)
	var on atomic.Bool
	on.Store(true)
	var log bytes.Buffer
	if _, rerr := r.fetch(r.devEngine(&on, &log), r.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	if strings.Contains(log.String(), devTaken) {
		t.Fatalf("a signed list was logged as unsigned: %q", log.String())
	}
}

// Development mode skips the signature check and nothing else: grammar, class, entry, names,
// sizes, the pinned hashes, the allow-listed hosts and the version rules still hold.
func TestDevelopmentModeKeepsListChecks(t *testing.T) {
	mod := func(r *rig, f func(*List)) []byte {
		l := r.list(1, "plain")
		f(l)
		return encodeList(r.t, l)
	}
	for name, c := range map[string]struct {
		raw  func(r *rig) json.RawMessage
		want string
	}{
		"wrong class": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Class = "gpu" }), "", "llama", "8b")
		}, "refused/" + proto.ModelWrongClass},
		"source off list": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Models[0].Source = "https://" + evilHost + "/plain" }), "", "llama", "8b")
		}, "refused/" + proto.ModelBadList},
		"http source": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Models[0].Source = "http://" + regHost + "/plain" }), "", "llama", "8b")
		}, "refused/" + proto.ModelBadList},
		"not in list": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(*List) {}), "", "nope", "1")
		}, "refused/" + proto.ModelNotInList},
		"name slash": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(*List) {}), "", "a/b", "8b")
		}, "refused/" + proto.ModelBadArgs},
		"over its own total": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.MaxTotalBytes = 10 }), "", "llama", "8b")
		}, "refused/" + proto.ModelBadList},
		"too large": {func(r *rig) json.RawMessage {
			return argsSig(bytes.Repeat([]byte(" "), proto.MaxModelListBytes+1), "", "llama", "8b")
		}, "refused/" + proto.ModelBadArgs},
		"signature too large": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(*List) {}), strings.Repeat("x", proto.MaxModelListSignatureBytes+1), "llama", "8b")
		}, "refused/" + proto.ModelBadArgs},
		"unknown arg": {func(r *rig) json.RawMessage {
			return json.RawMessage(`{"list":"e30=","signature":"","name":"llama","tag":"8b","development_mode":true}`)
		}, "refused/" + proto.ModelBadArgs},
		"wrong hash": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Models[0].Source = "https://" + regHost + "/wrong" }), "", "llama", "8b")
		}, "failed/" + proto.ModelHashMismatch},
		"too big": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Models[0].Source = "https://" + regHost + "/big" }), "", "llama", "8b")
		}, "failed/" + proto.ModelSizeMismatch},
		"redirect off list": {func(r *rig) json.RawMessage {
			return argsSig(mod(r, func(l *List) { l.Models[0].Source = "https://" + regHost + "/offlist" }), "", "llama", "8b")
		}, "failed/" + proto.ModelDownload},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			var on atomic.Bool
			on.Store(true)
			if _, rerr := r.fetchRaw(r.devEngine(&on, nil), c.raw(r)); word(rerr) != c.want {
				t.Fatalf("got %s, want %s", word(rerr), c.want)
			}
			if _, ok := r.srv.has("llama:8b"); ok {
				t.Fatal("loaded")
			}
		})
	}

	// The version rules: an older list is a rollback, the same version with other bytes is reused.
	r := newRig(t)
	var on atomic.Bool
	on.Store(true)
	e := r.devEngine(&on, nil)
	if _, rerr := r.fetchRaw(e, argsSig(encodeList(t, r.list(2, "plain")), "", "llama", "8b")); rerr != nil {
		t.Fatal(word(rerr))
	}
	if _, rerr := r.fetchRaw(e, argsSig(encodeList(t, r.list(1, "plain")), "", "llama", "8b")); word(rerr) != "refused/"+proto.ModelRollback {
		t.Fatal(word(rerr))
	}
	l := r.list(2, "plain")
	l.MinFreeBytes = 1
	if _, rerr := r.fetchRaw(e, argsSig(encodeList(t, l), "", "llama", "8b")); word(rerr) != "refused/"+proto.ModelReused {
		t.Fatal(word(rerr))
	}
}

// A list taken unsigned is not used once development mode is off: the held list no longer checks,
// so a model is not created from it, and only a newer list the owner signed is taken.
func TestDevelopmentModeOffAfterUnsignedList(t *testing.T) {
	r := newRig(t)
	var on atomic.Bool
	on.Store(true)
	e := r.devEngine(&on, nil)
	data := encodeList(t, r.list(1, "plain"))
	if _, rerr := r.fetchRaw(e, argsSig(data, "", "llama", "8b")); rerr != nil {
		t.Fatal(word(rerr))
	}
	on.Store(false)
	delete(r.srv.models, "llama:8b")
	if _, rerr := r.fetchRaw(e, argsSig(data, "", "llama", "8b")); word(rerr) != "refused/"+proto.ModelBadArgs {
		t.Fatal(word(rerr))
	}
	// The same bytes, now signed: the held list is still the unsigned one, so nothing is created.
	if _, rerr := r.fetch(e, r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelListChanged {
		t.Fatal(word(rerr))
	}
	if _, ok := r.srv.has("llama:8b"); ok {
		t.Fatal("created from a list taken unsigned after the mode went off")
	}
	if _, rerr := r.fetch(e, r.list(2, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	r.loaded()
}

// The mode is turned off part way through a fetch: the held list is checked again before the
// model is created, and that check now needs the signature.
func TestDevelopmentModeOffDuringFetch(t *testing.T) {
	r := newRig(t)
	var on atomic.Bool
	on.Store(true)
	r.hook = func(p string) {
		if p == "blobs-done" {
			on.Store(false)
		}
	}
	data := encodeList(t, r.list(1, "plain"))
	if _, rerr := r.fetchRaw(r.devEngine(&on, nil), argsSig(data, "", "llama", "8b")); word(rerr) != "failed/"+proto.ModelListChanged {
		t.Fatal(word(rerr))
	}
	if _, ok := r.srv.has("llama:8b"); ok {
		t.Fatal("created")
	}
}
