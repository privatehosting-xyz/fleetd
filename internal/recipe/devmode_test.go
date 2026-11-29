package recipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"math"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/proto"
)

const devTaken = "development mode: taking a recipe without a valid owner signature"

// devEngine is the rig's engine with development mode read from on, counting each time it is
// asked, and logging to log.
func (r *rig) devEngine(on *atomic.Bool, asked *atomic.Int64, log *bytes.Buffer) *Engine {
	e := r.engine(nil)
	e.cfg.Development = func() bool {
		if asked != nil {
			asked.Add(1)
		}
		return on.Load()
	}
	if log != nil {
		e.cfg.Logger = slog.New(slog.NewTextHandler(log, nil))
	}
	return e
}

func devOn() *atomic.Bool {
	var on atomic.Bool
	on.Store(true)
	return &on
}

// unsignedKinds are the signatures development mode lets through: none, another key's and noise.
func unsignedKinds(t *testing.T) map[string]func([]byte) string {
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]func([]byte) string{
		"unsigned":  func([]byte) string { return "" },
		"other key": func(b []byte) string { return string(sshsigtest.Sign(other, Namespace, b)) },
		"garbage":   func([]byte) string { return "not a signature" },
	}
}

// With the switch there but off, an unsigned recipe or one signed by another key is refused as
// before, nothing changes and nothing is logged about development mode.
func TestDevelopmentModeOffRefusesUnsigned(t *testing.T) {
	r := newRig(t)
	var on atomic.Bool
	var log bytes.Buffer
	e := r.devEngine(&on, nil, &log)
	rec := encode(t, webRecipe(1))
	want := map[string]string{"unsigned": proto.RecipeBadArgs, "other key": proto.RecipeBadSig, "garbage": proto.RecipeBadSig}
	for name, sig := range unsignedKinds(t) {
		_, rerr := r.apply(e, r.argsSig(rec, sig(rec), goodValues))
		refusedWith(t, rerr, proto.ErrCodeRefused, want[name])
	}
	if b, _ := r.dir.ReadRecipeState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	r.untouched()
	if strings.Contains(log.String(), "development mode") {
		t.Fatalf("logged %q", log.String())
	}
}

// With development mode on, a recipe with no signature or one that does not verify is applied,
// spends its seq and is logged once. A recipe the owner signed is applied and not logged as unsigned.
// The mode is asked exactly once for each apply.
func TestDevelopmentModeAppliesUnsigned(t *testing.T) {
	for name, sig := range unsignedKinds(t) {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			var asked atomic.Int64
			var log bytes.Buffer
			e := r.devEngine(devOn(), &asked, &log)
			rec := encode(t, webRecipe(1))
			res, rerr := r.apply(e, r.argsSig(rec, sig(rec), goodValues))
			if rerr != nil {
				t.Fatalf("%+v", rerr)
			}
			if res.Recipe != "web" || res.Version != 1 {
				t.Fatalf("%+v", res)
			}
			if asked.Load() != 1 {
				t.Fatalf("asked %d times", asked.Load())
			}
			if n := strings.Count(log.String(), devTaken); n != 1 {
				t.Fatalf("logged %d times: %q", n, log.String())
			}
			if _, ok := r.tree()["etc/fleet/web/web.conf"]; !ok {
				t.Fatalf("not applied: %v", r.tree())
			}
			// The seq was spent: the same command is a replay.
			_, rerr = e.Apply(context.Background(), Request{Seq: r.seq, Args: r.argsSig(rec, sig(rec), goodValues)}, nil)
			refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
		})
	}
	r := newRig(t)
	var log bytes.Buffer
	if _, rerr := r.apply(r.devEngine(devOn(), nil, &log), r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(log.String(), devTaken) {
		t.Fatalf("a signed recipe was logged as unsigned: %q", log.String())
	}
}

// Development mode skips the signature and nothing else: the args, the recipe grammar, the class,
// the platform, the values, an oversized signature and the missing owner key are refused as before,
// and nothing changes.
func TestDevelopmentModeKeepsChecks(t *testing.T) {
	unsigned := func(r *rig, f func(*Recipe)) json.RawMessage {
		rec := webRecipe(1)
		if f != nil {
			f(rec)
		}
		return r.argsSig(encode(r.t, rec), "", goodValues)
	}
	for _, tc := range []struct {
		name string
		mk   func(r *rig) json.RawMessage
		want string
	}{
		{"wrong class", func(r *rig) json.RawMessage { return unsigned(r, func(rec *Recipe) { rec.Class = "mini" }) }, proto.RecipeWrongClass},
		{"wrong os", func(r *rig) json.RawMessage { return unsigned(r, func(rec *Recipe) { rec.OS = otherOS() }) }, proto.RecipeWrongPlatform},
		{"wrong arch", func(r *rig) json.RawMessage {
			return unsigned(r, func(rec *Recipe) { rec.Arch = []string{otherArch()} })
		}, proto.RecipeWrongPlatform},
		{"unknown recipe field", func(r *rig) json.RawMessage {
			rec := strings.Replace(string(encode(r.t, webRecipe(1))), `"format":1`, `"format":1,"run":"sh"`, 1)
			return r.argsSig([]byte(rec), "", goodValues)
		}, proto.RecipeBadRecipe},
		{"path outside the allowed roots", func(r *rig) json.RawMessage {
			return unsigned(r, func(rec *Recipe) { rec.Steps[2].File.Path = "/etc/passwd" })
		}, proto.RecipeBadRecipe},
		{"content hash", func(r *rig) json.RawMessage {
			return unsigned(r, func(rec *Recipe) { rec.Steps[2].File.SHA256 = sum("other") })
		}, proto.RecipeBadRecipe},
		{"bad values", func(r *rig) json.RawMessage {
			return r.argsSig(encode(r.t, webRecipe(1)), "", map[string]string{"addr": "198.51.100.1", "port": "80", "host": "a.example.com"})
		}, proto.RecipeBadValues},
		{"unknown arg", func(r *rig) json.RawMessage {
			return json.RawMessage(`{"recipe":"e30=","signature":"","values":{},"development_mode":true}`)
		}, proto.RecipeBadArgs},
		{"signature too large", func(r *rig) json.RawMessage {
			return r.argsSig(encode(r.t, webRecipe(1)), strings.Repeat("x", proto.MaxRecipeSignatureBytes+1), goodValues)
		}, proto.RecipeBadArgs},
		{"not a recipe", func(r *rig) json.RawMessage { return r.argsSig([]byte(`{"format":99}`), "", goodValues) }, proto.RecipeBadRecipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			_, rerr := r.apply(r.devEngine(devOn(), nil, nil), tc.mk(r))
			refusedWith(t, rerr, proto.ErrCodeRefused, tc.want)
			// Values are checked after the seq is spent, signed or not; everything before is not.
			if b, _ := r.dir.ReadRecipeState(); b != nil && tc.want != proto.RecipeBadValues {
				t.Fatalf("state written: %s", b)
			}
			r.untouched()
		})
	}

	// No owner key built in: development mode does not stand in for one.
	r := newRig(t)
	e := r.devEngine(devOn(), nil, nil)
	e.cfg.OwnerKeys = nil
	if e.Advertise() {
		t.Fatal("advertised with no owner key")
	}
	_, rerr := r.apply(e, r.argsSig(encode(t, webRecipe(1)), "", goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeNoOwnerKey)
	r.untouched()
}

// The version, replay and seq rules hold for recipes taken unsigned, and what they stored still
// binds signed recipes once the mode is off.
func TestDevelopmentModeKeepsVersionAndSeq(t *testing.T) {
	r := newRig(t)
	on := devOn()
	e := r.devEngine(on, nil, nil)
	unsigned := func(v int) json.RawMessage { return r.argsSig(encode(t, webRecipe(v)), "", goodValues) }
	if _, rerr := r.apply(e, unsigned(3)); rerr != nil {
		t.Fatal(rerr)
	}
	_, rerr := r.apply(e, unsigned(2))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeRollback)
	_, rerr = e.Apply(context.Background(), Request{Seq: r.seq, Args: unsigned(3)}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeReplayed)
	_, rerr = e.Apply(context.Background(), Request{Seq: 0, Args: unsigned(3)}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeNeedsSeq)
	_, rerr = e.Apply(context.Background(), Request{Seq: math.MaxInt64, Args: unsigned(3)}, nil)
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadArgs)

	// The mode goes off: unsigned is refused again, and the version taken unsigned still counts.
	on.Store(false)
	_, rerr = r.apply(e, unsigned(4))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadArgs)
	_, rerr = r.apply(e, r.args(encode(t, webRecipe(2)), goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeRollback)
	if _, rerr := r.apply(e, r.args(encode(t, webRecipe(4)), goodValues)); rerr != nil {
		t.Fatal(rerr)
	}
}

// A nil Development, as an engine built without it has, is off.
func TestDevelopmentModeNilIsOff(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	if e.cfg.Development != nil {
		t.Fatal("the rig set Development")
	}
	rec := encode(t, webRecipe(1))
	_, rerr := r.apply(e, r.argsSig(rec, "", goodValues))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadArgs)
	_, rerr = r.apply(e, json.RawMessage(`{"recipe":"e30=","signature":"","values":{},"development_mode":true}`))
	refusedWith(t, rerr, proto.ErrCodeRefused, proto.RecipeBadArgs)
	r.untouched()
}
