package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// accounts is the smallest System a recipe of accounts and files needs.
type accounts struct {
	mu    sync.Mutex
	m     map[string]recipe.Account
	delay time.Duration // how long CreateAccount takes
}

func (a *accounts) LookupAccount(n string) (recipe.Account, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	x, ok := a.m[n]
	return x, ok, nil
}

func (a *accounts) CreateAccount(_ context.Context, n, home string) error {
	time.Sleep(a.delay)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.m[n] = recipe.Account{Name: n, UID: os.Getuid(), GID: os.Getgid(), Group: n, Home: home, Shell: "/usr/sbin/nologin"}
	return nil
}

func (a *accounts) Privileged() bool                                  { return true }
func (a *accounts) NologinShell(s string) bool                        { return s == "/usr/sbin/nologin" }
func (a *accounts) DaemonReload(context.Context) error                { return nil }
func (a *accounts) UnitEnabled(context.Context, string) (bool, error) { return true, nil }
func (a *accounts) EnableUnit(context.Context, string) error          { return nil }
func (a *accounts) UnitActive(context.Context, string) (bool, error)  { return true, nil }
func (a *accounts) RestartUnit(context.Context, string) error         { return nil }
func (a *accounts) UnitLinked(string, string) (bool, error)           { return true, nil }
func (a *accounts) LinkUnit(context.Context, string) error            { return nil }
func (a *accounts) Refresh(context.Context) error                     { return nil }
func (a *accounts) StopUnit(context.Context, string) error            { return nil }
func (a *accounts) DisableUnit(context.Context, string) error         { return nil }
func (a *accounts) UnitStopped(context.Context, string) (bool, error) { return true, nil }

type recipeRig struct {
	*rig
	root  string
	owner ed25519.PrivateKey
	sys   *accounts
}

func newRecipeRig(t *testing.T, withKey bool) *recipeRig {
	r := &recipeRig{rig: newRig(t), root: t.TempDir()}
	for _, d := range []string{"etc", "opt"} {
		os.Mkdir(filepath.Join(r.root, d), 0o755)
		os.Chmod(filepath.Join(r.root, d), 0o755)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	r.owner = key
	r.sys = &accounts{m: map[string]recipe.Account{"root": {Name: "root", UID: os.Getuid(), GID: os.Getgid()}}}
	dir := state.Dir{Path: t.TempDir()}
	cfg := recipe.Config{
		Class:     "worker",
		Store:     dir,
		System:    r.sys,
		Root:      r.root,
		LockPath:  dir.RecipeLockPath(),
		Sandboxed: func() bool { return true },
	}
	if withKey {
		cfg.OwnerKeys = []ed25519.PublicKey{pub}
	}
	r.cfg.Recipes = recipe.NewEngine(cfg)
	// A slow runner under the race detector can miss a 30ms heartbeat while an apply runs; the
	// server would then close the session in the middle of the test.
	r.cfg.MinHeartbeat, r.cfg.MaxHeartbeat = time.Second, time.Second
	return r
}

// appDir is where the test recipe keeps its account and file: macOS has no /etc or /var/lib for
// recipes.
func appDir() (home, conf string) {
	if runtime.GOOS == "darwin" {
		return "/opt/fleet/app", "/opt/fleet/app/app.conf"
	}
	return "/var/lib/fleet/app", "/etc/fleet/app/app.conf"
}

func (r *recipeRig) args(t *testing.T, port string) json.RawMessage {
	content := "port={{port}}\n"
	h := sha256.Sum256([]byte(content))
	home, conf := appDir()
	rec, _ := json.Marshal(recipe.Recipe{
		Format: 1, Name: "app", Class: "worker", OS: runtime.GOOS, Version: 1,
		Values: []recipe.ValueDecl{{Name: "port", Type: recipe.TypePort}},
		Steps: []recipe.Step{
			{ID: "account", Action: recipe.ActAccountEnsure, Account: &recipe.AccountSpec{Name: "fleet-app", Home: home}},
			{ID: "conf", Action: recipe.ActFilePut, File: &recipe.FileSpec{Path: conf, Mode: "0640", Owner: "fleet-app",
				Template: recipe.TemplateConf, Content: content, SHA256: hex.EncodeToString(h[:])}},
		},
	})
	b, _ := json.Marshal(proto.RecipeApplyArgs{Recipe: rec, Signature: string(sshsigtest.Sign(r.owner, recipe.Namespace, rec)), Values: map[string]string{"port": port}})
	return b
}

func TestRecipeApply(t *testing.T) {
	r := newRecipeRig(t, true)
	r.start()
	s := r.session()
	if !slices.Contains(s.Hello.Actions, "recipe.apply@1") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	cmd := s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, r.args(t, "8080"))
	res := do(t, s, cmd)
	if !res.OK {
		t.Fatalf("apply: %+v", res.Error)
	}
	var out proto.RecipeApplyResult
	if err := json.Unmarshal(res.Data, &out); err != nil || !out.Done || len(out.Steps) != 2 {
		t.Fatalf("result %s", res.Data)
	}
	for i, want := range []string{"account", "conf"} {
		select {
		case st := <-s.Steps:
			if st.Command != cmd.Command.ID || st.Status.Step != want || st.Status.Status != proto.StepChanged || st.Recipe != "app" || st.Hash != out.Hash {
				t.Fatalf("step %d: %+v", i, st)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no step report")
		}
	}
	_, conf := appDir()
	if b, _ := os.ReadFile(filepath.Join(r.root, conf)); string(b) != "port=8080\n" {
		t.Fatalf("file %q", b)
	}

	code := func(res proto.Result) string {
		if res.OK {
			return "ok"
		}
		return res.Error.Code + " " + res.Error.Message
	}
	// The same command again gets its first result back and is not run again.
	if again := do(t, s, cmd); string(again.Data) != string(res.Data) {
		t.Fatal("repeat ran again")
	}
	// A new command with a seq already used is a replay.
	if got := code(do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, r.args(t, "8080")))); got != "refused replayed" {
		t.Fatalf("replay: %s", got)
	}
	if got := code(do(t, s, s.NewCommand(proto.ActionRecipeApply, 1, r.args(t, "8080")))); got != "refused seq_required" {
		t.Fatalf("seq 0: %s", got)
	}
	if got := code(do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 5, r.args(t, "80800")))); got != "refused bad_values" {
		t.Fatalf("bad value: %s", got)
	}
	// An expired apply is refused by the agent before the engine sees it.
	c := s.NewSeqCommand(proto.ActionRecipeApply, 1, 9, r.args(t, "8081")).Command
	c.Issued, c.NotAfter = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-time.Hour+time.Minute).Unix()
	sc, _ := proto.SignCommand(r.srv.Identity, c)
	if got := code(do(t, s, sc)); got != "refused expired" {
		t.Fatalf("expired: %s", got)
	}
	// Only recipe.apply may carry a seq.
	if got := code(do(t, s, s.NewSeqCommand(proto.ActionPing, 1, 10, nil))); got != proto.ErrCodeRefused+" commands that change the machine are not supported" {
		t.Fatalf("seq on ping: %s", got)
	}
	// The expired command did not spend seq 9.
	if got := code(do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 9, r.args(t, "8081")))); got != "ok" {
		t.Fatalf("after expiry: %s", got)
	}
}

func TestRecipeApplyNoKey(t *testing.T) {
	r := newRecipeRig(t, false)
	r.start()
	s := r.session()
	if slices.Contains(s.Hello.Actions, "recipe.apply@1") {
		t.Fatal("advertised recipe.apply with no owner key")
	}
	res := do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, r.args(t, "8080")))
	if res.OK || res.Error.Message != proto.RecipeNoOwnerKey {
		t.Fatalf("%+v", res.Error)
	}
}

func TestRecipeApplyWithoutEngine(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	if len(s.Hello.Actions) != 2 {
		t.Fatalf("actions %v", s.Hello.Actions)
	}
	if res := do(t, s, s.NewCommand(proto.ActionRecipeApply, 1, nil)); res.OK || res.Error.Code != proto.ErrCodeUnknownAction {
		t.Fatalf("%+v", res.Error)
	}
	if res := do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, nil)); res.OK || res.Error.Code != proto.ErrCodeRefused {
		t.Fatalf("%+v", res.Error)
	}
}

// TestRecipeApplyTimeout: the agent's ApplyTimeout reaches the engine, which stops a slow apply
// between steps; without it the engine's own 15-minute default would let this one finish.
func TestRecipeApplyTimeout(t *testing.T) {
	r := newRecipeRig(t, true)
	r.sys.delay = 800 * time.Millisecond
	r.cfg.ApplyTimeout = 200 * time.Millisecond
	r.start()
	s := r.session()
	res := do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, r.args(t, "8080")))
	if res.OK || res.Error.Code != proto.ErrCodeFailed || res.Error.Message != proto.RecipeInterrupted {
		t.Fatalf("%+v", res.Error)
	}
	var out proto.RecipeApplyResult
	if err := json.Unmarshal(res.Data, &out); err != nil || out.Done || len(out.Steps) != 1 || out.Steps[0].Step != "account" {
		t.Fatalf("result %s", res.Data)
	}
	if _, conf := appDir(); fileExists(filepath.Join(r.root, conf)) {
		t.Fatal("the step after the bound ran")
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
