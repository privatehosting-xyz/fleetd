package recipe

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
	"github.com/privatehosting-xyz/fleetd/internal/ledger"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Store keeps the recipe state file. state.Dir is the real one.
type Store interface {
	// ReadRecipeState returns the file, or nil when there is none yet.
	ReadRecipeState() ([]byte, error)
	// WriteRecipeState replaces the file atomically.
	WriteRecipeState([]byte) error
}

// Config is what an Engine needs.
type Config struct {
	// OwnerKeys are the keys a recipe must be signed with. With none, every recipe is refused.
	OwnerKeys []ed25519.PublicKey
	// Development reports whether development mode is on; it is asked once for each apply. While
	// it is, a recipe with no signature, or with one that does not verify against OwnerKeys, is
	// taken as if the owner had signed it, and every other check stays. Nil means off. The daemon
	// sets it from root's file only (see policy.DevelopmentMode).
	Development func() bool
	// Class is the machine class fixed at enrollment. A recipe for another class is refused.
	Class string
	Store Store
	// System changes the machine. Nil means recipes are not applied here; every apply is refused
	// as unsupported.
	System System
	// Sandboxed reports whether the daemon runs under its sandbox as it is now (see cmd/fleetd): on
	// Linux the full systemd sandbox, as /proc shows it; on macOS the seatbelt profile, as a probe
	// of the directories it denies shows it. It is asked before recipe.apply is advertised, before each apply, again once
	// the apply holds its lock and before each step. When it is nil or false before the seq is
	// spent the apply is refused as unsupported and no state is touched; later the apply stops
	// before the next step, as failed with the same word: recipes are applied only by a daemon
	// that cannot read client data.
	Sandboxed func() bool
	// Root is where file paths start: "/" in the daemon, a temporary directory in tests.
	Root string
	// LockPath is the file locked while an apply runs.
	LockPath string
	// Ledger records what a step is about to make (see internal/ledger): the recipe's own
	// directories, an account before account.ensure makes it, a unit before unit.put writes it.
	// A step whose entries cannot be recorded is not run. Nil records nothing.
	Ledger func(entries ...ledger.Entry) error
	// StepTimeout bounds one step; default 2 minutes. A file.fetch step gets more, from the sizes
	// it declares (see stepTimeout).
	StepTimeout time.Duration
	Logger      *slog.Logger

	// hook, in tests, is called at each point where a crash is simulated.
	hook func(point string)
	// In tests: the certificate authorities file.fetch trusts (nil: the system's), the dialer
	// control of its connections, and how free space is measured (nil: the file system's).
	fetchRoots  *x509.CertPool
	dialControl func(network, address string, c syscall.RawConn) error
	freeSpace   func(fd int) (uint64, error)
	// In tests: the slowest download and unpack rates a file.fetch step is given time for, and
	// how long a download may receive nothing (zero: the defaults below).
	fetchRate, unpackRate int64
	fetchStall            time.Duration
	// In tests: the least a download must receive in each fetchStall (zero: fetchMinBytes), and
	// the hard cap of one apply (zero: applyMaxTotal).
	fetchFloor int64
	applyMax   time.Duration
	// allowLocal, in tests only, lets file.fetch reach the loopback test server. It has no effect
	// outside a test binary (see fetchDialControl).
	allowLocal bool
	// In tests: the platform a recipe must be for (empty: the one this daemon was built for), so
	// the darwin steps are tested on Linux too.
	goos, goarch string
}

// Bounds of a file.fetch step. It is given StepTimeout, plus its declared size at fetchMinRate,
// plus, with unpack, the archive and its declared unpacked bytes at unpackMinRate, at most
// fetchMaxStep in all. A download that receives nothing for fetchStallTimeout fails sooner.
const (
	fetchMinRate      = 1 << 20 // bytes a second: 8 Mbit/s
	unpackMinRate     = 4 << 20
	fetchMaxStep      = 24 * time.Hour
	fetchStallTimeout = 60 * time.Second
	// A download must also receive this much in each fetchStallTimeout, 64 KiB/s, or fail with
	// timeout: a server that drips a byte now and then does not hold the apply for its deadline.
	fetchMinBytes = 64 << 10 * 60
)

// Bounds of one apply: the default when the request gives none, and the hard cap however many
// file.fetch steps the recipe has.
const (
	applyDefaultTimeout = 15 * time.Minute
	applyMaxTotal       = 24 * time.Hour
)

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Engine applies recipes, one at a time.
type Engine struct {
	cfg Config
	mu  sync.Mutex
}

// NewEngine returns an Engine for cfg.
func NewEngine(cfg Config) *Engine {
	if cfg.Root == "" {
		cfg.Root = "/"
	}
	if cfg.StepTimeout <= 0 {
		cfg.StepTimeout = 2 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.fetchRate <= 0 {
		cfg.fetchRate = fetchMinRate
	}
	if cfg.unpackRate <= 0 {
		cfg.unpackRate = unpackMinRate
	}
	if cfg.fetchStall <= 0 {
		cfg.fetchStall = fetchStallTimeout
	}
	if cfg.fetchFloor <= 0 {
		cfg.fetchFloor = fetchMinBytes
	}
	if cfg.applyMax <= 0 {
		cfg.applyMax = applyMaxTotal
	}
	if cfg.goos == "" {
		cfg.goos, cfg.goarch = runtime.GOOS, runtime.GOARCH
	}
	return &Engine{cfg: cfg}
}

// Advertise reports whether this daemon lists recipe.apply@1 in its hello: only where recipes are
// applied (Linux or macOS, as root, under the daemon's sandbox) and an owner key is built in.
func (e *Engine) Advertise() bool { return e.supported() && len(e.cfg.OwnerKeys) > 0 }

// Supported reports whether recipes are applied here: as root, under the daemon's sandbox as it is
// now (the full one on Linux, the seatbelt profile on macOS). It does not ask for an owner key.
func (e *Engine) Supported() bool { return e.supported() }

func (e *Engine) supported() bool {
	return e.cfg.System != nil && e.cfg.System.Privileged() && e.cfg.Sandboxed != nil && e.cfg.Sandboxed()
}

// Request is one recipe.apply command, already checked by the agent: signed by Fleet, for this
// machine and session, and not expired.
type Request struct {
	Seq  int64
	Args json.RawMessage
	// Timeout bounds the apply, counted from its first step and checked between steps; a step
	// that has started is let finish. Each file.fetch step of the recipe adds its own bound
	// (stepTimeout) to it, so the time an apply may take follows the sizes the owner signed.
	// Zero means applyDefaultTimeout. However large, an apply stops at applyMaxTotal, a step that
	// is running then included.
	Timeout time.Duration
}

// stepTimeout is the deadline of step s: StepTimeout, or for a file.fetch step the time its
// declared sizes take at the slowest rates it is given time for, capped at fetchMaxStep.
func (e *Engine) stepTimeout(s Step) time.Duration {
	f := s.Fetch
	if s.Action != ActFileFetch || f == nil {
		return e.cfg.StepTimeout
	}
	d := e.cfg.StepTimeout + atRate(f.Size, e.cfg.fetchRate)
	if f.Unpack != nil {
		d += atRate(f.Size+f.Unpack.MaxBytes, e.cfg.unpackRate)
	}
	return min(d, fetchMaxStep)
}

// applyBound is how long the steps of r may run, checked between them: timeout, or
// applyDefaultTimeout for none, plus each file.fetch step's own deadline, at most applyMax.
func (e *Engine) applyBound(r *Recipe, timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = applyDefaultTimeout
	}
	for _, s := range r.Steps {
		if s.Action == ActFileFetch {
			timeout += e.stepTimeout(s)
		}
	}
	return min(timeout, e.cfg.applyMax)
}

// atRate is how long n bytes take at rate bytes a second, rounded up to a whole second.
func atRate(n, rate int64) time.Duration {
	return time.Duration((n+rate-1)/rate) * time.Second
}

// Report is told about each step as it finishes.
type Report func(recipe string, version int, hash string, st proto.RecipeStepStatus)

// Persisted state. Only names, versions, hashes, step numbers and file fingerprints are kept:
// never values or contents.
type stateFile struct {
	Version int                    `json:"version"`
	Seq     int64                  `json:"seq"` // the highest command seq accepted
	Recipes map[string]recipeState `json:"recipes"`
}

type recipeState struct {
	Version int    `json:"version"` // the highest version attempted
	Hash    string `json:"hash"`    // of the recipe bytes and values of the last attempt
	Step    int    `json:"step"`    // the last step of that attempt that finished; -1 for none
	// Files are the fingerprints of the files the recipe wrote, by path: what the daemon knows of
	// a file it may not read (see fileTree.same). They are not tied to one attempt.
	Files map[string]string `json:"files,omitempty"`
}

const (
	stateVersion = 1
	maxRecipes   = 64
)

// MaxSeqStep is how far one apply may raise the seq above the last one accepted. Fleet raises a
// machine's seq by one for each apply it starts, so a gap is the applies that never reached the
// daemon. At this step, a server would need about 2^43 accepted applies to reach the top.
const MaxSeqStep = 1 << 20

func refuse(word string) *proto.ResultError {
	return &proto.ResultError{Code: proto.ErrCodeRefused, Message: word}
}

func (e *Engine) at(point string) {
	if e.cfg.hook != nil {
		e.cfg.hook(point)
	}
}

// Apply checks and applies one recipe. Nothing on the machine changes until every check passed:
// the owner's signature, the class, the version, the command's seq and every value. Each step
// checks the machine first and changes only what differs, so applying again, or after a crash at
// any point, converges on the same result.
func (e *Engine) Apply(ctx context.Context, req Request, report Report) (json.RawMessage, *proto.ResultError) {
	log := e.cfg.Logger
	// Nothing is read or written, and no seq is spent, where an apply could not succeed.
	if !e.supported() {
		return nil, refuse(proto.RecipeUnsupported)
	}
	if len(e.cfg.OwnerKeys) == 0 {
		return nil, refuse(proto.RecipeNoOwnerKey)
	}
	if req.Seq <= 0 {
		return nil, refuse(proto.RecipeNeedsSeq)
	}
	if !e.mu.TryLock() {
		return nil, &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.RecipeBusy}
	}
	defer e.mu.Unlock()
	unlock, err := lockFile(e.cfg.LockPath)
	if errors.Is(err, errLocked) {
		return nil, &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.RecipeBusy}
	}
	if err != nil {
		log.Warn("recipe lock", "err", err)
		return nil, refuse(proto.RecipeStateError)
	}
	defer unlock()
	// Asked again under the lock: the sandbox may have changed since the check above (a mount
	// made in a directory the daemon sees, say), and it is asked once more before each step.
	if !e.supported() {
		return nil, refuse(proto.RecipeUnsupported)
	}

	st, err := e.load()
	if err != nil {
		log.Warn("recipe state", "err", err)
		return nil, refuse(proto.RecipeStateError)
	}
	// Development mode is asked once, so one apply never sees it change half way.
	dev := e.cfg.Development != nil && e.cfg.Development()
	var args proto.RecipeApplyArgs
	if len(req.Args) == 0 || proto.UnmarshalStrict(req.Args, &args) != nil ||
		len(args.Recipe) == 0 || len(args.Recipe) > proto.MaxRecipeBytes ||
		(len(args.Signature) == 0 && !dev) || len(args.Signature) > proto.MaxRecipeSignatureBytes ||
		len(args.Values) > MaxValues {
		return nil, refuse(proto.RecipeBadArgs)
	}
	unsigned := false
	if _, err := sshsig.Verify([]byte(args.Signature), args.Recipe, Namespace, e.cfg.OwnerKeys); err != nil {
		if !dev {
			return nil, refuse(proto.RecipeBadSig)
		}
		unsigned = true
	}
	r, err := Parse(args.Recipe)
	if err != nil {
		// Signed by the owner, or taken unsigned in development mode, but not valid for this daemon
		// (a newer format, perhaps, or a step this system does not allow).
		log.Warn("recipe refused", "unsigned", unsigned, "err", err)
		return nil, refuse(proto.RecipeBadRecipe)
	}
	if r.Class != e.cfg.Class {
		return nil, refuse(proto.RecipeWrongClass)
	}
	// The platform is the one this daemon was built for, never one the machine reports, so a
	// recipe written for Linux is never run on another system whatever the facts say.
	if !r.ForPlatform(e.cfg.goos, e.cfg.goarch) {
		return nil, refuse(proto.RecipeWrongPlatform)
	}
	if unsigned {
		log.Warn("development mode: taking a recipe without a valid owner signature", "recipe", r.Name, "version", r.Version)
	}
	// Only a recipe the owner signed for this class and platform spends a seq, so a server without one cannot
	// move the seq at all. The seq is then stored before anything else is looked at, so the
	// command is used at most once even if it is refused below. A seq may rise by at most
	// MaxSeqStep, so a server holding a signed recipe cannot push the seq to the top in one go and
	// lock out every later apply: it would need more applies than it could ever run. In
	// development mode any recipe for this class and platform counts as signed here, so the server
	// alone can spend seqs, still at most MaxSeqStep at a time.
	if req.Seq <= st.Seq {
		return nil, refuse(proto.RecipeReplayed)
	}
	if req.Seq-st.Seq > MaxSeqStep {
		log.Warn("recipe refused: its seq jumps too far", "seq", req.Seq, "last", st.Seq)
		return nil, refuse(proto.RecipeBadArgs)
	}
	e.at("verified")
	st.Seq = req.Seq
	if err := e.save(st); err != nil {
		log.Warn("recipe state", "err", err)
		return nil, refuse(proto.RecipeStateError)
	}
	prev, had := st.Recipes[r.Name]
	if had && r.Version < prev.Version {
		return nil, refuse(proto.RecipeRollback)
	}
	if !had && len(st.Recipes) >= maxRecipes {
		return nil, refuse(proto.RecipeStateError)
	}
	if r.CheckValues(args.Values) != nil {
		return nil, refuse(proto.RecipeBadValues)
	}
	plan, err := r.prepare(args.Values)
	if err != nil {
		return nil, refuse(proto.RecipeBadValues)
	}
	hash := applyHash(args.Recipe, args.Values)

	// A unit.restart step restarts its unit if an earlier step of this run changed something, or
	// if this exact recipe and values never got past it (a crash may have stopped an earlier run
	// after its changes but before the restart), or if the unit is not running.
	done := -1
	if had && prev.Hash == hash {
		done = prev.Step
	}
	run := &runState{e: e, recipe: r, done: done}
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cfg.StepTimeout)
	err = run.begin(bctx)
	cancel()
	if err != nil {
		log.Warn("recipe start", "err", err)
		return nil, refuse(proto.RecipeStateError)
	}
	// The run starts from the fingerprints of the paths this version writes, and of the unit files
	// an earlier version wrote that are still linked: unit.remove needs those. Every save below
	// holds a subset of them, so it is refused here, before anything changes, if they would be more
	// than load accepts: a save past that would damage the state of every recipe.
	run.files = startFiles(r, prev.Files, e.cfg.System)
	if len(run.files)+len(newTargets(r, run.files)) > MaxSteps {
		log.Warn("recipe refused: too many fingerprints", "recipe", r.Name)
		return nil, refuse(proto.RecipeTooManyFiles)
	}
	st.Recipes[r.Name] = recipeState{Version: r.Version, Hash: hash, Step: done, Files: prev.Files}
	if err := e.save(st); err != nil {
		log.Warn("recipe state", "err", err)
		return nil, refuse(proto.RecipeStateError)
	}

	res := proto.RecipeApplyResult{Recipe: r.Name, Version: r.Version, Hash: hash, Steps: []proto.RecipeStepStatus{}}
	data := func() json.RawMessage {
		b, _ := json.Marshal(res)
		return b
	}
	// Downloads and unpacked trees a crash or a failed run left beside this recipe's files go
	// first. Each file.fetch step also removes its own before it starts.
	run.tree.sweep(prev.Files, log)
	// The apply's bound, counted from its first step, grows by each file.fetch step's own, from
	// the sizes the owner signed, and never passes applyMaxTotal: no apply holds the lock longer.
	start := time.Now()
	hard := start.Add(e.cfg.applyMax)
	deadline := start.Add(e.applyBound(r, req.Timeout))
	for i, s := range r.Steps {
		if ctx.Err() != nil || time.Now().After(deadline) {
			return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeInterrupted}
		}
		e.at("step")
		if e.cfg.Ledger != nil {
			if err := e.cfg.Ledger(ledgerEntries(r.OS, r.Name, s)...); err != nil {
				log.Warn("recipe stopped: the install ledger could not be written", "recipe", r.Name, "step", s.ID, "err", err)
				return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeStateError}
			}
		}
		if !e.supported() {
			log.Warn("recipe stopped: the daemon is no longer in its sandbox", "recipe", r.Name, "step", s.ID)
			return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeUnsupported}
		}
		// A step is not cut off when the session ends: stopping a change half way helps nothing.
		// It has its own deadline instead, cut short only by the apply's hard cap.
		sctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), minTime(time.Now().Add(e.stepTimeout(s)), hard))
		status, serr := run.step(sctx, i, s, plan[i])
		cancel()
		res.Steps = append(res.Steps, status)
		if report != nil {
			report(r.Name, r.Version, hash, status)
		}
		if status.Status == proto.StepFailed {
			// The fleet server gets the word only; the real error, with what a command wrote to
			// standard error (cut short and cleaned by cmdrun), stays in the local log.
			log.Error("recipe step failed", "recipe", r.Name, "index", i, "step", s.ID, "action", s.Action,
				"word", status.Error, "err", cmdrun.Clean([]byte(serr.Error()), 2*cmdrun.MaxStderr))
			return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeStepFailed}
		}
		if cur := st.Recipes[r.Name]; i > cur.Step || run.dirty {
			st.Recipes[r.Name] = recipeState{Version: r.Version, Hash: hash, Step: max(i, cur.Step), Files: copyFiles(run.files)}
			if err := e.save(st); err != nil {
				log.Warn("recipe state", "err", err)
				return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeStateError}
			}
			run.dirty = false
		}
		e.at("saved")
	}
	// Fingerprints of paths this recipe no longer writes are dropped, but for unit files that were
	// linked when the run started: a unit a later version leaves out stays linked, and only its
	// fingerprint lets unit.remove check its file before systemctl disable reads it, or know a
	// launchd job as this recipe's. unit.remove drops it.
	kept := map[string]string{}
	for p, fp := range run.files {
		if _, ok := unitFromPath(r.OS, r.Name, p); ok {
			kept[p] = fp
		}
	}
	for _, s := range r.Steps {
		var p string
		switch s.Action {
		case ActFilePut:
			p = s.File.Path
		case ActUnitPut:
			p, _ = unitPath(r.OS, r.Name, s.Unit.Name)
		case ActFileFetch:
			p = s.Fetch.Path
			if u := s.Fetch.Unpack; u != nil {
				if fp, ok := run.files[u.Dir]; ok {
					kept[u.Dir] = fp
				}
			}
		default:
			continue
		}
		if fp, ok := run.files[p]; ok {
			kept[p] = fp
		}
	}
	if len(kept) != len(run.files) {
		cur := st.Recipes[r.Name]
		cur.Files = copyFiles(kept)
		st.Recipes[r.Name] = cur
		if err := e.save(st); err != nil {
			log.Warn("recipe state", "err", err)
			return data(), &proto.ResultError{Code: proto.ErrCodeFailed, Message: proto.RecipeStateError}
		}
	}
	res.Done = true
	return data(), nil
}

// targets lists every path a step of r may hold a fingerprint for.
func targets(r *Recipe) map[string]bool {
	t := map[string]bool{}
	for _, s := range r.Steps {
		switch s.Action {
		case ActFilePut:
			t[s.File.Path] = true
		case ActUnitPut:
			p, _ := unitPath(r.OS, r.Name, s.Unit.Name)
			t[p] = true
		case ActUnitRemove:
			p, _ := unitPath(r.OS, r.Name, s.Name)
			t[p] = true
		case ActFileFetch:
			t[s.Fetch.Path] = true
			if u := s.Fetch.Unpack; u != nil {
				t[u.Dir] = true
			}
		}
	}
	return t
}

// newTargets lists the paths of r that have no fingerprint in files.
func newTargets(r *Recipe, files map[string]string) []string {
	var n []string
	for p := range targets(r) {
		if _, ok := files[p]; !ok {
			n = append(n, p)
		}
	}
	return n
}

// startFiles keeps the fingerprints in prev of paths r writes, and of r's unit files that are
// linked as of the last Refresh. A unit file no longer linked, or one whose link cannot be read,
// loses its fingerprint: unit.remove then treats a file of that name as not this recipe's. On
// macOS a job's property list is not linked anywhere; its fingerprint is kept while the state has
// it, and unit.remove checks the file against it before it treats the job as this recipe's.
func startFiles(r *Recipe, prev map[string]string, sys System) map[string]string {
	t := targets(r)
	files := map[string]string{}
	for p, fp := range prev {
		if !t[p] {
			name, ok := unitFromPath(r.OS, r.Name, p)
			if !ok {
				continue
			}
			if r.OS != "darwin" {
				if linked, err := sys.UnitLinked(name, p); err != nil || !linked {
					continue
				}
			}
		}
		files[p] = fp
	}
	return files
}

// Cleanup removes the downloads and unpacked trees that a crash left beside the files of every
// recipe in the state file, and anywhere below each one's /opt/fleet/<recipe>/ (see sweepRecipe),
// which covers a crash in the first fetch of a file. The daemon calls it once at start, before it
// takes commands; the next apply of a recipe removes the ones beside its files as well.
func (e *Engine) Cleanup() {
	if !e.supported() {
		return
	}
	log := e.cfg.Logger
	if !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	unlock, err := lockFile(e.cfg.LockPath)
	if err != nil {
		log.Warn("recipe cleanup: lock", "err", err)
		return
	}
	defer unlock()
	st, err := e.load()
	if err != nil {
		log.Warn("recipe cleanup: state", "err", err)
		return
	}
	// The daemon runs as root, which owns every directory a recipe writes in. Only removals
	// follow, and only of names this package makes, so the account snapshot is not needed.
	uid, gid := os.Geteuid(), os.Getegid()
	t := &fileTree{Root: e.cfg.Root, DirUID: uid, DirGID: gid, hook: e.cfg.hook}
	for name, rs := range st.Recipes {
		t.sweep(rs.Files, log)
		t.sweepRecipe(name, rs.Files, log)
	}
}

// copyFiles copies a fingerprint map, or returns nil for an empty one.
func copyFiles(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// applyHash names one recipe with one set of values.
func applyHash(recipe []byte, vals map[string]string) string {
	if vals == nil {
		vals = map[string]string{}
	}
	cv, _ := proto.Canonical(vals)
	h := sha256.New()
	rs := sha256.Sum256(recipe)
	h.Write(rs[:])
	h.Write(cv)
	return hex.EncodeToString(h.Sum(nil))
}

// prepare renders every file's content before anything runs, so a value that a slot refuses
// stops the apply before the first change.
func (r *Recipe) prepare(vals map[string]string) ([][]byte, error) {
	decl := map[string]ValueDecl{}
	for _, d := range r.Values {
		decl[d.Name] = d
	}
	out := make([][]byte, len(r.Steps))
	for i, s := range r.Steps {
		switch s.Action {
		case ActFilePut:
			t, err := parseTemplate(s.File.Template, s.File.Content, decl)
			if err != nil {
				return nil, err
			}
			if out[i], err = t.render(vals); err != nil {
				return nil, err
			}
		case ActUnitPut:
			if r.OS == "darwin" {
				out[i] = renderPlist(r.Name, s.Unit)
			} else {
				out[i] = renderUnit(r.Name, s.Unit)
			}
		}
	}
	return out, nil
}

func (e *Engine) load() (*stateFile, error) {
	b, err := e.cfg.Store.ReadRecipeState()
	if err != nil {
		return nil, err
	}
	st := &stateFile{Version: stateVersion, Recipes: map[string]recipeState{}}
	if b == nil {
		return st, nil
	}
	if err := proto.UnmarshalStrict(b, st); err != nil {
		return nil, fmt.Errorf("recipe state: %w", err)
	}
	if st.Version != stateVersion || st.Seq < 0 || len(st.Recipes) > maxRecipes {
		return nil, errors.New("recipe state: damaged")
	}
	if st.Recipes == nil {
		st.Recipes = map[string]recipeState{}
	}
	for name, rs := range st.Recipes {
		if !proto.ValidRecipeName(name) || rs.Version < 1 || !proto.ValidHexHash(rs.Hash) || rs.Step < -1 || rs.Step >= MaxSteps ||
			len(rs.Files) > MaxSteps {
			return nil, errors.New("recipe state: damaged")
		}
		for p, fp := range rs.Files {
			if checkPathSyntax(p) != nil || !fingerprintRe.MatchString(fp) {
				return nil, errors.New("recipe state: damaged")
			}
		}
	}
	return st, nil
}

func (e *Engine) save(st *stateFile) error {
	b, err := proto.Canonical(st)
	if err != nil {
		return err
	}
	return e.cfg.Store.WriteRecipeState(append(b, '\n'))
}
