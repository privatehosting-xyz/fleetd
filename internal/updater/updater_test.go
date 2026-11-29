//go:build unix

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/policy"
)

const testPlatform = "linux/amd64"

var (
	buildA = []byte("build A: the one installed first\n")
	buildB = []byte("build B: the update, a little longer than A\n")
	buildC = []byte("build C\n")
)

type rig struct {
	t        *testing.T
	dir      string
	paths    Paths
	now      time.Time
	restarts int
	failed   bool
	dev      bool
	stopAt   int // stop at this step (1-based); 0 for never
	// mayHaveNone lets check pass with no current at all: a first install killed part way.
	mayHaveNone bool
	steps       []string
	// onStep, when set, is called at each step, as something else running at that instant.
	onStep func(step string)
	// restartErr is what restarting the daemon returns.
	restartErr error
	// devFile, when set, is the development mode file the updater reads itself, through
	// policy.DevelopmentMode as the update job does, instead of dev.
	devFile string
	// fault, when set, fails a step for real (see Updater.fault).
	fault func(step string) error
	// loaderSelf keeps the self copy in its own directory, mode 0500, as the macOS loader does.
	loaderSelf bool
	// noFollow opens the directories by walking their paths (Config.NoFollow).
	noFollow bool
	// signedOnly is Config.SelfSignedOnly; signed makes the signature check pass, as a manifest
	// signed by the owner will.
	signedOnly, signed bool
}

func newRig(t *testing.T) *rig {
	t.Helper()
	// Without links in it, for NoFollow: on macOS the temporary directory is under /var, a link.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, now: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), dev: true}
	r.paths = Paths{
		Programs: filepath.Join(dir, "programs"),
		Update:   filepath.Join(dir, "update"),
		Exchange: filepath.Join(dir, "exchange"),
	}
	for p, mode := range map[string]os.FileMode{r.paths.Programs: 0o755, r.paths.Update: 0o700, r.paths.Exchange: 0o700} {
		if err := os.Mkdir(p, mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	return r
}

func (r *rig) updater() *Updater {
	paths := r.paths
	var selfMode fs.FileMode
	if r.loaderSelf {
		paths.Self, selfMode = r.loaderDir(), 0o500
	}
	u, err := New(Config{
		Paths:          paths,
		SelfMode:       selfMode,
		NoFollow:       r.noFollow,
		SelfSignedOnly: r.signedOnly,
		Platform:       testPlatform,
		UID:            os.Getuid(),
		SelfCopy:       true,
		Restart: func(context.Context) error {
			if r.restartErr != nil {
				return r.restartErr
			}
			r.restarts++
			return nil
		},
		DaemonFailed: func(context.Context) bool { return r.failed },
		Now:          func() time.Time { return r.now },
		Deadline:     10 * time.Minute,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	u.devCheck = func(string) (bool, error) { return r.dev, nil }
	u.cfg.DevelopmentFile = "development-mode"
	if r.devFile != "" {
		u.cfg.DevelopmentFile = r.devFile
		u.devCheck = policy.DevelopmentMode
	}
	u.sigCheck = func(Manifest) error {
		if r.signed {
			return nil
		}
		return Unsigned
	}
	u.fault = r.fault
	u.at = func(step string) error {
		r.steps = append(r.steps, step)
		if r.onStep != nil {
			r.onStep(step)
		}
		if r.stopAt > 0 && len(r.steps) == r.stopAt {
			return errors.New("killed")
		}
		return nil
	}
	return u
}

func (r *rig) install(b []byte) {
	r.t.Helper()
	if _, err := r.updater().Install(context.Background(), b); err != nil {
		r.t.Fatalf("install: %v", err)
	}
}

func (r *rig) run() error { return r.updater().Run(context.Background()) }

func (r *rig) mustRun() {
	r.t.Helper()
	if err := r.run(); err != nil {
		r.t.Fatalf("run: %v", err)
	}
}

func manifestFor(b []byte, seq uint64, now time.Time) Manifest {
	return Manifest{
		Platform: testPlatform,
		SHA256:   SHA256(b),
		Size:     int64(len(b)),
		Sequence: seq,
		Commit:   strings.Repeat("ab", 20),
		Expiry:   now.Add(time.Hour).Format(time.RFC3339),
	}
}

// ask stages b and writes a request for it, as the daemon does.
func (r *rig) ask(b []byte, seq uint64) {
	r.t.Helper()
	r.askWith(b, Request{Manifest: manifestFor(b, seq, r.now)})
}

func (r *rig) askWith(b []byte, req Request) {
	r.t.Helper()
	if b != nil {
		r.writeEx(StagingFile, b)
	}
	j, err := json.Marshal(req)
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeEx(RequestFile, j)
}

func (r *rig) writeEx(name string, b []byte) {
	r.t.Helper()
	p := filepath.Join(r.paths.Exchange, name)
	os.Remove(p)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) confirm(b []byte) {
	r.t.Helper()
	if err := WriteConfirmed(r.paths.Exchange, SHA256(b)); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) current() string {
	r.t.Helper()
	sha, err := r.updater().Current()
	if err != nil {
		r.t.Fatal(err)
	}
	return sha
}

func (r *rig) result() Result {
	r.t.Helper()
	res, err := ReadResult(r.paths.Exchange)
	if err != nil {
		r.t.Fatalf("result: %v", err)
	}
	return res
}

func (r *rig) pending() (pending, bool) {
	b, err := os.ReadFile(filepath.Join(r.paths.Update, pendingFile))
	if errors.Is(err, fs.ErrNotExist) {
		return pending{}, false
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var p pending
	if err := json.Unmarshal(b, &p); err != nil {
		r.t.Fatalf("the marker is not whole: %v", err)
	}
	return p, true
}

func (r *rig) record() record {
	b, err := os.ReadFile(filepath.Join(r.paths.Update, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return record{}
	}
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil {
		r.t.Fatalf("the state is not whole: %v", err)
	}
	return rec
}

// loaderDir is the loader's own directory, made the first time.
func (r *rig) loaderDir() string {
	d := filepath.Join(r.dir, "loader")
	if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		r.t.Fatal(err)
	}
	return d
}

func (r *rig) self() string {
	p := filepath.Join(r.paths.Programs, SelfDir, Program)
	if r.loaderSelf {
		p = filepath.Join(r.loaderDir(), Program)
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return SHA256(b)
}

func (r *rig) exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// check asserts what must hold at every instant: current names a whole build through the link
// the service manager follows, a marker is whole and names the current build, and the
// self copy is whole.
func (r *rig) check(builds ...[]byte) {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.paths.Programs, CurrentLink, Program))
	if errors.Is(err, fs.ErrNotExist) && r.mayHaveNone && !r.exists(filepath.Join(r.paths.Programs, CurrentLink)) {
		return
	}
	if err != nil {
		r.t.Fatalf("current is not a build: %v", err)
	}
	cur := SHA256(b)
	if link, _ := os.Readlink(filepath.Join(r.paths.Programs, CurrentLink)); link != BuildsDir+"/"+cur {
		r.t.Fatalf("current is %q, its content %s", link, cur)
	}
	known := func(sha string) bool {
		return slices.ContainsFunc(builds, func(b []byte) bool { return SHA256(b) == sha })
	}
	if !known(cur) {
		r.t.Fatalf("current is %s, not one of the builds", cur)
	}
	if p, ok := r.pending(); ok && cur != p.From && cur != p.To {
		r.t.Fatalf("marker %+v, current %s", p, cur)
	}
	if s := r.self(); s != "" && !known(s) {
		r.t.Fatalf("the self copy is not a whole build")
	}
}

// noTemps asserts that nothing temporary is left.
func (r *rig) noTemps() {
	r.t.Helper()
	filepath.WalkDir(r.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && isTemp(d.Name()) {
			r.t.Errorf("left behind: %s", p)
		}
		return nil
	})
}

func TestApplyConfirmCommit(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	if r.current() != SHA256(buildA) || r.self() != SHA256(buildA) {
		t.Fatal("install did not make A current")
	}
	r.ask(buildB, 5)
	r.mustRun()
	if r.current() != SHA256(buildB) || r.restarts != 1 {
		t.Fatalf("current %s, restarts %d", r.current(), r.restarts)
	}
	if res := r.result(); res.Outcome != OutcomePending || res.To != SHA256(buildB) {
		t.Fatalf("result %+v", res)
	}
	if r.exists(filepath.Join(r.paths.Exchange, RequestFile)) || r.exists(filepath.Join(r.paths.Exchange, StagingFile)) {
		t.Fatal("the request or the staged file is left")
	}
	if r.self() != SHA256(buildA) {
		t.Fatal("the self copy changed before the build confirmed")
	}
	// A run with no confirmation before the deadline changes nothing.
	r.now = r.now.Add(5 * time.Minute)
	r.mustRun()
	if _, ok := r.pending(); !ok || r.current() != SHA256(buildB) {
		t.Fatal("the update did not stay pending")
	}
	r.confirm(buildB)
	r.mustRun()
	if _, ok := r.pending(); ok {
		t.Fatal("the marker is left after the commit")
	}
	if res := r.result(); res.Outcome != OutcomeCommitted {
		t.Fatalf("result %+v", res)
	}
	if r.self() != SHA256(buildB) || r.current() != SHA256(buildB) {
		t.Fatal("not committed to B")
	}
	if rec := r.record(); rec.Sequence != 5 || rec.Build != SHA256(buildB) {
		t.Fatalf("state %+v", rec)
	}
	if r.exists(filepath.Join(r.paths.Exchange, ConfirmedFile)) {
		t.Fatal("the confirmation is left")
	}
	// A is kept as the build to go back to; the next commit prunes it.
	r.ask(buildC, 6)
	r.mustRun()
	r.confirm(buildC)
	r.mustRun()
	if r.exists(filepath.Join(r.paths.Programs, BuildsDir, SHA256(buildA))) {
		t.Fatal("A was not pruned")
	}
	r.check(buildB, buildC)
	r.noTemps()
}

func TestDeadlineRollsBack(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	// The old daemon's own confirmation does not commit the new build.
	r.confirm(buildA)
	r.now = r.now.Add(11 * time.Minute)
	r.mustRun()
	if r.current() != SHA256(buildA) || r.restarts != 2 {
		t.Fatalf("current %s, restarts %d", r.current(), r.restarts)
	}
	res := r.result()
	if res.Outcome != OutcomeRolledBack || res.Reason != "deadline" {
		t.Fatalf("result %+v", res)
	}
	if !slices.Contains(r.record().Refused, SHA256(buildB)) {
		t.Fatal("B is not refused")
	}
	if r.self() != SHA256(buildA) {
		t.Fatal("the self copy is not A")
	}
	// B is refused until forced.
	r.ask(buildB, 2)
	r.mustRun()
	if res := r.result(); res.Outcome != OutcomeRefused || res.Reason != string(RefusedBuild) {
		t.Fatalf("result %+v", res)
	}
	r.askWith(buildB, Request{Manifest: manifestFor(buildB, 2, r.now), Force: true})
	r.mustRun()
	if r.current() != SHA256(buildB) || slices.Contains(r.record().Refused, SHA256(buildB)) {
		t.Fatal("force did not take B")
	}
	r.check(buildA, buildB)
	r.noTemps()
}

func TestDaemonFailedRollsBack(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	r.failed = true
	r.mustRun()
	if r.current() != SHA256(buildA) || r.result().Reason != "failed" {
		t.Fatalf("current %s, result %+v", r.current(), r.result())
	}
}

func TestRollbackWithoutOldBuild(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	// The old build is damaged: it cannot be put back, and the new one is never left without a
	// build to run.
	if err := os.WriteFile(filepath.Join(r.paths.Programs, BuildsDir, SHA256(buildA), Program), []byte("damaged"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(time.Hour)
	r.mustRun()
	if r.current() != SHA256(buildB) || r.result().Outcome != OutcomeRollbackFailed {
		t.Fatalf("current %s, result %+v", r.current(), r.result())
	}
	if _, ok := r.pending(); ok {
		t.Fatal("the marker is left")
	}
}

func TestSequenceAndRefusals(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 5)
	r.mustRun()
	// Another request while one is pending.
	r.ask(buildC, 6)
	r.mustRun()
	if res := r.result(); res.Reason != string(Busy) {
		t.Fatalf("result %+v", res)
	}
	r.confirm(buildB)
	r.mustRun()
	for _, c := range []struct {
		name string
		b    []byte
		seq  uint64
		why  Refusal
	}{
		{"lower", buildC, 4, LowSequence},
		{"same sequence, other build", buildC, 5, LowSequence},
		{"current", buildB, 7, AlreadyCurrent},
	} {
		r.ask(c.b, c.seq)
		r.mustRun()
		if res := r.result(); res.Outcome != OutcomeRefused || res.Reason != string(c.why) {
			t.Errorf("%s: result %+v", c.name, res)
		}
	}
	if r.current() != SHA256(buildB) || r.restarts != 1 {
		t.Fatalf("a refusal changed something: current %s, restarts %d", r.current(), r.restarts)
	}
}

func TestNotInstalled(t *testing.T) {
	r := newRig(t)
	r.ask(buildB, 1)
	r.mustRun()
	if res := r.result(); res.Reason != string(NotInstalled) {
		t.Fatalf("result %+v", res)
	}
}

// TestHostileRequests feeds the update job requests and staged files a compromised daemon could
// write. Each is refused with a fixed word, consumed, and changes nothing.
func TestHostileRequests(t *testing.T) {
	good := func(r *rig) Request { return Request{Manifest: manifestFor(buildB, 2, r.now)} }
	cases := []struct {
		name  string
		setup func(r *rig)
		why   Refusal
	}{
		{"not json", func(r *rig) { r.writeEx(StagingFile, buildB); r.writeEx(RequestFile, []byte("{not json")) }, BadRequest},
		{"unknown field", func(r *rig) {
			r.writeEx(StagingFile, buildB)
			r.writeEx(RequestFile, []byte(`{"manifest":{},"extra":1}`))
		}, BadRequest},
		{"repeated field", func(r *rig) {
			j, _ := json.Marshal(good(r))
			r.writeEx(StagingFile, buildB)
			r.writeEx(RequestFile, append(j[:len(j)-1], []byte(`,"force":false,"force":true}`)...))
		}, BadRequest},
		{"trailing data", func(r *rig) {
			j, _ := json.Marshal(good(r))
			r.writeEx(StagingFile, buildB)
			r.writeEx(RequestFile, append(j, []byte(" {}")...))
		}, BadRequest},
		{"too large", func(r *rig) { r.writeEx(RequestFile, make([]byte, maxRequest+1)) }, BadRequest},
		{"request a link", func(r *rig) {
			j, _ := json.Marshal(good(r))
			os.WriteFile(filepath.Join(r.dir, "elsewhere"), j, 0o600)
			os.Symlink(filepath.Join(r.dir, "elsewhere"), filepath.Join(r.paths.Exchange, RequestFile))
			r.writeEx(StagingFile, buildB)
		}, BadRequest},
		{"bad hash form", func(r *rig) {
			q := good(r)
			q.Manifest.SHA256 = strings.ToUpper(q.Manifest.SHA256)
			r.askWith(buildB, q)
		}, BadManifest},
		{"path in platform", func(r *rig) {
			q := good(r)
			q.Manifest.Platform = "../linux/amd64"
			r.askWith(buildB, q)
		}, BadManifest},
		{"wrong platform", func(r *rig) {
			q := good(r)
			q.Manifest.Platform = "darwin/arm64"
			r.askWith(buildB, q)
		}, WrongPlatform},
		{"expired", func(r *rig) {
			q := good(r)
			q.Manifest.Expiry = r.now.Add(-time.Second).Format(time.RFC3339)
			r.askWith(buildB, q)
		}, Expired},
		{"rollback flag", func(r *rig) {
			q := good(r)
			q.Manifest.Rollback = true
			r.askWith(buildB, q)
		}, RollbackUnsupported},
		{"unsigned outside development", func(r *rig) {
			r.dev = false
			r.askWith(buildB, good(r))
		}, Unsigned},
		{"no staged file", func(r *rig) { r.askWith(nil, good(r)) }, StagingMissing},
		{"staged link", func(r *rig) {
			os.WriteFile(filepath.Join(r.dir, "target"), buildB, 0o600)
			os.Symlink(filepath.Join(r.dir, "target"), filepath.Join(r.paths.Exchange, StagingFile))
			r.askWith(nil, good(r))
		}, StagingNotRegular},
		{"staged hard link", func(r *rig) {
			os.WriteFile(filepath.Join(r.dir, "target"), buildB, 0o600)
			os.Link(filepath.Join(r.dir, "target"), filepath.Join(r.paths.Exchange, StagingFile))
			r.askWith(nil, good(r))
		}, StagingNotRegular},
		{"staged fifo", func(r *rig) {
			if err := syscall.Mkfifo(filepath.Join(r.paths.Exchange, StagingFile), 0o600); err != nil {
				r.t.Skip(err)
			}
			r.askWith(nil, good(r))
		}, StagingNotRegular},
		{"staged directory", func(r *rig) {
			os.Mkdir(filepath.Join(r.paths.Exchange, StagingFile), 0o700)
			os.WriteFile(filepath.Join(r.paths.Exchange, StagingFile, "x"), buildB, 0o600)
			r.askWith(nil, good(r))
		}, StagingNotRegular},
		{"staged writable by others", func(r *rig) {
			r.writeEx(StagingFile, buildB)
			os.Chmod(filepath.Join(r.paths.Exchange, StagingFile), 0o622)
			r.askWith(nil, good(r))
		}, StagingOwner},
		{"staged shorter", func(r *rig) { r.askWith(buildB[:10], good(r)) }, StagingSize},
		{"staged longer", func(r *rig) { r.askWith(append(slices.Clone(buildB), 'x'), good(r)) }, StagingSize},
		{"staged other content", func(r *rig) {
			other := slices.Clone(buildB)
			other[0] ^= 1
			r.askWith(other, good(r))
		}, HashMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.install(buildA)
			c.setup(r)
			if err := r.run(); err != nil {
				t.Fatalf("run: %v", err)
			}
			res := r.result()
			if res.Outcome != OutcomeRefused || res.Reason != string(c.why) {
				t.Fatalf("result %+v, want %s", res, c.why)
			}
			if r.current() != SHA256(buildA) || r.restarts != 0 {
				t.Fatal("a refused request changed the build")
			}
			for _, n := range []string{RequestFile, StagingFile} {
				if r.exists(filepath.Join(r.paths.Exchange, n)) {
					t.Errorf("%s was not consumed", n)
				}
			}
			if r.exists(filepath.Join(r.paths.Programs, BuildsDir, SHA256(buildB))) {
				t.Error("a refused build was kept")
			}
			// What was linked to is never touched.
			if r.exists(filepath.Join(r.dir, "target")) {
				if b, _ := os.ReadFile(filepath.Join(r.dir, "target")); string(b) != string(buildB) {
					t.Error("the link target changed")
				}
			}
			r.check(buildA)
			r.noTemps()
		})
	}
}

// TestDamagedBuildReplaced checks a build already in place under
// the hash but with other content is replaced, never used.
func TestDamagedBuildReplaced(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	dir := filepath.Join(r.paths.Programs, BuildsDir, SHA256(buildB))
	os.Mkdir(dir, 0o755)
	os.WriteFile(filepath.Join(dir, Program), []byte("not B"), 0o755)
	r.ask(buildB, 2)
	r.mustRun()
	b, err := os.ReadFile(filepath.Join(r.paths.Programs, CurrentLink, Program))
	if err != nil || string(b) != string(buildB) {
		t.Fatalf("current holds %q", b)
	}
}

func TestDamagedMarkerRemoved(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	os.WriteFile(filepath.Join(r.paths.Update, pendingFile), []byte(`{"from":"x"}`), 0o600)
	r.mustRun()
	if _, ok := r.pending(); ok {
		t.Fatal("the damaged marker is left")
	}
}

func TestUnsafeDirectories(t *testing.T) {
	r := newRig(t)
	os.Chmod(r.paths.Update, 0o755)
	if err := r.run(); err == nil {
		t.Fatal("an update directory others can read was used")
	}
	os.Chmod(r.paths.Update, 0o700)
	os.Chmod(r.paths.Programs, 0o777)
	if err := r.run(); err == nil {
		t.Fatal("a program directory others can write was used")
	}
	os.Chmod(r.paths.Programs, 0o755)
	os.Rename(r.paths.Exchange, r.paths.Exchange+".real")
	os.Symlink(r.paths.Exchange+".real", r.paths.Exchange)
	if err := r.run(); err == nil {
		t.Fatal("an exchange directory that is a link was used")
	}
}

func TestStrayConfirmationRemoved(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.confirm(buildA)
	r.mustRun()
	if r.exists(filepath.Join(r.paths.Exchange, ConfirmedFile)) {
		t.Fatal("the confirmation is left")
	}
}

// The old daemon's confirmation, written while an update is pending, is removed (else the path
// unit starts the job again and again) and does not commit the update.
func TestOldConfirmationWhilePendingRemoved(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	r.confirm(buildA)
	r.mustRun()
	if r.exists(filepath.Join(r.paths.Exchange, ConfirmedFile)) {
		t.Fatal("the old confirmation is left")
	}
	if p, ok := r.pending(); !ok || p.To != SHA256(buildB) || r.current() != SHA256(buildB) {
		t.Fatal("the old confirmation changed the pending update")
	}
	r.confirm(buildB)
	r.mustRun()
	if r.result().Outcome != OutcomeCommitted {
		t.Fatalf("result %+v", r.result())
	}
}

func TestInstallTakesOverPending(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	r.install(buildC)
	if _, ok := r.pending(); ok || r.current() != SHA256(buildC) || r.self() != SHA256(buildC) {
		t.Fatal("install did not take over")
	}
	if r.result().Outcome != OutcomeSuperseded {
		t.Fatalf("result %+v", r.result())
	}
	// Installing the same build again is a no-op.
	r.install(buildC)
	r.check(buildC)
	r.noTemps()
}

// killAt runs scenario in a fresh rig with every step, one at a time, failing as a kill would,
// then checks what is left and what finish makes of it.
func killAt(t *testing.T, prepare func(r *rig), scenario func(r *rig) error, finish func(r *rig), builds ...[]byte) {
	t.Helper()
	clean := newRig(t)
	prepare(clean)
	clean.steps = nil
	if err := scenario(clean); err != nil {
		t.Fatalf("clean run: %v", err)
	}
	n := len(clean.steps)
	if n == 0 {
		t.Fatal("no steps")
	}
	t.Logf("%d steps: %s", n, strings.Join(clean.steps, ", "))
	for i := 1; i <= n; i++ {
		t.Run(fmt.Sprintf("%02d %s", i, clean.steps[i-1]), func(t *testing.T) {
			r := newRig(t)
			prepare(r)
			r.steps, r.stopAt = nil, i
			if err := scenario(r); !errors.Is(err, errStopped) {
				t.Fatalf("not stopped at step %d: %v", i, err)
			}
			r.stopAt = 0
			r.check(builds...)
			finish(r)
			r.check(builds...)
			r.noTemps()
		})
	}
}

func TestKillDuringApply(t *testing.T) {
	killAt(t,
		func(r *rig) { r.install(buildA); r.ask(buildB, 3) },
		func(r *rig) error { return r.run() },
		func(r *rig) {
			r.mustRun()
			if r.current() == SHA256(buildB) {
				if p, ok := r.pending(); !ok || p.Phase != phaseStarted {
					r.t.Fatalf("on B with marker %+v", p)
				}
				if r.restarts == 0 {
					r.t.Fatal("on B and never restarted")
				}
				r.confirm(buildB)
				r.mustRun()
				if r.self() != SHA256(buildB) || r.record().Sequence != 3 {
					r.t.Fatal("not committed")
				}
			} else if _, ok := r.pending(); ok {
				r.t.Fatal("on A with a marker")
			}
			if r.self() != r.current() {
				r.t.Fatal("the self copy is not the current build")
			}
		},
		buildA, buildB)
}

func TestKillDuringCommit(t *testing.T) {
	killAt(t,
		func(r *rig) { r.install(buildA); r.ask(buildB, 3); r.mustRun(); r.confirm(buildB) },
		func(r *rig) error { return r.run() },
		func(r *rig) {
			r.mustRun()
			if r.current() != SHA256(buildB) || r.self() != SHA256(buildB) {
				r.t.Fatal("not committed to B")
			}
			if _, ok := r.pending(); ok || r.record().Sequence != 3 {
				r.t.Fatal("the commit is not whole")
			}
		},
		buildA, buildB)
}

func TestKillDuringRollback(t *testing.T) {
	killAt(t,
		func(r *rig) { r.install(buildA); r.ask(buildB, 3); r.mustRun(); r.now = r.now.Add(time.Hour) },
		func(r *rig) error { return r.run() },
		func(r *rig) {
			before := r.restarts
			r.mustRun()
			if r.current() != SHA256(buildA) {
				r.t.Fatal("not rolled back")
			}
			if _, ok := r.pending(); ok {
				r.t.Fatal("the marker is left")
			}
			if r.restarts == before && r.result().Outcome != OutcomeRolledBack {
				r.t.Fatal("rolled back without a restart")
			}
			if !slices.Contains(r.record().Refused, SHA256(buildB)) {
				r.t.Fatal("B is not refused")
			}
			if r.self() != SHA256(buildA) {
				r.t.Fatal("the self copy is not A")
			}
		},
		buildA, buildB)
}

func TestKillDuringInstall(t *testing.T) {
	killAt(t,
		func(r *rig) { r.install(buildA) },
		func(r *rig) error { _, err := r.updater().Install(context.Background(), buildB); return err },
		func(r *rig) {
			r.install(buildB)
			if r.current() != SHA256(buildB) || r.self() != SHA256(buildB) {
				r.t.Fatal("the second install did not finish")
			}
		},
		buildA, buildB)
}

func TestKillDuringFirstInstall(t *testing.T) {
	killAt(t,
		func(r *rig) { r.mayHaveNone = true },
		func(r *rig) error { _, err := r.updater().Install(context.Background(), buildA); return err },
		func(r *rig) {
			r.mayHaveNone = false
			r.install(buildA)
			if r.current() != SHA256(buildA) {
				r.t.Fatal("not installed")
			}
		},
		buildA)
}

func TestCheckClaims(t *testing.T) {
	now := time.Now()
	m := manifestFor(buildA, 1, now)
	if err := checkClaims(m, testPlatform, now); err != nil {
		t.Fatalf("a good manifest: %v", err)
	}
	if err := checkClaims(m, "plan9/mips", now); !errors.Is(err, WrongPlatform) {
		t.Fatalf("another platform: %v", err)
	}
	if err := checkClaims(m, testPlatform, now.Add(time.Hour)); !errors.Is(err, Expired) {
		t.Fatalf("expired: %v", err)
	}
	r := m
	r.Rollback = true
	if err := checkClaims(r, testPlatform, now); !errors.Is(err, RollbackUnsupported) {
		t.Fatalf("rollback: %v", err)
	}
	// The signature is not checkClaims': verifySignature refuses every manifest, signed or not, until
	// signed builds exist.
	if err := verifySignature(m); !errors.Is(err, Unsigned) {
		t.Fatalf("unsigned: %v", err)
	}
	m.Signature = "anything"
	if err := verifySignature(m); !errors.Is(err, Unsigned) {
		t.Fatalf("a signature is not checked yet, so none is taken: %v", err)
	}
}

func TestRefusalsHoldNoInput(t *testing.T) {
	for _, b := range [][]byte{[]byte(`{"manifest":{"platform":"<script>"}}`), []byte("secret-token")} {
		_, err := ParseRequest(b)
		if err == nil || strings.Contains(err.Error(), "script") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("error %v", err)
		}
	}
}

// builds lists the whole builds in builds/, not the temporary ones.
func (r *rig) builds() []string {
	r.t.Helper()
	ents, err := os.ReadDir(filepath.Join(r.paths.Programs, BuildsDir))
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if ValidSHA256(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// TestRollbackLoopKeepsBuildsBounded: a daemon asking for one new build after another, each never
// confirming, cannot fill the disk: builds/ never holds more than the current build and the one
// being tried, and after each rollback only the current one.
func TestRollbackLoopKeepsBuildsBounded(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	most := 0
	r.onStep = func(string) { most = max(most, len(r.builds())) }
	for i := range 10 {
		b := fmt.Appendf(nil, "build %d of a loop of unconfirmed builds\n", i)
		r.ask(b, uint64(i+2))
		r.mustRun()
		if r.current() != SHA256(b) {
			t.Fatalf("round %d: %s not applied", i, b)
		}
		if i%2 == 0 {
			r.now = r.now.Add(time.Hour)
		} else {
			r.failed = true
		}
		r.mustRun()
		r.failed = false
		if got := r.builds(); r.current() != SHA256(buildA) || len(got) != 1 {
			t.Fatalf("round %d: current %s, builds %v", i, r.current(), got)
		}
	}
	if most > 2 {
		t.Fatalf("builds/ held %d builds at once", most)
	}
	r.check(buildA)
	r.noTemps()
}

// overwriteEx writes b at off in the staged file in place: the same file the update job has open,
// as a daemon changing it while it is copied would.
func (r *rig) overwriteEx(off int64, b []byte) {
	f, err := os.OpenFile(filepath.Join(r.paths.Exchange, StagingFile), os.O_WRONLY, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(b, off); err != nil {
		r.t.Fatal(err)
	}
}

// TestStagedChangedWhileCopied: the daemon can change the staged file at any instant after the
// size check. What is hashed is the copy in builds/, so the build installed is exactly the bytes
// hashed: a change that reaches the copy is refused even when the staged file is put back before
// the hash, and a change that misses the copy is harmless even though the staged file no longer
// matches.
func TestStagedChangedWhileCopied(t *testing.T) {
	half := int64(len(buildB) / 2)
	for _, c := range []struct {
		name   string
		change func(r *rig, step string)
		why    Refusal // "" for applied
	}{
		{"second half changed, then put back", func(r *rig, step string) {
			switch step {
			case "stage: half copied":
				r.overwriteEx(half, []byte("XXXX"))
			case "stage: copied":
				r.overwriteEx(half, buildB[half:half+4])
			}
		}, HashMismatch},
		{"first half changed after it was copied", func(r *rig, step string) {
			if step == "stage: half copied" {
				r.overwriteEx(0, []byte("XXXX"))
			}
		}, ""},
		{"cut short", func(r *rig, step string) {
			if step == "stage: half copied" {
				os.Truncate(filepath.Join(r.paths.Exchange, StagingFile), half+1)
			}
		}, StagingSize},
		{"grown", func(r *rig, step string) {
			if step == "stage: half copied" {
				r.overwriteEx(int64(len(buildB)), []byte("more"))
			}
		}, StagingSize},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.install(buildA)
			r.ask(buildB, 2)
			r.onStep = func(step string) { c.change(r, step) }
			r.mustRun()
			r.onStep = nil
			res := r.result()
			if c.why == "" {
				b, err := os.ReadFile(filepath.Join(r.paths.Programs, CurrentLink, Program))
				if err != nil || string(b) != string(buildB) || res.Outcome != OutcomePending {
					t.Fatalf("installed %q, result %+v", b, res)
				}
				return
			}
			if res.Outcome != OutcomeRefused || res.Reason != string(c.why) {
				t.Fatalf("result %+v, want %s", res, c.why)
			}
			if r.current() != SHA256(buildA) || r.restarts != 0 || slices.Contains(r.builds(), SHA256(buildB)) {
				t.Fatal("a changed build was kept or applied")
			}
			r.check(buildA)
			r.noTemps()
		})
	}
}

// TestForceKeepsSequence: force takes a refused build again, but never one below the installed
// sequence, nor another build at the same sequence.
func TestForceKeepsSequence(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 5)
	r.mustRun()
	r.confirm(buildB)
	r.mustRun()
	for _, c := range []struct {
		name string
		seq  uint64
	}{{"lower", 4}, {"same sequence, other build", 5}} {
		r.askWith(buildC, Request{Manifest: manifestFor(buildC, c.seq, r.now), Force: true})
		r.mustRun()
		if res := r.result(); res.Outcome != OutcomeRefused || res.Reason != string(LowSequence) {
			t.Errorf("%s: result %+v", c.name, res)
		}
	}
	if r.current() != SHA256(buildB) || r.record().Sequence != 5 {
		t.Fatalf("current %s, record %+v", r.current(), r.record())
	}
}

// TestDevelopmentFile: the updater reads the development mode file itself, at the path it was
// configured with, through policy.DevelopmentMode (whose tests check the file itself); a check
// that fails is off, and no path is off without a check.
func TestDevelopmentFile(t *testing.T) {
	for _, c := range []struct {
		name string
		path string
		on   bool
		err  error
		want bool
	}{
		{"on", "/etc/fleetd/development-mode", true, nil, true},
		{"off", "/etc/fleetd/development-mode", false, nil, false},
		{"fails a check", "/etc/fleetd/development-mode", true, errors.New("not root's"), false},
		{"no path", "", true, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, err := New(Config{Paths: Paths{Programs: "p", Update: "u", DevelopmentFile: c.path}})
			if err != nil {
				t.Fatal(err)
			}
			var asked []string
			u.devCheck = func(p string) (bool, error) { asked = append(asked, p); return c.on, c.err }
			if got := u.developmentMode(); got != c.want {
				t.Fatalf("development mode %v", got)
			}
			if c.path == "" && len(asked) != 0 || c.path != "" && !slices.Equal(asked, []string{c.path}) {
				t.Fatalf("checked %q", asked)
			}
		})
	}
	// By default the check is the daemon's own.
	u, _ := New(Config{Paths: Paths{Programs: "p", Update: "u"}})
	if reflect.ValueOf(u.devCheck).Pointer() != reflect.ValueOf(policy.DevelopmentMode).Pointer() {
		t.Fatal("the default check is not policy.DevelopmentMode")
	}
	// A file of this user, not root, is off through the real check.
	r := newRig(t)
	r.dev = false
	r.devFile = filepath.Join(r.dir, "development-mode")
	os.WriteFile(r.devFile, nil, 0o600)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	if res := r.result(); os.Getuid() != 0 && (res.Outcome != OutcomeRefused || res.Reason != string(Unsigned)) {
		t.Fatalf("result %+v", res)
	}
}

// TestRecoverWithoutExchange: a pending update is rolled back at its deadline even when the daemon
// has made its exchange directory unusable; the run reports why afterwards.
func TestRecoverWithoutExchange(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage func(ex string)
	}{
		{"a link", func(ex string) { os.Rename(ex, ex+".real"); os.Symlink(ex+".real", ex) }},
		{"open to others", func(ex string) { os.Chmod(ex, 0o755) }},
		{"a file", func(ex string) { os.RemoveAll(ex); os.WriteFile(ex, nil, 0o600) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.install(buildA)
			r.ask(buildB, 2)
			r.mustRun()
			r.confirm(buildB) // not read: the directory cannot be trusted
			c.damage(r.paths.Exchange)
			r.now = r.now.Add(time.Hour)
			if err := r.run(); err == nil || !strings.Contains(err.Error(), "exchange") {
				t.Fatalf("run: %v", err)
			}
			if _, ok := r.pending(); ok || r.current() != SHA256(buildA) || r.restarts != 2 {
				t.Fatalf("not rolled back: current %s, restarts %d", r.current(), r.restarts)
			}
			if !slices.Contains(r.record().Refused, SHA256(buildB)) || r.record().Sequence != 0 {
				t.Fatalf("record %+v", r.record())
			}
		})
	}
}

// TestResultBlocked: a result the daemon keeps from being written (a directory in its place) does
// not stop a commit or a rollback; the run reports it afterwards.
func TestResultBlocked(t *testing.T) {
	block := func(r *rig) {
		p := filepath.Join(r.paths.Exchange, ResultFile)
		os.Remove(p)
		os.MkdirAll(filepath.Join(p, "x"), 0o700)
	}
	t.Run("commit", func(t *testing.T) {
		r := newRig(t)
		r.install(buildA)
		r.ask(buildB, 2)
		r.mustRun()
		r.confirm(buildB)
		block(r)
		if err := r.run(); err == nil || !strings.Contains(err.Error(), "result") {
			t.Fatalf("run: %v", err)
		}
		if _, ok := r.pending(); ok || r.current() != SHA256(buildB) || r.record().Sequence != 2 || r.self() != SHA256(buildB) {
			t.Fatal("not committed")
		}
		r.noTemps()
	})
	t.Run("rollback", func(t *testing.T) {
		r := newRig(t)
		r.install(buildA)
		r.ask(buildB, 2)
		r.mustRun()
		block(r)
		r.now = r.now.Add(time.Hour)
		if err := r.run(); err == nil {
			t.Fatal("no error")
		}
		if _, ok := r.pending(); ok || r.current() != SHA256(buildA) {
			t.Fatal("not rolled back")
		}
		r.noTemps()
	})
}

// TestRestartFailsAfterSwitch: when the daemon cannot be restarted once current names the new
// build, the update is pending, not refused, and the next run restarts it.
func TestRestartFailsAfterSwitch(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.restartErr = errors.New("systemd is busy")
	if err := r.run(); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("run: %v", err)
	}
	res := r.result()
	if res.Outcome != OutcomePending || res.Reason != "restart_failed" || res.To != SHA256(buildB) {
		t.Fatalf("result %+v", res)
	}
	if p, ok := r.pending(); !ok || p.Phase != phaseSwitching || r.current() != SHA256(buildB) {
		t.Fatalf("marker %+v %v", p, ok)
	}
	r.restartErr = nil
	r.mustRun()
	if p, ok := r.pending(); !ok || p.Phase != phaseStarted || r.restarts != 1 {
		t.Fatalf("marker %+v %v, restarts %d", p, ok, r.restarts)
	}
	r.confirm(buildB)
	r.mustRun()
	if r.result().Outcome != OutcomeCommitted {
		t.Fatalf("result %+v", r.result())
	}
}

// TestSwitchFails: when current cannot be changed after the marker is written, the result says
// so truthfully: current still names the old build and nothing is pending. A failure after
// current was changed leaves the update pending, for the next run to finish.
func TestSwitchFails(t *testing.T) {
	broken := errors.New("disk on fire")
	t.Run("before the rename", func(t *testing.T) {
		r := newRig(t)
		r.install(buildA)
		r.ask(buildB, 2)
		r.fault = func(step string) error {
			if step == "apply: link made" {
				return broken
			}
			return nil
		}
		if err := r.run(); !errors.Is(err, broken) {
			t.Fatalf("run: %v", err)
		}
		r.fault = nil
		res := r.result()
		if res.Outcome != OutcomeInterrupted || res.From != SHA256(buildA) || res.To != SHA256(buildB) {
			t.Fatalf("result %+v", res)
		}
		if _, ok := r.pending(); ok || r.current() != SHA256(buildA) || r.restarts != 0 {
			t.Fatalf("pending or switched: current %s, restarts %d", r.current(), r.restarts)
		}
		// The link left is swept, and the build may be asked for again.
		r.ask(buildB, 2)
		r.mustRun()
		if res := r.result(); res.Outcome != OutcomePending || r.current() != SHA256(buildB) {
			t.Fatalf("result %+v", res)
		}
		r.noTemps()
	})
	t.Run("after the rename", func(t *testing.T) {
		r := newRig(t)
		r.install(buildA)
		r.ask(buildB, 2)
		r.fault = func(step string) error {
			if step == "apply: renamed" {
				return broken
			}
			return nil
		}
		if err := r.run(); !errors.Is(err, broken) {
			t.Fatalf("run: %v", err)
		}
		r.fault = nil
		if res := r.result(); res.Outcome != OutcomePending || res.Reason != "unfinished" {
			t.Fatalf("result %+v", res)
		}
		if p, ok := r.pending(); !ok || p.Phase != phaseSwitching || r.current() != SHA256(buildB) {
			t.Fatalf("marker %+v %v", p, ok)
		}
		r.mustRun()
		if p, ok := r.pending(); !ok || p.Phase != phaseStarted || r.restarts != 1 {
			t.Fatalf("not restarted: %+v", p)
		}
	})
}

// TestCheck: Check moves a pending update on as Run does, but never takes a request.
func TestCheck(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	if err := r.updater().Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.current() != SHA256(buildA) || !r.exists(filepath.Join(r.paths.Exchange, RequestFile)) {
		t.Fatal("Check took the request")
	}
	r.mustRun()
	r.confirm(buildB)
	if err := r.updater().Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.result().Outcome != OutcomeCommitted || r.self() != SHA256(buildB) {
		t.Fatalf("not committed: %+v", r.result())
	}
	r.ask(buildC, 3)
	r.mustRun()
	r.now = r.now.Add(time.Hour)
	if err := r.updater().Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.result().Outcome != OutcomeRolledBack || r.current() != SHA256(buildB) {
		t.Fatalf("not rolled back: %+v", r.result())
	}
}

// TestLoaderSelfCopy: with the self copy in its own directory, as the macOS loader keeps it, the
// copy is replaced only when the new build confirms, with its own mode, and never by a build that
// does not; the directory's other files are left alone.
func TestLoaderSelfCopy(t *testing.T) {
	r := newRig(t)
	r.loaderSelf, r.noFollow, r.signedOnly, r.signed = true, true, true, true
	other := filepath.Join(r.loaderDir(), ".xyz.privatehosting.fleet-x.tmp-1")
	os.WriteFile(other, nil, 0o600)
	r.install(buildA)
	fi, err := os.Stat(filepath.Join(r.loaderDir(), Program))
	if err != nil || fi.Mode().Perm() != 0o500 || r.self() != SHA256(buildA) {
		t.Fatalf("the copy: %v %v", fi, err)
	}
	r.ask(buildB, 2)
	r.mustRun()
	if r.self() != SHA256(buildA) {
		t.Fatal("replaced before the confirmation")
	}
	r.now = r.now.Add(time.Hour)
	r.mustRun()
	if r.self() != SHA256(buildA) || r.current() != SHA256(buildA) {
		t.Fatal("a build rolled back replaced the copy")
	}
	r.ask(buildC, 3)
	r.mustRun()
	r.confirm(buildC)
	r.mustRun()
	if r.self() != SHA256(buildC) {
		t.Fatal("not replaced at the commit")
	}
	if !r.exists(other) {
		t.Fatal("removed a file that is not the updater's")
	}
}

// TestLoaderSelfUnsigned: with SelfSignedOnly, a build taken unsigned in development mode is
// committed and runs as the daemon, but the update job keeps the copy install wrote; so does a
// marker from before markers said whether the build was signed. A signed build, outside
// development mode too, replaces the copy.
func TestLoaderSelfUnsigned(t *testing.T) {
	r := newRig(t)
	r.loaderSelf, r.noFollow, r.signedOnly = true, true, true
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	if p, ok := r.pending(); !ok || p.Signed {
		t.Fatalf("marker %+v %v", p, ok)
	}
	r.confirm(buildB)
	r.mustRun()
	if res := r.result(); res.Outcome != OutcomeCommitted || r.current() != SHA256(buildB) || r.self() != SHA256(buildA) {
		t.Fatalf("%+v, current %s, self %s", res, r.current(), r.self())
	}
	// A signed request whose marker lost the field, as an older updater wrote it.
	r.signed = true
	r.ask(buildC, 3)
	r.mustRun()
	b, _ := os.ReadFile(filepath.Join(r.paths.Update, pendingFile))
	old := strings.Replace(string(b), `"signed":true,`, "", 1)
	old = strings.Replace(old, `,"signed":true`, "", 1)
	if old == string(b) {
		t.Fatalf("marker %s has no signed field", b)
	}
	os.WriteFile(filepath.Join(r.paths.Update, pendingFile), []byte(old), 0o600)
	r.confirm(buildC)
	r.mustRun()
	if r.current() != SHA256(buildC) || r.self() != SHA256(buildA) {
		t.Fatal("an old marker replaced the copy")
	}
	// Signed, and development mode off: taken, and the copy follows at the commit.
	r.dev = false
	r.ask(buildB, 4)
	r.mustRun()
	r.confirm(buildB)
	r.mustRun()
	if r.current() != SHA256(buildB) || r.self() != SHA256(buildB) {
		t.Fatalf("current %s, self %s", r.current(), r.self())
	}
	// Unsigned with development mode off is refused, as before.
	r.signed = false
	r.ask(buildC, 5)
	r.mustRun()
	if res := r.result(); res.Outcome != OutcomeRefused || res.Reason != string(Unsigned) {
		t.Fatalf("%+v", res)
	}
}

// TestSelfUnsignedLinux: without SelfSignedOnly (Linux) an unsigned commit replaces the copy, as
// before.
func TestSelfUnsignedLinux(t *testing.T) {
	r := newRig(t)
	r.install(buildA)
	r.ask(buildB, 2)
	r.mustRun()
	r.confirm(buildB)
	r.mustRun()
	if r.self() != SHA256(buildB) {
		t.Fatal("not replaced")
	}
}

func TestKillDuringLoaderUnsignedCommit(t *testing.T) {
	mac := func(r *rig) { r.loaderSelf, r.noFollow, r.signedOnly = true, true, true }
	killAt(t,
		func(r *rig) { mac(r); r.install(buildA); r.ask(buildB, 3); r.mustRun(); r.confirm(buildB) },
		func(r *rig) error { return r.run() },
		func(r *rig) {
			r.mustRun()
			if r.current() != SHA256(buildB) || r.self() != SHA256(buildA) {
				r.t.Fatal("not committed to B with the copy kept")
			}
		},
		buildA, buildB)
}

func TestKillDuringLoaderCommit(t *testing.T) {
	mac := func(r *rig) { r.loaderSelf, r.noFollow, r.signedOnly, r.signed = true, true, true, true }
	killAt(t,
		func(r *rig) { mac(r); r.install(buildA); r.ask(buildB, 3); r.mustRun(); r.confirm(buildB) },
		func(r *rig) error { return r.run() },
		func(r *rig) {
			r.mustRun()
			if r.current() != SHA256(buildB) || r.self() != SHA256(buildB) {
				r.t.Fatal("not committed to B")
			}
		},
		buildA, buildB)
}

// TestNoFollow: with NoFollow, a link anywhere in a directory's path is refused, not only at its
// last name; without it a link above the last name is followed, as on Linux.
func TestNoFollow(t *testing.T) {
	r := newRig(t)
	r.noFollow = true
	r.install(buildA)
	// The update directory, reached through a link in a name above it.
	os.Mkdir(filepath.Join(r.dir, "up.real"), 0o755)
	if err := os.Rename(r.paths.Update, filepath.Join(r.dir, "up.real", "dir")); err != nil {
		t.Fatal(err)
	}
	os.Symlink(filepath.Join(r.dir, "up.real"), filepath.Join(r.dir, "up"))
	r.paths.Update = filepath.Join(r.dir, "up", "dir")
	if err := r.run(); err == nil || !strings.Contains(err.Error(), "link") {
		t.Fatalf("a link above the update directory was followed: %v", err)
	}
	r.noFollow = false
	r.mustRun()
	for _, p := range []string{"relative", "/a/../b", "/"} {
		if _, err := openDirNoFollow(p, os.Getuid(), false); err == nil {
			t.Errorf("%q opened", p)
		}
	}
}

// TestNoFollowLast: a link at the last name is refused too, where it points to a directory that
// would pass every other check.
func TestNoFollowLast(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	a := filepath.Join(dir, "a")
	os.Mkdir(filepath.Join(dir, "b"), 0o700)
	os.Chmod(filepath.Join(dir, "b"), 0o700)
	if r, err := openDirNoFollow(filepath.Join(dir, "b"), os.Getuid(), true); err != nil {
		t.Fatal(err)
	} else {
		r.Close()
	}
	os.Symlink(filepath.Join(dir, "b"), a)
	if _, err := openDirNoFollow(a, os.Getuid(), true); err == nil {
		t.Fatal("a link opened")
	}
}
