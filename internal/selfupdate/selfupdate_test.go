//go:build unix

package selfupdate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/internal/updater"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

const (
	machine = "0123456789abcdef0123456789abcdef"
	running = "1111111111111111111111111111111111111111111111111111111111111111"
	commit  = "2222222222222222222222222222222222222222"
)

type rig struct {
	t       *testing.T
	dir     string
	ex      string
	store   state.Dir
	build   []byte
	args    proto.DaemonUpdateArgs
	srv     *httptest.Server
	handler atomic.Value // http.HandlerFunc
	hits    atomic.Int32
	cfg     Config
	eng     *Engine
	cancel  context.CancelFunc
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, dir: dir, ex: filepath.Join(dir, "update")}
	for _, d := range []string{r.ex, filepath.Join(dir, "state"), filepath.Join(dir, "programs")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.store = state.Dir{Path: filepath.Join(dir, "state")}
	r.build = bytes.Repeat([]byte("fleetd build "), 20000)
	secret := make([]byte, 32)
	rand.Read(secret)
	r.args = proto.DaemonUpdateArgs{
		Platform: "linux/amd64", SHA256: updater.SHA256(r.build), Size: int64(len(r.build)), Sequence: 7,
		Commit: commit, Token: machine + "." + base64.RawURLEncoding.EncodeToString(secret),
	}
	if err := r.args.Check(machine); err != nil {
		t.Fatal(err)
	}
	r.handler.Store(http.HandlerFunc(r.serve))
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		r.handler.Load().(http.HandlerFunc)(w, req)
	}))
	t.Cleanup(r.srv.Close)
	r.cfg = Config{
		Machine: machine, URL: r.srv.URL, HTTPClient: r.srv.Client(), Exchange: r.ex,
		Programs: filepath.Join(dir, "programs"), Store: r.store, Platform: "linux/amd64",
		Available: func() bool { return true }, Development: func() bool { return true },
		Self: func() (string, error) { return running, nil },
		Free: func(p string) (uint64, uint64, error) { return 1 << 40, 1, nil },
		Poll: 10 * time.Millisecond, WaitResult: time.Hour, RetryFor: 3 * time.Second,
		Stall: 300 * time.Millisecond, HeaderTimeout: 2 * time.Second, Total: 5 * time.Second,
	}
	return r
}

// serve is the server as Fleet serves a build: the path and header exactly, the token once.
func (r *rig) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet || req.URL.Path != proto.BuildsPath+r.args.SHA256 ||
		req.Header.Get("Authorization") != proto.BuildAuthScheme+" "+r.args.Token || req.URL.RawQuery != "" {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", itoa(len(r.build)))
	w.Write(r.build)
}

func itoa(n int) string { return strconv.Itoa(n) }

func (r *rig) start() *Engine {
	r.t.Helper()
	if r.cancel != nil {
		r.cancel()
	}
	r.eng = New(r.cfg)
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.t.Cleanup(cancel)
	r.eng.Start(ctx)
	return r.eng
}

type answer struct {
	data json.RawMessage
	err  *proto.ResultError
	n    int
}

// run begins and runs a job with args, returning its one reply.
func (r *rig) run(args proto.DaemonUpdateArgs) answer {
	r.t.Helper()
	j, rerr := r.eng.Begin(args, "c1")
	if rerr != nil {
		return answer{err: rerr, n: 1}
	}
	var a answer
	j.Run(func(d json.RawMessage, e *proto.ResultError) { a.data, a.err = d, e; a.n++ })
	if a.n != 1 {
		r.t.Fatalf("reply called %d times", a.n)
	}
	return a
}

func wantWord(t *testing.T, a answer, code, word string) {
	t.Helper()
	if a.err == nil || a.err.Code != code || a.err.Message != word {
		t.Fatalf("got %+v, want %s %s", a.err, code, word)
	}
}

func (r *rig) report() proto.DaemonUpdateReport {
	r.t.Helper()
	rep, _, ok := r.eng.Report()
	if !ok {
		r.t.Fatal("no report")
	}
	return rep
}

func (r *rig) waitPhase(phase string) proto.DaemonUpdateReport {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rep, _, ok := r.eng.Report(); ok && rep.Phase == phase {
			return rep
		}
		time.Sleep(5 * time.Millisecond)
	}
	rep, _, _ := r.eng.Report()
	r.t.Fatalf("phase %q never reached; at %+v", phase, rep)
	return rep
}

// result writes the update job's result as the job does.
func (r *rig) result(res updater.Result) {
	r.t.Helper()
	res.At = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(r.ex, updater.ResultFile), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) exchange() []string {
	r.t.Helper()
	ents, err := os.ReadDir(r.ex)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// noDaemonFiles checks that a stopped update left nothing of the daemon's in the exchange.
func (r *rig) noDaemonFiles() {
	r.t.Helper()
	for _, n := range r.exchange() {
		if n != updater.ResultFile {
			r.t.Fatalf("exchange still holds %q", n)
		}
	}
}

func TestUpdateHandedOverThenCommitted(t *testing.T) {
	r := newRig(t)
	r.start()
	a := r.run(r.args)
	if a.err != nil {
		t.Fatal(a.err)
	}
	var res proto.DaemonUpdateResult
	if err := proto.UnmarshalStrict(a.data, &res); err != nil {
		t.Fatal(err)
	}
	if res.Phase != proto.UpdateHandedOver || res.Bytes != r.args.Size || res.SHA256 != r.args.SHA256 || res.Sequence != 7 {
		t.Fatalf("result %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(r.ex, updater.StagingFile))
	if err != nil || !bytes.Equal(got, r.build) {
		t.Fatalf("staged build differs: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(r.ex, updater.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	req, err := updater.ParseRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	m := req.Manifest
	if m.Platform != "linux/amd64" || m.SHA256 != r.args.SHA256 || m.Size != r.args.Size || m.Sequence != 7 ||
		m.Commit != commit || m.Signature != "" || req.Force || m.Rollback {
		t.Fatalf("request %+v", req)
	}
	// What the update job checks before the signature: platform (above), expiry and rollback.
	if exp, err := time.Parse(time.RFC3339, m.Expiry); err != nil || !time.Now().Before(exp) {
		t.Fatalf("the update job would refuse the request as expired: %q", m.Expiry)
	}
	for _, mode := range []string{updater.StagingFile, updater.RequestFile} {
		fi, _ := os.Stat(filepath.Join(r.ex, mode))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", mode, fi.Mode())
		}
	}
	rep := r.report()
	if rep.Phase != proto.UpdateHandedOver || rep.From != running || rep.Command != "c1" || rep.Machine != machine {
		t.Fatalf("report %+v", rep)
	}
	if !r.eng.Active() {
		t.Fatal("not active while handed over")
	}
	// The update job takes the request and restarts the daemon; the new one finds the record.
	os.Remove(filepath.Join(r.ex, updater.RequestFile))
	os.Remove(filepath.Join(r.ex, updater.StagingFile))
	r.result(updater.Result{Outcome: updater.OutcomePending, From: running, To: r.args.SHA256, Sequence: 7})
	r.cfg.Self = func() (string, error) { return r.args.SHA256, nil }
	r.start()
	r.waitPhase(proto.UpdatePending)
	r.result(updater.Result{Outcome: updater.OutcomeCommitted, From: running, To: r.args.SHA256, Sequence: 7})
	rep = r.waitPhase(proto.UpdateCommitted)
	if rep.Command != "c1" || rep.From != running {
		t.Fatalf("report %+v", rep)
	}
	if r.eng.Active() {
		t.Fatal("still active once committed")
	}
	// The same sequence again is refused, even with another build.
	again := r.args
	again.SHA256 = strings.Repeat("3", 64)
	wantWord(t, r.run(again), proto.ErrCodeRefused, proto.UpdateSequence)
	again.Sequence = 8
	again.SHA256 = r.args.SHA256
	wantWord(t, r.run(again), proto.ErrCodeRefused, proto.UpdateAlreadyCurrent)
}

func TestRolledBackIsReportedByTheOldDaemon(t *testing.T) {
	r := newRig(t)
	r.start()
	if a := r.run(r.args); a.err != nil {
		t.Fatal(a.err)
	}
	os.Remove(filepath.Join(r.ex, updater.RequestFile))
	os.Remove(filepath.Join(r.ex, updater.StagingFile))
	r.result(updater.Result{Outcome: updater.OutcomeRolledBack, Reason: "deadline", From: running, To: r.args.SHA256, Sequence: 7})
	r.start()
	rep := r.waitPhase(proto.UpdateRolledBack)
	if rep.Reason != "deadline" {
		t.Fatalf("report %+v", rep)
	}
	// Not committed, so the same sequence may come again.
	if _, rerr := r.eng.Begin(r.args, "c2"); rerr != nil {
		t.Fatal(rerr)
	}
}

func TestRefusedByTheJob(t *testing.T) {
	r := newRig(t)
	r.start()
	if a := r.run(r.args); a.err != nil {
		t.Fatal(a.err)
	}
	r.result(updater.Result{Outcome: updater.OutcomeRefused, Reason: "refused_build", To: r.args.SHA256})
	if rep := r.waitPhase(proto.UpdateRefused); rep.Reason != "refused_build" {
		t.Fatalf("report %+v", rep)
	}
}

func TestBeginRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(r *rig, a *proto.DaemonUpdateArgs)
		code  string
		word  string
	}{
		{"no update job", func(r *rig, _ *proto.DaemonUpdateArgs) { r.cfg.Available = func() bool { return false } }, proto.ErrCodeRefused, proto.UpdateUnsupported},
		{"development off", func(r *rig, _ *proto.DaemonUpdateArgs) { r.cfg.Development = func() bool { return false } }, proto.ErrCodeRefused, proto.UpdateUnsigned},
		{"no development check", func(r *rig, _ *proto.DaemonUpdateArgs) { r.cfg.Development = nil }, proto.ErrCodeRefused, proto.UpdateUnsigned},
		{"other os", func(_ *rig, a *proto.DaemonUpdateArgs) { a.Platform = "darwin/amd64" }, proto.ErrCodeRefused, proto.UpdateWrongPlatform},
		{"other arch", func(_ *rig, a *proto.DaemonUpdateArgs) { a.Platform = "linux/arm64" }, proto.ErrCodeRefused, proto.UpdateWrongPlatform},
		{"request waiting", func(r *rig, _ *proto.DaemonUpdateArgs) {
			os.WriteFile(filepath.Join(r.ex, updater.RequestFile), []byte("{}"), 0o600)
		}, proto.ErrCodeBusy, proto.UpdateBusy},
		{"pending update", func(r *rig, _ *proto.DaemonUpdateArgs) {
			r.result(updater.Result{Outcome: updater.OutcomePending, From: running, To: strings.Repeat("4", 64), Sequence: 3})
		}, proto.ErrCodeBusy, proto.UpdateBusy},
		{"exchange missing", func(r *rig, _ *proto.DaemonUpdateArgs) { os.RemoveAll(r.ex) }, proto.ErrCodeRefused, proto.UpdateUnsupported},
		{"exchange open to others", func(r *rig, _ *proto.DaemonUpdateArgs) { os.Chmod(r.ex, 0o755) }, proto.ErrCodeRefused, proto.UpdateUnsupported},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			a := r.args
			c.setup(r, &a)
			r.start()
			wantWord(t, r.run(a), c.code, c.word)
			if r.hits.Load() != 0 {
				t.Fatal("the server was asked")
			}
			if _, _, ok := r.eng.Report(); ok {
				t.Fatal("a refusal made a report")
			}
		})
	}
}

func TestBeginBeforeStartIsUnsupported(t *testing.T) {
	r := newRig(t)
	e := New(r.cfg)
	if _, rerr := e.Begin(r.args, "c1"); rerr == nil || rerr.Message != proto.UpdateUnsupported {
		t.Fatalf("got %+v", rerr)
	}
}

func TestOneUpdateAtATime(t *testing.T) {
	r := newRig(t)
	r.start()
	j, rerr := r.eng.Begin(r.args, "c1")
	if rerr != nil {
		t.Fatal(rerr)
	}
	if _, rerr := r.eng.Begin(r.args, "c2"); rerr == nil || rerr.Code != proto.ErrCodeBusy || rerr.Message != proto.UpdateBusy {
		t.Fatalf("second begin: %+v", rerr)
	}
	if !r.eng.Active() {
		t.Fatal("not active while a job holds the slot")
	}
	j.Abandon()
	if r.eng.Active() {
		t.Fatal("active after abandon")
	}
	if a := r.run(r.args); a.err != nil {
		t.Fatal(a.err)
	}
	// Handed over, so still busy until the job answers.
	wantWord(t, r.run(r.args), proto.ErrCodeBusy, proto.UpdateBusy)
}

func TestRunRefusalsBeforeDownload(t *testing.T) {
	t.Run("already current", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Self = func() (string, error) { return r.args.SHA256, nil }
		r.start()
		wantWord(t, r.run(r.args), proto.ErrCodeRefused, proto.UpdateAlreadyCurrent)
	})
	for _, c := range []struct {
		name       string
		ex, pr     uint64
		sameDevice bool
		ok         bool
	}{
		{"same device, room for three", 3*260000 + 16<<20, 0, true, true},
		{"same device, room for two", 2*260000 + 16<<20, 0, true, false},
		{"apart, exchange short", 16 << 20, 1 << 30, false, false},
		{"apart, programs short", 1 << 30, 260000 + 16<<20, false, false},
		{"apart, both fine", 260000 + 16<<20, 2*260000 + 16<<20, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.cfg.Free = func(p string) (uint64, uint64, error) {
				if p == r.ex {
					return c.ex, 1, nil
				}
				if c.sameDevice {
					return c.ex, 1, nil
				}
				return c.pr, 2, nil
			}
			r.start()
			a := r.run(r.args)
			if c.ok {
				if a.err != nil {
					t.Fatal(a.err)
				}
				return
			}
			wantWord(t, a, proto.ErrCodeRefused, proto.UpdateNoSpace)
			if r.hits.Load() != 0 {
				t.Fatal("downloaded with no room")
			}
		})
	}
	t.Run("free space unknown", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Free = func(string) (uint64, uint64, error) { return 0, 0, errors.New("no statfs") }
		r.start()
		if a := r.run(r.args); a.err != nil {
			t.Fatal(a.err)
		}
	})
}

func TestDownloadFailures(t *testing.T) {
	cases := []struct {
		name    string
		handler func(r *rig) http.HandlerFunc
		word    string
	}{
		{"not served", func(r *rig) http.HandlerFunc { return http.NotFound }, proto.UpdateNotServed},
		{"server error", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
		}, proto.UpdateDownload},
		{"redirect", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, req *http.Request) {
				http.Redirect(w, req, "https://elsewhere.invalid/x", http.StatusFound)
			}
		}, proto.UpdateDownload},
		{"busy for good", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}, proto.UpdateDownload},
		{"other length", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", itoa(len(r.build)-1))
				w.Write(r.build[:len(r.build)-1])
			}
		}, proto.UpdateSizeMismatch},
		{"no length", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.(http.Flusher).Flush()
				w.Write(r.build)
			}
		}, proto.UpdateSizeMismatch},
		{"cut short", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", itoa(len(r.build)))
				w.Write(r.build[:1000])
			}
		}, proto.UpdateDownload},
		{"other bytes", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				b := bytes.Clone(r.build)
				b[len(b)/2] ^= 1
				w.Header().Set("Content-Length", itoa(len(b)))
				w.Write(b)
			}
		}, proto.UpdateHashMismatch},
		{"stall", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Length", itoa(len(r.build)))
				w.Write(r.build[:1000])
				w.(http.Flusher).Flush()
				select {
				case <-req.Context().Done():
				case <-time.After(10 * time.Second):
				}
			}
		}, proto.UpdateTimeout},
		{"no headers", func(r *rig) http.HandlerFunc {
			return func(w http.ResponseWriter, req *http.Request) {
				select {
				case <-req.Context().Done():
				case <-time.After(10 * time.Second):
				}
			}
		}, proto.UpdateTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.cfg.HeaderTimeout = 500 * time.Millisecond
			r.cfg.RetryFor = 1500 * time.Millisecond
			r.handler.Store(c.handler(r))
			r.start()
			wantWord(t, r.run(r.args), proto.ErrCodeFailed, c.word)
			rep := r.report()
			if rep.Phase != proto.UpdateFailed || rep.Reason != c.word {
				t.Fatalf("report %+v", rep)
			}
			r.noDaemonFiles()
			if r.eng.Active() {
				t.Fatal("still active after a failure")
			}
		})
	}
}

func TestBusyServerIsAskedAgain(t *testing.T) {
	r := newRig(t)
	var n atomic.Int32
	r.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.serve(w, req)
	}))
	r.start()
	if a := r.run(r.args); a.err != nil {
		t.Fatal(a.err)
	}
	if n.Load() != 2 {
		t.Fatalf("%d requests", n.Load())
	}
}

func TestStoppedMidDownloadIsInterruptedAtNextStart(t *testing.T) {
	r := newRig(t)
	started := make(chan struct{})
	r.handler.Store(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Length", itoa(len(r.build)))
		w.Write(r.build[:5000])
		w.(http.Flusher).Flush()
		close(started)
		<-req.Context().Done()
	}))
	r.cfg.Stall = 10 * time.Second
	r.start()
	j, rerr := r.eng.Begin(r.args, "c1")
	if rerr != nil {
		t.Fatal(rerr)
	}
	done := make(chan int)
	go func() {
		n := 0
		j.Run(func(json.RawMessage, *proto.ResultError) { n++ })
		done <- n
	}()
	<-started
	r.cancel() // the daemon stops
	if n := <-done; n != 0 {
		t.Fatal("a stopping daemon replied")
	}
	if rep := r.report(); rep.Phase != proto.UpdateDownloading {
		t.Fatalf("report %+v", rep)
	}
	// A half-written staging file, as a kill leaves it.
	os.WriteFile(filepath.Join(r.ex, ".staging.tmp-0123"), []byte("half"), 0o600)
	r.start()
	rep := r.report()
	if rep.Phase != proto.UpdateInterrupted || rep.Reason != proto.UpdateRestarted {
		t.Fatalf("report %+v", rep)
	}
	r.noDaemonFiles()
	if r.eng.Active() {
		t.Fatal("still active")
	}
}

// writeRecord puts a record in the store as a daemon killed at that step leaves it.
func (r *rig) writeRecord(rec record) {
	r.t.Helper()
	b, _ := json.Marshal(rec)
	if err := r.store.WriteUpdateState(b); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) baseRecord(step, phase string) record {
	return record{Version: recordVersion, Command: "c9", SHA256: r.args.SHA256, From: running, Sequence: 7,
		Commit: commit, Size: r.args.Size, Step: step, Phase: phase, AtMS: time.Now().UnixMilli(),
		StartedMS: time.Now().UnixMilli(), Rev: 2, Reported: 1}
}

func TestRecoverHandingOver(t *testing.T) {
	r := newRig(t)
	r.writeRecord(r.baseRecord(stepHandingOver, proto.UpdateDownloading))
	r.result(updater.Result{Outcome: updater.OutcomeCommitted, From: running, To: r.args.SHA256, Sequence: 7})
	r.start()
	r.waitPhase(proto.UpdateCommitted)
	wantWord(t, r.run(r.args), proto.ErrCodeRefused, proto.UpdateSequence)
}

func TestRecoverNoResultInTime(t *testing.T) {
	r := newRig(t)
	rec := r.baseRecord(stepHandedOver, proto.UpdateHandedOver)
	rec.HandedMS = time.Now().Add(-2 * time.Hour).UnixMilli()
	r.writeRecord(rec)
	os.WriteFile(filepath.Join(r.ex, updater.RequestFile), []byte("{}"), 0o600)
	os.WriteFile(filepath.Join(r.ex, updater.StagingFile), []byte("x"), 0o600)
	r.start()
	rep := r.waitPhase(proto.UpdateFailed)
	if rep.Reason != proto.UpdateNoResult {
		t.Fatalf("report %+v", rep)
	}
	r.noDaemonFiles()
}

func TestOldResultIsNotTaken(t *testing.T) {
	r := newRig(t)
	rec := r.baseRecord(stepHandedOver, proto.UpdateHandedOver)
	rec.HandedMS = time.Now().UnixMilli()
	r.writeRecord(rec)
	// A result about another build: not this update's.
	r.result(updater.Result{Outcome: updater.OutcomeCommitted, From: running, To: strings.Repeat("5", 64), Sequence: 6})
	r.start()
	time.Sleep(100 * time.Millisecond)
	if rep := r.report(); rep.Phase != proto.UpdateHandedOver {
		t.Fatalf("report %+v", rep)
	}
}

func TestHandover(t *testing.T) {
	t.Run("job unreachable", func(t *testing.T) {
		r := newRig(t)
		var calls atomic.Int32
		r.cfg.Handover = func(context.Context) error { calls.Add(1); return errors.New("no loader") }
		r.start()
		if a := r.run(r.args); a.err != nil {
			t.Fatal(a.err)
		}
		if rep := r.report(); rep.Phase != proto.UpdateFailed || rep.Reason != proto.UpdateHandover {
			t.Fatalf("report %+v", rep)
		}
		r.noDaemonFiles()
		if calls.Load() != 1 {
			t.Fatal(calls.Load())
		}
	})
	t.Run("job took it and then failed to answer", func(t *testing.T) {
		r := newRig(t)
		r.cfg.Handover = func(context.Context) error {
			os.Remove(filepath.Join(r.ex, updater.RequestFile))
			return errors.New("cut off")
		}
		r.start()
		if a := r.run(r.args); a.err != nil {
			t.Fatal(a.err)
		}
		if rep := r.report(); rep.Phase != proto.UpdateHandedOver {
			t.Fatalf("report %+v", rep)
		}
		if _, err := os.Stat(filepath.Join(r.ex, updater.StagingFile)); err != nil {
			t.Fatal("the staged build was taken from the job")
		}
		r.result(updater.Result{Outcome: updater.OutcomePending, From: running, To: r.args.SHA256, Sequence: 7})
		r.waitPhase(proto.UpdatePending)
	})
	t.Run("asked again after a stop before asking", func(t *testing.T) {
		r := newRig(t)
		rec := r.baseRecord(stepHandedOver, proto.UpdateHandedOver)
		rec.HandedMS = time.Now().UnixMilli()
		r.writeRecord(rec)
		os.WriteFile(filepath.Join(r.ex, updater.RequestFile), []byte("{}"), 0o600)
		asked := make(chan struct{}, 4)
		r.cfg.Handover = func(context.Context) error { asked <- struct{}{}; return nil }
		r.start()
		select {
		case <-asked:
		case <-time.After(5 * time.Second):
			t.Fatal("the job was not asked")
		}
		time.Sleep(50 * time.Millisecond)
		if len(asked) != 0 {
			t.Fatal("asked more than once")
		}
	})
}

func TestReportsSurviveRestartUntilAcknowledged(t *testing.T) {
	r := newRig(t)
	r.start()
	if a := r.run(r.args); a.err != nil {
		t.Fatal(a.err)
	}
	_, rev, ok := r.eng.Report()
	if !ok {
		t.Fatal("no report")
	}
	r.eng.Sent(rev)
	r.start() // a restart before the server read it
	rep, rev2, ok := r.eng.Report()
	if !ok || rev2 != rev || rep.Phase != proto.UpdateHandedOver {
		t.Fatalf("after restart: %+v %d %v", rep, rev2, ok)
	}
	r.eng.Reported(rev)
	if _, _, ok := r.eng.Report(); ok {
		t.Fatal("reported again after the ack")
	}
	r.start()
	if _, _, ok := r.eng.Report(); ok {
		t.Fatal("the ack was not kept")
	}
	// A change is a new report, whose ack is its own.
	ch := r.eng.Changed()
	r.result(updater.Result{Outcome: updater.OutcomePending, From: running, To: r.args.SHA256, Sequence: 7})
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no change signalled")
	}
	rep, rev3, ok := r.eng.Report()
	if !ok || rev3 <= rev || rep.Phase != proto.UpdatePending {
		t.Fatalf("%+v %d %v", rep, rev3, ok)
	}
	r.eng.Reported(rev) // a late ack of the old one
	if _, _, ok := r.eng.Report(); !ok {
		t.Fatal("an old ack took the new report")
	}
}

func TestReportGivenUpAfterAttempts(t *testing.T) {
	r := newRig(t)
	r.start()
	r.run(r.args)
	for range maxAttempts {
		_, rev, ok := r.eng.Report()
		if !ok {
			t.Fatal("given up early")
		}
		r.eng.Sent(rev)
	}
	if _, _, ok := r.eng.Report(); ok {
		t.Fatal("still reported after the cap")
	}
	r.start()
	if _, _, ok := r.eng.Report(); ok {
		t.Fatal("the cap was not kept")
	}
}

func TestDamagedRecord(t *testing.T) {
	for _, b := range []string{"{", `{"version":2}`, `{"version":1,"command":"c1","sha256":"x","sequence":1,"step":"done","phase":"committed"}`,
		`{"version":1,"step":"downloading"}`, `{"version":1,"bogus":1}`} {
		r := newRig(t)
		if err := r.store.WriteUpdateState([]byte(b)); err != nil {
			t.Fatal(err)
		}
		r.start()
		if r.eng.Active() {
			t.Fatalf("%s: active", b)
		}
		if a := r.run(r.args); a.err != nil {
			t.Fatalf("%s: %v", b, a.err)
		}
	}
}

func TestRecordUnwritable(t *testing.T) {
	r := newRig(t)
	r.cfg.Store = failStore{}
	r.start()
	wantWord(t, r.run(r.args), proto.ErrCodeRefused, proto.UpdateStateError)
	if r.hits.Load() != 0 {
		t.Fatal("downloaded with no record")
	}
	if r.eng.Active() {
		t.Fatal("active")
	}
}

type failStore struct{}

func (failStore) ReadUpdateState() ([]byte, error) { return nil, nil }
func (failStore) WriteUpdateState([]byte) error    { return errors.New("read-only") }

func TestAdvertise(t *testing.T) {
	r := newRig(t)
	if !New(r.cfg).Advertise() {
		t.Fatal("not advertised")
	}
	var mu sync.Mutex
	dev := false
	r.cfg.Development = func() bool { mu.Lock(); defer mu.Unlock(); return dev }
	if New(r.cfg).Advertise() {
		t.Fatal("advertised without development mode")
	}
	r.cfg.Development = func() bool { return true }
	r.cfg.Available = func() bool { return false }
	if New(r.cfg).Advertise() {
		t.Fatal("advertised with no update job")
	}
	var nilEngine *Engine
	nilEngine.Start(context.Background())
	if nilEngine.Advertise() || nilEngine.Active() {
		t.Fatal("nil engine")
	}
}
