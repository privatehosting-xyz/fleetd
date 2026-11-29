//go:build unix

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/selfupdate"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/updater"
	"github.com/privatehosting-xyz/fleetd/proto"
)

const runningBuild = "1111111111111111111111111111111111111111111111111111111111111111"

type updateRig struct {
	*rig
	ex    string
	store state.Dir
	build []byte
	args  proto.DaemonUpdateArgs
	ucfg  selfupdate.Config
	eng   *selfupdate.Engine
	stop  context.CancelFunc
}

// newUpdateRig is an agent whose update engine downloads from the fake's own builds path, with
// the agent's own client, and stages into a temporary exchange directory.
func newUpdateRig(t *testing.T) *updateRig { return newUpdateRigOn(t, newRig(t)) }

func newUpdateRigOn(t *testing.T, base *rig) *updateRig {
	r := &updateRig{rig: base}
	slowHeartbeat(r.rig)
	dir := t.TempDir()
	r.ex = filepath.Join(dir, "update")
	for _, d := range []string{r.ex, filepath.Join(dir, "state"), filepath.Join(dir, "programs")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.store = state.Dir{Path: filepath.Join(dir, "state")}
	r.build = bytes.Repeat([]byte("new build "), 5000)
	secret := make([]byte, 32)
	rand.Read(secret)
	r.args = proto.DaemonUpdateArgs{
		Platform: runtime.GOOS + "/" + runtime.GOARCH, SHA256: updater.SHA256(r.build), Size: int64(len(r.build)),
		Sequence: 3, Commit: strings.Repeat("a", 40), Token: r.mach.ID + "." + base64.RawURLEncoding.EncodeToString(secret),
	}
	r.srv.Builds = func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != proto.BuildsPath+r.args.SHA256 || req.Header.Get("Authorization") != proto.BuildAuthScheme+" "+r.args.Token {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(r.build)))
		w.Write(r.build)
	}
	r.ucfg = selfupdate.Config{
		Machine: r.mach.ID, URL: r.srv.URL(), HTTPClient: r.cfg.HTTPClient, Exchange: r.ex,
		Programs: filepath.Join(dir, "programs"), Store: r.store,
		Available: func() bool { return true }, Development: func() bool { return true },
		Self: func() (string, error) { return runningBuild, nil },
		Poll: 10 * time.Millisecond,
	}
	return r
}

// begin starts the engine and the agent, as the daemon does at each start.
func (r *updateRig) begin() *fakefleet.Session {
	r.t.Helper()
	if r.stop != nil {
		r.stop()
		r.cancel()
		err := <-r.done
		r.done <- err
	}
	r.eng = selfupdate.New(r.ucfg)
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	r.t.Cleanup(cancel)
	r.eng.Start(ctx)
	r.cfg.Updates = r.eng
	r.start()
	return r.session()
}

func (r *updateRig) command(s *fakefleet.Session, args any) proto.SignedCommand {
	b, _ := json.Marshal(args)
	return s.NewCommand(proto.ActionDaemonUpdate, 1, b)
}

func nextReport(t *testing.T, s *fakefleet.Session) proto.DaemonUpdateReport {
	t.Helper()
	select {
	case rep := <-s.Updates:
		return rep
	case <-time.After(5 * time.Second):
		t.Fatal("no update report")
	}
	return proto.DaemonUpdateReport{}
}

// reportAt waits for a report of phase, skipping the earlier phases an update passes through.
func reportAt(t *testing.T, s *fakefleet.Session, phase string) proto.DaemonUpdateReport {
	t.Helper()
	for {
		rep := nextReport(t, s)
		if rep.Phase == phase {
			return rep
		}
		if proto.UpdateFinal(rep.Phase) {
			t.Fatalf("got final %+v, want %s", rep, phase)
		}
	}
}

func (r *updateRig) jobResult(outcome string) {
	r.t.Helper()
	b, _ := json.Marshal(updater.Result{Outcome: outcome, From: runningBuild, To: r.args.SHA256, Sequence: r.args.Sequence,
		At: time.Now().UTC().Format(time.RFC3339Nano)})
	if err := os.WriteFile(filepath.Join(r.ex, updater.ResultFile), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func TestDaemonUpdateEndToEnd(t *testing.T) {
	r := newUpdateRig(t)
	s := r.begin()
	if !slices.Contains(s.Hello.Actions, "daemon.update@1") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	res := do(t, s, r.command(s, r.args))
	var out proto.DaemonUpdateResult
	if !res.OK || proto.UnmarshalStrict(res.Data, &out) != nil || out.Phase != proto.UpdateHandedOver {
		t.Fatalf("result %+v %s", res.Error, res.Data)
	}
	if rep := reportAt(t, s, proto.UpdateHandedOver); rep.Command != res.ID || rep.Session != s.ID {
		t.Fatalf("report %+v", rep)
	}
	if b, err := os.ReadFile(filepath.Join(r.ex, updater.StagingFile)); err != nil || !bytes.Equal(b, r.build) {
		t.Fatal("not staged")
	}
	// The job takes it and restarts the daemon on the new build.
	os.Remove(filepath.Join(r.ex, updater.RequestFile))
	os.Remove(filepath.Join(r.ex, updater.StagingFile))
	r.jobResult(updater.OutcomePending)
	r.ucfg.Self = func() (string, error) { return r.args.SHA256, nil }
	s = r.begin()
	if rep := reportAt(t, s, proto.UpdatePending); rep.Command != res.ID || rep.Session != s.ID {
		t.Fatalf("report after restart %+v", rep)
	}
	r.jobResult(updater.OutcomeCommitted)
	if rep := reportAt(t, s, proto.UpdateCommitted); rep.From != runningBuild {
		t.Fatalf("report %+v", rep)
	}
	// Once the server acked a heartbeat after it, the report is not sent again.
	eventually(t, "the report to be known read", func() bool { _, _, ok := r.eng.Report(); return !ok })
	s = r.begin()
	select {
	case rep := <-s.Updates:
		t.Fatalf("reported again: %+v", rep)
	case <-time.After(300 * time.Millisecond):
	}
	// The same sequence is refused now.
	res = do(t, s, r.command(s, r.args))
	if res.OK || res.Error.Code != proto.ErrCodeRefused || res.Error.Message != proto.UpdateSequence {
		t.Fatalf("again: %+v", res.Error)
	}
}

func TestDaemonUpdateReportResentUntilRead(t *testing.T) {
	r := newUpdateRig(t)
	s := r.begin()
	if res := do(t, s, r.command(s, r.args)); !res.OK {
		t.Fatal(res.Error)
	}
	reportAt(t, s, proto.UpdateHandedOver)
	// A server that never acks: each session ends, and the report goes again in the next, up
	// to the cap.
	r.srv.SetNoAck(true)
	r.cfg.MinHeartbeat, r.cfg.MaxHeartbeat = 30*time.Millisecond, 30*time.Millisecond
	s = r.begin()
	// The fake gets a report before the agent counts it sent, so the last one may arrive while
	// the engine still offers it: each session is waited on for a report or for the engine to
	// give it up.
	sessions := map[string]bool{}
	givenUp := func() bool { _, _, ok := r.eng.Report(); return !ok }
	deadline := time.After(20 * time.Second)
	for !givenUp() {
		select {
		case rep := <-s.Updates:
			if rep.Session != s.ID || rep.Phase != proto.UpdateHandedOver {
				t.Fatalf("report %+v in %s", rep, s.ID)
			}
			sessions[s.ID] = true
			waitDone(t, s)
			if !givenUp() {
				s = r.session()
			}
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("the report was neither sent again nor given up")
		}
	}
	if len(sessions) < 2 {
		t.Fatalf("sent in %d sessions", len(sessions))
	}
}

func TestDaemonUpdateBadArgs(t *testing.T) {
	r := newUpdateRig(t)
	s := r.begin()
	bad := []any{
		map[string]any{"platform": r.args.Platform, "sha256": r.args.SHA256, "size": r.args.Size, "sequence": 3,
			"commit": r.args.Commit, "token": r.args.Token, "url": "https://elsewhere.invalid/fleetd"},
		map[string]any{"platform": r.args.Platform},
		"not an object",
	}
	other := r.args
	other.Token = "0123456789abcdef0123456789abcdef." + strings.Split(r.args.Token, ".")[1]
	bad = append(bad, other)
	for _, a := range bad {
		res := do(t, s, r.command(s, a))
		if res.OK || res.Error.Code != proto.ErrCodeBadArgs || res.Error.Message != proto.UpdateBadArgs {
			t.Fatalf("%v: %+v", a, res.Error)
		}
	}
	if _, _, ok := r.eng.Report(); ok {
		t.Fatal("a refusal made a report")
	}
}

func TestDaemonUpdateNotAdvertisedOutsideDevelopment(t *testing.T) {
	r := newUpdateRig(t)
	r.ucfg.Development = func() bool { return false }
	s := r.begin()
	if slices.Contains(s.Hello.Actions, "daemon.update@1") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	res := do(t, s, r.command(s, r.args))
	if res.OK || res.Error.Message != proto.UpdateUnsigned {
		t.Fatalf("%+v", res.Error)
	}
}

func TestDaemonUpdateGate(t *testing.T) {
	t.Run("not while a recipe applies or a model action runs", func(t *testing.T) {
		r := newUpdateRig(t)
		s := r.begin()
		for _, c := range []struct {
			n    *int
			word string
		}{{&r.agent.applying, proto.UpdateApplyRunning}, {&r.agent.modelling, proto.UpdateModelRunning}} {
			r.agent.gate.Lock()
			*c.n++
			r.agent.gate.Unlock()
			res := do(t, s, r.command(s, r.args))
			if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != c.word {
				t.Fatalf("%+v", res.Error)
			}
			r.agent.leave(c.n)
		}
		if res := do(t, s, r.command(s, r.args)); !res.OK {
			t.Fatalf("once free: %+v", res.Error)
		}
	})
	t.Run("no model action or recipe while an update is in progress", func(t *testing.T) {
		r2 := newUpdateRigOn(t, newRecipeRig(t, true).rig)
		r2.cfg.Models = modelEngine(t, true)
		s := r2.begin()
		if res := do(t, s, r2.command(s, r2.args)); !res.OK {
			t.Fatal(res.Error)
		}
		res := do(t, s, s.NewCommand(proto.ActionModelRemove, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
		if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.UpdateRunning {
			t.Fatalf("model: %+v", res.Error)
		}
		res = do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, json.RawMessage(`{}`)))
		if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.UpdateRunning {
			t.Fatalf("recipe: %+v", res.Error)
		}
		// Once the update is final, they run again.
		r2.jobResult(updater.OutcomeRolledBack)
		eventually(t, "the update to end", func() bool { return !r2.eng.Active() })
		res = do(t, s, s.NewCommand(proto.ActionModelRemove, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
		if !res.OK {
			t.Fatalf("model after: %+v", res.Error)
		}
	})
}
