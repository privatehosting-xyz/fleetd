//go:build unix

package agent

import (
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// fakePurge is a Purge whose Start records each call; hold makes Start wait until released.
type fakePurge struct {
	mu      sync.Mutex
	calls   []bool
	fail    error
	hold    chan struct{}
	started chan bool
}

func (f *fakePurge) purge(name string) *Purge {
	f.started = make(chan bool, 8)
	return &Purge{
		Name:      name,
		Available: func() bool { return true },
		Start: func(keep bool) error {
			f.started <- keep
			if f.hold != nil {
				<-f.hold
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			f.calls = append(f.calls, keep)
			return f.fail
		},
	}
}

func (f *fakePurge) n() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func purgeCommand(s *fakefleet.Session, args any) proto.SignedCommand {
	b, _ := json.Marshal(args)
	return s.NewCommand(proto.ActionDaemonPurge, 1, b)
}

func TestDaemonPurgeAdvertised(t *testing.T) {
	for _, c := range []struct {
		name string
		p    func(*fakePurge) *Purge
		want bool
	}{
		{"available", func(f *fakePurge) *Purge { return f.purge("worker0") }, true},
		{"not installed as a service", func(f *fakePurge) *Purge {
			p := f.purge("worker0")
			p.Available = func() bool { return false }
			return p
		}, false},
		{"no name", func(f *fakePurge) *Purge { return f.purge("") }, false},
		{"bad name", func(f *fakePurge) *Purge { return f.purge("Worker 0") }, false},
		{"no start", func(f *fakePurge) *Purge {
			p := f.purge("worker0")
			p.Start = nil
			return p
		}, false},
		{"none", func(*fakePurge) *Purge { return nil }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			f := &fakePurge{}
			r.cfg.Purge = c.p(f)
			r.start()
			s := r.session()
			if got := slices.Contains(s.Hello.Actions, "daemon.purge@1"); got != c.want {
				t.Fatalf("advertised %v, hello actions %v", got, s.Hello.Actions)
			}
			if !c.want {
				res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"}))
				if res.OK || res.Error.Code != proto.ErrCodeUnknownAction {
					t.Fatalf("%+v", res)
				}
				if f.n() != 0 {
					t.Fatal("started")
				}
			}
		})
	}
}

func TestDaemonPurgeBadArgs(t *testing.T) {
	r := newRig(t)
	f := &fakePurge{}
	r.cfg.Purge = f.purge("worker0")
	r.start()
	s := r.session()
	for _, a := range []any{
		map[string]any{},
		map[string]any{"confirm": "worker1"},
		map[string]any{"confirm": "WORKER0"},
		map[string]any{"confirm": "worker0 "},
		map[string]any{"confirm": "worker0", "keep_models": "yes"},
		map[string]any{"confirm": "worker0", "path": "/"},
		"worker0",
		nil,
	} {
		res := do(t, s, purgeCommand(s, a))
		if res.OK || res.Error.Code != proto.ErrCodeBadArgs || res.Error.Message != proto.PurgeBadArgs {
			t.Fatalf("%v: %+v", a, res)
		}
	}
	if f.n() != 0 {
		t.Fatal("a refused purge started")
	}
}

func TestDaemonPurgeAnswersBeforeStart(t *testing.T) {
	for _, keep := range []bool{false, true} {
		r := newRig(t)
		f := &fakePurge{hold: make(chan struct{})}
		r.cfg.Purge = f.purge("worker0")
		r.start()
		s := r.session()
		res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0", KeepModels: keep}))
		if !res.OK {
			t.Fatal(res.Error)
		}
		var out proto.DaemonPurgeResult
		if err := proto.UnmarshalStrict(res.Data, &out); err != nil || !out.Started || out.KeepModels != keep {
			t.Fatalf("%s %v", res.Data, err)
		}
		// The result came while Start was still held: it was sent before the purge began.
		select {
		case got := <-f.started:
			if got != keep {
				t.Fatalf("start keep %v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not started")
		}
		if f.n() != 0 {
			t.Fatal("start returned before release")
		}
		close(f.hold)
		eventually(t, "start to return", func() bool { return f.n() == 1 })
	}
}

func TestDaemonPurgeGate(t *testing.T) {
	t.Run("not while a recipe applies or a model action runs", func(t *testing.T) {
		r := newRig(t)
		f := &fakePurge{}
		r.cfg.Purge = f.purge("worker0")
		r.start()
		s := r.session()
		for _, n := range []*int{&r.agent.applying, &r.agent.modelling} {
			r.agent.gate.Lock()
			*n++
			r.agent.gate.Unlock()
			res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"}))
			if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.PurgeBusy {
				t.Fatalf("%+v", res.Error)
			}
			r.agent.leave(n)
		}
		if f.n() != 0 {
			t.Fatal("a refused purge started")
		}
		if res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"})); !res.OK {
			t.Fatalf("once free: %+v", res.Error)
		}
		eventually(t, "the purge to start", func() bool { return f.n() == 1 })
		// A second purge, while the first runs, is refused.
		res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"}))
		if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.PurgeRunning {
			t.Fatalf("second: %+v", res)
		}
		if f.n() != 1 {
			t.Fatal("started twice")
		}
	})
	t.Run("nothing that changes the machine once a purge started", func(t *testing.T) {
		rr := newRecipeRig(t, true)
		rr.cfg.Models = modelEngine(t, true)
		f := &fakePurge{}
		rr.cfg.Purge = f.purge("worker0")
		rr.start()
		s := rr.session()
		if res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"})); !res.OK {
			t.Fatal(res.Error)
		}
		eventually(t, "the purge to start", func() bool { return f.n() == 1 })
		res := do(t, s, s.NewCommand(proto.ActionModelRemove, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
		if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.PurgeRunning {
			t.Fatalf("model: %+v", res.Error)
		}
		res = do(t, s, s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, json.RawMessage(`{}`)))
		if res.OK || res.Error.Code != proto.ErrCodeBusy || res.Error.Message != proto.PurgeRunning {
			t.Fatalf("recipe: %+v", res.Error)
		}
		// Reads still answer.
		if res := do(t, s, s.NewCommand(proto.ActionPing, 1, nil)); !res.OK {
			t.Fatalf("ping: %+v", res.Error)
		}
	})
}

func TestDaemonPurgeStartFails(t *testing.T) {
	r := newRig(t)
	f := &fakePurge{fail: errors.New("no systemd-run")}
	r.cfg.Purge = f.purge("worker0")
	r.start()
	s := r.session()
	if res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"})); !res.OK {
		t.Fatal(res.Error)
	}
	eventually(t, "the purge to fail", func() bool {
		r.agent.gate.Lock()
		defer r.agent.gate.Unlock()
		return f.n() == 1 && !r.agent.purging
	})
	// The daemon takes commands again, and a new purge may be sent.
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	if res := do(t, s, purgeCommand(s, proto.DaemonPurgeArgs{Confirm: "worker0"})); !res.OK {
		t.Fatalf("again: %+v", res.Error)
	}
	eventually(t, "the purge to start again", func() bool { return f.n() == 2 })
}
