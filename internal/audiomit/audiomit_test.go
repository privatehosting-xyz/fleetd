package audiomit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// fakeProc is one process of fakeSystem.
type fakeProc struct {
	Proc
	cpu time.Duration
}

type sent struct {
	pid int
	sig syscall.Signal
}

// fakeSystem is a process table in memory. Nothing in it is a real process: Signal only changes
// the table and records what was sent.
type fakeSystem struct {
	mu        sync.Mutex
	procs     map[int]*fakeProc
	headless  bool
	headErr   error
	findErr   error
	lookupErr map[int]error
	signalErr map[int]error
	sent      []sent
}

func newFake() *fakeSystem {
	return &fakeSystem{procs: map[int]*fakeProc{}, headless: true, lookupErr: map[int]error{}, signalErr: map[int]error{}}
}

func (f *fakeSystem) add(pid int, start int64, path string, ppid int) *fakeProc {
	f.mu.Lock()
	defer f.mu.Unlock()
	// uid 202 is _coreaudiod, a system account.
	p := &fakeProc{Proc: Proc{Identity: Identity{PID: pid, Start: start}, Path: path, UID: 202, PPID: ppid}}
	f.procs[pid] = p
	return p
}

func (f *fakeSystem) setUID(pid, uid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.procs[pid].UID = uid
}

func (f *fakeSystem) setStopped(pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.procs[pid].Stopped = true
}

func (f *fakeSystem) burn(pid int, d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.procs[pid]; p != nil && !p.Stopped {
		p.cpu += d
	}
}

func (f *fakeSystem) remove(pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.procs, pid)
}

func (f *fakeSystem) setHeadless(h bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headless = h
}

func (f *fakeSystem) stopped(pid int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.procs[pid]
	return p != nil && p.Stopped
}

func (f *fakeSystem) signals() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.sent...)
}

func (f *fakeSystem) Headless() (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.headless, f.headErr
}

func (f *fakeSystem) Find() ([]Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.findErr != nil {
		return nil, f.findErr
	}
	var out []Proc
	for _, p := range f.procs {
		// The real Find filters by process name, which is the last part of the path.
		if len(p.Path) >= len(TargetName) && p.Path[len(p.Path)-len(TargetName):] == TargetName {
			out = append(out, p.Proc)
		}
	}
	return out, nil
}

func (f *fakeSystem) Lookup(pid int) (Proc, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.lookupErr[pid]; err != nil {
		return Proc{}, err
	}
	p := f.procs[pid]
	if p == nil {
		return Proc{}, ErrGone
	}
	return p.Proc, nil
}

func (f *fakeSystem) CPUTime(_ context.Context, pid int) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.procs[pid]
	if p == nil {
		return 0, ErrGone
	}
	return p.cpu, nil
}

func (f *fakeSystem) Signal(pid int, sig syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.signalErr[pid]; err != nil {
		return err
	}
	f.sent = append(f.sent, sent{pid, sig})
	p := f.procs[pid]
	if p == nil {
		return syscall.ESRCH
	}
	switch sig {
	case syscall.SIGSTOP:
		p.Stopped = true
	case syscall.SIGCONT:
		p.Stopped = false
	}
	return nil
}

// memStore is a Store in memory.
type memStore struct {
	mu       sync.Mutex
	held     bool
	data     []byte
	writeErr error
	writes   int
}

func (m *memStore) Lock(time.Duration) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.held {
		return nil, ErrLocked
	}
	m.held = true
	return func() { m.mu.Lock(); m.held = false; m.mu.Unlock() }, nil
}

func (m *memStore) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.data...), nil
}

func (m *memStore) Write(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	m.writes++
	m.data = append([]byte(nil), b...)
	return nil
}

func (m *memStore) record(t *testing.T) Record {
	t.Helper()
	b, _ := m.Read()
	r, err := ParseRecord(b)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	return r
}

// The pid and start time of the fake audiomxd.
const (
	tPID   = 4242
	tStart = 1_700_000_000_000_000
)

// rig is an engine over a fake system, store and clock.
type rig struct {
	t     *testing.T
	sys   *fakeSystem
	store *memStore
	now   time.Time
	off   bool
	eng   *Engine
	step  func(string)
	clkMu sync.Mutex
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, sys: newFake(), store: &memStore{}, now: time.Unix(1_800_000_000, 0)}
	r.engine()
	return r
}

func (r *rig) clock() time.Time {
	r.clkMu.Lock()
	defer r.clkMu.Unlock()
	return r.now
}

func (r *rig) advance(d time.Duration) {
	r.clkMu.Lock()
	defer r.clkMu.Unlock()
	r.now = r.now.Add(d)
}

// engine makes a new engine on the same system and store, as a restarted daemon would.
func (r *rig) engine() *Engine {
	r.eng = New(Config{
		System: r.sys, Store: r.store, Now: r.clock,
		Disabled: func() bool { return r.off },
		step: func(s string) {
			if r.step != nil {
				r.step(s)
			}
		},
	})
	return r.eng
}

// hot runs n ticks, each one Interval after the last, the target burning share of a core.
func (r *rig) hot(n int, share float64) {
	for range n {
		r.sys.burn(tPID, time.Duration(share*float64(Interval)))
		r.advance(Interval)
		r.eng.Tick(context.Background())
	}
}

func (r *rig) target() *fakeProc { return r.sys.add(tPID, tStart, Target, 1) }

func (r *rig) wantState(state, reason string) {
	r.t.Helper()
	st := r.eng.Status()
	if st.State != state || st.Reason != reason {
		r.t.Fatalf("status = %s/%s, want %s/%s", st.State, st.Reason, state, reason)
	}
}

func (r *rig) wantSignals(want ...sent) {
	r.t.Helper()
	got := r.sys.signals()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		r.t.Fatalf("signals = %v, want %v", got, want)
	}
}

func stopSig(pid int) sent { return sent{pid, syscall.SIGSTOP} }
func contSig(pid int) sent { return sent{pid, syscall.SIGCONT} }

// stopTarget brings the rig to a recorded stop of the target.
func (r *rig) stopTarget() {
	r.t.Helper()
	r.target()
	r.hot(1+Samples, 0.9)
	if !r.sys.stopped(tPID) {
		r.t.Fatalf("not stopped: %+v", r.eng.Status())
	}
}

func TestStopsAfterSamplesHot(t *testing.T) {
	r := newRig(t)
	r.target()
	r.hot(1, 0.9) // the base sample
	r.wantState(StateWatching, "")
	r.hot(Samples-1, 0.9)
	r.wantSignals()
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID))
	r.wantState(StateStopped, ReasonCPUHigh)
	rec := r.store.record(t)
	if len(rec.Stops) != 1 || rec.Stops[0].Identity != (Identity{tPID, tStart}) {
		t.Fatalf("record = %+v", rec)
	}
	st := r.eng.Status()
	if !st.Enabled || st.Headless == nil || !*st.Headless || st.LastAction != ActionStop || st.LastReason != ReasonCPUHigh || st.LastActionMS != r.clock().UnixMilli() {
		t.Fatalf("status = %+v", st)
	}
	// Held: later ticks send nothing more.
	r.hot(5, 0.9)
	r.wantSignals(stopSig(tPID))
	r.wantState(StateStopped, ReasonCPUHigh)
}

func TestNoStopBelowThreshold(t *testing.T) {
	r := newRig(t)
	r.target()
	r.hot(20, Threshold-0.01)
	r.wantSignals()
	r.wantState(StateWatching, "")
}

func TestStreakNeedsConsecutiveSamples(t *testing.T) {
	r := newRig(t)
	r.target()
	for range 5 {
		r.hot(Samples-1, 0.9)
		r.hot(1, 0.05)
	}
	r.wantSignals()
}

func TestShortIntervalIsNotCounted(t *testing.T) {
	r := newRig(t)
	r.target()
	r.hot(1, 0.9)
	// Many quick ticks with a big burst each: none counts.
	for range 10 {
		r.sys.burn(tPID, time.Second)
		r.advance(time.Second)
		r.eng.Tick(context.Background())
	}
	r.wantSignals()
}

func TestNewInstanceRestartsStreak(t *testing.T) {
	r := newRig(t)
	r.target()
	r.hot(Samples, 0.9) // one short of a stop
	// audiomxd restarts under the same pid with a new start time.
	r.sys.add(tPID, tStart+1, Target, 1)
	r.hot(Samples, 0.9)
	r.wantSignals()
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID))
	if got := r.store.record(t).Stops[0].Start; got != tStart+1 {
		t.Fatalf("recorded start %d", got)
	}
}

func TestOnlyTheTargetIsEverSignalled(t *testing.T) {
	r := newRig(t)
	// Hot processes that are not the target: configd, an audiomxd elsewhere, one not launchd's
	// child, and launchd itself under the target's path.
	others := []*fakeProc{
		r.sys.add(100, 1, "/usr/libexec/configd", 1),
		r.sys.add(101, 1, "/tmp/audiomxd", 1),
		r.sys.add(102, 1, Target, 555),
		r.sys.add(1, 1, Target, 0),
		r.sys.add(103, 1, Target, 1), // a person's own run of the real file: uid 501
		r.sys.add(104, 1, Target, 1), // real, effective and saved uids that differ
	}
	r.sys.setUID(103, 501)
	r.sys.setUID(104, -1)
	for range 10 {
		for _, p := range others {
			r.sys.burn(p.PID, Interval)
		}
		r.advance(Interval)
		r.eng.Tick(context.Background())
	}
	r.wantSignals()
	r.wantState(StateIdle, ReasonNoTarget)
}

func TestTwoTargetsStopNothing(t *testing.T) {
	r := newRig(t)
	r.target()
	r.sys.add(tPID+1, tStart, Target, 1)
	r.hot(10, 0.9)
	r.wantSignals()
	r.wantState(StateIdle, ReasonAmbiguous)
}

// A look-alike that a person starts, under launchd, running the real file or claiming its path,
// is never signalled and does not make the real target ambiguous.
func TestLookAlikesDoNotCountTowardAmbiguous(t *testing.T) {
	r := newRig(t)
	r.target()
	r.sys.add(tPID+1, tStart, Target, 1)
	r.sys.setUID(tPID+1, 501)
	r.sys.add(tPID+2, tStart, "/Users/someone/audiomxd", 1)
	r.sys.add(tPID+3, tStart, Target, 1)
	r.sys.setUID(tPID+3, FirstLoginUID)
	r.hot(Samples+1, 0.9)
	r.wantSignals(stopSig(tPID))
	r.wantState(StateStopped, ReasonCPUHigh)
}

func TestSystemUID(t *testing.T) {
	for uid, want := range map[int]bool{-1: false, 0: true, 202: true, 499: true, 500: false, 501: false, 1 << 30: false} {
		if got := systemUID(uid); got != want {
			t.Errorf("systemUID(%d) = %v", uid, got)
		}
	}
}

func TestGUISession(t *testing.T) {
	lw := func(path string, uid int) Proc { return Proc{Path: path, UID: uid} }
	cases := []struct {
		name  string
		procs []Proc
		want  bool
	}{
		{"none", nil, false},
		{"login window only", []Proc{lw(LoginWindow, 0)}, false},
		{"signed in", []Proc{lw(LoginWindow, 0), lw(LoginWindow, 501)}, true},
		{"switched away", []Proc{lw(LoginWindow, 0), lw(LoginWindow, 502)}, true},
		{"uid unreadable", []Proc{lw(LoginWindow, -1)}, true},
		{"look-alike", []Proc{lw("/tmp/loginwindow", 501)}, false},
	}
	for _, c := range cases {
		if got := guiSession(c.procs); got != c.want {
			t.Errorf("%s: guiSession = %v", c.name, got)
		}
	}
}

func TestNotHeadlessStopsNothing(t *testing.T) {
	r := newRig(t)
	r.target()
	r.sys.setHeadless(false)
	r.hot(10, 0.9)
	r.wantSignals()
	r.wantState(StateIdle, ReasonGUIUser)
}

func TestConsoleUnknownStopsNothing(t *testing.T) {
	r := newRig(t)
	r.target()
	r.sys.headErr = errors.New("no console")
	r.hot(10, 0.9)
	r.wantSignals()
	r.wantState(StateIdle, ReasonConsoleUnknown)
	if r.eng.Status().Headless != nil {
		t.Fatal("headless reported though unknown")
	}
}

func TestResumeOnGUISignIn(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.setHeadless(false)
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	r.wantState(StateIdle, ReasonGUIUser)
	if r.sys.stopped(tPID) || len(r.store.record(t).Stops) != 0 {
		t.Fatal("still stopped or recorded")
	}
	if st := r.eng.Status(); st.LastAction != ActionResume || st.LastReason != ReasonGUIUser {
		t.Fatalf("status = %+v", st)
	}
	// Signed out again: hot again, so stopped again.
	r.sys.setHeadless(true)
	r.hot(1+Samples, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID), stopSig(tPID))
}

func TestResumeOnConsoleUnknown(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.headErr = errors.New("gone")
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	r.wantState(StateIdle, ReasonConsoleUnknown)
}

func TestResumeOnDisable(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.off = true
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	r.wantState(StateIdle, ReasonDisabled)
	if st := r.eng.Status(); st.Enabled {
		t.Fatal("reported enabled")
	}
	r.hot(10, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
}

func TestDisabledFromTheStartStopsNothing(t *testing.T) {
	r := newRig(t)
	r.off = true
	r.engine()
	r.target()
	r.hot(10, 0.9)
	r.wantSignals()
	if st := r.eng.Status(); st.Enabled || st.State != StateIdle || st.Reason != ReasonDisabled {
		t.Fatalf("status = %+v", st)
	}
}

func TestResumeOnShutdown(t *testing.T) {
	r := newRig(t)
	r.engine()
	r.eng.cfg.tick = time.Millisecond
	r.target()
	// The fake clock moves a whole Interval, and the target burns 90% of it, at every lookup of
	// its CPU time, so the engine's own ticks reach a stop.
	r.sys.mu.Lock()
	r.sys.procs[tPID].cpu = 0
	r.sys.mu.Unlock()
	burner := &burningSystem{fakeSystem: r.sys, r: r}
	r.eng.cfg.System = burner
	ctx, cancel := context.WithCancel(context.Background())
	done := r.eng.Start(ctx)
	deadline := time.Now().Add(10 * time.Second)
	for !r.sys.stopped(tPID) {
		if time.Now().After(deadline) {
			t.Fatalf("never stopped: %+v", r.eng.Status())
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if r.sys.stopped(tPID) || len(r.store.record(t).Stops) != 0 {
		t.Fatal("left stopped at shutdown")
	}
	if st := r.eng.Status(); st.LastReason != ReasonShutdown {
		t.Fatalf("status = %+v", st)
	}
}

type burningSystem struct {
	*fakeSystem
	r *rig
}

func (b *burningSystem) CPUTime(ctx context.Context, pid int) (time.Duration, error) {
	b.burn(pid, 9*Interval/10)
	b.r.advance(Interval)
	return b.fakeSystem.CPUTime(ctx, pid)
}

// TestKilledAtEachStep kills the daemon (a panic out of the engine, as abrupt for the record
// as SIGKILL) at each point where the record and the process differ, then starts a new one on
// the same record: the target must end up running and the record empty.
func TestKilledAtEachStep(t *testing.T) {
	for _, step := range []string{"recorded", "stopped", "resumed"} {
		t.Run(step, func(t *testing.T) {
			r := newRig(t)
			r.target()
			killed := false
			r.step = func(s string) {
				if s == step && !killed {
					killed = true
					panic("killed")
				}
			}
			func() {
				defer func() { _ = recover() }()
				r.hot(1+Samples, 0.9) // reaches recorded and stopped
				r.sys.setHeadless(false)
				r.hot(1, 0.9) // reaches resumed
			}()
			if !killed {
				t.Fatal("never reached the step")
			}
			if len(r.store.record(t).Stops) != 1 {
				t.Fatalf("no record left by the killed daemon: %+v", r.store.record(t))
			}
			r.step = nil
			r.sys.setHeadless(true)
			r.engine().Reconcile()
			if r.sys.stopped(tPID) || len(r.store.record(t).Stops) != 0 {
				t.Fatalf("after restart: stopped %v, record %+v", r.sys.stopped(tPID), r.store.record(t))
			}
			got := r.sys.signals()
			if last := got[len(got)-1]; last != contSig(tPID) {
				t.Fatalf("signals = %v", got)
			}
			r.wantState(StateIdle, ReasonStartup)
		})
	}
}

func TestKilledBeforeTheRecordStopsNothing(t *testing.T) {
	// The record cannot be written: no signal is sent.
	r := newRig(t)
	r.target()
	r.store.writeErr = errors.New("disk full")
	r.hot(1+Samples, 0.9)
	r.wantSignals()
	r.wantState(StateWatching, ReasonRecordFailed)
}

func TestReconcileForgetsAReusedPID(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	// The daemon dies; audiomxd is killed and its pid goes to another program.
	r.sys.remove(tPID)
	r.sys.add(tPID, tStart+99, "/usr/libexec/configd", 1)
	before := len(r.sys.signals())
	r.engine().Reconcile()
	if got := r.sys.signals(); len(got) != before {
		t.Fatalf("signalled the new process: %v", got)
	}
	if len(r.store.record(t).Stops) != 0 {
		t.Fatal("record kept")
	}
	if st := r.eng.Status(); st.LastAction != ActionForget || st.LastReason != ReasonPIDReused {
		t.Fatalf("status = %+v", st)
	}
}

func TestReconcileForgetsSameStartOtherPath(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.add(tPID, tStart, "/usr/libexec/configd", 1)
	r.engine().Reconcile()
	r.wantSignals(stopSig(tPID))
}

func TestReconcileForgetsAGoneProcess(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.remove(tPID)
	r.engine().Reconcile()
	r.wantSignals(stopSig(tPID))
	if st := r.eng.Status(); st.LastReason != ReasonTargetGone || len(r.store.record(t).Stops) != 0 {
		t.Fatalf("status = %+v", st)
	}
}

func TestPIDReusedBetweenRecordAndSignal(t *testing.T) {
	r := newRig(t)
	r.target()
	r.step = func(s string) {
		if s == "recorded" {
			r.sys.add(tPID, tStart+5, "/usr/libexec/configd", 1)
		}
	}
	r.hot(1+Samples, 0.9)
	r.wantSignals()
	if len(r.store.record(t).Stops) != 0 {
		t.Fatal("record kept")
	}
	r.wantState(StateWatching, ReasonPIDReused)
}

func TestHeldStopReplacedIsNotSignalled(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.add(tPID, tStart+7, Target, 1) // a new audiomxd under the same pid
	r.advance(Interval)
	r.eng.Tick(context.Background())
	r.wantSignals(stopSig(tPID))
	if len(r.store.record(t).Stops) != 0 {
		t.Fatal("record kept")
	}
}

func TestResumedElsewhereIsSparedAndContinued(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.mu.Lock()
	r.sys.procs[tPID].Stopped = false // someone else sent SIGCONT
	r.sys.mu.Unlock()
	r.hot(1, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	rec := r.store.record(t)
	if len(rec.Stops) != 0 || !rec.isSpared(Identity{tPID, tStart}) {
		t.Fatalf("record = %+v", rec)
	}
	r.hot(10, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	r.wantState(StateIdle, ReasonByHand)
}

func TestResumeRefusedKeepsTheRecord(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.signalErr[tPID] = syscall.EPERM
	r.sys.setHeadless(false)
	r.hot(1, 0.9)
	r.wantState(StateStopped, ReasonResumeFailed)
	if len(r.store.record(t).Stops) != 1 {
		t.Fatal("record dropped though SIGCONT failed")
	}
	delete(r.sys.signalErr, tPID)
	r.hot(1, 0.9)
	r.wantState(StateIdle, ReasonGUIUser)
	if r.sys.stopped(tPID) {
		t.Fatal("still stopped")
	}
}

func TestLookupFailureKeepsTheRecord(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.lookupErr[tPID] = errors.New("sysctl failed")
	r.engine().Reconcile()
	if len(r.store.record(t).Stops) != 1 {
		t.Fatal("record dropped though the lookup failed")
	}
	r.wantState(StateStopped, ReasonResumeFailed)
}

func TestSignalStopRefused(t *testing.T) {
	r := newRig(t)
	r.target()
	r.sys.signalErr[tPID] = syscall.EPERM
	r.hot(1+Samples, 0.9)
	if len(r.store.record(t).Stops) != 0 {
		t.Fatal("a refused stop stays recorded")
	}
	r.wantState(StateWatching, ReasonSignalFailed)
}

func TestUnreadableRecordStopsNothing(t *testing.T) {
	r := newRig(t)
	r.store.data = []byte("{not json")
	r.engine().Reconcile()
	r.wantState(StateIdle, ReasonRecordUnreadable)
	r.target()
	r.hot(10, 0.9)
	r.wantSignals()
	r.wantState(StateIdle, ReasonRecordUnreadable)
	if string(r.store.data) != "{not json" {
		t.Fatal("record overwritten")
	}
}

// With the record unreadable, every occasion that resumes sends SIGCONT to a stopped target (it
// may be the daemon's stop), and to nothing else.
func TestUnreadableRecordStillResumes(t *testing.T) {
	occasions := map[string]func(r *rig){
		ReasonStartup:  func(r *rig) { r.engine().Reconcile() },
		ReasonGUIUser:  func(r *rig) { r.sys.setHeadless(false); r.engine(); r.hot(1, 0.9) },
		ReasonDisabled: func(r *rig) { r.off = true; r.engine(); r.hot(1, 0.9) },
		ReasonShutdown: func(r *rig) { r.engine().ResumeAll(ReasonShutdown) },
	}
	for name, occasion := range occasions {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.store.data = []byte("{not json")
			r.target()
			r.sys.setStopped(tPID)
			// Stopped look-alikes stay stopped.
			r.sys.add(tPID+1, tStart, Target, 1)
			r.sys.setUID(tPID+1, 501)
			r.sys.setStopped(tPID + 1)
			r.sys.add(tPID+2, tStart, Target, 7)
			r.sys.setStopped(tPID + 2)
			occasion(r)
			r.wantSignals(contSig(tPID))
			if r.sys.stopped(tPID) || !r.sys.stopped(tPID+1) || !r.sys.stopped(tPID+2) {
				t.Fatal("wrong processes resumed")
			}
			if string(r.store.data) != "{not json" {
				t.Fatal("record overwritten")
			}
		})
	}
}

func TestUnreadableRecordRunningTargetNotSignalled(t *testing.T) {
	r := newRig(t)
	r.store.data = []byte("{not json")
	r.target()
	r.engine().Reconcile()
	r.wantSignals()
}

func TestLockedRecordStopsNothing(t *testing.T) {
	r := newRig(t)
	r.target()
	unlock, _ := r.store.Lock(0)
	r.hot(10, 0.9)
	unlock()
	r.wantSignals()
}

func TestFullRecordStopsNoMore(t *testing.T) {
	r := newRig(t)
	rec := Record{Version: RecordVersion}
	for i := range MaxEntries {
		rec.Stops = append(rec.Stops, Stop{Identity: Identity{PID: 9000 + i, Start: 1}})
		r.sys.add(9000+i, 1, Target, 1).Stopped = true
	}
	// Each recorded one has a lookup error, so it stays held and none is resumed.
	for i := range MaxEntries {
		r.sys.lookupErr[9000+i] = errors.New("busy")
	}
	r.store.data = rec.encode()
	r.target()
	r.hot(10, 0.9)
	for _, s := range r.sys.signals() {
		if s.sig == syscall.SIGSTOP {
			t.Fatalf("stopped with a full record: %v", r.sys.signals())
		}
	}
}

func TestResumeByHand(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	lines, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil)
	if err != nil || len(lines) != 1 {
		t.Fatalf("ResumeRecorded = %v, %v", lines, err)
	}
	if r.sys.stopped(tPID) {
		t.Fatal("still stopped")
	}
	rec := r.store.record(t)
	if len(rec.Stops) != 0 || !rec.isSpared(Identity{tPID, tStart}) || rec.Last.Reason != ReasonByHand {
		t.Fatalf("record = %+v", rec)
	}
	// The daemon leaves that instance alone...
	r.hot(10, 0.9)
	r.wantSignals(stopSig(tPID), contSig(tPID))
	r.wantState(StateIdle, ReasonByHand)
	// ...until audiomxd restarts.
	r.sys.add(tPID+1, tStart+50, Target, 1)
	r.sys.remove(tPID)
	r.hot(1, 0)
	if r.store.record(t).isSpared(Identity{tPID, tStart}) {
		t.Fatal("spared entry kept after its process went")
	}
	for range 1 + Samples {
		r.sys.burn(tPID+1, Interval)
		r.advance(Interval)
		r.eng.Tick(context.Background())
	}
	if !r.sys.stopped(tPID + 1) {
		t.Fatal("new instance not stopped")
	}
}

func TestResumeByHandNothingRecorded(t *testing.T) {
	r := newRig(t)
	lines, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil)
	if err != nil || len(lines) != 1 {
		t.Fatalf("ResumeRecorded = %v, %v", lines, err)
	}
	r.wantSignals()
}

func TestResumeByHandRefused(t *testing.T) {
	r := newRig(t)
	r.stopTarget()
	r.sys.signalErr[tPID] = syscall.EPERM
	if _, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil); err == nil {
		t.Fatal("no error though SIGCONT failed")
	}
	if len(r.store.record(t).Stops) != 1 {
		t.Fatal("record dropped")
	}
}

func TestResumeByHandUnreadable(t *testing.T) {
	r := newRig(t)
	r.store.data = []byte("[]")
	if _, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil); err != nil {
		t.Fatal(err)
	}
	r.wantSignals()
	r.target()
	r.sys.setStopped(tPID)
	r.sys.add(tPID+1, tStart, Target, 1)
	r.sys.setUID(tPID+1, 501)
	r.sys.setStopped(tPID + 1)
	out, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.wantSignals(contSig(tPID))
	if len(out) != 2 || out[1] != fmt.Sprintf("resumed pid %d", tPID) {
		t.Fatalf("out = %q", out)
	}
	if string(r.store.data) != "[]" {
		t.Fatal("record overwritten")
	}
	// A refused SIGCONT is an error.
	r.sys.setStopped(tPID)
	r.sys.signalErr[tPID] = syscall.EPERM
	if _, err := ResumeRecorded(r.sys, r.store, ReasonByHand, true, nil); err == nil {
		t.Fatal("no error for a refused SIGCONT")
	}
}

func TestParseRecordRejects(t *testing.T) {
	for _, b := range []string{
		`{"version":2}`,
		`{"version":1,"stops":[{"pid":1,"start_us":5}]}`,
		`{"version":1,"stops":[{"pid":0,"start_us":5}]}`,
		`{"version":1,"stops":[{"pid":-4,"start_us":5}]}`,
		`nope`,
	} {
		if _, err := ParseRecord([]byte(b)); err == nil {
			t.Errorf("ParseRecord(%s) accepted", b)
		}
	}
	var many []Stop
	for i := range MaxEntries + 1 {
		many = append(many, Stop{Identity: Identity{PID: 10 + i}})
	}
	b, _ := json.Marshal(Record{Version: 1, Stops: many})
	if _, err := ParseRecord(b); err == nil {
		t.Error("too many stops accepted")
	}
}

func TestStatusFitsTheLateMargin(t *testing.T) {
	h := false
	st := proto.AudioMitigation{
		Enabled: true, Headless: &h, State: StateWatching, Reason: ReasonRecordUnreadable,
		LastAction: ActionForget, LastActionMS: 1 << 52, LastReason: ReasonResumedElsewhere,
	}
	b, _ := json.Marshal(struct {
		A proto.AudioMitigation `json:"audio_mitigation"`
	}{st})
	if len(b) > 250 {
		t.Fatalf("status takes %d bytes", len(b))
	}
}

func TestTicks(t *testing.T) {
	for _, tc := range []struct {
		n, hz uint64
		want  time.Duration
	}{
		{0, 24_000_000, 0},
		{24_000_000, 24_000_000, time.Second},
		{36_000_000, 24_000_000, 1500 * time.Millisecond},
		{1_000_000_007, 1_000_000_000, time.Second + 7},
		{24_000_000 * 86400 * 365, 24_000_000, 365 * 24 * time.Hour},
	} {
		if got := ticks(tc.n, tc.hz); got != tc.want {
			t.Errorf("ticks(%d, %d) = %v, want %v", tc.n, tc.hz, got, tc.want)
		}
	}
}
