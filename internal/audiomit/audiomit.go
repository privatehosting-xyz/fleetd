// Package audiomit holds the audio daemon mitigation of the macOS daemon. On a Mac where nobody
// is signed in at the screen, audiomxd can spin at high CPU without end. The daemon then stops
// that one process with SIGSTOP, and resumes it with SIGCONT as soon as it is no longer needed.
//
// The rules, all fixed here and none settable from Fleet:
//
//   - It acts only when no one is signed in at the screen and audiomxd has used at least
//     Threshold of one core in each of Samples consecutive intervals of Interval.
//   - The target is the constant Target and nothing else: before every signal the pid is looked
//     up again and must still run Target (by the path of its executable file, which the process
//     cannot change, not by its arguments, which it can), run as a system account, be launchd's
//     child, and have the start time it was sampled with.
//   - Every stop is recorded (pid and start time) in the state directory before the signal is
//     sent, so a daemon killed at any instant leaves a record that leads to a resume. Only
//     recorded stops are resumed: when someone signs in, when the mitigation is switched off, at
//     daemon shutdown, at daemon start (when the record is reconciled), by fleetd audio-resume,
//     and by fleetd uninstall. When the record cannot be read, those same occasions send SIGCONT
//     to the target if it is stopped, which is harmless if the daemon did not stop it.
//
// See docs/audio.md.
package audiomit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The target and the trigger. They are constants on purpose: no policy, flag, environment or
// Fleet command changes them.
const (
	// Target is the one executable the mitigation may signal.
	Target = "/usr/libexec/audiomxd"
	// TargetName is its process name, which the process list is filtered by before the path is
	// checked.
	TargetName = "audiomxd"
	// Interval is the time between two samples of the target's CPU time.
	Interval = 10 * time.Second
	// Threshold is the share of one core the target must use in each interval: 30%.
	Threshold = 0.30
	// Samples is how many consecutive intervals must each be at or above Threshold.
	Samples = 3
)

// States, as reported in the facts.
const (
	StateIdle     = "idle"     // not acting: switched off, someone signed in, no target, or an error
	StateWatching = "watching" // switched on and headless: the target is being sampled
	StateStopped  = "stopped"  // the daemon holds a recorded stop of the target
)

// Actions, as recorded and logged.
const (
	ActionStop   = "stop"
	ActionResume = "resume"
	ActionForget = "forget" // a record dropped without a signal: its process is gone or replaced
)

// Reasons are fixed words, never error text.
const (
	ReasonCPUHigh          = "cpu_high"          // stopped: headless and hot for Samples intervals
	ReasonDisabled         = "disabled"          // the switch file is there
	ReasonGUIUser          = "gui_user"          // someone is signed in at the screen
	ReasonConsoleUnknown   = "console_unknown"   // who is at the screen could not be read
	ReasonShutdown         = "shutdown"          // the daemon is stopping
	ReasonStartup          = "startup"           // the daemon started and reconciled the record
	ReasonByHand           = "resumed_by_hand"   // fleetd audio-resume, or a spared instance
	ReasonUninstall        = "uninstall"         // fleetd uninstall
	ReasonNoTarget         = "no_target"         // audiomxd is not running
	ReasonAmbiguous        = "ambiguous"         // more than one process matches the target
	ReasonStoppedElsewhere = "stopped_elsewhere" // the target is stopped, not by the daemon
	ReasonTargetGone       = "target_gone"       // the stopped process has exited
	ReasonPIDReused        = "pid_reused"        // the pid now names another process or start time
	ReasonResumedElsewhere = "resumed_elsewhere" // the stopped process runs again, not by the daemon
	ReasonRecordFailed     = "record_failed"     // the record could not be written: nothing signalled
	ReasonRecordUnreadable = "record_unreadable" // the record cannot be read: nothing stopped; a stopped target is resumed
	ReasonLocked           = "locked"            // another fleetd holds the record's lock
	ReasonSignalFailed     = "signal_failed"     // SIGSTOP was refused
	ReasonResumeFailed     = "resume_failed"     // SIGCONT was refused: the stop stays recorded
	ReasonLookupFailed     = "lookup_failed"     // the process list or CPU time could not be read
	ReasonFull             = "full"              // the record holds too many stops: no more are made
)

// Identity names one process instance. macOS has no process descriptor, so a pid is taken to be
// the same process only while its start time is too.
type Identity struct {
	PID int `json:"pid"`
	// Start is the process start time in Unix microseconds, from the kernel's process table.
	Start int64 `json:"start_us"`
}

// Proc is one process as the kernel lists it.
type Proc struct {
	Identity
	// Path is the path of the process's executable file, from the file itself (proc_pidpath), not
	// from the arguments on the process's own stack, which the process may rewrite.
	Path string
	// UID is the process's user id when its real, effective and saved ids are all the same, and
	// -1 when they are not (or cannot be read).
	UID     int
	PPID    int
	Stopped bool // stopped by a signal (the kernel's SSTOP)
}

// FirstLoginUID is the lowest user id macOS gives a person's account; ids below it are system
// accounts (root, and the underscore accounts such as _coreaudiod) that only root can run a
// process as.
const FirstLoginUID = 500

// systemUID reports whether uid is a system account's.
func systemUID(uid int) bool { return uid >= 0 && uid < FirstLoginUID }

// ErrGone is returned by System.Lookup when no process has the pid.
var ErrGone = errors.New("audiomit: no such process")

// ErrUnsupported is returned by the System of a platform without the mitigation.
var ErrUnsupported = errors.New("audiomit: not supported on this system")

// System is what the mitigation reads from and does to the machine. Tests use a fake; the real
// one is macOS only.
type System interface {
	// Headless reports whether no one is signed in at the screen.
	Headless() (bool, error)
	// Find returns the processes named TargetName, whatever their path and user; the caller
	// checks them.
	Find() ([]Proc, error)
	// Lookup returns the process with pid, or ErrGone.
	Lookup(pid int) (Proc, error)
	// CPUTime is the CPU time, user and system, the process has used so far.
	CPUTime(ctx context.Context, pid int) (time.Duration, error)
	// Signal sends sig to pid. The mitigation calls it only for a checked target.
	Signal(pid int, sig syscall.Signal) error
}

// Store keeps the record. The real one is a file in the state directory with a lock beside it,
// shared by the daemon and the fleetd commands.
type Store interface {
	// Lock takes the record's lock, waiting at most wait; the function it returns releases it.
	Lock(wait time.Duration) (func(), error)
	// Read returns the record, or nil when there is none.
	Read() ([]byte, error)
	// Write replaces the record atomically and durably.
	Write([]byte) error
}

// ErrLocked is returned by Store.Lock when another process held the lock for all of wait.
var ErrLocked = errors.New("audiomit: the record is locked")

// Record is what the store holds.
type Record struct {
	Version int `json:"version"`
	// Stops are the stops the daemon made and has not resumed.
	Stops []Stop `json:"stops,omitempty"`
	// Spared are instances the daemon must not stop again: ones resumed by hand or by someone
	// else. An entry goes once its process is gone.
	Spared []Identity `json:"spared,omitempty"`
	// Last is the last action, for the facts.
	Last *Last `json:"last,omitempty"`
}

// Stop is one recorded stop.
type Stop struct {
	Identity
	AtMS int64 `json:"at_ms"`
}

// Last is the last action and why.
type Last struct {
	Action string `json:"action"`
	Reason string `json:"reason"`
	AtMS   int64  `json:"at_ms"`
}

// RecordVersion is the record format.
const RecordVersion = 1

// MaxEntries caps Stops and Spared. There is one target, so more than one or two means something
// is wrong; a full Stops refuses a new stop rather than drop a record.
const MaxEntries = 8

// ParseRecord reads a record; nil or empty is an empty record.
func ParseRecord(b []byte) (Record, error) {
	r := Record{Version: RecordVersion}
	if len(b) == 0 {
		return r, nil
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, err
	}
	if r.Version != RecordVersion || len(r.Stops) > MaxEntries || len(r.Spared) > MaxEntries {
		return Record{}, errors.New("audiomit: bad record")
	}
	for _, s := range r.Stops {
		if s.PID <= 1 {
			return Record{}, errors.New("audiomit: bad record")
		}
	}
	return r, nil
}

func (r Record) encode() []byte {
	b, _ := json.Marshal(r)
	return b
}

func (r Record) isSpared(id Identity) bool {
	for _, s := range r.Spared {
		if s == id {
			return true
		}
	}
	return false
}

func (r *Record) spare(id Identity) {
	if r.isSpared(id) {
		return
	}
	r.Spared = append(r.Spared, id)
	if len(r.Spared) > MaxEntries {
		r.Spared = r.Spared[len(r.Spared)-MaxEntries:]
	}
}

func (r *Record) drop(id Identity) {
	out := make([]Stop, 0, len(r.Stops))
	for _, s := range r.Stops {
		if s.Identity != id {
			out = append(out, s)
		}
	}
	r.Stops = out
}

// matches reports whether p is the instance id and runs Target.
func matches(p Proc, id Identity) bool { return p.Identity == id && p.Path == Target }

// isTarget reports whether p may be signalled at all: it runs the file Target, as a system
// account, is launchd's child, and is neither launchd nor the kernel. A look-alike that fails any
// of these is ignored: it is never signalled and does not count toward ReasonAmbiguous. A person
// may start /usr/libexec/audiomxd itself, or a copy, under launchd, but only as their own user id,
// which is never a system account's.
func isTarget(p Proc) bool { return p.Path == Target && systemUID(p.UID) && p.PPID == 1 && p.PID > 1 }

// LoginWindow is the program that runs, as its user, for each person signed in to a graphical
// session, including one switched away from with fast user switching; at the login window
// itself it runs as root.
const LoginWindow = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"

// guiSession reports whether procs, the processes named loginwindow, show a graphical session:
// one runs the file LoginWindow as anyone but root. A user id that cannot be read counts as a
// session, and so does a look-alike's only if it runs that very file: either way the mitigation
// then does less, not more.
func guiSession(procs []Proc) bool {
	for _, p := range procs {
		if p.Path == LoginWindow && p.UID != 0 {
			return true
		}
	}
	return false
}

// Config is what an Engine needs.
type Config struct {
	System System
	Store  Store
	// Disabled reports whether the switch file is there. A file that is there but cannot be
	// checked counts as there: the mitigation then stops nothing.
	Disabled func() bool
	Logger   *slog.Logger
	// Now is the clock, for the record and for timing samples; nil is time.Now.
	Now func() time.Time
	// step is a test hook called at each point where a killed daemon would leave the record and
	// the process in a state of their own.
	step func(string)
	// tick replaces Interval, for tests.
	tick time.Duration
}

// Engine runs the mitigation.
type Engine struct {
	cfg Config
	log *slog.Logger

	mu     sync.Mutex
	status proto.AudioMitigation

	// The sampling streak, for one instance only. Only the Tick goroutine touches these.
	sampled  Identity
	lastCPU  time.Duration
	lastAt   time.Time
	streak   int
	haveBase bool
}

// New returns an Engine; Start runs it.
func New(cfg Config) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Disabled == nil {
		cfg.Disabled = func() bool { return false }
	}
	if cfg.step == nil {
		cfg.step = func(string) {}
	}
	if cfg.tick <= 0 {
		cfg.tick = Interval
	}
	return &Engine{cfg: cfg, log: cfg.Logger, status: proto.AudioMitigation{Enabled: !cfg.Disabled(), State: StateIdle}}
}

// Status is the mitigation's state for the facts.
func (e *Engine) Status() proto.AudioMitigation {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status
	if s.Headless != nil {
		h := *s.Headless
		s.Headless = &h
	}
	return s
}

// Start reconciles the record, then ticks every Interval until ctx ends, when it resumes every
// recorded stop. The channel it returns is closed once that is done; the daemon waits for it
// before it exits.
func (e *Engine) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.Reconcile()
		t := time.NewTicker(e.cfg.tick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				e.ResumeAll(ReasonShutdown)
				return
			case <-t.C:
				e.Tick(ctx)
			}
		}
	}()
	return done
}

// lockWait is how long the daemon waits for the record's lock. The fleetd commands hold it only
// while they signal and write, which is quick.
const lockWait = 5 * time.Second

// withRecord runs f with the record locked and read, and writes the record back when f says it
// changed. It returns a failure reason, or "" when f ran.
func (e *Engine) withRecord(f func(r *Record) bool) string { return e.withRecordOr(f, "") }

// withRecordOr is withRecord for an occasion that resumes. When the record cannot be read and
// resume is not "", the target is resumed if it is stopped (see resumeUnrecorded), with the lock
// still held, since a stop the daemon made may be in the record that cannot be read.
func (e *Engine) withRecordOr(f func(r *Record) bool, resume string) string {
	unlock, err := e.cfg.Store.Lock(lockWait)
	if err != nil {
		e.log.Warn("audio mitigation: the record is locked or cannot be locked; nothing done this time", "event", "audio_mitigation", "reason", ReasonLocked, "err", err)
		return ReasonLocked
	}
	defer unlock()
	b, err := e.cfg.Store.Read()
	var r Record
	if err == nil {
		r, err = ParseRecord(b)
	}
	if err != nil {
		e.log.Error("audio mitigation: the record cannot be read; nothing is stopped until it is fixed", "event", "audio_mitigation", "reason", ReasonRecordUnreadable, "err", err)
		if resume != "" {
			_, _ = resumeUnrecorded(e.cfg.System, e.log, resume)
		}
		return ReasonRecordUnreadable
	}
	fail := ""
	if f(&r) {
		if err := e.cfg.Store.Write(r.encode()); err != nil {
			e.log.Error("audio mitigation: writing the record", "event", "audio_mitigation", "reason", ReasonRecordFailed, "err", err)
			fail = ReasonRecordFailed
		}
	}
	e.mu.Lock()
	if r.Last != nil {
		e.status.LastAction, e.status.LastReason, e.status.LastActionMS = r.Last.Action, r.Last.Reason, r.Last.AtMS
	}
	e.mu.Unlock()
	return fail
}

// report sets the reported state and logs it when it changes. An empty state keeps the one the
// daemon last knew, for failures after which it cannot tell what changed.
func (e *Engine) report(enabled bool, headless *bool, state, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if state == "" {
		state = e.status.State
	}
	old := e.status
	e.status.Enabled, e.status.Headless, e.status.State, e.status.Reason = enabled, headless, state, reason
	if old.State == state && old.Reason == reason && old.Enabled == enabled && sameBool(old.Headless, headless) {
		return
	}
	attrs := []any{"event", "audio_mitigation", "state", state, "enabled", enabled}
	if headless != nil {
		attrs = append(attrs, "headless", *headless)
	}
	if reason != "" {
		attrs = append(attrs, "reason", reason)
	}
	e.log.Info("audio mitigation: state", attrs...)
}

func sameBool(a, b *bool) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func (e *Engine) stamp(r *Record, action, reason string) {
	r.Last = &Last{Action: action, Reason: reason, AtMS: e.cfg.Now().UnixMilli()}
}

// outcome is what resume did to one stop.
type outcome int

const (
	resumed outcome = iota // SIGCONT sent, the stop dropped
	forgot                 // the process is gone or replaced: dropped with no signal
	kept                   // the lookup or the signal failed: the stop stays recorded
)

// resume resumes or forgets one recorded stop, with the record locked. It never drops a stop
// whose process is still the one stopped without sending SIGCONT first.
func (e *Engine) resume(r *Record, s Stop, reason string) outcome {
	p, err := e.cfg.System.Lookup(s.PID)
	switch {
	case errors.Is(err, ErrGone):
		r.drop(s.Identity)
		e.stamp(r, ActionForget, ReasonTargetGone)
		e.log.Info("audio mitigation: forgot a stop, the process is gone", "event", "audio_mitigation", "action", ActionForget, "reason", ReasonTargetGone, "pid", s.PID, "start_us", s.Start)
		return forgot
	case err != nil:
		e.log.Error("audio mitigation: cannot look up a stopped process; the stop stays recorded", "event", "audio_mitigation", "reason", ReasonLookupFailed, "pid", s.PID, "err", err)
		return kept
	case !matches(p, s.Identity):
		r.drop(s.Identity)
		e.stamp(r, ActionForget, ReasonPIDReused)
		e.log.Info("audio mitigation: forgot a stop, the pid now names another process", "event", "audio_mitigation", "action", ActionForget, "reason", ReasonPIDReused, "pid", s.PID, "start_us", s.Start, "now_start_us", p.Start)
		return forgot
	}
	if err := e.cfg.System.Signal(s.PID, syscall.SIGCONT); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			r.drop(s.Identity)
			e.stamp(r, ActionForget, ReasonTargetGone)
			e.log.Info("audio mitigation: forgot a stop, the process is gone", "event", "audio_mitigation", "action", ActionForget, "reason", ReasonTargetGone, "pid", s.PID, "start_us", s.Start)
			return forgot
		}
		e.stamp(r, ActionResume, ReasonResumeFailed)
		e.log.Error("audio mitigation: SIGCONT refused; the stop stays recorded", "event", "audio_mitigation", "action", ActionResume, "reason", ReasonResumeFailed, "pid", s.PID, "err", err)
		return kept
	}
	e.cfg.step("resumed")
	r.drop(s.Identity)
	e.stamp(r, ActionResume, reason)
	e.log.Info("audio mitigation: resumed", "event", "audio_mitigation", "action", ActionResume, "reason", reason, "pid", s.PID, "start_us", s.Start)
	return resumed
}

// resumeAll resumes or forgets every recorded stop, with the record locked. It returns how many
// stay recorded.
func (e *Engine) resumeAll(r *Record, reason string) (left int, changed bool) {
	for _, s := range append([]Stop(nil), r.Stops...) {
		if e.resume(r, s, reason) == kept {
			left++
		}
		changed = true
	}
	return left, changed
}

// ResumeAll resumes every recorded stop whose process is still the one stopped, and forgets the
// rest. It returns how many stay recorded and a failure reason ("" when the record was read).
func (e *Engine) ResumeAll(reason string) (left int, fail string) {
	st := e.Status()
	return e.resumeAllAs(st.Enabled, st.Headless, reason)
}

func (e *Engine) resumeAllAs(enabled bool, headless *bool, reason string) (left int, fail string) {
	fail = e.withRecordOr(func(r *Record) bool {
		var changed bool
		left, changed = e.resumeAll(r, reason)
		return changed
	}, reason)
	switch {
	case fail != "":
		e.report(enabled, headless, "", fail)
	case left > 0:
		e.report(enabled, headless, StateStopped, ReasonResumeFailed)
	default:
		e.report(enabled, headless, StateIdle, reason)
	}
	return left, fail
}

// Reconcile is run at daemon start: each recorded stop is resumed if its process is still the
// one stopped, and forgotten if it is gone or the pid names another process; spared entries
// whose process is gone are dropped. Sampling then starts again from nothing.
func (e *Engine) Reconcile() {
	var left int
	fail := e.withRecordOr(func(r *Record) bool {
		changed := e.pruneSpared(r)
		l, c := e.resumeAll(r, ReasonStartup)
		left = l
		return changed || c
	}, ReasonStartup)
	e.resetStreak()
	enabled := !e.cfg.Disabled()
	switch {
	case fail != "":
		e.report(enabled, nil, StateIdle, fail)
	case left > 0:
		e.report(enabled, nil, StateStopped, ReasonResumeFailed)
	default:
		e.report(enabled, nil, StateIdle, ReasonStartup)
	}
}

func (e *Engine) pruneSpared(r *Record) bool {
	out := make([]Identity, 0, len(r.Spared))
	for _, id := range r.Spared {
		p, err := e.cfg.System.Lookup(id.PID)
		if err == nil && matches(p, id) || err != nil && !errors.Is(err, ErrGone) {
			out = append(out, id)
		}
	}
	changed := len(out) != len(r.Spared)
	r.Spared = out
	return changed
}

func (e *Engine) resetStreak() { e.streak, e.haveBase = 0, false }

// headless reads the console. Any error is "not headless": the mitigation then resumes and stops
// nothing.
func (e *Engine) headless() (headless *bool, why string) {
	h, err := e.cfg.System.Headless()
	if err != nil {
		e.log.Debug("audio mitigation: reading the console", "err", err)
		return nil, ReasonConsoleUnknown
	}
	if !h {
		return &h, ReasonGUIUser
	}
	return &h, ""
}

// Tick is one step: read the switch and the console, keep or release a held stop, and sample the
// target, stopping it once it has been hot for Samples intervals.
func (e *Engine) Tick(ctx context.Context) {
	enabled := !e.cfg.Disabled()
	headless, why := e.headless()
	if !enabled {
		why = ReasonDisabled
	}
	if why != "" {
		e.resetStreak()
		e.resumeAllAs(enabled, headless, why)
		return
	}
	held, fail := e.checkHeld()
	switch {
	case fail != "":
		e.resetStreak()
		e.report(true, headless, "", fail)
	case held > 0:
		e.resetStreak()
		e.report(true, headless, StateStopped, ReasonCPUHigh)
	default:
		e.sample(ctx, headless)
	}
}

// checkHeld checks each recorded stop: one still stopped is held; one gone or replaced is
// forgotten; one running again (someone else sent SIGCONT) is resumed once more, which is
// harmless, then forgotten and spared, so that a misread state never leaves a stopped process
// unrecorded.
func (e *Engine) checkHeld() (held int, fail string) {
	fail = e.withRecord(func(r *Record) bool {
		changed := e.pruneSpared(r)
		for _, s := range append([]Stop(nil), r.Stops...) {
			p, err := e.cfg.System.Lookup(s.PID)
			switch {
			case err == nil && matches(p, s.Identity) && p.Stopped:
				held++
			case err != nil && !errors.Is(err, ErrGone):
				held++ // cannot tell: it stays recorded
			case err == nil && matches(p, s.Identity):
				changed = true
				if e.resume(r, s, ReasonResumedElsewhere) == kept {
					held++
				} else {
					r.spare(s.Identity)
				}
			default:
				changed = true
				if e.resume(r, s, "") == kept {
					held++
				}
			}
		}
		return changed
	})
	return held, fail
}

// sample takes one CPU sample of the target and stops it when the streak is complete.
func (e *Engine) sample(ctx context.Context, headless *bool) {
	procs, err := e.cfg.System.Find()
	if err != nil {
		e.resetStreak()
		e.report(true, headless, StateIdle, ReasonLookupFailed)
		return
	}
	var cands []Proc
	for _, p := range procs {
		if isTarget(p) {
			cands = append(cands, p)
		}
	}
	switch {
	case len(cands) == 0:
		e.resetStreak()
		e.report(true, headless, StateIdle, ReasonNoTarget)
		return
	case len(cands) > 1:
		e.resetStreak()
		e.report(true, headless, StateIdle, ReasonAmbiguous)
		return
	case cands[0].Stopped:
		e.resetStreak()
		e.report(true, headless, StateIdle, ReasonStoppedElsewhere)
		return
	}
	p := cands[0]
	var spared bool
	if fail := e.withRecord(func(r *Record) bool { spared = r.isSpared(p.Identity); return false }); fail != "" {
		e.resetStreak()
		e.report(true, headless, "", fail)
		return
	}
	if spared {
		e.resetStreak()
		e.report(true, headless, StateIdle, ReasonByHand)
		return
	}
	cpu, err := e.cfg.System.CPUTime(ctx, p.PID)
	now := e.cfg.Now()
	if err != nil {
		e.resetStreak()
		e.report(true, headless, StateWatching, ReasonLookupFailed)
		return
	}
	if !e.haveBase || e.sampled != p.Identity || cpu < e.lastCPU {
		e.sampled, e.lastCPU, e.lastAt, e.streak, e.haveBase = p.Identity, cpu, now, 0, true
		e.report(true, headless, StateWatching, "")
		return
	}
	wall := now.Sub(e.lastAt)
	if wall < Interval/2 {
		// Too close to the last sample (or the clock went back): the next one decides.
		return
	}
	share := float64(cpu-e.lastCPU) / float64(wall)
	e.lastCPU, e.lastAt = cpu, now
	if share >= Threshold {
		e.streak++
	} else {
		e.streak = 0
	}
	if e.streak < Samples {
		e.report(true, headless, StateWatching, "")
		return
	}
	e.resetStreak()
	if why := e.stop(p.Identity, share); why != "" {
		e.report(true, headless, StateWatching, why)
		return
	}
	e.report(true, headless, StateStopped, ReasonCPUHigh)
}

// stop sends SIGSTOP to instance id, recording it first. It returns "" when the process is
// stopped and recorded, or why not.
func (e *Engine) stop(id Identity, share float64) (why string) {
	fail := e.withRecord(func(r *Record) bool {
		if len(r.Stops) >= MaxEntries {
			why = ReasonFull
			return false
		}
		// Checked before the record is written, and again just before the signal.
		p, err := e.cfg.System.Lookup(id.PID)
		if err != nil || !matches(p, id) || !isTarget(p) || p.Stopped {
			why = ReasonPIDReused
			e.log.Info("audio mitigation: not stopping, the process changed", "event", "audio_mitigation", "reason", why, "pid", id.PID)
			return false
		}
		before := *r
		r.Stops = append(append([]Stop(nil), r.Stops...), Stop{Identity: id, AtMS: e.cfg.Now().UnixMilli()})
		e.stamp(r, ActionStop, ReasonCPUHigh)
		if err := e.cfg.Store.Write(r.encode()); err != nil {
			*r = before
			why = ReasonRecordFailed
			e.log.Error("audio mitigation: not stopping, the record cannot be written", "event", "audio_mitigation", "reason", why, "pid", id.PID, "err", err)
			return false
		}
		e.cfg.step("recorded")
		p, err = e.cfg.System.Lookup(id.PID)
		if err != nil || !matches(p, id) || !isTarget(p) {
			r.drop(id)
			e.stamp(r, ActionForget, ReasonPIDReused)
			why = ReasonPIDReused
			e.log.Info("audio mitigation: not stopping, the process changed", "event", "audio_mitigation", "action", ActionForget, "reason", why, "pid", id.PID)
			return true
		}
		if err := e.cfg.System.Signal(id.PID, syscall.SIGSTOP); err != nil {
			r.drop(id)
			e.stamp(r, ActionStop, ReasonSignalFailed)
			why = ReasonSignalFailed
			e.log.Error("audio mitigation: SIGSTOP refused", "event", "audio_mitigation", "action", ActionStop, "reason", why, "pid", id.PID, "err", err)
			return true
		}
		e.cfg.step("stopped")
		e.log.Info("audio mitigation: stopped", "event", "audio_mitigation", "action", ActionStop, "reason", ReasonCPUHigh, "pid", id.PID, "start_us", id.Start, "cpu_share", share)
		return false // written before the signal
	})
	if fail != "" {
		return fail
	}
	return why
}

// ResumeRecorded is fleetd audio-resume and a step of fleetd uninstall: it resumes every
// recorded stop whose process is still the one stopped and forgets the rest. With spare, each
// resumed instance is spared, so the daemon does not stop it again (a new instance, once
// audiomxd restarts, may be). It returns one line per stop, and an error when the record cannot
// be read or a stop could not be resumed.
func ResumeRecorded(sys System, store Store, reason string, spare bool, log *slog.Logger) ([]string, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	e := New(Config{System: sys, Store: store, Logger: log})
	unlock, err := store.Lock(30 * time.Second)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{"nothing to resume: there is no state directory"}, nil
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	b, err := store.Read()
	var r Record
	if err == nil {
		r, err = ParseRecord(b)
	}
	if err != nil {
		log.Error("audio mitigation: the record cannot be read; resuming the target if it is stopped", "event", "audio_mitigation", "reason", ReasonRecordUnreadable, "err", err)
		out, rerr := resumeUnrecorded(sys, log, reason)
		out = append([]string{fmt.Sprintf("the record cannot be read (%v); it is left as it is", err)}, out...)
		return out, rerr
	}
	if len(r.Stops) == 0 {
		return []string{"nothing to resume: no stop is recorded"}, nil
	}
	var out []string
	var failed error
	for _, s := range append([]Stop(nil), r.Stops...) {
		switch e.resume(&r, s, reason) {
		case resumed:
			if spare {
				r.spare(s.Identity)
			}
			out = append(out, fmt.Sprintf("resumed pid %d", s.PID))
		case forgot:
			out = append(out, fmt.Sprintf("forgot pid %d: the process is gone or replaced", s.PID))
		case kept:
			failed = errors.New("a stop could not be resumed; it stays recorded")
			out = append(out, fmt.Sprintf("could not resume pid %d", s.PID))
		}
	}
	if err := store.Write(r.encode()); err != nil {
		return out, fmt.Errorf("writing the record: %w", err)
	}
	return out, failed
}

// resumeUnrecorded sends SIGCONT to each stopped process that passes isTarget, looked up again
// just before the signal. It is for when the record cannot be read, so a stop the daemon made
// cannot be told from one made by someone else; SIGCONT is harmless either way, and nothing is
// ever stopped without a record. It returns one line per process, and an error when the process
// list cannot be read or a SIGCONT was refused.
func resumeUnrecorded(sys System, log *slog.Logger, reason string) ([]string, error) {
	procs, err := sys.Find()
	if err != nil {
		log.Error("audio mitigation: cannot list processes to resume the target", "event", "audio_mitigation", "reason", ReasonLookupFailed, "err", err)
		return []string{"could not list processes"}, fmt.Errorf("listing processes: %w", err)
	}
	var out []string
	var failed error
	for _, p := range procs {
		if !isTarget(p) || !p.Stopped {
			continue
		}
		q, err := sys.Lookup(p.PID)
		if err != nil || !matches(q, p.Identity) || !isTarget(q) || !q.Stopped {
			continue
		}
		if err := sys.Signal(p.PID, syscall.SIGCONT); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				continue
			}
			log.Error("audio mitigation: SIGCONT refused", "event", "audio_mitigation", "action", ActionResume, "reason", ReasonResumeFailed, "pid", p.PID, "err", err)
			failed = errors.New("the stopped target could not be resumed")
			out = append(out, fmt.Sprintf("could not resume pid %d", p.PID))
			continue
		}
		log.Info("audio mitigation: resumed the stopped target, with no record to check it against", "event", "audio_mitigation", "action", ActionResume, "reason", reason, "pid", p.PID, "start_us", p.Start)
		out = append(out, fmt.Sprintf("resumed pid %d", p.PID))
	}
	if len(out) == 0 {
		out = append(out, "nothing to resume: the target is not stopped")
	}
	return out, failed
}

// ticks converts n ticks of a clock of hz ticks a second to a duration, without overflowing for
// any CPU time a process can have.
func ticks(n, hz uint64) time.Duration {
	sec := n / hz
	rem := n % hz
	return time.Duration(sec)*time.Second + time.Duration(rem*uint64(time.Second)/hz)
}
