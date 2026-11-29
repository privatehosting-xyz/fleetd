//go:build unix

// Package selfupdate is the daemon's part of daemon.update@1: it downloads the build Fleet names
// from the server the daemon is enrolled with, checks it against the size and SHA-256 in the
// command while it streams it into the exchange directory, hands it to the update job (see
// internal/updater) and follows the job's result until it is final.
//
// Every step is written to a record in the daemon's state directory before it is taken, so a
// daemon killed at any instant knows at its next start what it was doing: a download that was cut
// is reported interrupted and its files removed, and an update handed over is followed on. The
// result of an update is known only to the daemon the update job restarted, the new build when it
// committed and the old one when it was rolled back; that daemon reads the record and the job's
// result and reports the outcome on its first session, and again after each welcome until a
// heartbeat ack shows the server read it.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/updater"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Store keeps the record: the daemon's state directory (state.Dir).
type Store interface {
	ReadUpdateState() ([]byte, error)
	WriteUpdateState([]byte) error
}

// Config sets up an Engine.
type Config struct {
	Machine string // this machine's id; the download token must be for it
	// URL is the server the daemon is enrolled with. The build is downloaded from it, at
	// proto.BuildsPath, and from nowhere else.
	URL string
	// HTTPClient is the daemon's own client: the server's pinned roots, no proxy, no redirects.
	HTTPClient *http.Client
	Exchange   string // the exchange directory the update job reads (updater.Paths.Exchange)
	Programs   string // the program directory the update job installs into, for the space check
	Store      Store
	// Platform is GOOS/GOARCH; "" means this one.
	Platform string
	// Available reports whether an update job is here to hand a build to, and the daemon may use
	// it: root, with its exchange directory in place (and on macOS the loader installed).
	Available func() bool
	// Development reports whether root's development mode file is in place. Builds are not signed
	// yet, so only development mode takes an update.
	Development func() bool
	// Self returns the SHA-256 of the build this daemon runs.
	Self func() (string, error)
	// Handover asks the update job to take the request, where it does not see it by itself: the
	// macOS loader's update op. Nil on Linux, where a path unit starts the job.
	Handover func(ctx context.Context) error
	// Free returns the space free to root at path and the device it is on; nil means statfs.
	Free   func(path string) (avail, dev uint64, err error)
	Logger *slog.Logger
	Now    func() time.Time

	// Timings; zero means the default.
	Poll          time.Duration // how often a handed-over update's result is looked for; 15s
	WaitResult    time.Duration // how long the update job has to write a final result; 30m
	RetryFor      time.Duration // how long a busy server (503) is asked again; 4m30s, inside the token's 5m
	Stall         time.Duration // a download that sends nothing this long is stopped; 60s
	HeaderTimeout time.Duration // how long the server has to start answering; 4m (it may fetch the build first)
	Total         time.Duration // one download, headers to last byte; 15m
	RequestTTL    time.Duration // the expiry written into the request; 15m
	// Margin is the space left free besides the build's copies; 0 means 16 MiB.
	Margin int64
}

func (c *Config) defaults() {
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Platform == "" {
		c.Platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	if c.Free == nil {
		c.Free = statfsFree
	}
	if c.HTTPClient != nil {
		// A copy that never follows a redirect, whatever client it was given: the build comes
		// from the enrolled server's builds path and nowhere else.
		hc := *c.HTTPClient
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		c.HTTPClient = &hc
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.Poll, 15*time.Second)
	def(&c.WaitResult, 30*time.Minute)
	def(&c.RetryFor, 4*time.Minute+30*time.Second)
	def(&c.Stall, time.Minute)
	def(&c.HeaderTimeout, 4*time.Minute)
	def(&c.Total, 15*time.Minute)
	def(&c.RequestTTL, 15*time.Minute)
	if c.Margin <= 0 {
		c.Margin = 16 << 20
	}
}

// Steps of the record. Each is written before what it names is done.
const (
	stepDownloading = "downloading"  // the build is being downloaded and staged
	stepHandingOver = "handing_over" // the request is being written
	stepHandedOver  = "handed_over"  // the request is written; the update job's result is awaited
	stepDone        = "done"         // the update is over; Phase is final
)

// maxAttempts is how many sessions a report is sent in without an ack before it is given up:
// a server that closes the session on it must not keep the daemon reconnecting for ever.
const maxAttempts = 8

// record is what the daemon knows of the last daemon.update it was sent.
type record struct {
	Version   int    `json:"version"`
	Command   string `json:"command,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	From      string `json:"from,omitempty"`
	Sequence  uint64 `json:"sequence,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Size      int64  `json:"size,omitempty"`
	Step      string `json:"step,omitempty"`
	Phase     string `json:"phase,omitempty"`
	Reason    string `json:"reason,omitempty"`
	AtMS      int64  `json:"at_ms,omitempty"`
	StartedMS int64  `json:"started_ms,omitempty"`
	HandedMS  int64  `json:"handed_ms,omitempty"`
	Rev       uint64 `json:"rev,omitempty"`      // counts the changes worth a report
	Reported  uint64 `json:"reported,omitempty"` // the last Rev the server acknowledged
	Attempts  int    `json:"attempts,omitempty"` // sessions Rev was sent in
	// Committed is the highest sequence an update of this daemon's committed with; a build at or
	// below it is refused.
	Committed uint64 `json:"committed,omitempty"`
}

const recordVersion = 1

func (r record) active() bool {
	return r.Step == stepDownloading || r.Step == stepHandingOver || r.Step == stepHandedOver
}

func (r record) check() error {
	bad := errors.New("selfupdate: the update record is damaged")
	if r.Version != recordVersion {
		return bad
	}
	if r.Command == "" {
		if r.Step != "" || r.Rev != 0 {
			return bad
		}
		return nil
	}
	switch {
	case !proto.ValidID(r.Command), !proto.ValidHexHash(r.SHA256), r.Sequence == 0:
		return bad
	case r.From != "" && !proto.ValidHexHash(r.From):
		return bad
	case r.Step != stepDownloading && r.Step != stepHandingOver && r.Step != stepHandedOver && r.Step != stepDone:
		return bad
	case !validPhase(r.Phase), r.Reason != "" && !proto.ValidWord(r.Reason):
		return bad
	case r.Step == stepDone && !proto.UpdateFinal(r.Phase):
		return bad
	}
	return nil
}

func validPhase(p string) bool {
	switch p {
	case proto.UpdateDownloading, proto.UpdateHandedOver, proto.UpdatePending:
		return true
	}
	return proto.UpdateFinal(p)
}

// Engine runs daemon.update commands, one at a time.
type Engine struct {
	cfg Config

	mu      sync.Mutex
	rec     record
	running bool // a Job holds the record
	ctx     context.Context
	changed chan struct{}
	wake    chan struct{}
	// handover is set when the request is in place but the update job was not asked: a daemon
	// stopped between writing it and asking.
	handover bool

	selfOnce sync.Once
	selfSHA  string
	selfErr  error
}

// New returns an Engine with the record loaded. A damaged record is logged and replaced.
func New(cfg Config) *Engine {
	cfg.defaults()
	e := &Engine{cfg: cfg, changed: make(chan struct{}), wake: make(chan struct{}, 1)}
	e.rec = e.load()
	return e
}

func (e *Engine) load() record {
	fresh := record{Version: recordVersion}
	if e.cfg.Store == nil {
		return fresh
	}
	b, err := e.cfg.Store.ReadUpdateState()
	if err != nil {
		e.cfg.Logger.Warn("could not read the update record; starting a new one", "err", err)
		return fresh
	}
	if b == nil {
		return fresh
	}
	var r record
	if err := proto.UnmarshalStrict(b, &r); err != nil || r.check() != nil {
		e.cfg.Logger.Warn("the update record is damaged; starting a new one")
		return fresh
	}
	return r
}

func (e *Engine) save(r record) error {
	if e.cfg.Store == nil {
		return errors.New("selfupdate: no store")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return e.cfg.Store.WriteUpdateState(b)
}

// Advertise reports whether daemon.update@1 is listed in the hello: an update job is here and
// the daemon may use it, and development mode is on (builds are not signed yet).
func (e *Engine) Advertise() bool {
	return e != nil && e.cfg.Store != nil && e.cfg.Available != nil && e.cfg.Available() &&
		e.cfg.Development != nil && e.cfg.Development()
}

// Active reports whether an update is in progress: recipe.apply, model.fetch and model.remove
// are refused while it is.
func (e *Engine) Active() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running || e.rec.active()
}

// Start finishes what a daemon stopped part way left in the record, and follows a handed-over
// update until ctx is done. Commands are taken once it was called.
func (e *Engine) Start(ctx context.Context) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.ctx = ctx
	e.mu.Unlock()
	e.recover()
	go e.watch(ctx)
}

func (e *Engine) recover() {
	log := e.cfg.Logger
	// What a committed result says is learnt whatever the record says: the record may be new.
	if res, err := updater.ReadResult(e.cfg.Exchange); err == nil && res.Outcome == updater.OutcomeCommitted {
		e.mu.Lock()
		if res.Sequence > e.rec.Committed && res.Sequence <= 1<<53 {
			r := e.rec
			r.Committed = res.Sequence
			if err := e.save(r); err != nil {
				log.Warn("could not write the update record", "err", err)
			}
			e.rec = r
		}
		e.mu.Unlock()
	}
	e.mu.Lock()
	step := e.rec.Step
	e.mu.Unlock()
	switch step {
	case stepDownloading:
		// The download was cut: the running build was never changed. Its files go.
		if err := updater.Clear(e.cfg.Exchange); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Warn("could not clear the exchange directory", "err", err)
		}
		e.finish(proto.UpdateInterrupted, proto.UpdateRestarted)
	case stepHandingOver, stepHandedOver:
		// The request may be written or not, and the job may have taken it: its result decides,
		// or the wait for one runs out.
		e.change(func(r *record) bool {
			if r.Step == stepHandedOver {
				return false
			}
			r.Step = stepHandedOver
			if r.HandedMS == 0 {
				r.HandedMS = e.cfg.Now().UnixMilli()
			}
			return false
		})
		if e.cfg.Handover != nil {
			if ok, _ := updater.HasRequest(e.cfg.Exchange); ok {
				e.mu.Lock()
				e.handover = true
				e.mu.Unlock()
			}
		}
		e.poke()
	}
}

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// change applies mut to a copy of the record and writes it. When mut returns true the change is
// one to report: the phase, its time and Rev move on. The record in memory takes the change even
// when it could not be written, so this daemon reports it; the error is logged and returned.
func (e *Engine) change(mut func(r *record) (report bool)) error {
	e.mu.Lock()
	r := e.rec
	report := mut(&r)
	var ch chan struct{}
	if report {
		r.Rev++
		r.Attempts = 0
		r.AtMS = e.cfg.Now().UnixMilli()
		ch = e.changed
		e.changed = make(chan struct{})
	}
	err := e.save(r)
	e.rec = r
	e.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if err != nil {
		e.cfg.Logger.Warn("could not write the update record", "err", err)
	}
	return err
}

// finish ends the update in the record with a final phase.
func (e *Engine) finish(phase, reason string) {
	e.change(func(r *record) bool {
		r.Step, r.Phase, r.Reason = stepDone, phase, reason
		if phase == proto.UpdateCommitted && r.Sequence > r.Committed {
			r.Committed = r.Sequence
		}
		return true
	})
}

// Changed returns a channel closed at the next change worth a report.
func (e *Engine) Changed() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.changed
}

// Report returns the report to send, without its session, and its revision, when there is one the
// server has not acknowledged and that was not given up.
func (e *Engine) Report() (proto.DaemonUpdateReport, uint64, bool) {
	if e == nil {
		return proto.DaemonUpdateReport{}, 0, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.rec
	if r.Command == "" || r.Rev <= r.Reported || r.Attempts >= maxAttempts || r.AtMS <= 0 {
		return proto.DaemonUpdateReport{}, 0, false
	}
	return proto.DaemonUpdateReport{
		Machine: e.cfg.Machine, Command: r.Command, SHA256: r.SHA256, Sequence: r.Sequence,
		Phase: r.Phase, Reason: r.Reason, From: r.From, AtMS: r.AtMS,
	}, r.Rev, true
}

// Sent counts a session rev was sent in.
func (e *Engine) Sent(rev uint64) {
	e.change(func(r *record) bool {
		if r.Rev == rev {
			r.Attempts++
		}
		return false
	})
}

// Reported records that the server read the report of rev.
func (e *Engine) Reported(rev uint64) {
	e.mu.Lock()
	done := rev <= e.rec.Reported
	e.mu.Unlock()
	if done {
		return
	}
	e.change(func(r *record) bool {
		if rev > r.Reported && rev <= r.Rev {
			r.Reported = rev
		}
		return false
	})
}

func refused(code, word string) *proto.ResultError {
	return &proto.ResultError{Code: code, Message: word}
}

// Job is one accepted daemon.update.
type Job struct {
	e    *Engine
	args proto.DaemonUpdateArgs
	cmd  string
}

// Begin checks a daemon.update whose args passed proto.DaemonUpdateArgs.Check against what
// needs no download, and takes the one update slot. It does little I/O: it runs in the session's
// read loop. The caller runs the Job, or calls Abandon.
func (e *Engine) Begin(args proto.DaemonUpdateArgs, cmd string) (*Job, *proto.ResultError) {
	if e == nil || e.cfg.Available == nil || !e.cfg.Available() || e.cfg.Store == nil || e.cfg.HTTPClient == nil {
		return nil, refused(proto.ErrCodeRefused, proto.UpdateUnsupported)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctx == nil {
		return nil, refused(proto.ErrCodeRefused, proto.UpdateUnsupported)
	}
	if e.running || e.rec.active() {
		return nil, refused(proto.ErrCodeBusy, proto.UpdateBusy)
	}
	// A request or a pending update the record does not know of (an earlier record lost) is the
	// update job's still.
	if ok, err := updater.HasRequest(e.cfg.Exchange); err != nil || ok {
		if err != nil {
			return nil, refused(proto.ErrCodeRefused, proto.UpdateUnsupported)
		}
		return nil, refused(proto.ErrCodeBusy, proto.UpdateBusy)
	}
	if res, err := updater.ReadResult(e.cfg.Exchange); err == nil && res.Outcome == updater.OutcomePending {
		return nil, refused(proto.ErrCodeBusy, proto.UpdateBusy)
	}
	switch {
	case e.cfg.Development == nil || !e.cfg.Development():
		return nil, refused(proto.ErrCodeRefused, proto.UpdateUnsigned)
	case args.Platform != e.cfg.Platform:
		return nil, refused(proto.ErrCodeRefused, proto.UpdateWrongPlatform)
	case args.Sequence <= e.rec.Committed:
		return nil, refused(proto.ErrCodeRefused, proto.UpdateSequence)
	}
	e.running = true
	return &Job{e: e, args: args, cmd: cmd}, nil
}

// Abandon gives the slot back without running the job.
func (j *Job) Abandon() { j.e.release() }

func (e *Engine) release() {
	e.mu.Lock()
	e.running = false
	e.mu.Unlock()
	e.poke()
}

func (e *Engine) self() (string, error) {
	e.selfOnce.Do(func() {
		if e.cfg.Self == nil {
			e.selfErr = errors.New("selfupdate: no way to hash the running build")
			return
		}
		e.selfSHA, e.selfErr = e.cfg.Self()
	})
	return e.selfSHA, e.selfErr
}

// errStopped is the engine's context ending: the daemon is stopping. The record is left as it
// is, for the next start.
var errStopped = errors.New("selfupdate: stopped")

// wordErr is a failure as its fixed word.
type wordErr string

func (w wordErr) Error() string { return "selfupdate: " + string(w) }

// Run downloads, checks and stages the build, writes the request and asks the update job. reply
// is called once, with the command's result, unless the daemon is stopping; the result says the
// build was handed over, and what the job then does comes in reports.
func (j *Job) Run(reply func(json.RawMessage, *proto.ResultError)) {
	e := j.e
	defer e.release()
	e.mu.Lock()
	ctx := e.ctx
	e.mu.Unlock()
	log := e.cfg.Logger
	a := j.args
	start := e.cfg.Now()

	self, err := e.self()
	if err != nil {
		log.Warn("could not hash the running build", "err", err)
		self = ""
	}
	if self == a.SHA256 {
		reply(nil, refused(proto.ErrCodeRefused, proto.UpdateAlreadyCurrent))
		return
	}
	if !e.space(a.Size) {
		reply(nil, refused(proto.ErrCodeRefused, proto.UpdateNoSpace))
		return
	}
	// The record first: from here a daemon killed at any instant finds it at its next start.
	e.mu.Lock()
	prev := e.rec
	e.mu.Unlock()
	next := record{
		Version: recordVersion, Command: j.cmd, SHA256: a.SHA256, From: self, Sequence: a.Sequence,
		Commit: a.Commit, Size: a.Size, Step: stepDownloading, Phase: proto.UpdateDownloading,
		StartedMS: start.UnixMilli(), Rev: prev.Rev, Reported: prev.Rev, Committed: prev.Committed,
	}
	if err := e.change(func(r *record) bool { *r = next; return true }); err != nil {
		e.mu.Lock()
		e.rec = prev
		e.mu.Unlock()
		reply(nil, refused(proto.ErrCodeRefused, proto.UpdateStateError))
		return
	}
	fail := func(word string) {
		if err := updater.Clear(e.cfg.Exchange); err != nil {
			log.Warn("could not clear the exchange directory", "err", err)
		}
		e.finish(proto.UpdateFailed, word)
		reply(nil, refused(proto.ErrCodeFailed, word))
	}
	if err := updater.Clear(e.cfg.Exchange); err != nil {
		fail(proto.UpdateIO)
		return
	}
	n, err := j.download(ctx)
	if errors.Is(err, errStopped) {
		return
	}
	var w wordErr
	if errors.As(err, &w) {
		log.Warn("daemon update download failed", "reason", string(w))
		fail(string(w))
		return
	} else if err != nil {
		fail(proto.UpdateIO)
		return
	}
	if err := e.change(func(r *record) bool { r.Step = stepHandingOver; return false }); err != nil {
		fail(proto.UpdateStateError)
		return
	}
	if err := updater.RemoveResult(e.cfg.Exchange); err != nil {
		fail(proto.UpdateIO)
		return
	}
	req := updater.Request{Manifest: updater.Manifest{
		Platform: a.Platform, SHA256: a.SHA256, Size: a.Size, Sequence: a.Sequence, Commit: a.Commit,
		Expiry: e.cfg.Now().Add(e.cfg.RequestTTL).UTC().Format(time.RFC3339),
	}}
	if err := updater.WriteRequest(e.cfg.Exchange, req); err != nil {
		fail(proto.UpdateIO)
		return
	}
	handed := e.cfg.Now()
	e.change(func(r *record) bool {
		r.Step, r.Phase, r.HandedMS = stepHandedOver, proto.UpdateHandedOver, handed.UnixMilli()
		return true
	})
	data, _ := json.Marshal(proto.DaemonUpdateResult{
		SHA256: a.SHA256, Sequence: a.Sequence, Phase: proto.UpdateHandedOver, Bytes: n,
		StartedMS: start.UnixMilli(), ElapsedMS: handed.Sub(start).Milliseconds(),
	})
	reply(data, nil)
	log.Info("daemon update handed to the update job", "sha256", a.SHA256, "sequence", a.Sequence)
	e.ask(ctx)
}

// ask runs Handover, where the update job needs asking. When it fails and the request is still
// there it is taken back and the update ends failed; when the job took it, its result is awaited.
func (e *Engine) ask(ctx context.Context) {
	if e.cfg.Handover == nil {
		return
	}
	err := e.cfg.Handover(ctx)
	if err == nil || ctx.Err() != nil {
		return
	}
	e.cfg.Logger.Warn("could not ask the update job", "err", err)
	taken, werr := updater.Withdraw(e.cfg.Exchange)
	if werr != nil || taken {
		return
	}
	e.finish(proto.UpdateFailed, proto.UpdateHandover)
}

// space reports whether there is room for the build: once staged in the exchange directory, and
// twice in the program directory (the build, and the update job's own copy it makes at commit).
// A file system that cannot be asked is not a reason to refuse; the copies are checked anyway.
func (e *Engine) space(size int64) bool {
	ex, exDev, err1 := e.cfg.Free(e.cfg.Exchange)
	pr, prDev, err2 := e.cfg.Free(e.cfg.Programs)
	if err1 != nil || err2 != nil {
		e.cfg.Logger.Warn("could not measure free space; going on", "err", errors.Join(err1, err2))
		return true
	}
	need := func(n int64) uint64 { return uint64(n*size + e.cfg.Margin) }
	if exDev == prDev {
		return ex >= need(3)
	}
	return ex >= need(1) && pr >= need(2)
}

// download fetches the build into the exchange directory's staging file, asking again while the
// server says it is busy. It returns the bytes staged.
func (j *Job) download(ctx context.Context) (int64, error) {
	e := j.e
	until := e.cfg.Now().Add(e.cfg.RetryFor)
	for {
		n, wait, err := j.try(ctx)
		if wait <= 0 {
			return n, err
		}
		if e.cfg.Now().Add(wait).After(until) {
			return 0, wordErr(proto.UpdateDownload)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return 0, errStopped
		case <-t.C:
		}
	}
}

var errTimedOut = errors.New("selfupdate: timed out")

// maxRetryAfter caps the wait a 503 asks for.
const maxRetryAfter = time.Minute

// try is one download. A positive wait means the server was busy and asks to be asked again.
func (j *Job) try(parent context.Context) (int64, time.Duration, error) {
	e := j.e
	a := j.args
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	ctx, cancelT := context.WithTimeoutCause(ctx, e.cfg.Total, errTimedOut)
	defer cancelT()
	url := strings.TrimRight(e.cfg.URL, "/") + proto.BuildsPath + a.SHA256
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, wordErr(proto.UpdateDownload)
	}
	req.Header.Set("Authorization", proto.BuildAuthScheme+" "+a.Token)
	stop := func(err error) error {
		switch {
		case parent.Err() != nil:
			return errStopped
		case errors.Is(context.Cause(ctx), errTimedOut):
			return wordErr(proto.UpdateTimeout)
		}
		return err
	}
	hdr := time.AfterFunc(e.cfg.HeaderTimeout, func() { cancel(errTimedOut) })
	resp, err := e.cfg.HTTPClient.Do(req)
	hdr.Stop()
	if err != nil {
		return 0, 0, stop(wordErr(proto.UpdateDownload))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusServiceUnavailable:
		wait := time.Second
		if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
			wait = min(time.Duration(s)*time.Second, maxRetryAfter)
		}
		return 0, wait, nil
	case http.StatusNotFound:
		return 0, 0, wordErr(proto.UpdateNotServed)
	default:
		return 0, 0, wordErr(proto.UpdateDownload)
	}
	if resp.ContentLength != a.Size {
		return 0, 0, wordErr(proto.UpdateSizeMismatch)
	}
	stall := time.AfterFunc(e.cfg.Stall, func() { cancel(errTimedOut) })
	defer stall.Stop()
	var n int64
	err = updater.Stage(e.cfg.Exchange, func(w io.Writer) error {
		h := sha256.New()
		body := io.LimitReader(resp.Body, a.Size+1)
		buf := make([]byte, 64<<10)
		for {
			k, rerr := body.Read(buf)
			if k > 0 {
				stall.Reset(e.cfg.Stall)
				n += int64(k)
				if n > a.Size {
					return wordErr(proto.UpdateSizeMismatch)
				}
				h.Write(buf[:k])
				if _, werr := w.Write(buf[:k]); werr != nil {
					return wordErr(proto.UpdateIO)
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return stop(wordErr(proto.UpdateDownload))
			}
		}
		if n != a.Size {
			return wordErr(proto.UpdateSizeMismatch)
		}
		if hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
			return wordErr(proto.UpdateHashMismatch)
		}
		return nil
	})
	if err != nil {
		var w wordErr
		if errors.As(err, &w) || errors.Is(err, errStopped) {
			return n, 0, err
		}
		return n, 0, wordErr(proto.UpdateIO)
	}
	return n, 0, nil
}

// watch follows a handed-over update until its result is final.
func (e *Engine) watch(ctx context.Context) {
	t := time.NewTicker(e.cfg.Poll)
	defer t.Stop()
	for {
		e.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.wake:
		}
	}
}

func (e *Engine) check(ctx context.Context) {
	e.mu.Lock()
	r := e.rec
	busy := e.running
	ask := e.handover
	e.handover = false
	e.mu.Unlock()
	if busy || r.Step != stepHandedOver {
		return
	}
	res, err := updater.ReadResult(e.cfg.Exchange)
	if err == nil && (res.To == r.SHA256 || (res.To == "" && res.Outcome == updater.OutcomeRefused)) {
		reason := res.Reason
		if reason != "" && !proto.ValidWord(reason) {
			reason = ""
		}
		switch res.Outcome {
		case updater.OutcomePending:
			if r.Phase != proto.UpdatePending {
				e.change(func(r *record) bool { r.Phase, r.Reason = proto.UpdatePending, reason; return true })
			}
			return
		case updater.OutcomeCommitted, updater.OutcomeRolledBack, updater.OutcomeRollbackFailed,
			updater.OutcomeRefused, updater.OutcomeInterrupted, updater.OutcomeSuperseded:
			// The update job's outcomes are the report's phases, word for word.
			e.cfg.Logger.Info("daemon update finished", "outcome", res.Outcome, "reason", reason, "sha256", r.SHA256)
			e.finish(res.Outcome, reason)
			return
		}
	}
	if ask {
		e.ask(ctx)
		return
	}
	if e.cfg.Now().Sub(time.UnixMilli(r.HandedMS)) >= e.cfg.WaitResult {
		// The job never answered. The request goes if it is still there; it is too old to take now.
		if _, err := updater.Withdraw(e.cfg.Exchange); err != nil {
			e.cfg.Logger.Warn("could not take back the update request", "err", err)
		}
		e.finish(proto.UpdateFailed, proto.UpdateNoResult)
	}
}
