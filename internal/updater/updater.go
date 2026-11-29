//go:build unix

package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Names in the program directory.
const (
	BuildsDir   = "builds"  // root's, 0700: one directory per build, named by its SHA-256
	CurrentLink = "current" // the build the service manager runs: a link to builds/<sha256>
	SelfDir     = "updater" // root's, 0700: the update job's own copy of the binary
	Program     = "fleetd"  // the binary, in each build directory and in SelfDir
)

// Names in the exchange directory, the one directory the daemon and the update job share.
const (
	RequestFile   = "request"   // the daemon's request (see Request)
	StagingFile   = "staging"   // the binary the request names, as the daemon staged it
	ConfirmedFile = "confirmed" // "confirmed <sha256>": the daemon running that build came up
	ResultFile    = "result"    // the update job's last result (see Result)
)

// Names in the update directory, root's and the update job's alone.
const (
	pendingFile = "pending" // the update in progress (see pending)
	stateFile   = "state"   // the installed sequence and the refused builds (see record)
	lockFile    = "lock"    // held by every run, and by fleetd install
)

// Paths are where the updater keeps things. Each directory must be there, root's and writable by
// root alone; Exchange may be missing.
type Paths struct {
	Programs        string // builds, current and SelfDir
	Update          string // the pending marker, the state and the lock; mode 0700
	Exchange        string // the daemon's side, in its state directory; mode 0700; "" for none
	DevelopmentFile string // read by the updater itself (see checkClaims)
	// Self is the directory of the update job's own copy, Program in it, when that is not SelfDir
	// in Programs: on macOS, the loader's copy in its own directory. Mode 0700.
	Self string
}

// Config sets up an Updater.
type Config struct {
	Paths
	// Platform is GOOS/GOARCH; "" means this one.
	Platform string
	// UID owns everything the updater trusts: 0. Tests use their own.
	UID int
	// SelfCopy keeps a copy of the confirmed build for the update job to run: in SelfDir (Linux),
	// or in Self (macOS, the loader's own copy).
	SelfCopy bool
	// SelfMode is the mode of that copy; 0 means 0755.
	SelfMode fs.FileMode
	// SelfSignedOnly replaces that copy, on commit, only with a build whose manifest was signed:
	// one taken in development mode, unsigned, is run by the daemon's job but never becomes the
	// update job's own. The macOS loader needs it: there the daemon can turn development mode on
	// itself, and the loader's copy runs as root with no sandbox.
	SelfSignedOnly bool
	// NoFollow opens every directory by walking its path from / one name at a time, refusing a link
	// at any of them, not only at the last. The macOS loader needs it: the daemon it guards against
	// can write some of the directories those paths go through.
	NoFollow bool
	// Restart restarts the daemon, without waiting for it to come up. Run needs it.
	Restart func(context.Context) error
	// DaemonFailed reports whether the service manager gave up on the daemon; nil means never. A
	// pending update whose daemon failed is rolled back before the deadline.
	DaemonFailed func(context.Context) bool
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Deadline is how long a new build has to confirm; 0 means DefaultDeadline.
	Deadline time.Duration
}

// DefaultDeadline is long enough for the new daemon to reach a Fleet server that is down for a
// short while.
const DefaultDeadline = 15 * time.Minute

// Updater installs builds and carries out update requests. Each call takes the lock, so
// fleetd install and the update job never run at once.
type Updater struct {
	cfg Config
	// at is called at each step that changes something; tests make it fail there, as a kill
	// would. Nothing is cleaned up after it fails.
	at func(step string) error
	// fault, when set, is called at each step as at is, but what it returns is a real failure
	// there, which the updater handles as it would any other. Tests only.
	fault func(step string) error
	// devCheck checks the development mode file: policy.DevelopmentMode, which tests replace.
	devCheck func(path string) (bool, error)
	// sigCheck checks a manifest's signature: verifySignature, which tests replace.
	sigCheck func(Manifest) error
}

// New returns an Updater for cfg.
func New(cfg Config) (*Updater, error) {
	if cfg.Programs == "" || cfg.Update == "" {
		return nil, errors.New("updater: no program or update directory")
	}
	if cfg.Platform == "" {
		cfg.Platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Deadline <= 0 {
		cfg.Deadline = DefaultDeadline
	}
	if cfg.SelfMode == 0 {
		cfg.SelfMode = 0o755
	}
	return &Updater{cfg: cfg, devCheck: policy.DevelopmentMode, sigCheck: verifySignature}, nil
}

// errStopped is a step a test stopped at. Nothing reacts to it but by returning, as after a kill.
var errStopped = errors.New("updater: stopped")

func (u *Updater) step(name string) error {
	if u.at != nil && u.at(name) != nil {
		return errStopped
	}
	if u.fault != nil {
		return u.fault(name)
	}
	return nil
}

// developmentMode is the daemon's own check of the development mode file (root's, writable by no
// one else, one link, not a link), made again here; a file that fails it is off.
func (u *Updater) developmentMode() bool {
	if u.cfg.DevelopmentFile == "" {
		return false
	}
	on, err := u.devCheck(u.cfg.DevelopmentFile)
	return on && err == nil
}

// Phases of a pending update.
const (
	phaseSwitching   = "switching"    // current may already name the new build; the daemon may not be restarted yet
	phaseStarted     = "started"      // the daemon was restarted on the new build; waiting for its confirmation
	phaseRollingBack = "rolling_back" // the new build is refused; current is being pointed back
)

// pending is the marker of an update in progress, written before current is changed and removed
// once the update is committed or rolled back.
type pending struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Deadline string `json:"deadline"` // RFC 3339, UTC
	Sequence uint64 `json:"sequence"`
	Phase    string `json:"phase"`
	Reason   string `json:"reason,omitempty"` // why it is rolled back
	// Signed is set when the manifest's signature was checked and good. A marker without it, as
	// older updaters wrote them, is of an unsigned build.
	Signed bool `json:"signed,omitempty"`
}

func (p pending) valid() bool {
	_, err := time.Parse(time.RFC3339Nano, p.Deadline)
	return err == nil && ValidSHA256(p.From) && ValidSHA256(p.To) && p.From != p.To && p.Sequence > 0 &&
		(p.Phase == phaseSwitching || p.Phase == phaseStarted || p.Phase == phaseRollingBack)
}

func (p pending) deadline() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, p.Deadline)
	return t
}

// record is what the updater keeps between updates.
type record struct {
	Sequence uint64   `json:"sequence"`        // of the last committed update; no lower one is taken
	Build    string   `json:"build,omitempty"` // the build committed at Sequence
	Refused  []string `json:"refused"`         // builds rolled back, refused until forced
}

// maxRefused caps the refused builds kept; the oldest go first.
const maxRefused = 16

// Outcomes of a Result.
const (
	OutcomePending        = "pending"         // the daemon was restarted on the new build
	OutcomeCommitted      = "committed"       // the new build confirmed
	OutcomeRolledBack     = "rolled_back"     // the new build did not confirm; the old one runs again
	OutcomeRollbackFailed = "rollback_failed" // the old build could not be used, so the new one stays
	OutcomeRefused        = "refused"         // the request was not carried out; Reason says why
	OutcomeInterrupted    = "interrupted"     // stopped before current was changed
	OutcomeSuperseded     = "superseded"      // fleetd install, or someone, put another build in place
)

// Result is the outcome of the last update, which the update job writes to the exchange directory
// for the daemon to report.
type Result struct {
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason,omitempty"` // a Refusal, or "deadline" or "failed" for a rollback
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Sequence uint64 `json:"sequence,omitempty"`
	At       string `json:"at"`
}

// session is one locked run.
type session struct {
	u    *Updater
	prog *os.Root
	upd  *os.Root
	ex   *os.Root // nil when there is no exchange directory, or it could not be opened
	self *os.Root // Paths.Self, when it is set
	lock *os.File
	// exErr is why the exchange directory could not be opened. A pending update is still committed
	// or rolled back without it (rolled back, as no confirmation can be read); Run returns it after.
	exErr error
	// resultErr is why a result could not be written. Results are for the daemon to report, so a
	// failure to write one never stops the update job; Run returns it after.
	resultErr error
}

// lockWait is how long a run waits for another one to finish.
var lockWait = 2 * time.Minute

func (u *Updater) open(ctx context.Context) (*session, error) {
	uid := u.cfg.UID
	s := &session{u: u}
	var err error
	if s.prog, err = u.openDir(u.cfg.Programs, false); err != nil {
		return nil, err
	}
	if s.upd, err = u.openDir(u.cfg.Update, true); err != nil {
		s.close()
		return nil, err
	}
	if s.lock, err = s.upd.OpenFile(lockFile, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600); err != nil {
		s.close()
		return nil, err
	}
	if err := flock(ctx, s.lock); err != nil {
		s.close()
		return nil, err
	}
	if err := subDir(s.prog, BuildsDir, 0o700, uid); err != nil {
		s.close()
		return nil, err
	}
	if u.cfg.SelfCopy && u.cfg.Self != "" {
		if s.self, err = u.openDir(u.cfg.Self, true); err != nil {
			s.close()
			return nil, err
		}
	}
	if u.cfg.Exchange != "" {
		s.ex, err = u.openDir(u.cfg.Exchange, true)
		if err != nil {
			// The exchange directory is the daemon's to change. Nothing it does there may keep a
			// pending update from being rolled back, so the run goes on without it.
			s.ex = nil
			if !errors.Is(err, fs.ErrNotExist) {
				s.exErr = fmt.Errorf("updater: the exchange directory: %w", err)
			}
		}
	}
	return s, nil
}

func (u *Updater) openDir(p string, private bool) (*os.Root, error) {
	if u.cfg.NoFollow {
		return openDirNoFollow(p, u.cfg.UID, private)
	}
	return openDir(p, u.cfg.UID, private)
}

func flock(ctx context.Context, f *os.File) error {
	stop := time.Now().Add(lockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(stop) {
			return Busy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *session) close() {
	for _, r := range []*os.Root{s.ex, s.self, s.upd, s.prog} {
		if r != nil {
			r.Close()
		}
	}
	if s.lock != nil {
		s.lock.Close() // releases the lock
	}
}

// sweep removes the temporary files and directories a run killed part way left.
func (s *session) sweep() error {
	var errs []error
	for _, d := range []struct {
		r   *os.Root
		dir string
		// only, when set, is the start of the only temporary names that are the updater's there.
		only string
	}{{s.prog, ".", ""}, {s.prog, BuildsDir, ""}, {s.prog, SelfDir, ""}, {s.upd, ".", ""},
		// In the exchange directory only the update job's own temporary files are its to remove,
		// and in the loader's directory only those of its copy.
		{s.ex, ".", "." + ResultFile + tempMark}, {s.self, ".", "." + Program + tempMark}} {
		if d.r == nil {
			continue
		}
		f, err := d.r.OpenFile(d.dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		names, err := f.Readdirnames(-1)
		f.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, n := range names {
			if !isTemp(n) || !strings.HasPrefix(n, d.only) {
				continue
			}
			errs = append(errs, d.r.RemoveAll(d.dir+"/"+n))
		}
	}
	return errors.Join(errs...)
}

// current returns the build current names, or "" when there is none.
func (s *session) current() (string, error) {
	t, err := s.prog.Readlink(CurrentLink)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sha, ok := strings.CutPrefix(t, BuildsDir+"/")
	if !ok || !ValidSHA256(sha) {
		return "", fmt.Errorf("updater: %s does not name a build", CurrentLink)
	}
	return sha, nil
}

// checkBuild checks that builds/<sha> is a directory holding the whole build: a regular root
// file whose content has that hash.
func (s *session) checkBuild(sha string) error {
	dir := BuildsDir + "/" + sha
	fi, err := s.prog.Lstat(dir)
	if err != nil {
		return err
	}
	if err := checkDirInfo(fi, s.u.cfg.UID, false); err != nil {
		return fmt.Errorf("updater: build %s %w", sha, err)
	}
	return s.checkFile(s.prog, dir+"/"+Program, sha)
}

// checkFile checks that name in r is a trusted file with hash sha.
func (s *session) checkFile(r *os.Root, name, sha string) error {
	f, _, err := openTrusted(r, name, s.u.cfg.UID, MaxBinary)
	if err != nil {
		return err
	}
	defer f.Close()
	got, _, err := hashOpen(f, MaxBinary)
	if err != nil {
		return err
	}
	if got != sha {
		return HashMismatch
	}
	return nil
}

// copyFile writes what src holds, exactly size bytes, to the new file dst in r with mode, syncs
// it, and hashes what was written, read back from dst. It is the copy that must have the hash sha:
// src may be changed by someone else while it is read.
func (s *session) copyFile(r *os.Root, dst string, src io.Reader, size int64, sha string, mode fs.FileMode, step string) error {
	f, err := r.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o700)
	if err != nil {
		return err
	}
	defer f.Close()
	half := size / 2
	if _, err := io.CopyN(f, src, half); err != nil {
		return staged(err)
	}
	if err := s.u.step(step + ": half copied"); err != nil {
		return err
	}
	if _, err := io.CopyN(f, src, size-half); err != nil {
		return staged(err)
	}
	// One more byte would mean the source is larger than the manifest says.
	if n, _ := src.Read(make([]byte, 1)); n != 0 {
		return StagingSize
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := s.u.step(step + ": copied"); err != nil {
		return err
	}
	return s.checkFile(r, dst, sha)
}

func staged(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return StagingSize
	}
	return IOError
}

// stage puts the build sha in builds/<sha>, from size bytes of src. A whole build already there
// is used as it is; anything else under that name is replaced.
func (s *session) stage(src io.Reader, size int64, sha string) error {
	final := BuildsDir + "/" + sha
	if err := s.checkBuild(sha); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		if err := s.prog.RemoveAll(final); err != nil {
			return err
		}
	}
	tmp := BuildsDir + "/." + sha + tempMark + randomID()
	if err := s.prog.Mkdir(tmp, 0o755); err != nil {
		return err
	}
	// 0755 whatever the umask, as the program directory is.
	if err := s.prog.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := s.u.step("stage: dir"); err != nil {
		return err
	}
	if err := s.copyFile(s.prog, tmp+"/"+Program, src, size, sha, 0o755, "stage"); err != nil {
		if isRefusal(err) {
			s.prog.RemoveAll(tmp)
		}
		return err
	}
	if err := syncDir(s.prog, tmp); err != nil {
		return err
	}
	if err := s.prog.Rename(tmp, final); err != nil {
		return err
	}
	if err := s.u.step("stage: renamed"); err != nil {
		return err
	}
	return syncDir(s.prog, BuildsDir)
}

// point makes current name the build sha, which must be whole: a new link renamed over current,
// then the program directory synced.
func (s *session) point(sha, step string) error {
	if err := s.checkBuild(sha); err != nil {
		return err
	}
	tmp := "." + CurrentLink + tempMark + randomID()
	if err := s.prog.Symlink(BuildsDir+"/"+sha, tmp); err != nil {
		return err
	}
	if err := s.u.step(step + ": link made"); err != nil {
		return err
	}
	if err := s.prog.Rename(tmp, CurrentLink); err != nil {
		return err
	}
	if err := s.u.step(step + ": renamed"); err != nil {
		return err
	}
	return syncDir(s.prog, ".")
}

// refreshSelf replaces the update job's own copy with the build sha.
func (s *session) refreshSelf(sha string) error {
	if !s.u.cfg.SelfCopy {
		return nil
	}
	dst, dir := s.prog, SelfDir
	if s.self != nil {
		dst, dir = s.self, "."
	} else if err := subDir(s.prog, SelfDir, 0o700, s.u.cfg.UID); err != nil {
		return err
	}
	src, _, err := openTrusted(s.prog, BuildsDir+"/"+sha+"/"+Program, s.u.cfg.UID, MaxBinary)
	if err != nil {
		return err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return err
	}
	tmp := tempName(dir + "/" + Program)
	if err := s.copyFile(dst, tmp, src, fi.Size(), sha, s.u.cfg.SelfMode, "self"); err != nil {
		return err
	}
	if err := dst.Rename(tmp, dir+"/"+Program); err != nil {
		return err
	}
	if err := s.u.step("self: renamed"); err != nil {
		return err
	}
	return syncDir(dst, dir)
}

// prune removes every build but those in keep.
func (s *session) prune(keep ...string) error {
	f, err := s.prog.OpenFile(BuildsDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	for _, n := range names {
		if ValidSHA256(n) && !slices.Contains(keep, n) {
			if err := s.prog.RemoveAll(BuildsDir + "/" + n); err != nil {
				return err
			}
			if err := s.u.step("prune"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *session) readPending() (pending, bool, error) {
	b, err := readSmall(s.upd, pendingFile, s.u.cfg.UID, maxRequest)
	if errors.Is(err, fs.ErrNotExist) {
		return pending{}, false, nil
	}
	if err != nil {
		return pending{}, false, fmt.Errorf("updater: reading the pending update: %w", err)
	}
	var p pending
	if err := proto.UnmarshalStrict(b, &p); err != nil || !p.valid() {
		// Written whole or not at all, so only someone else could have made this. It names no
		// update the updater can finish; current is a whole build whichever it names.
		if err := s.upd.Remove(pendingFile); err != nil {
			return pending{}, false, err
		}
		return pending{}, false, nil
	}
	return p, true, nil
}

func (s *session) writePending(p pending, step string) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.upd, pendingFile, b, 0o600); err != nil {
		return err
	}
	return s.u.step(step)
}

func (s *session) clearPending(step string) error {
	if err := s.upd.Remove(pendingFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := syncDir(s.upd, "."); err != nil {
		return err
	}
	return s.u.step(step)
}

func (s *session) readRecord() (record, error) {
	b, err := readSmall(s.upd, stateFile, s.u.cfg.UID, maxRequest)
	if errors.Is(err, fs.ErrNotExist) {
		return record{}, nil
	}
	if err != nil {
		return record{}, fmt.Errorf("updater: reading the update state: %w", err)
	}
	var r record
	if err := proto.UnmarshalStrict(b, &r); err != nil {
		return record{}, errors.New("updater: the update state is damaged")
	}
	return r, nil
}

func (s *session) writeRecord(r record, step string) error {
	if r.Refused == nil {
		r.Refused = []string{}
	}
	if len(r.Refused) > maxRefused {
		r.Refused = r.Refused[len(r.Refused)-maxRefused:]
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.upd, stateFile, b, 0o600); err != nil {
		return err
	}
	return s.u.step(step)
}

// writeResult writes the result for the daemon, when there is an exchange directory.
func (s *session) writeResult(r Result, step string) error {
	if s.ex == nil {
		return nil
	}
	r.At = s.u.cfg.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.ex, ResultFile, b, 0o600); err != nil {
		// Best effort: a full or hostile exchange directory must not keep the marker from being
		// cleared. Its temporary file, if any, is swept by the next run.
		s.resultErr = errors.Join(s.resultErr, fmt.Errorf("updater: writing the result: %w", err))
		return nil
	}
	return s.u.step(step)
}

// confirmed returns the build the daemon's confirmation names, or "" when there is none or it is
// not one.
func (s *session) confirmed() string {
	if s.ex == nil {
		return ""
	}
	b, err := readSmall(s.ex, ConfirmedFile, s.u.cfg.UID, 128)
	if err != nil {
		return ""
	}
	sha, ok := strings.CutPrefix(strings.TrimSuffix(string(b), "\n"), "confirmed ")
	if !ok || !ValidSHA256(sha) {
		return ""
	}
	return sha
}

// removeExchange removes name from the exchange directory: the name itself, never what a link
// there points to.
func (s *session) removeExchange(name string) error {
	if s.ex == nil {
		return nil
	}
	// RemoveAll, so that a directory put there is no reason to stop; it never follows a link.
	return s.ex.RemoveAll(name)
}

// Run is one run of the update job: it finishes or undoes what an earlier run left, commits or
// rolls back a pending update, and carries out a request if there is one.
func (u *Updater) Run(ctx context.Context) error { return u.run(ctx, true) }

// Check is Run without the request: it only moves a pending update on, committing it once the
// daemon confirmed and rolling it back at its deadline. The macOS loader runs it each time launchd
// starts it, which is at least once a minute.
func (u *Updater) Check(ctx context.Context) error { return u.run(ctx, false) }

func (u *Updater) run(ctx context.Context, withRequest bool) error {
	if u.cfg.Restart == nil {
		return errors.New("updater: no way to restart the daemon")
	}
	s, err := u.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()
	if err := s.sweep(); err != nil {
		return err
	}
	if err := s.recover(ctx); err != nil {
		return err
	}
	// A confirmation with no update pending is the daemon's ordinary start, and one naming another
	// build than the pending one is the old daemon's. Either is removed, or the path unit would start
	// the job again and again. Only the pending build's own is kept, for the next run.
	if p, ok, err := s.readPending(); err != nil {
		return err
	} else if !ok || s.confirmed() != p.To {
		if err := s.removeExchange(ConfirmedFile); err != nil {
			return err
		}
	}
	if withRequest {
		err = s.request(ctx)
	}
	return errors.Join(err, s.exErr, s.resultErr)
}

// recover moves a pending update on: after a run killed part way, after the daemon confirmed, or
// once the deadline has passed or the daemon failed.
func (s *session) recover(ctx context.Context) error {
	p, ok, err := s.readPending()
	if err != nil || !ok {
		return err
	}
	cur, err := s.current()
	if err != nil {
		return err
	}
	res := Result{From: p.From, To: p.To, Sequence: p.Sequence}
	switch cur {
	case p.From:
		if p.Phase == phaseRollingBack {
			// Pointed back, but the daemon may still be the new build.
			if err := s.u.cfg.Restart(ctx); err != nil {
				return err
			}
			if err := s.u.step("rollback: restarted"); err != nil {
				return err
			}
			res.Outcome, res.Reason = OutcomeRolledBack, p.Reason
		} else {
			// Stopped before current was changed: the daemon was never restarted on the new build.
			res.Outcome = OutcomeInterrupted
		}
		if err := s.writeResult(res, "recover: result"); err != nil {
			return err
		}
		if err := s.clearPending("recover: cleared"); err != nil {
			return err
		}
		return s.prune(p.From)
	case p.To:
	default:
		res.Outcome = OutcomeSuperseded
		if err := s.writeResult(res, "recover: result"); err != nil {
			return err
		}
		return s.clearPending("recover: cleared")
	}
	switch {
	case p.Phase == phaseRollingBack:
		return s.rollback(ctx, p, p.Reason)
	case s.confirmed() == p.To:
		return s.commit(p)
	case p.Phase == phaseSwitching:
		// Current was changed, and the daemon perhaps not restarted. The deadline counts from the
		// restart.
		if err := s.u.cfg.Restart(ctx); err != nil {
			return err
		}
		if err := s.u.step("apply: restarted"); err != nil {
			return err
		}
		p.Phase = phaseStarted
		p.Deadline = s.u.cfg.Now().Add(s.u.cfg.Deadline).UTC().Format(time.RFC3339Nano)
		if err := s.writePending(p, "apply: started"); err != nil {
			return err
		}
		return s.writeResult(Result{Outcome: OutcomePending, From: p.From, To: p.To, Sequence: p.Sequence}, "apply: result")
	case !s.u.cfg.Now().Before(p.deadline()):
		return s.rollback(ctx, p, "deadline")
	case s.u.cfg.DaemonFailed != nil && s.u.cfg.DaemonFailed(ctx):
		return s.rollback(ctx, p, "failed")
	}
	return nil
}

// commit makes the confirmed build the installed one: the update job's own copy is replaced only
// now (with SelfSignedOnly, only for a signed build), then the sequence recorded, and the marker
// cleared.
func (s *session) commit(p pending) error {
	if p.Signed || !s.u.cfg.SelfSignedOnly {
		if err := s.refreshSelf(p.To); err != nil {
			return err
		}
	}
	rec, err := s.readRecord()
	if err != nil {
		return err
	}
	rec.Sequence = max(rec.Sequence, p.Sequence)
	rec.Build = p.To
	rec.Refused = slices.DeleteFunc(rec.Refused, func(x string) bool { return x == p.To })
	if err := s.writeRecord(rec, "commit: state"); err != nil {
		return err
	}
	if err := s.writeResult(Result{Outcome: OutcomeCommitted, From: p.From, To: p.To, Sequence: p.Sequence}, "commit: result"); err != nil {
		return err
	}
	if err := s.clearPending("commit: cleared"); err != nil {
		return err
	}
	if err := s.removeExchange(ConfirmedFile); err != nil {
		return err
	}
	return s.prune(p.To, p.From)
}

// rollback points current back to the build the update came from, refuses the new one and
// restarts the daemon. It never runs the new build. When the old build is not whole any more the
// new one stays, as the only one there is.
func (s *session) rollback(ctx context.Context, p pending, reason string) error {
	res := Result{From: p.From, To: p.To, Sequence: p.Sequence, Reason: reason}
	if err := s.checkBuild(p.From); err != nil {
		res.Outcome = OutcomeRollbackFailed
		if err := s.writeResult(res, "rollback: result"); err != nil {
			return err
		}
		if err := s.clearPending("rollback: cleared"); err != nil {
			return err
		}
		return s.prune(p.To)
	}
	if p.Phase != phaseRollingBack {
		rec, err := s.readRecord()
		if err != nil {
			return err
		}
		if !slices.Contains(rec.Refused, p.To) {
			rec.Refused = append(rec.Refused, p.To)
		}
		if err := s.writeRecord(rec, "rollback: refused"); err != nil {
			return err
		}
		p.Phase, p.Reason = phaseRollingBack, reason
		if err := s.writePending(p, "rollback: marked"); err != nil {
			return err
		}
	}
	if err := s.point(p.From, "rollback"); err != nil {
		return err
	}
	if err := s.u.cfg.Restart(ctx); err != nil {
		return err
	}
	if err := s.u.step("rollback: restarted"); err != nil {
		return err
	}
	res.Outcome = OutcomeRolledBack
	if err := s.writeResult(res, "rollback: result"); err != nil {
		return err
	}
	if err := s.clearPending("rollback: cleared"); err != nil {
		return err
	}
	// The refused build goes: a daemon asking for one new build after another, each rolled back,
	// never has more than the current one and the one it asks for kept.
	return s.prune(p.From)
}

// request carries out the daemon's request, if there is one. The request and the staged file
// are always consumed, whatever comes of it.
func (s *session) request(ctx context.Context) error {
	if s.ex == nil {
		return nil
	}
	b, rerr := readSmall(s.ex, RequestFile, s.u.cfg.UID, maxRequest)
	if errors.Is(rerr, fs.ErrNotExist) {
		return nil
	}
	if err := s.removeExchange(RequestFile); err != nil {
		return err
	}
	if err := s.u.step("request: consumed"); err != nil {
		return err
	}
	var to string
	err := rerr
	if err == nil {
		var r Request
		if r, err = ParseRequest(b); err == nil {
			to = r.Manifest.SHA256
			err = s.apply(ctx, r)
		}
	}
	if err == nil || errors.Is(err, errStopped) {
		return err
	}
	var started unfinished
	if errors.As(err, &started) {
		if cur, cerr := s.current(); cerr == nil && cur == started.p.From {
			// Current was never changed, so the daemon still runs the old build and is not restarted:
			// nothing is pending. The marker goes, as the next run's recovery would remove it.
			s.writeResult(Result{Outcome: OutcomeInterrupted, Reason: started.reason, From: started.p.From,
				To: started.p.To, Sequence: started.p.Sequence}, "request: result")
			return errors.Join(started.err, s.clearPending("request: cleared"))
		}
		// The marker is written and current names the new build, so this is no refusal: the update
		// is pending, and the next run finishes it (restarting the daemon) or undoes it.
		s.writeResult(Result{Outcome: OutcomePending, Reason: started.reason, From: started.p.From, To: started.p.To,
			Sequence: started.p.Sequence}, "request: result")
		return started.err
	}
	if rerr != nil {
		err = BadRequest
	}
	if rmErr := s.removeExchange(StagingFile); rmErr != nil {
		return rmErr
	}
	if werr := s.writeResult(Result{Outcome: OutcomeRefused, Reason: string(errRefusal(err)), To: to}, "request: result"); werr != nil {
		return werr
	}
	if !isRefusal(err) {
		// Not the request's fault, so the job reports it too.
		return err
	}
	return nil
}

// unfinished is an error apply met after it wrote the marker: the update is pending, not refused.
type unfinished struct {
	p      pending
	reason string // "restart_failed", or "unfinished" (current could not be changed, or the marker rewritten)
	err    error
}

func (u unfinished) Error() string { return u.err.Error() }
func (u unfinished) Unwrap() error { return u.err }

func isRefusal(err error) bool {
	var r Refusal
	return errors.As(err, &r)
}

// apply carries out one parsed request: copy and check the build, write the marker, point
// current at it, restart the daemon.
func (s *session) apply(ctx context.Context, r Request) error {
	m := r.Manifest
	if _, ok, err := s.readPending(); err != nil {
		return err
	} else if ok {
		return Busy
	}
	// Everything but the signature first, so a request is refused for the same reason in either
	// mode; then the signature, which only development mode may go without.
	if err := checkClaims(m, s.u.cfg.Platform, s.u.cfg.Now()); err != nil {
		return err
	}
	sigErr := s.u.sigCheck(m)
	if sigErr != nil && !s.u.developmentMode() {
		return sigErr
	}
	cur, err := s.current()
	if err != nil || cur == "" || s.checkBuild(cur) != nil {
		return NotInstalled
	}
	if cur == m.SHA256 {
		return AlreadyCurrent
	}
	rec, err := s.readRecord()
	if err != nil {
		return err
	}
	if m.Sequence < rec.Sequence || (m.Sequence == rec.Sequence && m.SHA256 != rec.Build) {
		return LowSequence
	}
	if slices.Contains(rec.Refused, m.SHA256) && !r.Force {
		return RefusedBuild
	}
	// A confirmation already there is not one from the new build.
	if err := s.removeExchange(ConfirmedFile); err != nil {
		return err
	}
	// Only the current build is kept while a new one is staged, so builds/ holds at most two
	// builds (and one half-copied one, which the next run sweeps) whatever the daemon asks for.
	if err := s.prune(cur); err != nil {
		return err
	}
	src, _, err := openTrusted(s.ex, StagingFile, s.u.cfg.UID, MaxBinary)
	if errors.Is(err, fs.ErrNotExist) {
		return StagingMissing
	}
	if err != nil {
		return err
	}
	fi, err := src.Stat()
	if err != nil {
		src.Close()
		return err
	}
	if fi.Size() != m.Size {
		src.Close()
		return StagingSize
	}
	err = s.stage(src, m.Size, m.SHA256)
	src.Close()
	if err != nil {
		return err
	}
	if err := s.removeExchange(StagingFile); err != nil {
		return err
	}
	if r.Force && slices.Contains(rec.Refused, m.SHA256) {
		rec.Refused = slices.DeleteFunc(rec.Refused, func(x string) bool { return x == m.SHA256 })
		if err := s.writeRecord(rec, "apply: unrefused"); err != nil {
			return err
		}
	}
	p := pending{From: cur, To: m.SHA256, Sequence: m.Sequence, Phase: phaseSwitching, Signed: sigErr == nil,
		Deadline: s.u.cfg.Now().Add(s.u.cfg.Deadline).UTC().Format(time.RFC3339Nano)}
	if err := s.writePending(p, "apply: marked"); err != nil {
		return err
	}
	if err := s.point(m.SHA256, "apply"); err != nil {
		return unfinished{p, "unfinished", err}
	}
	if err := s.u.cfg.Restart(ctx); err != nil {
		return unfinished{p, "restart_failed", err}
	}
	if err := s.u.step("apply: restarted"); err != nil {
		return err
	}
	p.Phase = phaseStarted
	p.Deadline = s.u.cfg.Now().Add(s.u.cfg.Deadline).UTC().Format(time.RFC3339Nano)
	if err := s.writePending(p, "apply: started"); err != nil {
		return unfinished{p, "unfinished", err}
	}
	return s.writeResult(Result{Outcome: OutcomePending, From: p.From, To: p.To, Sequence: p.Sequence}, "apply: result")
}

// Install makes src the current build, as fleetd install does: a person installing a build takes
// over from any pending update, and the build is no longer refused. The daemon is not restarted;
// install does that. It returns the build's SHA-256.
func (u *Updater) Install(ctx context.Context, src []byte) (string, error) {
	if len(src) == 0 || len(src) > MaxBinary {
		return "", errors.New("updater: the binary is empty or too large")
	}
	s, err := u.open(ctx)
	if err != nil {
		return "", err
	}
	defer s.close()
	if err := s.sweep(); err != nil {
		return "", err
	}
	sha := SHA256(src)
	if err := s.stage(bytes.NewReader(src), int64(len(src)), sha); err != nil {
		return "", installErr(err)
	}
	prev, err := s.current()
	if err != nil {
		prev = ""
	}
	if p, ok, err := s.readPending(); err != nil {
		return "", err
	} else if ok {
		// Cleared before current changes: a marker that named this build would otherwise wait for
		// its confirmation, and roll back what a person installed.
		if err := s.writeResult(Result{Outcome: OutcomeSuperseded, From: p.From, To: p.To, Sequence: p.Sequence}, "install: result"); err != nil {
			return "", err
		}
		if err := s.clearPending("install: cleared"); err != nil {
			return "", err
		}
	}
	if prev != sha {
		if err := s.point(sha, "install"); err != nil {
			return "", installErr(err)
		}
	}
	if err := s.refreshSelf(sha); err != nil {
		return "", installErr(err)
	}
	rec, err := s.readRecord()
	if err != nil {
		return "", err
	}
	if slices.Contains(rec.Refused, sha) {
		rec.Refused = slices.DeleteFunc(rec.Refused, func(x string) bool { return x == sha })
		if err := s.writeRecord(rec, "install: unrefused"); err != nil {
			return "", err
		}
	}
	if err := s.prune(sha, prev); err != nil {
		return "", err
	}
	return sha, nil
}

func installErr(err error) error {
	if isRefusal(err) {
		return fmt.Errorf("updater: installing the build: %w", err)
	}
	return err
}

// Current returns the build current names, or "" when there is none.
func (u *Updater) Current() (string, error) {
	fi, err := os.Lstat(u.cfg.Programs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	if err := checkDirInfo(fi, u.cfg.UID, false); err != nil {
		return "", fmt.Errorf("updater: %s %w", u.cfg.Programs, err)
	}
	r, err := os.OpenRoot(u.cfg.Programs)
	if err != nil {
		return "", err
	}
	defer r.Close()
	return (&session{u: u, prog: r}).current()
}
