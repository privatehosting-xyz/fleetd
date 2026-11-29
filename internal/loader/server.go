//go:build linux || darwin

package loader

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// The bounds of the loader's work.
const (
	// commandTimeout bounds each launchctl and id the loader runs.
	commandTimeout = 20 * time.Second
	// unloadWait is how long an unload waits for launchd to let go of the job, which it stops
	// first.
	unloadWait = 15 * time.Second
	// opTimeout bounds one request; Client waits a little longer.
	opTimeout = 75 * time.Second
	// purgeTimeout bounds a purge, which removes every recipe's files and waits for each job.
	purgeTimeout = 30 * time.Minute
)

// Server is the loader job. Its fields are the real paths and programs in the loader; tests point
// them elsewhere.
type Server struct {
	Queue   string // Queue
	JobDir  string // JobDir
	CopyDir string // CopyDir
	// UID and GID own every file the loader trusts: 0 and 0 (root and wheel).
	UID, GID int
	// Run runs a command, as cmdrun.Run does with the loader's fixed environment.
	Run   func(ctx context.Context, argv []string) ([]byte, int, error)
	Log   *slog.Logger
	Sleep func(time.Duration)
	// Update runs the updater on the daemon's request (OpUpdate), and Check only moves a pending
	// update on, each time the loader starts. nil refuses updates, and checks nothing.
	Update, Check func(ctx context.Context) error
	// Purge runs fleetd purge (OpPurge, OpPurgeKeepModels). nil refuses a purge.
	Purge func(ctx context.Context, keepModels bool) error
	// at is called at each point a kill could leave things half done. Tests only: one that
	// panics there is a kill.
	at func(string)
}

// NewServer is the loader as launchd starts it.
func NewServer(log *slog.Logger) *Server {
	s := &Server{Queue: Queue, JobDir: JobDir, CopyDir: CopyDir, Log: log, Sleep: time.Sleep, Run: runCommand}
	if u, err := updater.New(UpdateConfig(s.Run)); err == nil {
		s.Update, s.Check = u.Run, u.Check
	}
	return s
}

// UpdateConfig is the updater as the loader runs it: the macOS paths, each opened without
// following a link anywhere in it, root as the trusted owner, the loader's own copy refreshed at
// each commit, and launchctl to restart the daemon. Only the deadline rolls an update back: launchd
// restarts a daemon that exits, so there is no state of having given up on it to ask for.
func UpdateConfig(run func(ctx context.Context, argv []string) ([]byte, int, error)) updater.Config {
	return updater.Config{
		Paths: updater.Paths{
			Programs: ProgramDir, Update: UpdateDir, Exchange: Exchange, DevelopmentFile: DevelopmentFile, Self: CopyDir,
		},
		UID:      0,
		SelfCopy: true,
		SelfMode: BinaryMode, SelfSignedOnly: true,
		NoFollow: true,
		Restart: func(ctx context.Context) error {
			// kickstart -k kills the daemon and starts it again, on what current names now.
			out, code, err := run(ctx, []string{launchctlPath, "kickstart", "-k", "system/" + DaemonLabel})
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("launchctl kickstart exited %d: %s", code, cmdrun.Clean(out, cmdrun.MaxStderr))
			}
			return nil
		},
	}
}

var loaderEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}

func runCommand(ctx context.Context, argv []string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	return cmdrun.Run(ctx, argv, loaderEnv, "/")
}

func (s *Server) point(p string) {
	if s.at != nil {
		s.at(p)
	}
}

// Serve answers every request in the queue, oldest first, and returns once it is empty. A queue
// that is not root's alone is not read at all.
//
// The daemon, root itself, can replace any directory of the queue with a link while the loader
// works. So the queue is opened once, as an os.Root, and checked to be the directory looked at;
// req/ is opened from it the same way; and every name the loader then reads, writes, renames or
// removes is resolved through those, which refuse a link or ".." that leads out. Nothing outside
// the queue is touched however its directories change, and nothing in it is removed recursively.
func (s *Server) Serve(ctx context.Context) error {
	if s.Check != nil {
		// A pending update is committed or rolled back first, whether or not a request is waiting.
		// Its failure is logged and keeps no request from being answered.
		cctx, cancel := context.WithTimeout(ctx, opTimeout)
		if err := s.Check(cctx); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.Log.Warn("loader: checking the pending update", "err", cmdrun.Clean([]byte(err.Error()), cmdrun.MaxStderr))
		}
		cancel()
	}
	q, err := s.openQueue()
	if err != nil {
		return err
	}
	defer q.close()
	tried := map[string]bool{}
	left := map[string]bool{}
	for {
		names, err := q.pending()
		if err != nil {
			return err
		}
		names = slices.DeleteFunc(names, func(n string) bool { return left[n] })
		if len(names) == 0 {
			if len(left) != 0 {
				return fmt.Errorf("loader: left %d entries in the queue that are not files", len(left))
			}
			return nil
		}
		for _, n := range names {
			if tried[n] {
				// Answered once in this run and still there: it could not be removed.
				return fmt.Errorf("loader: request %s could not be removed", n)
			}
			tried[n] = true
			kept, err := s.handle(ctx, q, n)
			if err != nil {
				return err
			}
			if kept {
				left[n] = true
			}
		}
	}
}

// queue is the open queue: the directory itself, and req/ in it.
type queue struct {
	root, req *os.Root
}

func (q *queue) close() {
	q.req.Close()
	q.root.Close()
}

// openQueue opens the queue and req/ and checks them, and res/ and tmp/, to be directories of
// UID's alone.
func (s *Server) openQueue() (*queue, error) {
	root, err := s.openDir(s.Queue, true)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{resDir, tmpDir} {
		fi, err := root.Lstat(d)
		if err != nil {
			root.Close()
			return nil, err
		}
		if !s.ownDir(fi, true) {
			root.Close()
			return nil, fmt.Errorf("loader: %s is not a directory of root's alone (mode 0700)", filepath.Join(s.Queue, d))
		}
	}
	req, err := s.openSub(root, reqDir, true)
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("loader: %s/%s: %w", s.Queue, reqDir, err)
	}
	return &queue{root: root, req: req}, nil
}

// ownDir reports whether fi, from Lstat, is a directory (not a link) owned by UID and writable by
// it alone; private, open to it alone (mode 0700).
func (s *Server) ownDir(fi fs.FileInfo, private bool) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != s.UID {
		return false
	}
	if private {
		return fi.Mode().Perm() == 0o700
	}
	return fi.Mode().Perm()&0o022 == 0
}

// openDir opens the directory p as an os.Root and checks that what it opened is the directory
// it looked at first, with ownDir.
func (s *Server) openDir(p string, private bool) (*os.Root, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !s.ownDir(fi, private) {
		return nil, fmt.Errorf("loader: %s is not a directory of root's alone", p)
	}
	s.point("looked:" + p)
	r, err := os.OpenRoot(p)
	if err != nil {
		return nil, err
	}
	if err := s.sameDir(r, fi, private); err != nil {
		r.Close()
		return nil, fmt.Errorf("loader: %s: %w", p, err)
	}
	return r, nil
}

// openSub is openDir for the directory name in parent.
func (s *Server) openSub(parent *os.Root, name string, private bool) (*os.Root, error) {
	fi, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !s.ownDir(fi, private) {
		return nil, errors.New("not a directory of root's alone")
	}
	s.point("looked:" + name)
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if err := s.sameDir(r, fi, private); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// sameDir checks that r is the directory fi describes, and still one ownDir allows.
func (s *Server) sameDir(r *os.Root, fi fs.FileInfo, private bool) error {
	got, err := r.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(fi, got) || !s.ownDir(got, private) {
		return errors.New("changed while it was opened")
	}
	return nil
}

// pending lists req/ by time of change, oldest first, then by name.
func (q *queue) pending() ([]string, error) {
	f, err := q.req.Open(".")
	if err != nil {
		return nil, err
	}
	des, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		return nil, err
	}
	type entry struct {
		name string
		t    time.Time
	}
	var es []entry
	for _, de := range des {
		e := entry{name: de.Name()}
		if fi, err := de.Info(); err == nil {
			e.t = fi.ModTime()
		}
		es = append(es, e)
	}
	sort.Slice(es, func(i, j int) bool {
		if !es[i].t.Equal(es[j].t) {
			return es[i].t.Before(es[j].t)
		}
		return es[i].name < es[j].name
	})
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.name
	}
	return names, nil
}

// handle answers the request req/name, unless its answer is there already (a loader killed
// after it answered), and then removes it. kept is true for an entry that is left where it is:
// a directory that is not empty.
func (s *Server) handle(ctx context.Context, q *queue, name string) (kept bool, err error) {
	if !idRe.MatchString(name) {
		// Not a request the daemon wrote: it goes, so the queue empties.
		s.Log.Warn("loader: removed an entry that is not a request", "name", cmdrun.Clean([]byte(name), 64))
		return s.removeEntry(q, name)
	}
	if _, err := q.root.Lstat(resDir + "/" + name); err == nil {
		return s.removeEntry(q, name)
	}
	b, err := s.readTrusted(q.req, name, maxRequest)
	var resp Response
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil // the daemon gave up on it
	case err != nil:
		resp = Response{Refused: RefuseRequest}
	default:
		r, label, word := parseRequest(b)
		if word != "" {
			resp = Response{Refused: word}
		} else {
			s.point("read")
			timeout := opTimeout
			if r.Op == OpPurge || r.Op == OpPurgeKeepModels {
				timeout = purgeTimeout
			}
			octx, cancel := context.WithTimeout(ctx, timeout)
			resp = s.do(octx, r.Op, label)
			cancel()
			s.Log.Info("loader", "op", r.Op, "unit", r.Unit, "ok", resp.OK, "refused", resp.Refused, "err", resp.Error)
		}
	}
	s.point("acted")
	if err := s.answer(q, name, resp); err != nil {
		return false, err
	}
	s.point("answered")
	return s.removeEntry(q, name)
}

// removeEntry removes req/name with one unlink or rmdir that follows no link: a file, a link or
// an empty directory goes. A directory that is not empty is left, and logged; nothing is removed
// recursively.
func (s *Server) removeEntry(q *queue, name string) (bool, error) {
	err := q.req.Remove(name)
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	if fi, lerr := q.req.Lstat(name); lerr == nil && fi.IsDir() {
		s.Log.Warn("loader: left a directory in the queue", "name", cmdrun.Clean([]byte(name), 64))
		return true, nil
	}
	return false, err
}

func removeGone(r *os.Root, name string) error {
	if err := r.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// readTrusted reads at most max bytes of the regular file name in dir: not a link, with one
// link, owned by UID and writable by it alone. It is looked at first and then opened, and what was
// opened must be what was looked at.
func (s *Server) readTrusted(dir *os.Root, name string, max int64) ([]byte, error) {
	lfi, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&fs.ModeSymlink != 0 {
		return nil, &fs.PathError{Op: "open", Path: name, Err: syscall.ELOOP}
	}
	if !lfi.Mode().IsRegular() {
		return nil, errors.New(RefuseNotRegular)
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if word := s.trusted(f, lfi, max); word != "" {
		return nil, errors.New(word)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New(RefuseSize)
	}
	return b, nil
}

// trusted checks the file open as f, by its descriptor, and returns the word it is refused with.
// It must be the file looked at as looked.
func (s *Server) trusted(f *os.File, looked fs.FileInfo, max int64) string {
	fi, err := f.Stat()
	if err != nil {
		return RefuseNotRegular
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !fi.Mode().IsRegular() || st.Nlink != 1 || !os.SameFile(fi, looked):
		return RefuseNotRegular
	case int(st.Uid) != s.UID || int(st.Gid) != s.GID:
		return RefuseOwner
	case fi.Mode().Perm()&0o022 != 0:
		return RefuseMode
	case fi.Size() > max:
		return RefuseSize
	}
	return ""
}

// do runs one operation. Each can be run again with the same result.
func (s *Server) do(ctx context.Context, op, label string) Response {
	switch op {
	case OpLoad:
		return s.load(ctx, label)
	case OpUnload:
		return s.unload(ctx, label)
	case OpReload:
		if r := s.unload(ctx, label); !r.OK {
			return r
		}
		s.point("unloaded")
		return s.load(ctx, label)
	case OpUpdate:
		if s.Update == nil {
			return Response{Refused: RefuseNoUpdater}
		}
		// What became of the request (a refusal too) is in the result the updater writes for the
		// daemon; an error here is one of the updater's own.
		if err := s.Update(ctx); err != nil {
			return failed(err)
		}
		return Response{OK: true}
	case OpPurge, OpPurgeKeepModels:
		if s.Purge == nil {
			return Response{Refused: RefuseNoPurge}
		}
		// A purge that ends boots the loader out before it answers; one that does not, answers
		// with what failed. The request stays until it is answered, so a loader killed on the way
		// carries the purge on when launchd starts it again.
		if err := s.Purge(ctx, op == OpPurgeKeepModels); err != nil {
			return failed(err)
		}
		return Response{OK: true}
	}
	return Response{Refused: RefuseRequest}
}

func failed(err error) Response {
	return Response{Error: cmdrun.Clean([]byte(err.Error()), cmdrun.MaxStderr+256)}
}

// loaded asks launchd whether it has the job.
func (s *Server) loaded(ctx context.Context, label string) (bool, error) {
	_, code, err := s.Run(ctx, []string{launchctlPath, "print", "system/" + label})
	if code == launchctlNoService {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, errors.New("launchctl print exited " + strconv.Itoa(code))
	}
	return true, nil
}

// load loads the job unless launchd has it, from a checked copy of its property list.
func (s *Server) load(ctx context.Context, label string) Response {
	if on, err := s.loaded(ctx, label); err != nil {
		return failed(err)
	} else if on {
		return Response{OK: true}
	}
	b, err := s.readPlist(label)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Response{Refused: RefuseNoPlist}
	case errors.Is(err, syscall.ELOOP):
		return Response{Refused: RefuseSymlink}
	case err != nil && isWord(err.Error()):
		return Response{Refused: err.Error()}
	case err != nil:
		return failed(err)
	}
	canon, word := Check(b, label)
	if word != "" {
		return Response{Refused: word}
	}
	if word, err := s.checkUser(ctx, canon); word != "" || err != nil {
		if err != nil {
			return failed(err)
		}
		return Response{Refused: word}
	}
	p, err := s.writeCopy(label, canon)
	if err != nil {
		return failed(err)
	}
	s.point("copied")
	if _, _, err := s.Run(ctx, []string{launchctlPath, "bootstrap", "system", p}); err != nil {
		return failed(err)
	}
	return Response{OK: true}
}

// readPlist reads the job's property list through JobDir, opened as an os.Root and checked: a
// directory of UID's, not a link, that no one else can write.
func (s *Server) readPlist(label string) ([]byte, error) {
	jobs, err := s.openDir(s.JobDir, false)
	if err != nil {
		return nil, err
	}
	defer jobs.Close()
	return s.readTrusted(jobs, label+".plist", maxPlist)
}

// idOutRe reads what id prints for a user: its id and name, then its primary group's id and name.
var idOutRe = regexp.MustCompile(`^uid=([0-9]{1,10})\(([^()]*)\) gid=([0-9]{1,10})\(([^()]*)\)( |$)`)

// checkUser refuses a job whose user is not an account the recipe package makes: the account
// must have an id in MinAccountID..MaxAccountID, and its primary group, which must be the job's
// GroupName, an id in that range too. A job for root under another name, or for a user or a
// group of the machine's own, is refused.
func (s *Server) checkUser(ctx context.Context, canon []byte) (string, error) {
	j, err := parse(canon)
	if err != nil {
		return RefuseParse, nil
	}
	out, _, err := s.Run(ctx, []string{idPath, j.user})
	if err != nil {
		return RefuseUser, nil // no such user
	}
	m := idOutRe.FindStringSubmatch(strings.TrimSpace(string(out)))
	if m == nil || m[2] != j.user || m[4] != j.group {
		return RefuseUser, nil
	}
	for _, n := range []string{m[1], m[3]} {
		id, err := strconv.Atoi(n)
		if err != nil || id < MinAccountID || id > MaxAccountID {
			return RefuseUser, nil
		}
	}
	return "", nil
}

// unload unloads the job and waits until launchd no longer has it. A job that is not loaded is
// no error.
func (s *Server) unload(ctx context.Context, label string) Response {
	on, err := s.loaded(ctx, label)
	if err != nil {
		return failed(err)
	}
	if on {
		// bootout fails for a job that is going already; the wait below is what counts.
		_, _, berr := s.Run(ctx, []string{launchctlPath, "bootout", "system/" + label})
		for waited := time.Duration(0); ; waited += 100 * time.Millisecond {
			on, err := s.loaded(ctx, label)
			if err != nil {
				return failed(err)
			}
			if !on {
				break
			}
			if waited >= unloadWait || ctx.Err() != nil {
				if berr != nil {
					return failed(berr)
				}
				return failed(errors.New("launchd still has the job"))
			}
			s.Sleep(100 * time.Millisecond)
		}
	}
	copies, err := s.openDir(s.CopyDir, true)
	if errors.Is(err, fs.ErrNotExist) {
		return Response{OK: true}
	}
	if err != nil {
		return failed(err)
	}
	defer copies.Close()
	if err := removeGone(copies, label+".plist"); err != nil {
		return failed(err)
	}
	return Response{OK: true}
}

// writeCopy writes b, a checked property list, to CopyDir, which it makes root's alone first.
// CopyDir also holds the loader's own binary, which the installer writes; the loader removes
// only its own temporary files there.
func (s *Server) writeCopy(label string, b []byte) (string, error) {
	if err := os.Mkdir(s.CopyDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	copies, err := s.openDir(s.CopyDir, true)
	if err != nil {
		return "", err
	}
	defer copies.Close()
	// A loader killed while it wrote a copy left its temporary file.
	if f, err := copies.Open("."); err == nil {
		des, _ := f.ReadDir(-1)
		f.Close()
		for _, de := range des {
			if strings.HasPrefix(de.Name(), "."+Prefix) && de.Type().IsRegular() {
				copies.Remove(de.Name())
			}
		}
	}
	name := label + ".plist"
	if err := writeAtomic(copies, "."+label+"."+randomID(), name, b, 0o644); err != nil {
		return "", err
	}
	return filepath.Join(s.CopyDir, name), nil
}

// answer writes the response to res/name through tmp/.
func (s *Server) answer(q *queue, name string, r Response) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(q.root, tmpDir+"/"+name+".res."+randomID(), resDir+"/"+name, b, 0o600)
}

// writeAtomic writes b to tmp, a new file in r, and renames it over p in r, so p is whole or
// absent. Both names are resolved in r, which refuses a link or ".." that leads out of it.
func writeAtomic(r *os.Root, tmp, p string, b []byte, mode os.FileMode) error {
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, p)
	}
	if err != nil {
		r.Remove(tmp)
		return err
	}
	return nil
}

func randomID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// isWord reports whether w is one of the Refuse words readTrusted returns.
func isWord(w string) bool {
	switch w {
	case RefuseNotRegular, RefuseOwner, RefuseMode, RefuseSize:
		return true
	}
	return false
}
