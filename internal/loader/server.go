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
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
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
	// at is called at each point a kill could leave things half done. Tests only: one that
	// panics there is a kill.
	at func(string)
}

// NewServer is the loader as launchd starts it.
func NewServer(log *slog.Logger) *Server {
	return &Server{Queue: Queue, JobDir: JobDir, CopyDir: CopyDir, Log: log, Sleep: time.Sleep, Run: runCommand}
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
func (s *Server) Serve(ctx context.Context) error {
	for _, d := range []string{s.Queue, filepath.Join(s.Queue, reqDir), filepath.Join(s.Queue, resDir),
		filepath.Join(s.Queue, tmpDir)} {
		if err := s.privateDir(d); err != nil {
			return err
		}
	}
	tried := map[string]bool{}
	for {
		names, err := s.pending()
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return nil
		}
		for _, n := range names {
			if tried[n] {
				// Answered once in this run and still there: it could not be removed.
				return fmt.Errorf("loader: request %s could not be removed", n)
			}
			tried[n] = true
			if err := s.handle(ctx, n); err != nil {
				return err
			}
		}
	}
}

// privateDir checks that d is a directory, not a link, owned by UID and open to it alone.
func (s *Server) privateDir(d string) error {
	fi, err := os.Lstat(d)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != s.UID || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("loader: %s is not a directory of root's alone (mode 0700)", d)
	}
	return nil
}

// pending lists req/ by time of change, oldest first, then by name.
func (s *Server) pending() ([]string, error) {
	des, err := os.ReadDir(filepath.Join(s.Queue, reqDir))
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
// after it answered), and then removes it.
func (s *Server) handle(ctx context.Context, name string) error {
	req := filepath.Join(s.Queue, reqDir, name)
	if !idRe.MatchString(name) {
		// Not a request the daemon wrote: it goes, so the queue empties.
		s.Log.Warn("loader: removed an entry that is not a request", "name", cmdrun.Clean([]byte(name), 64))
		return removeRequest(req)
	}
	res := filepath.Join(s.Queue, resDir, name)
	if _, err := os.Lstat(res); err == nil {
		return removeRequest(req)
	}
	b, err := s.readTrusted(req, maxRequest)
	var resp Response
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // the daemon gave up on it
	case err != nil:
		resp = Response{Refused: RefuseRequest}
	default:
		r, label, word := parseRequest(b)
		if word != "" {
			resp = Response{Refused: word}
		} else {
			s.point("read")
			octx, cancel := context.WithTimeout(ctx, opTimeout)
			resp = s.do(octx, r.Op, label)
			cancel()
			s.Log.Info("loader", "op", r.Op, "unit", r.Unit, "ok", resp.OK, "refused", resp.Refused, "err", resp.Error)
		}
	}
	s.point("acted")
	if err := s.answer(name, resp); err != nil {
		return err
	}
	s.point("answered")
	return removeRequest(req)
}

// removeRequest removes a request, whatever it is: RemoveAll follows no link.
func removeRequest(p string) error { return os.RemoveAll(p) }

func removeGone(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// readTrusted reads at most max bytes of the regular file p, opened without following a link,
// with one link, owned by UID and writable by it alone.
func (s *Server) readTrusted(p string, max int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if word := s.trusted(f, max); word != "" {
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
func (s *Server) trusted(f *os.File, max int64) string {
	fi, err := f.Stat()
	if err != nil {
		return RefuseNotRegular
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !fi.Mode().IsRegular() || st.Nlink != 1:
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
	b, err := s.readTrusted(filepath.Join(s.JobDir, label+".plist"), maxPlist)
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

// checkUser refuses a job whose user is root under another name.
func (s *Server) checkUser(ctx context.Context, canon []byte) (string, error) {
	j, err := parse(canon)
	if err != nil {
		return RefuseParse, nil
	}
	out, _, err := s.Run(ctx, []string{idPath, "-u", j.user})
	if err != nil {
		return RefuseUser, nil // no such user
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || uid <= 0 {
		return RefuseUser, nil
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
	if err := removeGone(filepath.Join(s.CopyDir, label+".plist")); err != nil {
		return failed(err)
	}
	return Response{OK: true}
}

// writeCopy writes b, a checked property list, to CopyDir, which it makes root's alone first.
func (s *Server) writeCopy(label string, b []byte) (string, error) {
	if err := os.Mkdir(s.CopyDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	if err := s.privateDir(s.CopyDir); err != nil {
		return "", err
	}
	// A loader killed while it wrote a copy left its temporary file.
	if des, err := os.ReadDir(s.CopyDir); err == nil {
		for _, de := range des {
			if strings.HasPrefix(de.Name(), ".") {
				os.RemoveAll(filepath.Join(s.CopyDir, de.Name()))
			}
		}
	}
	p := filepath.Join(s.CopyDir, label+".plist")
	return p, writeAtomic(filepath.Join(s.CopyDir, "."+label+"."+randomID()), p, b, 0o644)
}

// answer writes the response to res/name through tmp/.
func (s *Server) answer(name string, r Response) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.Queue, tmpDir, name+".res."+randomID()), filepath.Join(s.Queue, resDir, name), b, 0o600)
}

// writeAtomic writes b to tmp, a new file, and renames it over p, so p is whole or absent.
func writeAtomic(tmp, p string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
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
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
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
