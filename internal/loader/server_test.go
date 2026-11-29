//go:build linux || darwin

package loader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/cmdrun"
)

// fakeLaunchd stands in for launchctl and id.
type fakeLaunchd struct {
	mu      sync.Mutex
	loaded  map[string][]byte // label to the property list it was loaded from
	calls   []string
	uids    map[string]string // user to what id prints
	failOn  string            // a launchctl verb that fails
	sticky  bool              // bootout leaves the job loaded
	copyDir string
	t       *testing.T
}

func (f *fakeLaunchd) run(_ context.Context, argv []string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch argv[0] {
	case idPath:
		if len(argv) != 2 {
			f.t.Errorf("id %v", argv)
		}
		if u, ok := f.uids[argv[1]]; ok {
			return []byte(u + "\n"), 0, nil
		}
		return nil, 1, &cmdrun.ExitError{Name: "id", Code: 1, Stderr: "id: " + argv[1] + ": no such user"}
	case launchctlPath:
	default:
		f.t.Errorf("ran %v", argv)
		return nil, -1, errors.New("not allowed")
	}
	verb := argv[1]
	if verb != "print" {
		f.calls = append(f.calls, strings.Join(argv[1:], " "))
	}
	if f.failOn == verb {
		return nil, 5, &cmdrun.ExitError{Name: "launchctl " + verb, Code: 5, Stderr: "Input/output error"}
	}
	switch verb {
	case "print":
		if _, ok := f.loaded[strings.TrimPrefix(argv[2], "system/")]; ok {
			return []byte("state = running\n"), 0, nil
		}
		return nil, launchctlNoService, &cmdrun.ExitError{Name: "launchctl print", Code: launchctlNoService}
	case "bootstrap":
		if len(argv) != 4 || argv[2] != "system" || filepath.Dir(argv[3]) != f.copyDir {
			f.t.Errorf("bootstrap %v", argv)
		}
		b, err := os.ReadFile(argv[3])
		if err != nil {
			f.t.Errorf("bootstrap: %v", err)
			return nil, 5, err
		}
		j, err := parse(b)
		if err != nil || filepath.Base(argv[3]) != j.label+".plist" {
			f.t.Errorf("bootstrap of %s: %v", argv[3], err)
		}
		f.loaded[j.label] = b
	case "bootout":
		if !f.sticky {
			delete(f.loaded, strings.TrimPrefix(argv[2], "system/"))
		}
	default:
		f.t.Errorf("launchctl %v", argv)
	}
	return nil, 0, nil
}

func (f *fakeLaunchd) bootstraps() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "bootstrap ") {
			n++
		}
	}
	return n
}

// webID is what id prints for the account a recipe made.
const webID = "uid=401(fleet-web) gid=401(fleet-web) groups=401(fleet-web),12(everyone),61(localaccounts)"

type rig struct {
	srv  *Server
	fake *fakeLaunchd
	dir  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	q := filepath.Join(dir, "queue")
	for _, d := range []string{q, filepath.Join(q, reqDir), filepath.Join(q, resDir), filepath.Join(q, tmpDir)} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	jobs := filepath.Join(dir, "LaunchDaemons")
	if err := os.Mkdir(jobs, 0o755); err != nil {
		t.Fatal(err)
	}
	// The group a new file here gets stands in for wheel.
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(probe)
	gid := int(fi.Sys().(*syscall.Stat_t).Gid)
	copies := filepath.Join(dir, "copies")
	fake := &fakeLaunchd{loaded: map[string][]byte{}, uids: map[string]string{"fleet-web": webID}, copyDir: copies, t: t}
	srv := &Server{Queue: q, JobDir: jobs, CopyDir: copies, UID: os.Getuid(), GID: gid, Run: fake.run,
		Log: slog.New(slog.DiscardHandler), Sleep: func(time.Duration) {}}
	return &rig{srv: srv, fake: fake, dir: dir}
}

func (r *rig) plistPath() string { return filepath.Join(r.srv.JobDir, testLabel+".plist") }

func (r *rig) writePlist(t *testing.T, b []byte) {
	t.Helper()
	if err := os.WriteFile(r.plistPath(), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// ask puts a request in the queue, serves it and returns the answer, which it removes.
func (r *rig) ask(t *testing.T, op, unit string) Response {
	t.Helper()
	b, _ := json.Marshal(Request{Op: op, Unit: unit})
	id := r.put(t, b)
	if err := r.srv.Serve(context.Background()); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return r.take(t, id)
}

func (r *rig) put(t *testing.T, b []byte) string {
	t.Helper()
	id := randomID()
	q, err := os.OpenRoot(r.srv.Queue)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err := writeAtomic(q, tmpDir+"/"+id, reqDir+"/"+id, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return id
}

func (r *rig) take(t *testing.T, id string) Response {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(r.srv.Queue, reqDir, id)); err == nil {
		t.Fatal("request left in the queue")
	}
	q, err := os.OpenRoot(r.srv.Queue)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	resp, err := readResponse(q, resDir+"/"+id)
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	q.Remove(resDir + "/" + id)
	return resp
}

func TestServeLoadUnload(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	if resp := r.ask(t, OpLoad, "fleet-web.service"); !resp.OK {
		t.Fatalf("load %+v", resp)
	}
	copyPath := filepath.Join(r.srv.CopyDir, testLabel+".plist")
	if string(r.fake.loaded[testLabel]) != string(render(goodJob())) {
		t.Fatal("loaded something other than the checked copy")
	}
	if fi, err := os.Lstat(r.srv.CopyDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("copy dir %v %v", fi, err)
	}
	// Loaded already: nothing to do.
	if resp := r.ask(t, OpLoad, "fleet-web.service"); !resp.OK || r.fake.bootstraps() != 1 {
		t.Fatalf("load again %+v %v", resp, r.fake.calls)
	}
	// Reload: out, then in again, from the property list as it is now.
	j := goodJob()
	j.env = append(j.env, [2]string{"NEW", "1"})
	r.writePlist(t, render(j))
	if resp := r.ask(t, OpReload, "fleet-web.service"); !resp.OK || r.fake.bootstraps() != 2 ||
		string(r.fake.loaded[testLabel]) != string(render(j)) {
		t.Fatalf("reload %+v %v", resp, r.fake.calls)
	}
	if resp := r.ask(t, OpUnload, "fleet-web.service"); !resp.OK || len(r.fake.loaded) != 0 {
		t.Fatalf("unload %+v", resp)
	}
	if _, err := os.Lstat(copyPath); err == nil {
		t.Fatal("copy left after unload")
	}
	// Not loaded: nothing to do, even with no property list.
	os.Remove(r.plistPath())
	if resp := r.ask(t, OpUnload, "fleet-web.service"); !resp.OK {
		t.Fatalf("unload again %+v", resp)
	}
	if fmt.Sprint(r.fake.calls) != fmt.Sprint([]string{
		"bootstrap system " + copyPath, "bootout system/" + testLabel, "bootstrap system " + copyPath, "bootout system/" + testLabel,
	}) {
		t.Fatalf("calls %v", r.fake.calls)
	}
}

// The daemon changes the property list after the loader read it: launchd loads what was checked.
func TestServeLoadsWhatItChecked(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	r.srv.at = func(p string) {
		if p == "copied" {
			bad := goodJob()
			bad.user, bad.group = "root", "root"
			os.WriteFile(r.plistPath(), render(bad), 0o644)
		}
	}
	if resp := r.ask(t, OpLoad, "fleet-web.service"); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	if j, err := parse(r.fake.loaded[testLabel]); err != nil || j.user != "fleet-web" {
		t.Fatalf("loaded %v %v", j, err)
	}
}

func TestServeRefuses(t *testing.T) {
	good := render(goodJob())
	for name, c := range map[string]struct {
		setup func(*testing.T, *rig)
		op    string
		unit  string
		word  string
	}{
		"no plist":     {func(*testing.T, *rig) {}, OpLoad, "fleet-web.service", RefuseNoPlist},
		"bad unit":     {nil, OpLoad, "../../etc/passwd", RefuseUnit},
		"own label":    {nil, OpUnload, "fleetd.service", RefuseOwnLabel},
		"loader label": {nil, OpLoad, "fleetd-loader.service", RefuseOwnLabel},
		"bad op":       {nil, "exec", "fleet-web.service", RefuseRequest},
		"bad plist":    {func(t *testing.T, r *rig) { r.writePlist(t, []byte("<plist>")) }, OpLoad, "fleet-web.service", RefuseParse},
		"plist for other label": {func(t *testing.T, r *rig) {
			j := goodJob()
			j.label = "xyz.privatehosting.fleet-other"
			r.writePlist(t, render(j))
		}, OpLoad, "fleet-web.service", RefuseLabel},
		"symlink": {func(t *testing.T, r *rig) {
			target := filepath.Join(r.dir, "elsewhere.plist")
			os.WriteFile(target, good, 0o644)
			if err := os.Symlink(target, r.plistPath()); err != nil {
				t.Fatal(err)
			}
		}, OpLoad, "fleet-web.service", RefuseSymlink},
		"directory": {func(t *testing.T, r *rig) { os.Mkdir(r.plistPath(), 0o755) }, OpLoad, "fleet-web.service", RefuseNotRegular},
		"fifo": {func(t *testing.T, r *rig) {
			if err := syscall.Mkfifo(r.plistPath(), 0o644); err != nil {
				t.Fatal(err)
			}
		}, OpLoad, "fleet-web.service", RefuseNotRegular},
		"hard link": {func(t *testing.T, r *rig) {
			r.writePlist(t, good)
			if err := os.Link(r.plistPath(), filepath.Join(r.dir, "other")); err != nil {
				t.Fatal(err)
			}
		}, OpLoad, "fleet-web.service", RefuseNotRegular},
		"group writable": {func(t *testing.T, r *rig) { r.writePlist(t, good); os.Chmod(r.plistPath(), 0o664) }, OpLoad, "fleet-web.service", RefuseMode},
		"other writable": {func(t *testing.T, r *rig) { r.writePlist(t, good); os.Chmod(r.plistPath(), 0o646) }, OpLoad, "fleet-web.service", RefuseMode},
		"too big": {func(t *testing.T, r *rig) {
			r.writePlist(t, append(append([]byte{}, good...), strings.Repeat(" ", maxPlist)...))
		}, OpLoad, "fleet-web.service", RefuseSize},
		"user is root":   {userID("uid=0(fleet-web) gid=401(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"group is wheel": {userID("uid=401(fleet-web) gid=0(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"a person's id":  {userID("uid=501(fleet-web) gid=501(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"below range":    {userID("uid=399(fleet-web) gid=401(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"above range":    {userID("uid=401(fleet-web) gid=500(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"other group":    {userID("uid=401(fleet-web) gid=20(staff)"), OpLoad, "fleet-web.service", RefuseUser},
		"named group":    {userID("uid=401(fleet-web) gid=402(fleet-web-x)"), OpLoad, "fleet-web.service", RefuseUser},
		"other name":     {userID("uid=401(daemon) gid=401(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
		"no group name":  {userID("uid=401(fleet-web) gid=401"), OpLoad, "fleet-web.service", RefuseUser},
		"no such user":   {func(t *testing.T, r *rig) { r.writePlist(t, good); delete(r.fake.uids, "fleet-web") }, OpLoad, "fleet-web.service", RefuseUser},
		"odd id":         {userID("x"), OpLoad, "fleet-web.service", RefuseUser},
		"huge id":        {userID("uid=99999999999999999999(fleet-web) gid=401(fleet-web)"), OpLoad, "fleet-web.service", RefuseUser},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			if c.setup != nil {
				c.setup(t, r)
			}
			resp := r.ask(t, c.op, c.unit)
			if resp.OK || resp.Refused != c.word || resp.Error != "" {
				t.Fatalf("%+v, want %s", resp, c.word)
			}
			if r.fake.bootstraps() != 0 || len(r.fake.loaded) != 0 {
				t.Fatalf("loaded: %v", r.fake.calls)
			}
		})
	}
}

// userID has id print out for fleet-web.
func userID(out string) func(*testing.T, *rig) {
	return func(t *testing.T, r *rig) {
		r.writePlist(t, render(goodJob()))
		r.fake.uids["fleet-web"] = out
	}
}

// A file of another user's is refused, a request as well as a property list. (The rig cannot
// chown, so it moves the owner the loader trusts instead.)
func TestTrustedOwner(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	jobs, err := os.OpenRoot(r.srv.JobDir)
	if err != nil {
		t.Fatal(err)
	}
	defer jobs.Close()
	name := testLabel + ".plist"
	r.srv.UID++
	if _, err := r.srv.readTrusted(jobs, name, maxPlist); err == nil || err.Error() != RefuseOwner {
		t.Fatalf("%v", err)
	}
	r.srv.UID--
	r.srv.GID++
	if _, err := r.srv.readTrusted(jobs, name, maxPlist); err == nil || err.Error() != RefuseOwner {
		t.Fatalf("%v", err)
	}
	r.srv.GID--
	// Nor is a queue of another user's read at all.
	r.srv.UID++
	r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
	if err := r.srv.Serve(context.Background()); err == nil || r.fake.bootstraps() != 0 {
		t.Fatalf("served a queue of another user's: %v", err)
	}
}

// A queue directory open to others is not read.
func TestServeQueueMode(t *testing.T) {
	for _, d := range []string{"", reqDir, resDir, tmpDir} {
		r := newRig(t)
		r.writePlist(t, render(goodJob()))
		r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
		if err := os.Chmod(filepath.Join(r.srv.Queue, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := r.srv.Serve(context.Background()); err == nil || r.fake.bootstraps() != 0 {
			t.Fatalf("%q: %v", d, err)
		}
	}
	// Nor is a link in its place.
	r := newRig(t)
	res := filepath.Join(r.srv.Queue, resDir)
	os.Remove(res)
	os.Mkdir(filepath.Join(r.dir, "res"), 0o700)
	os.Symlink(filepath.Join(r.dir, "res"), res)
	if err := r.srv.Serve(context.Background()); err == nil {
		t.Fatal("served through a link")
	}
}

// snapshot lists every file under dir with its mode and contents.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "%s %v", p, fi.Mode())
		if fi.Mode().IsRegular() {
			c, _ := os.ReadFile(p)
			fmt.Fprintf(&b, " %q", c)
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The daemon, root itself, swaps a directory of the queue, or the queue itself, or the
// directories the loader reads from and writes to, for a link to a folder it may not touch, at
// every point while a request is handled. Nothing in that folder is read, written or removed:
// what it holds has the names the loader would use, so a write or remove through the link would
// show.
func TestServeSwapped(t *testing.T) {
	points := []string{"before", "looked", "read", "copied", "acted", "answered"}
	for _, target := range []string{"queue", reqDir, resDir, tmpDir, "jobs", "copies"} {
		for _, point := range points {
			t.Run(target+"/"+point, func(t *testing.T) {
				r := newRig(t)
				r.writePlist(t, render(goodJob()))
				b, _ := json.Marshal(Request{Op: OpLoad, Unit: "fleet-web.service"})
				id := r.put(t, b)
				// The folder the daemon may not touch, laid out like the queue, the job
				// directory and the copies, with a request of its own.
				outside := filepath.Join(r.dir, "Users")
				for _, d := range []string{reqDir, resDir, tmpDir} {
					os.MkdirAll(filepath.Join(outside, d, id), 0o700)
					os.WriteFile(filepath.Join(outside, d, id, "keep"), []byte("x"), 0o600)
					os.WriteFile(filepath.Join(outside, d, randomID()), b, 0o600)
				}
				os.WriteFile(filepath.Join(outside, id), b, 0o600)
				os.WriteFile(filepath.Join(outside, testLabel+".plist"), render(goodJob()), 0o644)
				os.WriteFile(filepath.Join(outside, "."+testLabel+".tmp"), []byte("x"), 0o600)
				os.Chmod(outside, 0o700)
				before := snapshot(t, outside)

				var p string
				switch target {
				case "queue":
					p = r.srv.Queue
				case "jobs":
					p = r.srv.JobDir
				case "copies":
					p = r.srv.CopyDir
					os.Mkdir(p, 0o700)
				default:
					p = filepath.Join(r.srv.Queue, target)
				}
				swapped := false
				swap := func() {
					if swapped {
						return
					}
					swapped = true
					if err := os.Rename(p, p+".old"); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, p); err != nil {
						t.Fatal(err)
					}
				}
				look := "looked:" + p
				if target == reqDir {
					look = "looked:" + reqDir
				}
				r.srv.at = func(at string) {
					if at == point || (point == "looked" && at == look) {
						swap()
					}
				}
				if point == "before" {
					swap()
				}
				err := r.srv.Serve(context.Background())
				if after := snapshot(t, outside); after != before {
					t.Fatalf("outside changed:\n%s\nwas\n%s", after, before)
				}
				if !swapped {
					// res/ and tmp/ are looked at, not opened: they are swapped before or after.
					if point != "looked" || (target != resDir && target != tmpDir) {
						t.Fatal("never swapped")
					}
					return
				}
				// Whatever was loaded came from the checked copy in the real directory, never from
				// the folder outside.
				for _, c := range r.fake.calls {
					if strings.Contains(c, outside) {
						t.Fatalf("launchctl %s", c)
					}
				}
				_ = err
			})
		}
	}
}

// Requests that are not what the daemon writes are refused or removed, and the queue empties.
func TestServeBadRequests(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	req := filepath.Join(r.srv.Queue, reqDir)
	// Not a request name: removed with no answer, whatever it is.
	os.WriteFile(filepath.Join(req, "not-an-id"), []byte(`{"op":"load","unit":"fleet-web.service"}`), 0o600)
	os.Mkdir(filepath.Join(req, "a-directory"), 0o700)
	os.Symlink("/", filepath.Join(req, "a-link"))
	// Request names that are not plain requests: answered with a refusal.
	link := randomID()
	os.WriteFile(filepath.Join(r.dir, "target"), []byte(`{"op":"load","unit":"fleet-web.service"}`), 0o600)
	os.Symlink(filepath.Join(r.dir, "target"), filepath.Join(req, link))
	dir := randomID()
	os.Mkdir(filepath.Join(req, dir), 0o700)
	writable := r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
	os.Chmod(filepath.Join(req, writable), 0o622)
	garbage := r.put(t, []byte("\x00\xff{"))
	big := r.put(t, []byte(`{"op":"load","unit":"`+strings.Repeat("a", 2*maxRequest)+`"}`))
	if err := r.srv.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if des, _ := os.ReadDir(req); len(des) != 0 {
		t.Fatalf("left %v", des)
	}
	for _, id := range []string{link, dir, writable, garbage, big} {
		if resp := r.take(t, id); resp.Refused != RefuseRequest {
			t.Fatalf("%+v", resp)
		}
	}
	if des, _ := os.ReadDir(filepath.Join(r.srv.Queue, resDir)); len(des) != 0 || r.fake.bootstraps() != 0 {
		t.Fatalf("answers %v, calls %v", des, r.fake.calls)
	}
	if _, err := os.Lstat(filepath.Join(r.dir, "target")); err != nil {
		t.Fatal("removed what a link pointed to")
	}
}

// A directory in req/ that is not empty is left as it is, with what is in it, and logged: the
// loader removes nothing recursively. The requests beside it are still answered.
func TestServeLeavesDirectories(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	req := filepath.Join(r.srv.Queue, reqDir)
	for _, n := range []string{randomID(), "not-an-id"} {
		os.Mkdir(filepath.Join(req, n), 0o700)
		os.WriteFile(filepath.Join(req, n, "keep"), []byte("x"), 0o600)
	}
	before := snapshot(t, req)
	id := r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
	if err := r.srv.Serve(context.Background()); err == nil || !strings.Contains(err.Error(), "left 2 entries") {
		t.Fatalf("%v", err)
	}
	if resp := r.take(t, id); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	if after := snapshot(t, req); after != before {
		t.Fatalf("req changed:\n%s\nwas\n%s", after, before)
	}
}

// launchctl failures come back as errors with what launchctl wrote, cut short.
func TestServeLaunchctlFails(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	r.fake.failOn = "bootstrap"
	if resp := r.ask(t, OpLoad, "fleet-web.service"); resp.OK || resp.Refused != "" ||
		resp.Error != "launchctl bootstrap exited 5: Input/output error" {
		t.Fatalf("%+v", resp)
	}
	r.fake.failOn = ""
	if resp := r.ask(t, OpLoad, "fleet-web.service"); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	// A job launchd will not let go of: the unload waits, bounded, and fails.
	r.fake.sticky = true
	slept := time.Duration(0)
	r.srv.Sleep = func(d time.Duration) { slept += d }
	if resp := r.ask(t, OpUnload, "fleet-web.service"); resp.OK || !strings.Contains(resp.Error, "launchd still has the job") ||
		slept < unloadWait || slept > unloadWait+time.Second {
		t.Fatalf("%+v after %v", resp, slept)
	}
	// One it lets go of after a while.
	n := 0
	r.srv.Sleep = func(time.Duration) {
		if n++; n == 3 {
			r.fake.sticky = false
			delete(r.fake.loaded, testLabel)
		}
	}
	if resp := r.ask(t, OpReload, "fleet-web.service"); !resp.OK || n != 3 {
		t.Fatalf("%+v %d", resp, n)
	}
	r.fake.failOn = "print"
	if resp := r.ask(t, OpLoad, "fleet-web.service"); resp.OK || !strings.Contains(resp.Error, "launchctl print exited 5") {
		t.Fatalf("%+v", resp)
	}
}

// A loader killed at any point is started again by launchd for the request still in the queue,
// and finishes it: the job ends loaded, once, and the daemon gets one answer. A reload that was
// done but not answered is done again: one more restart, the same end.
func TestServeKilled(t *testing.T) {
	for _, op := range []string{OpLoad, OpReload} {
		for _, point := range []string{"read", "unloaded", "copied", "acted", "answered"} {
			t.Run(op+"/"+point, func(t *testing.T) {
				r := newRig(t)
				r.writePlist(t, render(goodJob()))
				if op == OpReload {
					if resp := r.ask(t, OpLoad, "fleet-web.service"); !resp.OK {
						t.Fatal(resp)
					}
				}
				before := r.fake.bootstraps()
				b, _ := json.Marshal(Request{Op: op, Unit: "fleet-web.service"})
				id := r.put(t, b)
				hit := false
				r.srv.at = func(p string) {
					if p == point && !hit {
						hit = true
						panic("killed")
					}
				}
				func() {
					defer func() { recover() }()
					r.srv.Serve(context.Background())
				}()
				if !hit {
					if op == OpLoad && point == "unloaded" {
						return
					}
					t.Fatalf("never reached %s", point)
				}
				// The request is still there for launchd to start the loader again.
				if _, err := os.Lstat(filepath.Join(r.srv.Queue, reqDir, id)); err != nil {
					t.Fatalf("request gone: %v", err)
				}
				if err := r.srv.Serve(context.Background()); err != nil {
					t.Fatal(err)
				}
				if resp := r.take(t, id); !resp.OK {
					t.Fatalf("%+v", resp)
				}
				want := 1
				if op == OpReload && point == "acted" {
					want = 2
				}
				if n := r.fake.bootstraps() - before; n != want || len(r.fake.loaded) != 1 {
					t.Fatalf("%d bootstraps: %v", n, r.fake.calls)
				}
				// No temporary file of the killed loader outlives the next copy.
				if des, _ := os.ReadDir(r.srv.CopyDir); len(des) != 1 {
					t.Fatalf("copies %v", des)
				}
			})
		}
	}
}

func (r *rig) client() *Client {
	plist := filepath.Join(r.dir, "loader.plist")
	os.WriteFile(plist, nil, 0o644)
	return &Client{Queue: r.srv.Queue, Plist: plist, Timeout: time.Second,
		Sleep: func(time.Duration) { r.srv.Serve(context.Background()) }}
}

func TestClient(t *testing.T) {
	r := newRig(t)
	c := r.client()
	ctx := context.Background()
	if !c.Present() {
		t.Fatal("not present")
	}
	r.writePlist(t, render(goodJob()))
	if err := c.Do(ctx, OpLoad, "fleet-web.service"); err != nil || len(r.fake.loaded) != 1 {
		t.Fatal(err)
	}
	if err := c.Do(ctx, OpUnload, "fleet-web.service"); err != nil || len(r.fake.loaded) != 0 {
		t.Fatal(err)
	}
	os.Remove(r.plistPath())
	err := c.Do(ctx, OpLoad, "fleet-web.service")
	var re *RefusedError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &re) || re.Word != RefuseNoPlist ||
		err.Error() != "loader refused to load fleet-web.service: no_plist" {
		t.Fatalf("%v", err)
	}
	r.writePlist(t, render(goodJob()))
	r.fake.failOn = "bootstrap"
	if err := c.Do(ctx, OpLoad, "fleet-web.service"); err == nil || errors.Is(err, ErrRefused) ||
		err.Error() != "loader: load fleet-web.service: launchctl bootstrap exited 5: Input/output error" {
		t.Fatalf("%v", err)
	}
	// The queue is empty after every request.
	for _, d := range []string{reqDir, resDir, tmpDir} {
		if des, _ := os.ReadDir(filepath.Join(r.srv.Queue, d)); len(des) != 0 {
			t.Fatalf("%s: %v", d, des)
		}
	}
}

func TestClientMissing(t *testing.T) {
	r := newRig(t)
	c := r.client()
	os.Remove(c.Plist)
	if c.Present() || !errors.Is(c.Do(context.Background(), OpLoad, "fleet-web.service"), ErrMissing) {
		t.Fatal("present with no property list")
	}
	c = r.client()
	os.Remove(filepath.Join(r.srv.Queue, tmpDir))
	if c.Present() || !errors.Is(c.Do(context.Background(), OpLoad, "fleet-web.service"), ErrMissing) {
		t.Fatal("present with no queue")
	}
}

// No loader runs: the client gives up in time, sleeping between looks, and leaves nothing.
func TestClientTimeout(t *testing.T) {
	r := newRig(t)
	c := r.client()
	c.Timeout = 300 * time.Millisecond
	var sleeps []time.Duration
	c.Sleep = func(d time.Duration) { sleeps = append(sleeps, d); time.Sleep(d) }
	start := time.Now()
	err := c.Do(context.Background(), OpLoad, "fleet-web.service")
	if !errors.Is(err, ErrTimeout) || time.Since(start) > 2*time.Second || len(sleeps) == 0 || len(sleeps) > 10 {
		t.Fatalf("%v after %v, %v", err, time.Since(start), sleeps)
	}
	for i := 1; i < len(sleeps); i++ {
		if sleeps[i] < sleeps[i-1] || sleeps[i] > 500*time.Millisecond {
			t.Fatalf("sleeps %v", sleeps)
		}
	}
	if des, _ := os.ReadDir(filepath.Join(r.srv.Queue, reqDir)); len(des) != 0 {
		t.Fatalf("left %v", des)
	}
	// A context that ends first ends the wait too.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.Timeout = time.Hour
	if err := c.Do(ctx, OpLoad, "fleet-web.service"); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
}

// What a daemon killed while it waited left is removed before the next request, and a late
// answer to it is not taken for this one's.
func TestClientSweeps(t *testing.T) {
	r := newRig(t)
	r.writePlist(t, render(goodJob()))
	c := r.client()
	q := r.srv.Queue
	old := r.put(t, []byte(`{"op":"unload","unit":"fleet-web.service"}`))
	os.WriteFile(filepath.Join(q, resDir, randomID()), []byte(`{"ok":false,"refused":"bad_unit"}`), 0o600)
	os.WriteFile(filepath.Join(q, tmpDir, randomID()), []byte("half"), 0o600)
	os.Mkdir(filepath.Join(q, tmpDir, "dir"), 0o700)
	if err := c.Do(context.Background(), OpLoad, "fleet-web.service"); err != nil {
		t.Fatal(err)
	}
	if len(r.fake.loaded) != 1 || strings.Contains(fmt.Sprint(r.fake.calls), "bootout") {
		t.Fatalf("calls %v", r.fake.calls)
	}
	for _, d := range []string{reqDir, resDir, tmpDir} {
		if des, _ := os.ReadDir(filepath.Join(q, d)); len(des) != 0 {
			t.Fatalf("%s: %v", d, des)
		}
	}
	_ = old
}

// An answer that is not one is an error, not a success.
func TestClientBadAnswer(t *testing.T) {
	for _, ans := range []string{"", "{", `{}`, `{"ok":false}`, strings.Repeat(" ", maxResponse+1)} {
		r := newRig(t)
		c := r.client()
		c.Sleep = func(time.Duration) {
			des, _ := os.ReadDir(filepath.Join(r.srv.Queue, reqDir))
			for _, de := range des {
				os.WriteFile(filepath.Join(r.srv.Queue, resDir, de.Name()), []byte(ans), 0o600)
			}
		}
		if err := c.Do(context.Background(), OpLoad, "fleet-web.service"); err == nil || errors.Is(err, ErrRefused) {
			t.Fatalf("%.20q: %v", ans, err)
		}
	}
}
