//go:build unix

package recipe

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
	"golang.org/x/sys/unix"
)

func TestFetchStepTimeout(t *testing.T) {
	e := NewEngine(Config{StepTimeout: time.Minute})
	put := file("/opt/fleet/web/a", "0644", "root", TemplateNone, "x")
	if got := e.stepTimeout(put); got != time.Minute {
		t.Fatalf("file.put: %v", got)
	}
	fetch := fetchStep("https://downloads.example.com/a", nil, nil)
	fetch.Fetch.Size = 10 << 30 // 10 GiB at 1 MiB/s
	if got, want := e.stepTimeout(fetch), time.Minute+10240*time.Second; got != want {
		t.Fatalf("fetch: %v, want %v", got, want)
	}
	fetch.Fetch.Unpack = &UnpackSpec{Format: FormatTarZst, Dir: treeDir, MaxEntries: 1, MaxBytes: 30 << 30}
	// The archive is read again and 30 GiB written, at 4 MiB/s.
	if got, want := e.stepTimeout(fetch), time.Minute+10240*time.Second+10240*time.Second; got != want {
		t.Fatalf("fetch and unpack: %v, want %v", got, want)
	}
	fetch.Fetch.Size = MaxFetchBytes
	if got := e.stepTimeout(fetch); got != fetchMaxStep {
		t.Fatalf("cap: %v", got)
	}
	fetch.Fetch.Size, fetch.Fetch.Unpack = 1, nil
	if got := e.stepTimeout(fetch); got != time.Minute+time.Second {
		t.Fatalf("one byte: %v", got)
	}
}

// TestFetchStall: a download that receives nothing for the stall time fails with timeout, long
// before the step's deadline, and leaves nothing behind.
func TestFetchStall(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 64<<10)
	b.files["blob"] = blob
	r := newRig(t)
	e := r.fetchEngine(b, nil)
	e.cfg.fetchStall = 200 * time.Millisecond
	e.cfg.fetchFloor = 1 // the slow download below is not under test for its rate
	start := time.Now()
	res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/stall"), blob, nil)))
	if statuses(res) != "failed:timeout" {
		t.Fatal(statuses(res))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stall noticed after %v", d)
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	// A slow download that keeps receiving is not a stall.
	res, rerr := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/slow"), blob, nil)))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("slow: %v %s", rerr, statuses(res))
	}
}

// TestFetchOwnDeadline: a file.fetch step runs past StepTimeout for as long as its declared size
// takes at the slowest rate, and no longer.
func TestFetchOwnDeadline(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 60<<10)
	b.files["blob"] = blob
	rec := fetchRecipe(1, fetchStep(b.url("/slow"), blob, nil)) // about 2 seconds

	r := newRig(t)
	e := r.fetchEngine(b, nil)
	e.cfg.StepTimeout = 300 * time.Millisecond
	e.cfg.fetchRate = int64(len(blob)) / 3 // 3 seconds for the size
	res, rerr := r.applyRecipe(e, rec)
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("within its bound: %v %s", rerr, statuses(res))
	}

	r = newRig(t)
	e = r.fetchEngine(b, nil)
	e.cfg.StepTimeout = 300 * time.Millisecond
	e.cfg.fetchRate = int64(len(blob)) // 1 second for the size: 1.3s in all
	res, _ = r.applyRecipe(e, rec)
	if statuses(res) != "failed:timeout" {
		t.Fatalf("past its bound: %s", statuses(res))
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	// Other steps keep StepTimeout.
	if got := e.stepTimeout(file("/opt/fleet/web/a", "0644", "root", TemplateNone, "x")); got != 300*time.Millisecond {
		t.Fatalf("file.put: %v", got)
	}
}

// TestUnpackOwnDeadline: the unpack shares the step's deadline, which its declared sizes set.
func TestUnpackOwnDeadline(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	r := newRig(t)
	slow := func(p string) {
		if p == "unpack-start" {
			time.Sleep(2500 * time.Millisecond)
		}
	}
	e := r.fetchEngine(b, slow)
	e.cfg.StepTimeout = time.Millisecond
	e.cfg.fetchRate, e.cfg.unpackRate = 1<<40, 1<<40 // a second each, the least a size gives
	res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz))))
	if statuses(res) != "failed:timeout" {
		t.Fatal(statuses(res))
	}
	if _, err := os.Lstat(filepath.Join(r.root, treeDir)); err == nil {
		t.Fatal("tree made")
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	// With room for its declared size, the same slow unpack finishes. The room (about 20s) is
	// wide so a loaded -race runner still finishes the 2.5s pause and the unpack inside it.
	e = r.fetchEngine(b, slow)
	e.cfg.StepTimeout = time.Millisecond
	e.cfg.fetchRate, e.cfg.unpackRate = 1<<40, int64(len(arch)+1<<20)/20
	res, rerr := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz))))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
}

func TestUnpackNoSpace(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	r := newRig(t)
	e := r.fetchEngine(b, nil)
	// Room for the archive, not for the 1 MiB the recipe says the tree may take.
	e.cfg.freeSpace = func(int) (uint64, error) { return uint64(len(arch)), nil }
	res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz))))
	if statuses(res) != "failed:no_space" {
		t.Fatal(statuses(res))
	}
	if _, err := os.Lstat(filepath.Join(r.root, treeDir)); err == nil {
		t.Fatal("tree made")
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	e.cfg.freeSpace = func(int) (uint64, error) { return 1 << 20, nil }
	if res, rerr := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))); rerr != nil {
		t.Fatalf("with room: %v %s", rerr, statuses(res))
	}
}

// applyWithin applies rec with an apply bound of timeout.
func (r *rig) applyWithin(e *Engine, rec *Recipe, timeout time.Duration) (*proto.RecipeApplyResult, *proto.ResultError) {
	r.seq++
	data, rerr := e.Apply(context.Background(), Request{Seq: r.seq, Args: r.args(encode(r.t, rec), nil), Timeout: timeout}, nil)
	if data == nil {
		return nil, rerr
	}
	var res proto.RecipeApplyResult
	if err := json.Unmarshal(data, &res); err != nil {
		r.t.Fatal(err)
	}
	return &res, rerr
}

// TestApplyBound: the apply's bound stops it between steps, and each file.fetch step adds its own
// bound to it, so a recipe that fetches can run as long as its signed sizes justify.
func TestApplyBound(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 60<<10)
	b.files["blob"] = blob
	a := file("/opt/fleet/web/a", "0644", "root", TemplateNone, "a")
	a.ID = "a"
	c := file("/opt/fleet/web/c", "0644", "root", TemplateNone, "c")
	c.ID = "c"

	r := newRig(t)
	pause := func(p string) {
		if p == "saved" {
			time.Sleep(time.Second)
		}
	}
	// The bound counts from the first step, so setup under load does not use it up.
	res, rerr := r.applyWithin(r.fetchEngine(b, pause), fetchRecipe(1, a, c), 500*time.Millisecond)
	if rerr == nil || rerr.Message != proto.RecipeInterrupted || statuses(res) != "changed" {
		t.Fatalf("no fetch: %v %s", rerr, statuses(res))
	}

	// The fetch takes about 2 seconds, far past the apply's own bound; the step after it runs.
	r = newRig(t)
	e := r.fetchEngine(b, pause)
	e.cfg.fetchRate = int64(len(blob)) / 3
	res, rerr = r.applyWithin(e, fetchRecipe(1, a, fetchStep(b.url("/slow"), blob, nil), c), 500*time.Millisecond)
	if rerr != nil || !res.Done || statuses(res) != "changed changed changed" {
		t.Fatalf("with fetch: %v %s", rerr, statuses(res))
	}
}

// TestCleanupFirstFetch: a crash in the first fetch of a file, at any point, leaves nothing behind
// once the daemon starts again, though the state does not name the file yet. A panic runs the
// step's own clean-up, which a kill does not, so the temporary names present at the crash point
// are made again before the daemon "starts".
func TestCleanupFirstFetch(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	rec := fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))
	seen := 0
	for n := 1; ; n++ {
		r := newRig(t)
		calls := 0
		var snap []string
		hook := func(p string) {
			if calls++; calls == n {
				snap = fetchTemps(r)
				panic(crash{p})
			}
		}
		crashed := func() (c bool) {
			defer func() {
				if v := recover(); v != nil {
					if _, ok := v.(crash); !ok {
						panic(v)
					}
					c = true
				}
			}()
			r.applyRecipe(r.fetchEngine(b, hook), rec)
			return false
		}()
		if !crashed {
			break
		}
		for _, p := range snap {
			full := filepath.Join(r.root, p)
			switch {
			case strings.HasSuffix(p, ".fleet-fetch"):
				if err := os.WriteFile(full, []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(p, ".fleet-unpack"):
				if err := os.MkdirAll(filepath.Join(full, "d"), 0o700); err != nil {
					t.Fatal(err)
				}
				os.WriteFile(filepath.Join(full, "d/f"), []byte("x"), 0o600)
			}
		}
		if len(fetchTemps(r)) > 0 {
			seen++
		}
		r.fetchEngine(b, nil).Cleanup()
		if l := fetchTemps(r); len(l) != 0 {
			t.Fatalf("crash %d: left %v", n, l)
		}
	}
	if seen < 2 {
		t.Fatalf("only %d crash points left anything", seen)
	}
}

// fetchTemps is leftovers without the empty directory a crash in mkdir leaves, which file.put
// leaves too and the next mkdir of that name removes.
func fetchTemps(r *rig) []string {
	var out []string
	for _, p := range r.leftovers() {
		if !strings.HasSuffix(p, ".fleet-dir") {
			out = append(out, p)
		}
	}
	return out
}

// TestCleanupSweep: the start-up sweep finds temporary names anywhere below /opt/fleet/<recipe>/,
// but enters no link, no directory others may write in, and no unpacked tree the state names.
func TestCleanupSweep(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	r := newRig(t)
	if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))); rerr != nil {
		t.Fatal(rerr)
	}
	web := filepath.Join(r.root, "opt/fleet/web")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(web, "a/b/.y.fleet-unpack/z"), 0o755))
	must(os.WriteFile(filepath.Join(web, "a/b/.x.fleet-fetch"), []byte("partial"), 0o600))
	must(os.WriteFile(filepath.Join(web, "a/b/.y.fleet-unpack/z/f"), []byte("x"), 0o600))
	must(os.WriteFile(filepath.Join(web, ".top.fleet-fetch"), []byte("partial"), 0o600))
	// Kept: behind a link, in a group-writable directory, inside the recorded tree, and a name
	// that only looks like one.
	outside := t.TempDir()
	must(os.WriteFile(filepath.Join(outside, ".o.fleet-fetch"), []byte("x"), 0o600))
	must(os.Symlink(outside, filepath.Join(web, "ln")))
	must(os.Mkdir(filepath.Join(web, "gw"), 0o755))
	must(os.Chmod(filepath.Join(web, "gw"), 0o775))
	must(os.WriteFile(filepath.Join(web, "gw/.g.fleet-fetch"), []byte("x"), 0o600))
	must(os.WriteFile(filepath.Join(r.root, treeDir, ".t.fleet-fetch"), []byte("x"), 0o600))
	must(os.WriteFile(filepath.Join(web, "a/x.fleet-fetch"), []byte("x"), 0o600))

	r.fetchEngine(b, nil).Cleanup()
	got := r.leftovers()
	want := []string{
		"opt/fleet/web/a/x.fleet-fetch",
		"opt/fleet/web/gw/.g.fleet-fetch",
		"opt/fleet/web/tree/.t.fleet-fetch",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("left %v, want %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(outside, ".o.fleet-fetch")); err != nil {
		t.Fatal("followed the link")
	}
}

// TestApplyBoundDefault: an apply given no bound gets the default one, never none.
func TestApplyBoundDefault(t *testing.T) {
	e := NewEngine(Config{StepTimeout: time.Minute})
	put := file("/opt/fleet/web/a", "0644", "root", TemplateNone, "x")
	rec := fetchRecipe(1, put)
	for _, d := range []time.Duration{0, -time.Second} {
		if got := e.applyBound(rec, d); got != applyDefaultTimeout {
			t.Fatalf("timeout %v: bound %v", d, got)
		}
	}
	if got := e.applyBound(rec, time.Hour); got != time.Hour {
		t.Fatalf("given: %v", got)
	}
	fetch := fetchStep("https://downloads.example.com/a", nil, nil)
	fetch.Fetch.Size = 1 << 30
	rec = fetchRecipe(1, put, fetch)
	if got, want := e.applyBound(rec, 0), applyDefaultTimeout+e.stepTimeout(fetch); got != want {
		t.Fatalf("with fetch: %v, want %v", got, want)
	}
	// However many steps: at most the hard cap.
	fetch.Fetch.Size = MaxFetchBytes
	many := fetchRecipe(1, fetch, fetch, fetch)
	if got := e.applyBound(many, time.Hour); got != applyMaxTotal {
		t.Fatalf("cap: %v", got)
	}
}

// TestApplyHardCap: the hard cap stops an apply even in the middle of a step whose own deadline
// is far away, and before any later step.
func TestApplyHardCap(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 60<<10)
	b.files["blob"] = blob
	c := file("/opt/fleet/web/c", "0644", "root", TemplateNone, "c")
	c.ID = "c"
	r := newRig(t)
	e := r.fetchEngine(b, nil)
	e.cfg.fetchRate = 1 // the step's own deadline is hours away
	e.cfg.applyMax = 500 * time.Millisecond
	start := time.Now()
	res, rerr := r.applyWithin(e, fetchRecipe(1, fetchStep(b.url("/slow"), blob, nil), c), time.Hour)
	if rerr == nil || statuses(res) != "failed:timeout" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	if d := time.Since(start); d > 1800*time.Millisecond {
		t.Fatalf("stopped after %v", d)
	}
	if _, err := os.Lstat(filepath.Join(r.root, "opt/fleet/web/c")); err == nil {
		t.Fatal("a step ran after the cap")
	}
}

// TestFetchFloor: a download that keeps receiving, but less than its floor in a window, fails
// with timeout though it never stalls.
func TestFetchFloor(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 60<<10)
	b.files["blob"] = blob
	r := newRig(t)
	e := r.fetchEngine(b, nil)
	e.cfg.fetchStall = 300 * time.Millisecond // /slow sends about 9 KiB in that
	e.cfg.fetchFloor = 32 << 10
	start := time.Now()
	res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/slow"), blob, nil)))
	if statuses(res) != "failed:timeout" {
		t.Fatal(statuses(res))
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("noticed after %v", d)
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
	e.cfg.fetchFloor = 4 << 10
	if res, rerr := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/slow"), blob, nil))); rerr != nil {
		t.Fatalf("above the floor: %v %s", rerr, statuses(res))
	}
}

func TestPublicAddress(t *testing.T) {
	refused := []string{
		"127.0.0.1:443", "127.1.2.3:443", "[::1]:443", "0.0.0.0:443", "[::]:443", "0.1.2.3:443",
		"10.0.0.1:443", "172.16.0.1:443", "172.31.255.255:443", "192.168.1.1:443", "[fc00::1]:443", "[fd12::1]:443",
		"169.254.169.254:443", "[fe80::1]:443", "[fe80::1%eth0]:443", "[fec0::1]:443",
		"100.64.0.1:443", "192.0.0.8:443", "198.18.0.1:443",
		"224.0.0.1:443", "[ff02::1]:443", "255.255.255.255:443",
		"[::ffff:127.0.0.1]:443", "[::ffff:10.0.0.1]:443", "[64:ff9b::a00:1]:443", "[64:ff9b::7f00:1]:443",
		"downloads.example.com:443", "", "garbage",
	}
	for _, a := range refused {
		if publicAddress(a) == nil {
			t.Errorf("%s: allowed", a)
		}
	}
	for _, a := range []string{"192.0.2.10:443", "203.0.113.5:8443", "[2001:db8::1]:443", "[64:ff9b::c000:20a]:443", "[::ffff:192.0.2.10]:443"} {
		if err := publicAddress(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// TestFetchRefusesLocal: without the test-only allowance, the loopback test server is out of
// reach, for the first request and for a redirect, and nothing is asked of it.
func TestFetchRefusesLocal(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 4<<10)
	b.files["blob"] = blob
	r := newRig(t)
	e := r.fetchEngine(b, nil)
	e.cfg.allowLocal = false
	before := b.hit("/f/blob")
	res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/blob"), blob, nil)))
	if statuses(res) != "failed:download" || b.hit("/f/blob") != before {
		t.Fatalf("%s, %d hits", statuses(res), b.hit("/f/blob")-before)
	}
	// The dial is refused before the test guard is asked, which would fail the run otherwise.
	e.cfg.dialControl = func(string, string, syscall.RawConn) error {
		t.Error("dial reached the next control")
		return errors.New("no")
	}
	if res, _ := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/blob"), blob, nil))); statuses(res) != "failed:download" {
		t.Fatal(statuses(res))
	}
	// Allowed, a redirect from the TLS server to a plain HTTP one that serves the file is still
	// refused, and the plain server is never asked.
	e = r.fetchEngine(b, nil)
	before = b.hit("/f/blob")
	res, _ = r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/tohttp"), blob, nil)))
	if statuses(res) != "failed:download" || b.hit("/f/blob") != before {
		t.Fatalf("%s, %d hits", statuses(res), b.hit("/f/blob")-before)
	}
	if res, rerr := r.applyRecipe(e, fetchRecipe(1, fetchStep(b.url("/f/blob"), blob, nil))); rerr != nil {
		t.Fatalf("allowed: %v %s", rerr, statuses(res))
	}
}

// TestOpenArchiveRecheck: the unpack opens the archive again and refuses one that is not owned by
// root, or that group or others may write, though its content is right.
func TestOpenArchiveRecheck(t *testing.T) {
	r := newRig(t)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	full := filepath.Join(r.root, blobPath)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, arch, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(arch)
	f := &FetchSpec{Path: blobPath, Size: int64(len(arch))}
	tr := &fileTree{Root: r.root, DirUID: os.Geteuid(), DirGID: os.Getegid()}
	open := func(uid int) error {
		a, err := tr.openArchive(context.Background(), f, sum, uid)
		if a != nil {
			a.Close()
		}
		return err
	}
	if err := open(os.Geteuid()); err != nil {
		t.Fatalf("good archive: %v", err)
	}
	if err := open(os.Geteuid() + 1); err != errHash {
		t.Fatalf("another owner: %v", err)
	}
	for _, m := range []os.FileMode{0o664, 0o646, 0o666} {
		os.Chmod(full, m)
		if err := open(os.Geteuid()); err != errHash {
			t.Fatalf("mode %o: %v", m, err)
		}
	}
	os.Chmod(full, 0o644)
	if err := open(os.Geteuid()); err != nil {
		t.Fatalf("mode back: %v", err)
	}
}

// TestInsideAbsoluteHop: a link met on disk while a link is followed is refused if its target is
// absolute. The archive cannot make one (absolute links are refused as they are written), so the
// tree is made by hand here.
func TestInsideAbsoluteHop(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(dir, "abs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("abs/passwd", filepath.Join(dir, "via")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("d", filepath.Join(dir, "rel")); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	x := &extractor{root: fd}
	if err := x.inside("via"); err != errArchive {
		t.Fatalf("through an absolute link: %v", err)
	}
	if err := x.inside("rel"); err != nil {
		t.Fatalf("relative link: %v", err)
	}
}
