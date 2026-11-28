//go:build unix

package recipe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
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
	// With room for its declared size, the same slow unpack finishes.
	e = r.fetchEngine(b, slow)
	e.cfg.StepTimeout = time.Millisecond
	e.cfg.fetchRate, e.cfg.unpackRate = 1<<40, int64(len(arch)+1<<20)/4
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
			time.Sleep(50 * time.Millisecond)
		}
	}
	res, rerr := r.applyWithin(r.fetchEngine(b, pause), fetchRecipe(1, a, c), 20*time.Millisecond)
	if rerr == nil || rerr.Message != proto.RecipeInterrupted || statuses(res) != "changed" {
		t.Fatalf("no fetch: %v %s", rerr, statuses(res))
	}

	// The fetch takes about 2 seconds, far past the apply's own bound; the step after it runs.
	r = newRig(t)
	e := r.fetchEngine(b, pause)
	e.cfg.fetchRate = int64(len(blob)) / 3
	res, rerr = r.applyWithin(e, fetchRecipe(1, a, fetchStep(b.url("/slow"), blob, nil), c), 20*time.Millisecond)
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
