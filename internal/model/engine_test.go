package model

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestFetchLoadsThenPresent(t *testing.T) {
	r := newRig(t)
	r.srv.models["other:1"] = fakeModel{digest: "d", size: 10}
	res, rerr := r.fetch(r.engine(), r.list(1, "plain"))
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	if res.Model != "llama:8b" || res.Present || res.Fetched != 4 || res.Uploaded != 1 || res.Skipped != 0 ||
		res.ListVersion != 1 || res.StartedMS == 0 || !slices.Equal(res.Unlisted, []string{"other:1"}) {
		t.Fatalf("%+v", res)
	}
	r.loaded()
	if s := r.staged(); len(s) != 0 {
		t.Fatalf("staging left %v", s)
	}
	// Again: present, nothing downloaded or uploaded.
	hits, puts := r.reg.total(), r.srv.puts
	res, rerr = r.fetch(r.engine(), r.list(1, "plain"))
	if rerr != nil || !res.Present || r.reg.total() != hits || r.srv.puts != puts {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	// The model is deleted behind the daemon's back: it is made again, and the weights the
	// server still holds are not downloaded again.
	delete(r.srv.models, "llama:8b")
	res, rerr = r.fetch(r.engine(), r.list(1, "plain"))
	if rerr != nil || res.Present || res.Skipped != 1 || res.Uploaded != 0 ||
		r.reg.hit("plain", hexSum(r.weight)) != 1 {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	r.loaded()
	// A newer list with the same entry: present.
	res, rerr = r.fetch(r.engine(), r.list(2, "plain"))
	if rerr != nil || !res.Present || res.ListVersion != 2 {
		t.Fatalf("%s %+v", word(rerr), res)
	}
}

func TestFetchThroughRedirects(t *testing.T) {
	for _, mode := range []string{"cdn", "redir5"} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			if res, rerr := r.fetch(r.engine(), r.list(1, mode)); rerr != nil || res.Fetched != 4 {
				t.Fatalf("%s %+v", word(rerr), res)
			}
			r.loaded()
		})
	}
}

// TestDownloadRefusals runs each download that must fail. Nothing is loaded and nothing is left
// in the staging folder.
func TestDownloadRefusals(t *testing.T) {
	for mode, want := range map[string]string{
		"redir6":  proto.ModelDownload, // more than 5 redirects
		"tohttp":  proto.ModelDownload, // a redirect to plain HTTP
		"offlist": proto.ModelDownload, // a redirect to a host the list does not allow
		"missing": proto.ModelDownload,
		"big":     proto.ModelSizeMismatch, // more bytes than pinned
		"wrong":   proto.ModelHashMismatch,
		"stall":   proto.ModelTimeout,
	} {
		t.Run(mode, func(t *testing.T) {
			r := newRig(t)
			_, rerr := r.fetch(r.engine(), r.list(1, mode))
			if word(rerr) != proto.ErrCodeFailed+"/"+want {
				t.Fatalf("got %s, want %s", word(rerr), want)
			}
			if s := r.staged(); len(s) != 0 {
				t.Fatalf("staging left %v", s)
			}
			if _, ok := r.srv.has("llama:8b"); ok || r.srv.puts != 0 {
				t.Fatal("something was loaded")
			}
			if mode == "offlist" && r.reg.hit("plain", hexSum(r.weight))+r.reg.hit("plain", hexSum(r.tmpl)) != 0 {
				t.Fatal("the host off the allow-list was reached")
			}
		})
	}
}

func TestListRefusals(t *testing.T) {
	r := newRig(t)
	mod := func(f func(*List)) []byte {
		l := r.list(1, "plain")
		f(l)
		return encodeList(t, l)
	}
	good := mod(func(*List) {})
	recipeJSON := []byte(`{"format":1,"name":"web","class":"inference","os":"linux","version":1,"values":[],"steps":[]}`)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSig := func(data []byte) json.RawMessage {
		saved := r.key
		r.key = other
		defer func() { r.key = saved }()
		return r.args(data, Namespace, "llama", "8b")
	}
	big := bytes.Repeat([]byte(" "), proto.MaxModelListBytes+1)
	cases := map[string]struct {
		raw  json.RawMessage
		want string
	}{
		"recipe namespace":   {r.args(good, recipe.Namespace, "llama", "8b"), proto.ModelBadSig},
		"other key":          {otherSig(good), proto.ModelBadSig},
		"recipe as list":     {r.args(recipeJSON, Namespace, "llama", "8b"), proto.ModelBadList},
		"too large":          {r.args(big, Namespace, "llama", "8b"), proto.ModelBadArgs},
		"name slash":         {r.args(good, Namespace, "a/b", "8b"), proto.ModelBadArgs},
		"name dots":          {r.args(good, Namespace, "a..b", "8b"), proto.ModelBadArgs},
		"name dotdot":        {r.args(good, Namespace, "..", "8b"), proto.ModelBadArgs},
		"name leading dot":   {r.args(good, Namespace, ".x", "8b"), proto.ModelBadArgs},
		"name upper":         {r.args(good, Namespace, "Llama", "8b"), proto.ModelBadArgs},
		"tag slash":          {r.args(good, Namespace, "llama", "8/b"), proto.ModelBadArgs},
		"tag other case":     {r.args(good, Namespace, "llama", "8B"), proto.ModelNotInList},
		"tag non-ascii":      {r.args(good, Namespace, "llama", "8\u212a"), proto.ModelBadArgs},
		"list tag non-ascii": {r.args(mod(func(l *List) { l.Models[0].Tag = "8\u00e9" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"case duplicate":     {r.args(mod(func(l *List) { l.Models = append(l.Models, l.Models[0]); l.Models[1].Tag = "8B" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"adapter":            {r.args(mod(func(l *List) { l.Models[0].Layers[3].MediaType = "application/vnd.ollama.image.adapter" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"two projectors": {r.args(mod(func(l *List) {
			l.Models[0].Layers[2].MediaType, l.Models[0].Layers[3].MediaType = MediaProjector, MediaProjector
		}), Namespace, "llama", "8b"), proto.ModelBadList},
		"list name upper":    {r.args(mod(func(l *List) { l.Models[0].Name = "Llama" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"tag empty":          {r.args(good, Namespace, "llama", ""), proto.ModelBadArgs},
		"unknown arg":        {json.RawMessage(`{"list":"e30=","signature":"x","name":"a","tag":"b","url":"https://x"}`), proto.ModelBadArgs},
		"not in list":        {r.args(good, Namespace, "nope", "1"), proto.ModelNotInList},
		"wrong class":        {r.args(mod(func(l *List) { l.Class = "gpu" }), Namespace, "llama", "8b"), proto.ModelWrongClass},
		"kind":               {r.args(mod(func(l *List) { l.Kind = "fleet-recipe" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"format":             {r.args(mod(func(l *List) { l.Format = 2 }), Namespace, "llama", "8b"), proto.ModelBadList},
		"http source":        {r.args(mod(func(l *List) { l.Models[0].Source = "http://" + regHost + "/plain" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"source off list":    {r.args(mod(func(l *List) { l.Models[0].Source = "https://" + evilHost + "/plain" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"source query":       {r.args(mod(func(l *List) { l.Models[0].Source += "?x=1" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"source slash":       {r.args(mod(func(l *List) { l.Models[0].Source += "/" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"source dotdot":      {r.args(mod(func(l *List) { l.Models[0].Source += "/../x" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"source userinfo":    {r.args(mod(func(l *List) { l.Models[0].Source = "https://u:p@" + regHost + "/plain" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"address host":       {r.args(mod(func(l *List) { l.AllowedHosts = append(l.AllowedHosts, "192.0.2.1") }), Namespace, "llama", "8b"), proto.ModelBadList},
		"upper host":         {r.args(mod(func(l *List) { l.AllowedHosts = append(l.AllowedHosts, "A.example.com") }), Namespace, "llama", "8b"), proto.ModelBadList},
		"no hosts":           {r.args(mod(func(l *List) { l.AllowedHosts = nil }), Namespace, "llama", "8b"), proto.ModelBadList},
		"entry name slash":   {r.args(mod(func(l *List) { l.Models[0].Name = "lib/llama" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"two templates":      {r.args(mod(func(l *List) { l.Models[0].Layers[3].MediaType = MediaTemplate }), Namespace, "llama", "8b"), proto.ModelBadList},
		"same digest twice":  {r.args(mod(func(l *List) { l.Models[0].Layers[3].Digest = l.Models[0].Layers[1].Digest }), Namespace, "llama", "8b"), proto.ModelBadList},
		"unknown media":      {r.args(mod(func(l *List) { l.Models[0].Layers[3].MediaType = "application/vnd.ollama.image.messages" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"no model layer":     {r.args(mod(func(l *List) { l.Models[0].Layers = l.Models[0].Layers[1:] }), Namespace, "llama", "8b"), proto.ModelBadList},
		"big small layer":    {r.args(mod(func(l *List) { l.Models[0].Layers[1].Size = MaxSmallLayerBytes + 1 }), Namespace, "llama", "8b"), proto.ModelBadList},
		"bad digest":         {r.args(mod(func(l *List) { l.Models[0].Layers[0].Digest = "sha256:XYZ" }), Namespace, "llama", "8b"), proto.ModelBadList},
		"over its own total": {r.args(mod(func(l *List) { l.MaxTotalBytes = 10 }), Namespace, "llama", "8b"), proto.ModelBadList},
		"duplicate entry":    {r.args(mod(func(l *List) { l.Models = append(l.Models, l.Models[0]) }), Namespace, "llama", "8b"), proto.ModelBadList},
		"version zero":       {r.args(mod(func(l *List) { l.Version = 0 }), Namespace, "llama", "8b"), proto.ModelBadList},
		"unknown field":      {r.args(bytes.Replace(good, []byte(`"format"`), []byte(`"from":"x","format"`), 1), Namespace, "llama", "8b"), proto.ModelBadList},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, rerr := r.fetchRaw(r.engine(), c.raw)
			if rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != c.want {
				t.Fatalf("got %s, want %s", word(rerr), c.want)
			}
		})
	}
	// Nothing was downloaded, nothing loaded, and no list was taken.
	if r.reg.total() != 0 || len(r.srv.models) != 0 {
		t.Fatal("a refused list reached a server")
	}
	if b, _ := r.dir.ReadModelState(); b != nil {
		t.Fatalf("state written: %s", b)
	}
	// A list's signature never checks as a recipe's either.
	data := good
	sig := signatureOf(r, data)
	if _, err := sshsig.Verify(sig, data, recipe.Namespace, []ed25519.PublicKey{r.pub}); err == nil {
		t.Fatal("a model list signature checked as a recipe signature")
	}
	if _, err := sshsig.Verify(sig, data, Namespace, []ed25519.PublicKey{r.pub}); err != nil {
		t.Fatal(err)
	}
}

func signatureOf(r *rig, data []byte) []byte {
	var a proto.ModelFetchArgs
	json.Unmarshal(r.args(data, Namespace, "llama", "8b"), &a)
	return []byte(a.Signature)
}

func TestVersionRules(t *testing.T) {
	r := newRig(t)
	if _, rerr := r.fetch(r.engine(), r.list(2, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "refused/"+proto.ModelRollback {
		t.Fatal(word(rerr))
	}
	l := r.list(2, "plain")
	l.MinFreeBytes = 1
	if _, rerr := r.fetch(r.engine(), l); word(rerr) != "refused/"+proto.ModelReused {
		t.Fatal(word(rerr))
	}
	// The same bytes again are fine.
	if res, rerr := r.fetch(r.engine(), r.list(2, "plain")); rerr != nil || !res.Present {
		t.Fatal(word(rerr))
	}
}

func TestOverTotalAndNoSpace(t *testing.T) {
	r := newRig(t)
	r.srv.models["other:1"] = fakeModel{digest: "d", size: 1<<30 - 1000}
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "refused/"+proto.ModelOverTotal {
		t.Fatal(word(rerr))
	}
	delete(r.srv.models, "other:1")
	r.free = func(int) (uint64, error) { return 100 << 10, nil } // less than the weights
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelNoSpace {
		t.Fatal(word(rerr))
	}
	r.free = func(int) (uint64, error) { return 1 << 30, nil }
	l := r.list(2, "plain")
	l.MinFreeBytes = 1 << 30 // the floor leaves nothing for a blob
	if _, rerr := r.fetch(r.engine(), l); word(rerr) != "failed/"+proto.ModelNoSpace {
		t.Fatal(word(rerr))
	}
	if r.reg.total() != 0 {
		t.Fatal("downloaded without space")
	}
	r.free = nil
	if _, rerr := r.fetch(r.engine(), r.list(3, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
}

// TestNoSpaceBeforeUpload: the model layer downloads with room for one copy, but the staged copy
// stays on disk while the model server writes its own, so the upload waits for room for a second.
func TestNoSpaceBeforeUpload(t *testing.T) {
	r := newRig(t)
	var low atomic.Bool
	r.free = func(int) (uint64, error) {
		if low.Load() {
			return 100 << 10, nil // enough for the small layers, not for the weights
		}
		return 1 << 30, nil
	}
	weights := hexSum(r.weight)
	r.hook = func(p string) {
		if p == "staged" && slices.Contains(r.staged(), weights) {
			low.Store(true)
		}
	}
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelNoSpace {
		t.Fatal(word(rerr))
	}
	if len(r.srv.blobs) != 0 {
		t.Fatalf("uploaded without room for a second copy: %d blobs", len(r.srv.blobs))
	}
	if !slices.Contains(r.staged(), weights) {
		t.Fatal("staged weights dropped")
	}
	// With room again the rerun uploads the staged copy without downloading it again.
	low.Store(false)
	r.hook = nil
	before := r.reg.total()
	res, rerr := r.fetch(r.engine(), r.list(1, "plain"))
	if rerr != nil || res.Fetched != 0 || res.Uploaded != 1 || r.reg.total() != before {
		t.Fatalf("%s %+v", word(rerr), res)
	}
}

// TestCleanupWaitsForFetch: the start-up sweep takes the model lock, so it never removes what a
// running fetch has staged.
func TestCleanupWaitsForFetch(t *testing.T) {
	r := newRig(t)
	e := r.engine()
	e.Cleanup() // makes the staging folder
	if err := os.WriteFile(filepath.Join(r.staging(), "junk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	job, rerr := e.Reserve()
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	e.Cleanup()
	if !slices.Contains(r.staged(), "junk") {
		t.Fatal("swept while a model action held the lock")
	}
	// Another engine on the same state directory, as a second daemon would be, waits too.
	r.engine().Cleanup()
	if !slices.Contains(r.staged(), "junk") {
		t.Fatal("swept while another process held the lock")
	}
	job.Release()
	e.Cleanup()
	if slices.Contains(r.staged(), "junk") {
		t.Fatal("not swept once the lock was free")
	}
}

type crash struct{ point string }

// TestCrashConverges kills the fetch at each point and runs it again from a new engine, after the
// start-up sweep, as a restarted daemon would.
func TestCrashConverges(t *testing.T) {
	for _, point := range []string{"list-saved", "download-open", "download-written", "staged", "upload-start", "uploaded", "blobs-done", "created", "saved"} {
		t.Run(point, func(t *testing.T) {
			r := newRig(t)
			r.hook = func(p string) {
				if p == point {
					panic(crash{p})
				}
			}
			func() {
				e := r.engine()
				job, rerr := e.Reserve()
				if rerr != nil {
					t.Fatal(word(rerr))
				}
				// The process dying frees its lock.
				defer job.Release()
				defer func() {
					if c, ok := recover().(crash); !ok || c.point != point {
						t.Fatalf("did not crash at %s", point)
					}
				}()
				job.Fetch(context.Background(), r.args(encodeList(t, r.list(1, "plain")), Namespace, "llama", "8b"))
			}()
			r.hook = nil
			e := r.engine()
			e.Cleanup()
			res, rerr := r.fetch(e, r.list(1, "plain"))
			if rerr != nil {
				t.Fatal(word(rerr))
			}
			r.loaded()
			if s := r.staged(); len(s) != 0 {
				t.Fatalf("staging left %v", s)
			}
			if point == "saved" && !res.Present {
				t.Fatalf("not present after a crash past the save: %+v", res)
			}
			// The weights are uploaded once however the fetch was cut.
			if r.srv.puts != 1 {
				t.Fatalf("%d uploads", r.srv.puts)
			}
		})
	}
}

func TestCleanup(t *testing.T) {
	r := newRig(t)
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	keep := hexSum(r.tmpl) // a blob of the held list
	plant := map[string][]byte{
		keep:                    r.tmpl,
		keep + ".part":          []byte("half"),
		hexSum([]byte("other")): []byte("other"),
		"junk":                  []byte("x"),
		strings.Repeat("A", 64): []byte("upper"),
	}
	for n, b := range plant {
		os.WriteFile(filepath.Join(r.staging(), n), b, 0o600)
	}
	os.Mkdir(filepath.Join(r.staging(), "dir"), 0o700)
	r.engine().Cleanup()
	if s := r.staged(); !slices.Equal(s, []string{keep, "dir"}) && !slices.Equal(s, []string{"dir", keep}) {
		t.Fatalf("left %v", s)
	}
}

// TestPlantedStaging plants links, a FIFO and a directory under the names a fetch uses. A link is
// never followed: what it points at is never read or written.
func TestPlantedStaging(t *testing.T) {
	r := newRig(t)
	w := hexSum(r.weight)
	if err := os.MkdirAll(r.staging(), 0o700); err != nil {
		t.Fatal(err)
	}
	target := outside(t, r.weight) // the right bytes, so following it would pass the check
	partTarget := outside(t, []byte("keep me"))
	os.Symlink(target, filepath.Join(r.staging(), w))
	os.Symlink(partTarget, filepath.Join(r.staging(), hexSum(r.tmpl)+".part"))
	unix.Mkfifo(filepath.Join(r.staging(), hexSum(r.system)), 0o600)
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	r.loaded()
	if r.reg.hit("plain", w) != 1 {
		t.Fatal("the linked file was used instead of a download")
	}
	if b, _ := os.ReadFile(target); !bytes.Equal(b, r.weight) {
		t.Fatal("link target changed")
	}
	if b, _ := os.ReadFile(partTarget); string(b) != "keep me" {
		t.Fatal("part link target written")
	}
	if s := r.staged(); len(s) != 0 {
		t.Fatalf("left %v", s)
	}

	// A directory under a blob's name cannot be replaced: the fetch fails without loading.
	r2 := newRig(t)
	os.MkdirAll(filepath.Join(r2.staging(), hexSum(r2.weight)), 0o700)
	if _, rerr := r2.fetch(r2.engine(), r2.list(1, "plain")); word(rerr) != "failed/"+proto.ModelIO {
		t.Fatal(word(rerr))
	}
	if _, ok := r2.srv.has("llama:8b"); ok {
		t.Fatal("loaded")
	}
	os.Remove(filepath.Join(r2.staging(), hexSum(r2.weight)))
	if _, rerr := r2.fetch(r2.engine(), r2.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
}

// TestUnsafeStagingFolder: a staging folder that is a link, a file, or open to others is refused.
func TestUnsafeStagingFolder(t *testing.T) {
	for name, setup := range map[string]func(r *rig){
		"link": func(r *rig) { os.Symlink(t.TempDir(), r.staging()) },
		"file": func(r *rig) { os.WriteFile(r.staging(), nil, 0o600) },
		"mode": func(r *rig) { os.Mkdir(r.staging(), 0o700); os.Chmod(r.staging(), 0o755) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			setup(r)
			if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "refused/"+proto.ModelStateError {
				t.Fatal(word(rerr))
			}
			if r.reg.total() != 0 {
				t.Fatal("downloaded")
			}
		})
	}
}

// TestListChangedBeforeCreate: the held list is read again before the create call; one that no
// longer checks stops the fetch.
func TestListChangedBeforeCreate(t *testing.T) {
	r := newRig(t)
	r.hook = func(p string) {
		if p != "blobs-done" {
			return
		}
		b, _ := r.dir.ReadModelState()
		var st stateFile
		json.Unmarshal(b, &st)
		st.ListHash = strings.Repeat("0", 64)
		nb, _ := json.Marshal(st)
		r.dir.WriteModelState(nb)
	}
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelListChanged {
		t.Fatal(word(rerr))
	}
	if _, ok := r.srv.has("llama:8b"); ok {
		t.Fatal("created")
	}
}

func TestBadSmallLayers(t *testing.T) {
	r := newRig(t)
	r.params = []byte(`[1,2]`)
	r.reg.add(r.params)
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelCreate {
		t.Fatal(word(rerr))
	}
	if r.srv.puts != 0 {
		t.Fatal("uploaded")
	}
}

func TestModelServerFailures(t *testing.T) {
	r := newRig(t)
	r.srv.down = true
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelServerFailed {
		t.Fatal(word(rerr))
	}
	r.srv.down = false
	// A redirect from the model server is never followed.
	r.srv.createRedirect = true
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); word(rerr) != "failed/"+proto.ModelCreate {
		t.Fatal(word(rerr))
	}
	r.srv.createRedirect = false
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
}

// TestOnlyLoopbackServer: no request leaves for anything but 127.0.0.1:11434.
func TestOnlyLoopbackServer(t *testing.T) {
	s := newServer(func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialled")
		return nil, errors.New("no")
	})
	for _, u := range []string{
		"http://example.com/api/tags", "http://127.0.0.1:11435/api/tags", "https://127.0.0.1:11434/api/tags",
		"http://u:p@127.0.0.1:11434/api/tags", "http://192.0.2.1:11434/api/tags",
	} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if _, _, err := s.send(req, 10); !errors.Is(err, errTarget) {
			t.Errorf("%s: %v", u, err)
		}
	}
	tr := s.client.Transport.(*http.Transport)
	for _, a := range [][2]string{{"tcp", "192.0.2.1:11434"}, {"tcp", "127.0.0.1:80"}, {"udp", serverAddr}, {"tcp6", "[::1]:11434"}} {
		if _, err := tr.DialContext(context.Background(), a[0], a[1]); !errors.Is(err, errTarget) {
			t.Errorf("%v: %v", a, err)
		}
	}
	if tr.Proxy != nil {
		t.Error("proxy set")
	}
}

func TestRemove(t *testing.T) {
	r := newRig(t)
	if _, rerr := r.fetch(r.engine(), r.list(1, "plain")); rerr != nil {
		t.Fatal(word(rerr))
	}
	r.srv.models["other:1"] = fakeModel{digest: "d", size: 1}
	res, rerr := r.remove(r.engine(), "llama", "8b")
	if rerr != nil || !res.Removed || res.Model != "llama:8b" || !slices.Equal(res.Unlisted, []string{"other:1"}) {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	if _, ok := r.srv.has("llama:8b"); ok {
		t.Fatal("still there")
	}
	// Gone already: removed is false, and it is no failure.
	if res, rerr = r.remove(r.engine(), "llama", "8b"); rerr != nil || res.Removed {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	// After a remove, a fetch loads it again.
	if res, rerr := r.fetch(r.engine(), r.list(1, "plain")); rerr != nil || res.Present {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	r.srv.sticky = true
	if _, rerr := r.remove(r.engine(), "llama", "8b"); word(rerr) != "failed/"+proto.ModelStillPresent {
		t.Fatal(word(rerr))
	}
	r.srv.down = true
	if _, rerr := r.remove(r.engine(), "llama", "8b"); word(rerr) != "failed/"+proto.ModelDelete {
		t.Fatal(word(rerr))
	}
	for _, bad := range []string{`{"name":"a/b","tag":"1"}`, `{"name":"a","tag":".."}`, `{"name":"a","tag":"1","x":1}`, ``} {
		job, _ := r.engine().Reserve()
		_, rerr := job.Remove(context.Background(), json.RawMessage(bad))
		job.Release()
		if word(rerr) != "refused/"+proto.ModelBadArgs {
			t.Errorf("%s: %s", bad, word(rerr))
		}
	}
}

func TestReserve(t *testing.T) {
	r := newRig(t)
	e := r.engine()
	j, rerr := e.Reserve()
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	if _, rerr := e.Reserve(); word(rerr) != proto.ErrCodeBusy+"/"+proto.ModelBusy {
		t.Fatal(word(rerr))
	}
	// Another engine on the same state directory waits for the file lock.
	if _, rerr := r.engine().Reserve(); word(rerr) != proto.ErrCodeBusy+"/"+proto.ModelBusy {
		t.Fatal(word(rerr))
	}
	j.Release()
	j.Release()
	j, rerr = r.engine().Reserve()
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	j.Release()

	off := New(Config{OwnerKeys: []ed25519.PublicKey{r.pub}, Class: "inference", Store: r.dir, Downloader: r.dl,
		Supported: func() bool { return false }})
	if _, rerr := off.Reserve(); word(rerr) != "refused/"+proto.ModelUnsupported || off.Advertise() {
		t.Fatal(word(rerr))
	}
	nokey := New(Config{Class: "inference", Store: r.dir, Downloader: r.dl, Supported: func() bool { return true }})
	if _, rerr := nokey.Reserve(); word(rerr) != "refused/"+proto.ModelNoOwnerKey || nokey.Advertise() {
		t.Fatal(word(rerr))
	}
	if !r.engine().Advertise() {
		t.Fatal("not advertised")
	}
}

// A Mac takes lists for class macos and refuses lists for another class.
func TestMacosClass(t *testing.T) {
	r := newRig(t)
	mac := func() *Engine {
		return New(Config{
			OwnerKeys: []ed25519.PublicKey{r.pub}, Class: "macos", Store: r.dir,
			Supported: func() bool { return true }, Downloader: r.dl, Dial: r.srv.dial,
			hook: r.hook, freeSpace: r.free,
		})
	}
	if !mac().Advertise() {
		t.Fatal("not advertised")
	}
	if _, rerr := r.fetch(mac(), r.list(1, "plain")); word(rerr) != "refused/"+proto.ModelWrongClass {
		t.Fatal(word(rerr))
	}
	l := r.list(1, "plain")
	l.Class = "macos"
	if _, rerr := r.fetch(mac(), l); rerr != nil {
		t.Fatal(word(rerr))
	}
}
