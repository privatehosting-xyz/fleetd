//go:build unix

package recipe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
	"golang.org/x/sys/unix"
)

// blobServer is a local HTTPS server: the only one these tests ever reach.
type blobServer struct {
	srv   *httptest.Server
	plain *httptest.Server // the same files over plain HTTP
	mu    sync.Mutex
	hits  map[string]int
	files map[string][]byte
	sent  int64 // bytes /endless wrote
}

func newBlobServer(t *testing.T, tlsCfg *tls.Config) *blobServer {
	b := &blobServer{hits: map[string]int{}, files: map[string][]byte{}}
	b.srv = httptest.NewUnstartedServer(http.HandlerFunc(b.serve))
	b.srv.TLS = tlsCfg
	b.srv.StartTLS()
	t.Cleanup(b.srv.Close)
	b.plain = httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(b.plain.Close)
	return b
}

func (b *blobServer) url(p string) string { return b.srv.URL + p }

func (b *blobServer) hit(p string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hits[p]
}

func (b *blobServer) serve(w http.ResponseWriter, req *http.Request) {
	b.mu.Lock()
	b.hits[req.URL.Path]++
	data := b.files[strings.TrimPrefix(req.URL.Path, "/f/")]
	blob := b.files["blob"]
	b.mu.Unlock()
	host := req.Host
	switch p := req.URL.Path; {
	case strings.HasPrefix(p, "/f/"):
		if data == nil {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
	case strings.HasPrefix(p, "/redir/"):
		n, _ := strconv.Atoi(strings.TrimPrefix(p, "/redir/"))
		if n == 0 {
			http.Redirect(w, req, "/f/blob", http.StatusFound)
			return
		}
		http.Redirect(w, req, fmt.Sprintf("/redir/%d", n-1), http.StatusFound)
	case p == "/tohttp":
		// To a listener that really serves the file over plain HTTP.
		http.Redirect(w, req, b.plain.URL+"/f/blob", http.StatusFound)
	case p == "/userinfo":
		http.Redirect(w, req, "https://user:secret@"+host+"/f/blob", http.StatusFound)
	case p == "/badlen":
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)+1))
		w.Write(blob)
	case p == "/gzip":
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		w.Write(blob)
	case p == "/short":
		w.Write(blob[:len(blob)/2])
		w.(http.Flusher).Flush()
	case p == "/stall":
		// Half the file, then nothing until the client gives up.
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		w.Write(blob[:len(blob)/2])
		w.(http.Flusher).Flush()
		select {
		case <-req.Context().Done():
		case <-time.After(10 * time.Second):
		}
	case p == "/slow":
		// The whole file in 20 pieces, 100ms apart: slow, but never stalled.
		w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
		step := (len(blob) + 19) / 20
		for i := 0; i < len(blob); i += step {
			if _, err := w.Write(blob[i:min(i+step, len(blob))]); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-req.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	case p == "/endless":
		// No length, and more than any recipe here asks for; the client must stop by itself.
		chunk := bytes.Repeat([]byte("x"), 64<<10)
		for i := 0; i < 1024; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			b.mu.Lock()
			b.sent += int64(len(chunk))
			b.mu.Unlock()
			w.(http.Flusher).Flush()
		}
	default:
		http.NotFound(w, req)
	}
}

func (b *blobServer) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(b.srv.Certificate())
	return pool
}

// fetchEngine is the rig's engine set up to trust only srv's certificate and to reach only
// loopback.
func (r *rig) fetchEngine(b *blobServer, hook func(string)) *Engine {
	e := r.engine(hook)
	e.cfg.fetchRoots = b.roots()
	e.cfg.dialControl = testguard.Control
	e.cfg.allowLocal = true
	return e
}

const blobPath = "/opt/fleet/web/blobs/blob"

func fetchStep(url string, content []byte, unpack *UnpackSpec) Step {
	return Step{ID: "fetch", Action: ActFileFetch, Fetch: &FetchSpec{
		URL: url, SHA256: sumBytes(content), Size: int64(len(content)), Path: blobPath, Mode: "0644", Owner: "root",
		Unpack: unpack,
	}}
}

func sumBytes(b []byte) string { return sum(string(b)) }

func fetchRecipe(version int, steps ...Step) *Recipe {
	return &Recipe{Format: 1, Name: "web", Class: "gpu", OS: runtime.GOOS, Version: version, Values: []ValueDecl{}, Steps: steps}
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// leftovers lists the temporary names under the rig's root.
func (r *rig) leftovers() []string {
	var out []string
	for p := range r.tree() {
		if strings.Contains(p, ".fleet-") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (r *rig) applyRecipe(e *Engine, rec *Recipe) (*proto.RecipeApplyResult, *proto.ResultError) {
	return r.apply(e, r.args(encode(r.t, rec), nil))
}

func TestFetch(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 300<<10)
	b.files["blob"] = blob
	r := newRig(t)
	rec := fetchRecipe(1, fetchStep(b.url("/f/blob"), blob, nil))
	res, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec)
	if rerr != nil || statuses(res) != "changed" || res.Steps[0].SHA256 != sumBytes(blob) {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
	got, err := os.ReadFile(filepath.Join(r.root, blobPath))
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("file not written: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(r.root, blobPath)); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Applying again downloads nothing: the file has the pinned size and hash.
	res, rerr = r.applyRecipe(r.fetchEngine(b, nil), rec)
	if rerr != nil || statuses(res) != "unchanged" || b.hit("/f/blob") != 1 {
		t.Fatalf("reapply: %v %s, %d downloads", rerr, statuses(res), b.hit("/f/blob"))
	}
	// Nor without the fingerprint (state lost): the file is hashed instead.
	os.Remove(filepath.Join(r.dir.Path, state.RecipeFile))
	r.seq = 0
	res, rerr = r.applyRecipe(r.fetchEngine(b, nil), rec)
	if rerr != nil || statuses(res) != "unchanged" || b.hit("/f/blob") != 1 {
		t.Fatalf("reapply without state: %v %s, %d downloads", rerr, statuses(res), b.hit("/f/blob"))
	}
	// A file changed in place is downloaded again.
	os.WriteFile(filepath.Join(r.root, blobPath), bytes.Repeat([]byte("z"), len(blob)), 0o644)
	res, rerr = r.applyRecipe(r.fetchEngine(b, nil), rec)
	if rerr != nil || statuses(res) != "changed" || b.hit("/f/blob") != 2 {
		t.Fatalf("after change: %v %s, %d downloads", rerr, statuses(res), b.hit("/f/blob"))
	}
	if got, _ := os.ReadFile(filepath.Join(r.root, blobPath)); !bytes.Equal(got, blob) {
		t.Fatal("not restored")
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
}

// selfSignedPool is a pool holding one certificate that signed nothing the test server uses.
func selfSignedPool(t *testing.T) *x509.CertPool {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "untrusted.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pool
}

// TestFetchRefusals runs each download the step must refuse. The step fails with its word, no
// temporary file is left, and a file already at the path stays as it was.
func TestFetchRefusals(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 200<<10)
	other := randomBytes(t, len(blob))
	b.files["blob"] = blob
	b.files["evil"] = other
	b.files["old"] = []byte("the file an earlier version fetched\n")
	old := fetchRecipe(1, fetchStep(b.url("/f/old"), b.files["old"], nil))
	old11 := newBlobServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	old11.files["blob"] = blob

	cases := []struct {
		name, url, word string
		tweak           func(*Engine)
	}{
		{name: "too many redirects", url: b.url("/redir/4"), word: "download"},
		{name: "redirect to http", url: b.url("/tohttp"), word: "download"},
		{name: "redirect with user info", url: b.url("/userinfo"), word: "download"},
		{name: "untrusted certificate", url: b.url("/f/blob"), word: "download", tweak: func(e *Engine) { e.cfg.fetchRoots = selfSignedPool(t) }},
		{name: "tls 1.1 server", url: old11.url("/f/blob"), word: "download", tweak: func(e *Engine) { e.cfg.fetchRoots = old11.roots() }},
		{name: "not found", url: b.url("/f/nothing"), word: "download"},
		{name: "content encoding", url: b.url("/gzip"), word: "download"},
		{name: "length header", url: b.url("/badlen"), word: "size_mismatch"},
		{name: "short body", url: b.url("/short"), word: "size_mismatch"},
		{name: "endless body", url: b.url("/endless"), word: "size_mismatch"},
		{name: "wrong content", url: b.url("/f/evil"), word: "hash_mismatch"},
		{name: "no space", url: b.url("/f/blob"), word: "no_space", tweak: func(e *Engine) {
			e.cfg.freeSpace = func(int) (uint64, error) { return uint64(len(blob)) - 1, nil }
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), old); rerr != nil {
				t.Fatal(rerr)
			}
			before := fmt.Sprint(r.tree())
			e := r.fetchEngine(b, nil)
			if c.tweak != nil {
				c.tweak(e)
			}
			res, rerr := r.applyRecipe(e, fetchRecipe(2, fetchStep(c.url, blob, nil)))
			if rerr == nil || res == nil || statuses(res) != "failed:"+c.word {
				t.Fatalf("got %v %s", rerr, statuses(res))
			}
			if got := fmt.Sprint(r.tree()); got != before {
				t.Fatalf("tree changed\n got %s\nwant %s", got, before)
			}
		})
	}
	// The endless body was cut off near the pinned size, not read to its end.
	if b.sent >= 1024*64<<10 {
		t.Fatalf("endless body read whole: %d", b.sent)
	}
	if l := testguard.Take(""); len(l) != 0 {
		t.Fatalf("reached beyond loopback: %v", l)
	}
}

// TestFetchFreshFailure: a first download that fails leaves neither the file nor its temporary.
func TestFetchFreshFailure(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 1000)
	b.files["evil"] = randomBytes(t, 1000)
	r := newRig(t)
	res, _ := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/evil"), blob, nil)))
	if statuses(res) != "failed:hash_mismatch" {
		t.Fatal(statuses(res))
	}
	if _, err := os.Lstat(filepath.Join(r.root, blobPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file written: %v", err)
	}
	if l := r.leftovers(); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
}

func TestFetchRedirectsFollowed(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 1000)
	b.files["blob"] = blob
	r := newRig(t)
	res, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/redir/2"), blob, nil)))
	if rerr != nil || statuses(res) != "changed" {
		t.Fatalf("%v %s", rerr, statuses(res))
	}
}

func TestFetchSymlinkDestination(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 1000)
	b.files["blob"] = blob
	r := newRig(t)
	os.MkdirAll(filepath.Join(r.root, "opt/fleet/web/blobs"), 0o755)
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.Symlink(target, filepath.Join(r.root, blobPath))
	res, _ := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/blob"), blob, nil)))
	if statuses(res) != "failed:symlink" {
		t.Fatal(statuses(res))
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("written through the link")
	}
}

func TestFetchParseRefuses(t *testing.T) {
	blob := []byte("data")
	mod := func(f func(*FetchSpec)) *Recipe {
		s := fetchStep("https://downloads.example.com/a.tar.gz", blob,
			&UnpackSpec{Format: FormatTarGz, Dir: "/opt/fleet/web/tree", MaxEntries: 10, MaxBytes: 100})
		f(s.Fetch)
		return fetchRecipe(1, s)
	}
	good := mod(func(*FetchSpec) {})
	if _, err := Parse(encode(t, good)); err != nil {
		t.Fatalf("good recipe refused: %v", err)
	}
	cases := map[string]*Recipe{
		"http":               mod(func(f *FetchSpec) { f.URL = "http://downloads.example.com/a" }),
		"ftp":                mod(func(f *FetchSpec) { f.URL = "ftp://downloads.example.com/a" }),
		"user info":          mod(func(f *FetchSpec) { f.URL = "https://u:p@downloads.example.com/a" }),
		"user only":          mod(func(f *FetchSpec) { f.URL = "https://u@downloads.example.com/a" }),
		"fragment":           mod(func(f *FetchSpec) { f.URL = "https://downloads.example.com/a#x" }),
		"space":              mod(func(f *FetchSpec) { f.URL = "https://downloads.example.com/a b" }),
		"no host":            mod(func(f *FetchSpec) { f.URL = "https:///a" }),
		"opaque":             mod(func(f *FetchSpec) { f.URL = "https:downloads.example.com/a" }),
		"bad port":           mod(func(f *FetchSpec) { f.URL = "https://downloads.example.com:0/a" }),
		"padded port":        mod(func(f *FetchSpec) { f.URL = "https://downloads.example.com:0443/a" }),
		"upper host":         mod(func(f *FetchSpec) { f.URL = "https://Downloads.example.com/a" }),
		"ipv6":               mod(func(f *FetchSpec) { f.URL = "https://[2001:db8::1]/a" }),
		"long url":           mod(func(f *FetchSpec) { f.URL = "https://downloads.example.com/" + strings.Repeat("a", MaxFetchURLLen) }),
		"bad hash":           mod(func(f *FetchSpec) { f.SHA256 = "abc" }),
		"upper hash":         mod(func(f *FetchSpec) { f.SHA256 = strings.ToUpper(f.SHA256) }),
		"zero size":          mod(func(f *FetchSpec) { f.Size = 0 }),
		"huge size":          mod(func(f *FetchSpec) { f.Size = MaxFetchBytes + 1 }),
		"etc path":           mod(func(f *FetchSpec) { f.Path = "/etc/fleet/web/a" }),
		"outside":            mod(func(f *FetchSpec) { f.Path = "/usr/bin/a" }),
		"other recipe":       mod(func(f *FetchSpec) { f.Path = "/opt/fleet/other/a" }),
		"dot dot":            mod(func(f *FetchSpec) { f.Path = "/opt/fleet/web/../x/a" }),
		"setuid":             mod(func(f *FetchSpec) { f.Mode = "4755" }),
		"world writable":     mod(func(f *FetchSpec) { f.Mode = "0666" }),
		"unknown owner":      mod(func(f *FetchSpec) { f.Owner = "nobody" }),
		"format":             mod(func(f *FetchSpec) { f.Unpack.Format = "zip" }),
		"unpack no read":     mod(func(f *FetchSpec) { f.Mode = "0044" }),
		"unpack group write": mod(func(f *FetchSpec) { f.Mode = "0664" }),
		"unpack 0620":        mod(func(f *FetchSpec) { f.Mode = "0620" }),
		"zero entries":       mod(func(f *FetchSpec) { f.Unpack.MaxEntries = 0 }),
		"many entries":       mod(func(f *FetchSpec) { f.Unpack.MaxEntries = MaxUnpackEntries + 1 }),
		"zero bytes":         mod(func(f *FetchSpec) { f.Unpack.MaxBytes = 0 }),
		"many bytes":         mod(func(f *FetchSpec) { f.Unpack.MaxBytes = MaxUnpackBytes + 1 }),
		"dir outside":        mod(func(f *FetchSpec) { f.Unpack.Dir = "/opt/fleet/other/tree" }),
		"dir recipe root":    mod(func(f *FetchSpec) { f.Unpack.Dir = "/opt/fleet/web" }),
		"dir etc":            mod(func(f *FetchSpec) { f.Unpack.Dir = "/etc/fleet/web/tree" }),
		"dir holds archive":  mod(func(f *FetchSpec) { f.Unpack.Dir = "/opt/fleet/web/blobs" }),
		"dir is archive":     mod(func(f *FetchSpec) { f.Unpack.Dir = blobPath }),
	}
	acct := fetchRecipe(1,
		Step{ID: "a", Action: ActAccountEnsure, Account: &AccountSpec{Name: "fleet-web", Home: "/var/lib/fleet/web"}},
		mod(func(f *FetchSpec) { f.Owner = "fleet-web" }).Steps[0])
	cases["unpack not root"] = acct
	over := mod(func(*FetchSpec) {})
	over.Steps = append(over.Steps, file("/opt/fleet/web/tree/conf", "0644", "root", TemplateNone, "x"))
	over.Steps[1].ID = "put"
	cases["file inside tree"] = over
	twice := mod(func(*FetchSpec) {})
	second := mod(func(f *FetchSpec) { f.Path = "/opt/fleet/web/b"; f.Unpack.Dir = "/opt/fleet/web/tree/sub" }).Steps[0]
	second.ID = "second"
	twice.Steps = append(twice.Steps, second)
	cases["trees overlap"] = twice
	dup := mod(func(f *FetchSpec) { f.Unpack = nil })
	dup2 := dup.Steps[0]
	dup2.ID = "again"
	dup.Steps = append(dup.Steps, dup2)
	cases["path twice"] = dup
	both := mod(func(*FetchSpec) {})
	both.Steps[0].File = &FileSpec{}
	cases["two fields"] = both
	for name, rec := range cases {
		if _, err := Parse(encode(t, rec)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An account may own a plain fetched file.
	plain := fetchRecipe(1,
		Step{ID: "a", Action: ActAccountEnsure, Account: &AccountSpec{Name: "fleet-web", Home: "/var/lib/fleet/web"}},
		mod(func(f *FetchSpec) { f.Owner = "fleet-web"; f.Unpack = nil }).Steps[0])
	if _, err := Parse(encode(t, plain)); err != nil {
		t.Fatalf("account-owned file refused: %v", err)
	}
	// A plain fetched file may be group-writable; only an archive to unpack may not.
	if _, err := Parse(encode(t, mod(func(f *FetchSpec) { f.Mode = "0664"; f.Unpack = nil }))); err != nil {
		t.Fatalf("group-writable plain file refused: %v", err)
	}
	// Unknown fields are refused, as everywhere in a recipe.
	raw := strings.Replace(string(encode(t, good)), `"max_bytes":100`, `"max_bytes":100,"strip":1`, 1)
	if _, err := Parse([]byte(raw)); err == nil {
		t.Error("unknown unpack field accepted")
	}
}

// ent is one tar entry.
type ent struct {
	name string
	typ  byte
	mode int64
	body string
	link string
}

func mkTar(t *testing.T, format string, ents ...ent) []byte {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range ents {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Format: tar.FormatPAX}
		if e.typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if e.typ == tar.TypeChar {
			h.Devmajor, h.Devminor = 1, 3
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	var out bytes.Buffer
	switch format {
	case FormatTarGz:
		z := gzip.NewWriter(&out)
		z.Write(raw.Bytes())
		z.Close()
	case FormatTarZst:
		z, err := zstd.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		z.Write(raw.Bytes())
		z.Close()
	}
	return out.Bytes()
}

const treeDir = "/opt/fleet/web/tree"

func unpackSpec(format string) *UnpackSpec {
	return &UnpackSpec{Format: format, Dir: treeDir, MaxEntries: 100, MaxBytes: 1 << 20}
}

var formats = []string{FormatTarGz, FormatTarZst}

// goodTree has every kind of entry the step takes, including links that stay inside.
func goodTree() []ent {
	return []ent{
		{name: "./", typ: tar.TypeDir, mode: 0o755},
		{name: "v1/", typ: tar.TypeDir, mode: 0o777},
		{name: "v1/bin/run", typ: tar.TypeReg, mode: 0o4755, body: "#!/bin/sh\n"},
		{name: "v1/lib/data", typ: tar.TypeReg, mode: 0o666, body: "data\n"},
		{name: "v1/lib/secret", typ: tar.TypeReg, mode: 0o600, body: "s\n"},
		{name: "v1/sticky/", typ: tar.TypeDir, mode: 0o1777},
		{name: "current", typ: tar.TypeSymlink, link: "v1"},
		{name: "v1/bin/tool", typ: tar.TypeSymlink, link: "../lib/data"},
		{name: "v1/bin/self", typ: tar.TypeSymlink, link: "./run"},
		{name: "v1/bin/round", typ: tar.TypeSymlink, link: "../../current/bin/run"},
		{name: "via", typ: tar.TypeSymlink, link: "current/lib/../bin/tool"},
		{name: "dangling", typ: tar.TypeSymlink, link: "v1/not-there"},
		{name: "implicit/dir/file", typ: tar.TypeReg, mode: 0o644, body: "i\n"},
	}
}

func TestUnpack(t *testing.T) {
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			b := newBlobServer(t, nil)
			arch := mkTar(t, format, goodTree()...)
			b.files["a"] = arch
			r := newRig(t)
			rec := fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(format)))
			res, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec)
			if rerr != nil || statuses(res) != "changed" {
				t.Fatalf("%v %s", rerr, statuses(res))
			}
			tree := r.tree()
			want := map[string]string{
				"opt/fleet/web/tree":                   "drwxr-xr-x",
				"opt/fleet/web/tree/v1":                "drwxr-xr-x",
				"opt/fleet/web/tree/v1/bin/run":        "-rwxr-xr-x " + sum("#!/bin/sh\n")[:16],
				"opt/fleet/web/tree/v1/lib/data":       "-rw-r--r-- " + sum("data\n")[:16],
				"opt/fleet/web/tree/v1/lib/secret":     "-rw------- " + sum("s\n")[:16],
				"opt/fleet/web/tree/v1/sticky":         "drwxr-xr-x",
				"opt/fleet/web/tree/implicit/dir":      "drwxr-xr-x",
				"opt/fleet/web/tree/implicit/dir/file": "-rw-r--r-- " + sum("i\n")[:16],
			}
			for p, w := range want {
				if got := tree[p]; got != w {
					t.Errorf("%s: %q, want %q", p, got, w)
				}
			}
			// Links are kept as links (their own mode differs between systems and means nothing).
			for _, l := range []string{"current", "via", "dangling", "v1/bin/tool", "v1/bin/self", "v1/bin/round"} {
				if fi, err := os.Lstat(filepath.Join(r.root, treeDir, l)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
					t.Errorf("%s is not a link: %v", l, err)
				}
			}
			if l, _ := os.Readlink(filepath.Join(r.root, treeDir, "v1/bin/tool")); l != "../lib/data" {
				t.Errorf("link %q", l)
			}
			if b, _ := os.ReadFile(filepath.Join(r.root, treeDir, "via")); string(b) != "data\n" {
				t.Errorf("chained link reads %q", b)
			}
			if l := r.leftovers(); len(l) != 0 {
				t.Fatalf("left: %v", l)
			}
			// Applying again leaves the tree as it is.
			var st1, st2 unix.Stat_t
			unix.Lstat(filepath.Join(r.root, treeDir), &st1)
			res, rerr = r.applyRecipe(r.fetchEngine(b, nil), rec)
			unix.Lstat(filepath.Join(r.root, treeDir), &st2)
			if rerr != nil || statuses(res) != "unchanged" || st1.Ino != st2.Ino || b.hit("/f/a") != 1 {
				t.Fatalf("reapply: %v %s, inode %d then %d", rerr, statuses(res), st1.Ino, st2.Ino)
			}
			// A new archive replaces the whole tree in one swap.
			arch2 := mkTar(t, format, ent{name: "only", typ: tar.TypeReg, mode: 0o644, body: "new\n"})
			b.files["b"] = arch2
			res, rerr = r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(2, fetchStep(b.url("/f/b"), arch2, unpackSpec(format))))
			if rerr != nil || statuses(res) != "changed" {
				t.Fatalf("new archive: %v %s", rerr, statuses(res))
			}
			names, _ := os.ReadDir(filepath.Join(r.root, treeDir))
			if len(names) != 1 || names[0].Name() != "only" {
				t.Fatalf("tree after swap: %v", names)
			}
			if l := r.leftovers(); len(l) != 0 {
				t.Fatalf("left: %v", l)
			}
		})
	}
}

// TestUnpackRefusals runs each archive the step must refuse: nothing of it is left, and a tree
// already in place stays as it was.
func TestUnpackRefusals(t *testing.T) {
	reg := func(name string) ent { return ent{name: name, typ: tar.TypeReg, mode: 0o644, body: "x"} }
	link := func(name, to string) ent { return ent{name: name, typ: tar.TypeSymlink, link: to} }
	many := []ent{}
	for i := 0; i < 101; i++ {
		many = append(many, reg(fmt.Sprintf("f%d", i)))
	}
	cases := []struct {
		name string
		ents []ent
		word string
	}{
		{"absolute path", []ent{reg("/etc/passwd")}, "bad_archive"},
		{"dot dot", []ent{reg("../escape")}, "bad_archive"},
		{"inner dot dot", []ent{reg("a/../../escape")}, "bad_archive"},
		{"dot dot that stays", []ent{reg("a/../b")}, "bad_archive"},
		{"hard link", []ent{reg("a"), {name: "b", typ: tar.TypeLink, link: "a"}}, "bad_archive"},
		{"char device", []ent{{name: "null", typ: tar.TypeChar, mode: 0o666}}, "bad_archive"},
		{"fifo", []ent{{name: "pipe", typ: tar.TypeFifo, mode: 0o644}}, "bad_archive"},
		{"absolute link", []ent{link("l", "/etc")}, "bad_archive"},
		{"link up", []ent{link("l", "..")}, "bad_archive"},
		{"link up from below", []ent{link("a/b/l", "../../../x")}, "bad_archive"},
		{"link through link", []ent{link("a/l1", "../l2"), link("l2", "..")}, "bad_archive"},
		{"link to link to outside", []ent{link("l1", "l2/x"), link("l2", "sub/../..")}, "bad_archive"},
		{"link loop", []ent{link("l1", "l2"), link("l2", "l1/x")}, "bad_archive"},
		{"link via missing", []ent{link("l", "missing/../../x")}, "bad_archive"},
		{"write through link", []ent{{name: "sub/", typ: tar.TypeDir, mode: 0o755}, link("l", "sub"), reg("l/x")}, "bad_archive"},
		{"write through outside link", []ent{link("l", "../../.."), reg("l/x")}, "bad_archive"},
		{"duplicate", []ent{reg("a"), reg("a")}, "bad_archive"},
		{"file over dir", []ent{{name: "a/", typ: tar.TypeDir, mode: 0o755}, reg("a")}, "bad_archive"},
		{"file at root", []ent{reg(".")}, "bad_archive"},
		{"entries", many, "archive_too_large"},
		{"bytes", []ent{{name: "big", typ: tar.TypeReg, mode: 0o644, body: strings.Repeat("b", 1<<20+1)}}, "archive_too_large"},
	}
	for _, format := range formats {
		b := newBlobServer(t, nil)
		good := mkTar(t, format, goodTree()...)
		b.files["good"] = good
		for _, c := range cases {
			t.Run(format+"/"+c.name, func(t *testing.T) {
				r := newRig(t)
				if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/good"), good, unpackSpec(format)))); rerr != nil {
					t.Fatal(rerr)
				}
				before := r.tree()
				arch := mkTar(t, format, c.ents...)
				name := strings.ReplaceAll(c.name, " ", "-")
				b.mu.Lock()
				b.files[name] = arch
				b.mu.Unlock()
				res, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(2, fetchStep(b.url("/f/"+name), arch, unpackSpec(format))))
				if rerr == nil || statuses(res) != "failed:"+c.word {
					t.Fatalf("got %v %s", rerr, statuses(res))
				}
				after := r.tree()
				// The archive itself was replaced (it matched its hash); the tree was not.
				for p, v := range before {
					if strings.HasPrefix(p, "opt/fleet/web/tree") && after[p] != v {
						t.Fatalf("tree changed at %s: %q, was %q", p, after[p], v)
					}
				}
				for p := range after {
					if strings.HasPrefix(p, "opt/fleet/web/tree") && before[p] == "" {
						t.Fatalf("tree gained %s", p)
					}
				}
				if l := r.leftovers(); len(l) != 0 {
					t.Fatalf("left: %v", l)
				}
				if _, err := os.Lstat(filepath.Join(filepath.Dir(r.root), "x")); err == nil {
					t.Fatal("wrote outside the root")
				}
			})
		}
	}
}

func TestUnpackDamagedArchive(t *testing.T) {
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			b := newBlobServer(t, nil)
			arch := mkTar(t, format, goodTree()...)
			cut := arch[:len(arch)*2/3]
			b.files["cut"] = cut
			r := newRig(t)
			res, _ := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/cut"), cut, unpackSpec(format))))
			if statuses(res) != "failed:bad_archive" {
				t.Fatal(statuses(res))
			}
			if _, err := os.Lstat(filepath.Join(r.root, treeDir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("tree made: %v", err)
			}
			if l := r.leftovers(); len(l) != 0 {
				t.Fatalf("left: %v", l)
			}
		})
	}
}

// TestUnpackArchiveChanged: an archive that changed after it was fetched is not unpacked.
func TestUnpackArchiveChanged(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	r := newRig(t)
	rec := fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))
	// Fetch it, then change the archive in place keeping its size, and unpack it directly: the
	// unpack hashes the archive again and refuses it.
	if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec); rerr != nil {
		t.Fatal(rerr)
	}
	os.RemoveAll(filepath.Join(r.root, treeDir))
	evil := mkTar(t, FormatTarGz, ent{name: "evil", typ: tar.TypeReg, mode: 0o644, body: "e"})
	padded := append(evil, make([]byte, len(arch)-len(evil))...)
	os.WriteFile(filepath.Join(r.root, blobPath), padded, 0o644)
	run := &runState{e: r.fetchEngine(b, nil), recipe: rec, files: map[string]string{}}
	if err := run.begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	s, _ := hexSum(arch)
	if _, err := run.unpack(context.Background(), rec.Steps[0].Fetch, s); !errors.Is(err, errHash) {
		t.Fatalf("unpacked a changed archive: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(r.root, treeDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tree made")
	}
}

func hexSum(b []byte) ([32]byte, error) {
	var out [32]byte
	s := sumBytes(b)
	for i := 0; i < 32; i++ {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return out, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

// TestFetchLeftovers plants what a daemon killed mid-download or mid-unpack leaves (a kill runs
// no cleanup), and checks that both the start-up cleanup and the next apply remove it.
func TestFetchLeftovers(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	rec := fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))
	plant := func(r *rig) {
		os.WriteFile(filepath.Join(r.root, "opt/fleet/web/blobs/.blob.fleet-fetch"), []byte("partial"), 0o600)
		os.MkdirAll(filepath.Join(r.root, "opt/fleet/web/.tree.fleet-unpack/deep/er"), 0o700)
		os.WriteFile(filepath.Join(r.root, "opt/fleet/web/.tree.fleet-unpack/deep/er/f"), []byte("x"), 0o600)
		os.Symlink("/", filepath.Join(r.root, "opt/fleet/web/.tree.fleet-unpack/root"))
	}
	t.Run("startup", func(t *testing.T) {
		r := newRig(t)
		if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec); rerr != nil {
			t.Fatal(rerr)
		}
		plant(r)
		if len(r.leftovers()) == 0 {
			t.Fatal("nothing planted")
		}
		r.fetchEngine(b, nil).Cleanup()
		if l := r.leftovers(); len(l) != 0 {
			t.Fatalf("left: %v", l)
		}
	})
	t.Run("apply", func(t *testing.T) {
		r := newRig(t)
		if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec); rerr != nil {
			t.Fatal(rerr)
		}
		plant(r)
		res, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec)
		if rerr != nil || statuses(res) != "unchanged" {
			t.Fatalf("%v %s", rerr, statuses(res))
		}
		if l := r.leftovers(); len(l) != 0 {
			t.Fatalf("left: %v", l)
		}
	})
	t.Run("first apply", func(t *testing.T) {
		r := newRig(t)
		os.MkdirAll(filepath.Join(r.root, "opt/fleet/web/blobs"), 0o755)
		plant(r)
		res, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec)
		if rerr != nil || statuses(res) != "changed" {
			t.Fatalf("%v %s", rerr, statuses(res))
		}
		if l := r.leftovers(); len(l) != 0 {
			t.Fatalf("left: %v", l)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		r := newRig(t)
		if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec); rerr != nil {
			t.Fatal(rerr)
		}
		plant(r)
		r.unsandboxed = true
		r.fetchEngine(b, nil).Cleanup()
		if len(r.leftovers()) == 0 {
			t.Fatal("cleanup ran outside the sandbox")
		}
	})
}

// TestFetchCrashConverges stops an apply at every crash point of a fetch and unpack, then applies
// again: the machine ends as one clean apply leaves it, with nothing temporary left.
func TestFetchCrashConverges(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarZst, goodTree()...)
	b.files["a"] = arch
	arch2 := mkTar(t, FormatTarZst, ent{name: "only", typ: tar.TypeReg, mode: 0o644, body: "new\n"})
	b.files["b"] = arch2
	for _, upgrade := range []bool{false, true} {
		rec := fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarZst)))
		if upgrade {
			rec = fetchRecipe(2, fetchStep(b.url("/f/b"), arch2, unpackSpec(FormatTarZst)))
		}
		ref := newRig(t)
		if upgrade {
			ref.applyRecipe(ref.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarZst))))
		}
		if _, rerr := ref.applyRecipe(ref.fetchEngine(b, nil), rec); rerr != nil {
			t.Fatal(rerr)
		}
		want := fmt.Sprint(ref.tree())
		for n := 1; ; n++ {
			r := newRig(t)
			if upgrade {
				r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarZst))))
			}
			calls := 0
			var point string
			hook := func(p string) {
				if calls++; calls == n {
					point = p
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
				if n < 6 {
					t.Fatalf("only %d crash points", n)
				}
				break
			}
			res, rerr := r.applyRecipe(r.fetchEngine(b, nil), rec)
			if rerr != nil || !res.Done {
				t.Fatalf("upgrade %v crash %d at %s: rerun %v %s", upgrade, n, point, rerr, statuses(res))
			}
			if got := fmt.Sprint(r.tree()); got != want {
				t.Fatalf("upgrade %v crash %d at %s: tree differs\n got %s\nwant %s", upgrade, n, point, got, want)
			}
			res, _ = r.applyRecipe(r.fetchEngine(b, nil), rec)
			if statuses(res) != "unchanged" {
				t.Fatalf("upgrade %v crash %d at %s: third apply %s", upgrade, n, point, statuses(res))
			}
		}
	}
}

// TestFetchStateKept: the fingerprints of the fetched file and the unpacked tree are kept while
// the recipe fetches them and dropped when it no longer does.
func TestFetchStateKept(t *testing.T) {
	b := newBlobServer(t, nil)
	arch := mkTar(t, FormatTarGz, goodTree()...)
	b.files["a"] = arch
	r := newRig(t)
	if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(1, fetchStep(b.url("/f/a"), arch, unpackSpec(FormatTarGz)))); rerr != nil {
		t.Fatal(rerr)
	}
	files := func() map[string]string {
		raw, _ := r.dir.ReadRecipeState()
		var st stateFile
		json.Unmarshal(raw, &st)
		return st.Recipes["web"].Files
	}
	if f := files(); f[blobPath] == "" || f[treeDir] == "" || len(f) != 2 {
		t.Fatalf("state files %v", f)
	}
	conf := file("/opt/fleet/web/conf", "0644", "root", TemplateNone, "x")
	conf.ID = "conf"
	if _, rerr := r.applyRecipe(r.fetchEngine(b, nil), fetchRecipe(2, conf)); rerr != nil {
		t.Fatal(rerr)
	}
	if f := files(); len(f) != 1 || f["/opt/fleet/web/conf"] == "" {
		t.Fatalf("state files %v", f)
	}
}

// TestFetchRedirectRulesUnchanged: file.fetch in a recipe follows at most fetchMaxRedirects
// redirects, to any https host; the model download's host list and limit are its own.
func TestFetchRedirectRulesUnchanged(t *testing.T) {
	r := newRig(t)
	c := r.fetchEngine(newBlobServer(t, nil), nil).fetchClient()
	req, _ := http.NewRequest(http.MethodGet, "https://another-host.example.org/f/blob", nil)
	via := make([]*http.Request, fetchMaxRedirects)
	if err := c.CheckRedirect(req, via); err != nil {
		t.Fatalf("redirect %d to another host refused: %v", fetchMaxRedirects, err)
	}
	if err := c.CheckRedirect(req, append(via, req)); err == nil {
		t.Fatal("one redirect too many followed")
	}
	if fetchMaxRedirects != 3 {
		t.Fatalf("file.fetch follows %d redirects", fetchMaxRedirects)
	}
	plain, _ := http.NewRequest(http.MethodGet, "http://another-host.example.org/f/blob", nil)
	if err := c.CheckRedirect(plain, via[:1]); err == nil {
		t.Fatal("redirect to http followed")
	}
}

// TestDownloaderHostList: the model download refuses a first URL off its host list, and is off
// outside a test binary's loopback allowance like file.fetch.
func TestDownloaderHostList(t *testing.T) {
	b := newBlobServer(t, nil)
	blob := randomBytes(t, 1<<10)
	b.files["blob"] = blob
	d := NewDownloader(DownloaderConfig{Roots: b.roots(), AllowLocal: true, Control: testguard.Control})
	sum := sha256.Sum256(blob)
	var buf bytes.Buffer
	if err := d.Download(context.Background(), b.url("/f/blob"), int64(len(blob)), sum, []string{"127.0.0.1"}, &buf); err != nil || !bytes.Equal(buf.Bytes(), blob) {
		t.Fatalf("download: %v", err)
	}
	buf.Reset()
	if err := d.Download(context.Background(), b.url("/f/blob"), int64(len(blob)), sum, []string{"example.com"}, &buf); DownloadWord(err) != "download" || buf.Len() != 0 {
		t.Fatalf("host off the list: %v", err)
	}
	// Without AllowLocal the loopback server is not reached.
	d = NewDownloader(DownloaderConfig{Roots: b.roots(), Control: testguard.Control})
	if err := d.Download(context.Background(), b.url("/f/blob"), int64(len(blob)), sum, []string{"127.0.0.1"}, &buf); DownloadWord(err) != "download" {
		t.Fatalf("loopback reached: %v", err)
	}
	if b.hit("/f/blob") != 1 {
		t.Fatalf("%d hits", b.hit("/f/blob"))
	}
}
