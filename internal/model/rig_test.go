package model

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig/sshsigtest"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

// The registry's names. Every one resolves to the one loopback test server; only reg and cdn are
// on the lists' allow-list.
const (
	regHost  = "reg.example.com"
	cdnHost  = "cdn.example.com"
	evilHost = "evil.example.com"
)

// registry is a fake blob registry over TLS. A source's first path segment says how it serves:
// plain, cdn (a redirect to cdn), redirN (N redirects), tohttp, offlist, big, wrong, stall, missing.
type registry struct {
	srv   *httptest.Server
	roots *x509.CertPool
	mu    sync.Mutex
	blobs map[string][]byte
	hits  map[string]int // by mode/hex
}

func newRegistry(t *testing.T) *registry {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: regHost},
		DNSNames:  []string{regHost, cdnHost, evilHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	g := &registry{blobs: map[string][]byte{}, hits: map[string]int{}, roots: x509.NewCertPool()}
	g.roots.AddCert(ca)
	g.srv = httptest.NewUnstartedServer(http.HandlerFunc(g.serve))
	g.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	g.srv.StartTLS()
	t.Cleanup(func() {
		g.srv.CloseClientConnections()
		g.srv.Close()
	})
	return g
}

func (g *registry) add(b []byte) string {
	h := hexSum(b)
	g.mu.Lock()
	g.blobs[h] = b
	g.mu.Unlock()
	return h
}

// put serves b under hex digest h, whether or not it is b's digest.
func (g *registry) put(h string, b []byte) {
	g.mu.Lock()
	g.blobs[h] = b
	g.mu.Unlock()
}

func (g *registry) hit(mode, h string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.hits[mode+"/"+h]
}

func (g *registry) total() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, v := range g.hits {
		n += v
	}
	return n
}

func (g *registry) serve(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.Host)
	if host == "" {
		host = r.Host
	}
	mode, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	h := strings.TrimPrefix(rest, "blobs/sha256:")
	g.mu.Lock()
	g.hits[mode+"/"+h]++
	data, ok := g.blobs[h]
	g.mu.Unlock()
	if !ok || host == evilHost && mode != "plain" {
		http.NotFound(w, r)
		return
	}
	serve := func(b []byte) {
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	}
	switch {
	case mode == "plain":
		serve(data)
	case mode == "cdn":
		http.Redirect(w, r, "https://"+cdnHost+"/plain/"+rest, http.StatusTemporaryRedirect)
	case strings.HasPrefix(mode, "redir"):
		n, _ := strconv.Atoi(strings.TrimPrefix(mode, "redir"))
		if n == 0 {
			serve(data)
			return
		}
		http.Redirect(w, r, "/redir"+strconv.Itoa(n-1)+"/"+rest, http.StatusFound)
	case mode == "tohttp":
		http.Redirect(w, r, "http://"+cdnHost+"/plain/"+rest, http.StatusFound)
	case mode == "offlist":
		http.Redirect(w, r, "https://"+evilHost+"/plain/"+rest, http.StatusFound)
	case mode == "big":
		// More than pinned, with no length: the client must stop by itself.
		w.Write(data)
		w.Write(bytes.Repeat([]byte("x"), 64<<10))
	case mode == "wrong":
		serve(bytes.Repeat([]byte("z"), len(data)))
	case mode == "stall":
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data[:len(data)/2])
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	default:
		http.NotFound(w, r)
	}
}

// ollama is a fake model server: blobs by digest, models made from them.
type ollama struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	// blobs by hex digest; models by name:tag.
	blobs  map[string][]byte
	models map[string]fakeModel
	puts   int
	heads  int
	// Behaviour switches.
	createRedirect bool // answer the create call with a redirect
	sticky         bool // answer a delete with 200 but keep the model
	down           bool // answer everything with 500
}

type fakeModel struct {
	digest string
	size   int64
	req    map[string]any
}

func newOllama(t *testing.T) *ollama {
	o := &ollama{t: t, blobs: map[string][]byte{}, models: map[string]fakeModel{}}
	o.srv = httptest.NewServer(http.HandlerFunc(o.serve))
	t.Cleanup(func() {
		o.srv.CloseClientConnections()
		o.srv.Close()
	})
	return o
}

// dial is the engine's Dial: the only address it may be asked for is the real server's.
func (o *ollama) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" || addr != serverAddr {
		o.t.Errorf("dialled %s %s", network, addr)
	}
	d := &net.Dialer{Control: testguard.Control}
	return d.DialContext(ctx, "tcp", o.srv.Listener.Addr().String())
}

func (o *ollama) has(ref string) (fakeModel, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	m, ok := o.models[ref]
	return m, ok
}

func (o *ollama) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.down {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/api/blobs/sha256:"):
		h := strings.TrimPrefix(p, "/api/blobs/sha256:")
		switch r.Method {
		case http.MethodHead:
			o.heads++
			if _, ok := o.blobs[h]; ok {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPost:
			o.puts++
			b, _ := io.ReadAll(r.Body)
			if hexSum(b) != h {
				http.Error(w, "digest mismatch", http.StatusBadRequest)
				return
			}
			o.blobs[h] = b
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case p == "/api/create" && r.Method == http.MethodPost:
		if o.createRedirect {
			http.Redirect(w, r, "/api/elsewhere", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		if json.Unmarshal(body, &req) != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if _, ok := req["from"]; ok {
			o.t.Errorf("create sent from: %s", body)
		}
		files, _ := req["files"].(map[string]any)
		drafts, _ := req["draft_files"].(map[string]any)
		var size int64
		for _, set := range []map[string]any{files, drafts} {
			for _, d := range set {
				h := strings.TrimPrefix(d.(string), "sha256:")
				b, ok := o.blobs[h]
				if !ok {
					http.Error(w, "missing blob", http.StatusBadRequest)
					return
				}
				size += int64(len(b))
			}
		}
		// As the real server does, a model it holds under another case of the ref keeps its
		// spelling.
		name := req["model"].(string)
		if old, ok := o.foldName(name); ok {
			name = old
		}
		o.models[name] = fakeModel{digest: hexSum(body), size: size, req: req}
		io.WriteString(w, `{"status":"success"}`)
	case p == "/api/tags" && r.Method == http.MethodGet:
		type m struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		}
		out := struct {
			Models []m `json:"models"`
		}{Models: []m{}}
		for n, x := range o.models {
			out.Models = append(out.Models, m{n, x.digest, x.size})
		}
		json.NewEncoder(w).Encode(out)
	case p == "/api/delete" && r.Method == http.MethodDelete:
		var req struct {
			Model string `json:"model"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		name, ok := o.foldName(req.Model)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if !o.sticky {
			delete(o.models, name)
		}
	default:
		http.NotFound(w, r)
	}
}

// foldName finds the model the server holds as ref, compared without case as the real server does.
// The caller holds o.mu.
func (o *ollama) foldName(ref string) (string, bool) {
	for n := range o.models {
		if strings.EqualFold(n, ref) {
			return n, true
		}
	}
	return "", false
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func randomBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// rig is one machine: a state directory, a registry, a model server and an owner key.
type rig struct {
	t      *testing.T
	pub    ed25519.PublicKey
	key    ed25519.PrivateKey
	dir    state.Dir
	reg    *registry
	srv    *ollama
	dl     *recipe.Downloader
	hook   func(string)
	free   func(int) (uint64, error)
	weight []byte // the model layer
	tmpl   []byte
	params []byte
	system []byte
	proj   []byte // a projector layer, after addProjector
	draft  []byte // a draft layer, after addProjector
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	r := &rig{t: t, pub: pub, key: key, dir: state.Dir{Path: t.TempDir()}, reg: newRegistry(t), srv: newOllama(t)}
	os.Chmod(r.dir.Path, 0o700)
	addr := r.reg.srv.Listener.Addr().String()
	r.dl = recipe.NewDownloader(recipe.DownloaderConfig{
		Roots: r.reg.roots, AllowLocal: true, Control: testguard.Control,
		Resolve: func(string) string { return addr },
		Stall:   2 * time.Second, Floor: 1,
	})
	r.weight = randomBytes(t, 300<<10)
	r.tmpl = []byte("{{ .Prompt }}")
	r.params = []byte(`{"temperature":0.2,"stop":["</s>"]}`)
	r.system = []byte("You are a test.")
	for _, b := range [][]byte{r.weight, r.tmpl, r.params, r.system} {
		r.reg.add(b)
	}
	return r
}

func (r *rig) engine() *Engine {
	return New(Config{
		OwnerKeys: []ed25519.PublicKey{r.pub}, Class: "inference", Store: r.dir,
		Supported: func() bool { return true }, Downloader: r.dl, Dial: r.srv.dial,
		hook: r.hook, freeSpace: r.free,
	})
}

func layer(b []byte, media string) Layer {
	return Layer{Digest: "sha256:" + hexSum(b), Size: int64(len(b)), MediaType: media}
}

// list is a list of version v whose one entry, llama:8b, is served in mode.
func (r *rig) list(v int64, mode string) *List {
	return &List{
		Kind: Kind, Format: 1, Version: v, Class: "inference",
		AllowedHosts: []string{regHost, cdnHost}, MinFreeBytes: 0, MaxTotalBytes: 1 << 30,
		Models: []Entry{{
			Name: "llama", Tag: "8b", Source: "https://" + regHost + "/" + mode,
			Layers: []Layer{
				layer(r.weight, MediaModel), layer(r.tmpl, MediaTemplate),
				layer(r.params, MediaParams), layer(r.system, MediaSystem),
			},
		}},
	}
}

func encodeList(t *testing.T, l *List) []byte {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *rig) args(data []byte, ns, name, tag string) json.RawMessage {
	b, _ := json.Marshal(proto.ModelFetchArgs{
		List: data, Signature: string(sshsigtest.Sign(r.key, ns, data)), Name: name, Tag: tag,
	})
	return b
}

func (r *rig) fetchRaw(e *Engine, raw json.RawMessage) (*proto.ModelFetchResult, *proto.ResultError) {
	r.t.Helper()
	job, rerr := e.Reserve()
	if rerr != nil {
		return nil, rerr
	}
	defer job.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, rerr := job.Fetch(ctx, raw)
	if rerr != nil {
		return nil, rerr
	}
	var res proto.ModelFetchResult
	if err := proto.UnmarshalStrict(out, &res); err != nil {
		r.t.Fatalf("result %s: %v", out, err)
	}
	return &res, nil
}

func (r *rig) fetch(e *Engine, l *List) (*proto.ModelFetchResult, *proto.ResultError) {
	r.t.Helper()
	return r.fetchRaw(e, r.args(encodeList(r.t, l), Namespace, "llama", "8b"))
}

func (r *rig) remove(e *Engine, name, tag string) (*proto.ModelRemoveResult, *proto.ResultError) {
	r.t.Helper()
	job, rerr := e.Reserve()
	if rerr != nil {
		return nil, rerr
	}
	defer job.Release()
	raw, _ := json.Marshal(proto.ModelRemoveArgs{Name: name, Tag: tag})
	out, rerr := job.Remove(context.Background(), raw)
	if rerr != nil {
		return nil, rerr
	}
	var res proto.ModelRemoveResult
	if err := proto.UnmarshalStrict(out, &res); err != nil {
		r.t.Fatalf("result %s: %v", out, err)
	}
	return &res, nil
}

func (r *rig) staging() string { return r.dir.ModelStagingPath() }

// staged lists the staging folder.
func (r *rig) staged() []string {
	ents, _ := os.ReadDir(r.staging())
	out := []string{}
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// loaded checks that the model server holds llama:8b made from the rig's layers.
func (r *rig) loaded() {
	r.t.Helper()
	m, ok := r.srv.has("llama:8b")
	if !ok {
		r.t.Fatal("model not loaded")
	}
	files, _ := m.req["files"].(map[string]any)
	if len(files) != 1 || files["model.gguf"] != "sha256:"+hexSum(r.weight) ||
		m.req["template"] != string(r.tmpl) || m.req["system"] != string(r.system) {
		r.t.Fatalf("created with %v", m.req)
	}
	if p, _ := json.Marshal(m.req["parameters"]); !strings.Contains(string(p), `"temperature":0.2`) {
		r.t.Fatalf("parameters %s", p)
	}
}

func word(rerr *proto.ResultError) string {
	if rerr == nil {
		return "ok"
	}
	return rerr.Code + "/" + rerr.Message
}

func outside(t *testing.T, content []byte) string {
	p := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
