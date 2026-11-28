package facts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

func msCollector(base string) *Collector { return &Collector{modelBase: base} }

// ollama serves the two paths; tags is the body of /api/tags.
func ollama(t *testing.T, version, tags string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || len(r.Header.Values("Authorization")) > 0 {
			t.Errorf("unexpected request %s %v", r.Method, r.Header)
		}
		switch r.URL.Path {
		case "/api/version":
			fmt.Fprint(w, version)
		case "/api/tags":
			fmt.Fprint(w, tags)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func modelJSON(name string) string {
	return fmt.Sprintf(`{"name":%q,"digest":"sha256:abc","size":4661224676,"details":{"family":"llama","parameter_size":"8.0B","quantization_level":"Q4_K_M"}}`, name)
}

func fakeCollector(base string) *Collector {
	return &Collector{
		Run:       func(context.Context, string, ...string) ([]byte, error) { return nil, ErrNotFound },
		ReadFile:  func(string) ([]byte, error) { return nil, ErrNotFound },
		Exists:    func(string) bool { return false },
		Now:       time.Now,
		modelBase: base,
	}
}

func TestModelServerUp(t *testing.T) {
	srv := ollama(t, `{"version":"0.5.1"}`, `{"models":[`+modelJSON("llama3:8b")+`]}`)
	before := time.Now().UnixMilli()
	ms := msCollector(srv.URL).modelServer(context.Background())
	if !ms.Up || ms.Version != "0.5.1" || len(ms.Models) != 1 || ms.Truncated || ms.CheckedMS < before {
		t.Fatalf("%+v", ms)
	}
	if m := ms.Models[0]; m != (proto.Model{Name: "llama3:8b", Digest: "sha256:abc", Size: 4661224676, ParameterSize: "8.0B", Quantization: "Q4_K_M", Family: "llama"}) {
		t.Fatalf("%+v", m)
	}
}

func TestModelServerAbsent(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	ms := msCollector(base).modelServer(context.Background())
	if ms.Up || ms.Reason != proto.ModelServerDown || ms.Models != nil {
		t.Fatalf("%+v", ms)
	}
}

func TestModelServerNotCheckedWithoutBase(t *testing.T) {
	f := fakeCollector("").Collect(context.Background(), Request{})
	if f.ModelServer != nil {
		t.Fatalf("%+v", f.ModelServer)
	}
	if New().modelBase != "http://127.0.0.1:11434" {
		t.Fatal("real collector does not use the fixed address")
	}
}

func TestModelServerSlow(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(done)
	start := time.Now()
	ms := msCollector(srv.URL).modelServer(context.Background())
	if ms.Up || ms.Reason != proto.ModelServerTimeout || time.Since(start) > ModelServerTimeout+time.Second {
		t.Fatalf("%+v after %v", ms, time.Since(start))
	}
}

func TestModelServerBadAnswers(t *testing.T) {
	big := `{"models":[],"pad":"` + strings.Repeat("a", MaxModelBody) + `"}`
	cases := []struct{ name, version, tags, reason string }{
		{"oversize", `{"version":"1"}`, big, proto.ModelServerOversize},
		{"bad json", `{"version":"1"}`, `{"models":[`, proto.ModelServerBad},
		{"bad version json", `nope`, `{}`, proto.ModelServerBad},
		{"empty version", `{"version":""}`, `{}`, proto.ModelServerBad},
		{"control in name", `{"version":"1"}`, `{"models":[` + modelJSON("a\u001b[31m") + `]}`, proto.ModelServerBad},
		{"control in version", `{"version":"1\u0007"}`, `{}`, proto.ModelServerBad},
		{"wrong type", `{"version":"1"}`, `{"models":[{"name":"x","size":"big"}]}`, proto.ModelServerBad},
		{"negative size", `{"version":"1"}`, `{"models":[{"name":"x","size":-1}]}`, proto.ModelServerBad},
		{"long version", `{"version":"` + strings.Repeat("v", 65) + `"}`, `{}`, proto.ModelServerBad},
	}
	for _, c := range cases {
		ms := msCollector(ollama(t, c.version, c.tags).URL).modelServer(context.Background())
		if ms.Up || ms.Reason != c.reason || ms.Models != nil || ms.Version != "" {
			t.Errorf("%s: %+v", c.name, ms)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "secret detail", 500) }))
	defer srv.Close()
	if ms := msCollector(srv.URL).modelServer(context.Background()); ms.Up || ms.Reason != proto.ModelServerStatus {
		t.Fatalf("%+v", ms)
	}
}

func TestModelServerTooManyAndLongStrings(t *testing.T) {
	var parts []string
	for i := 0; i < proto.MaxModels+20; i++ {
		parts = append(parts, modelJSON(fmt.Sprintf("m%d", i)))
	}
	ms := msCollector(ollama(t, `{"version":"1"}`, `{"models":[`+strings.Join(parts, ",")+`]}`).URL).modelServer(context.Background())
	if !ms.Up || len(ms.Models) != proto.MaxModels || !ms.Truncated {
		t.Fatalf("%v %d %v", ms.Up, len(ms.Models), ms.Truncated)
	}
	// A model with an over-long name is dropped, the rest kept, and the facts say so.
	long := modelJSON(strings.Repeat("n", proto.MaxModelNameBytes+1))
	ms = msCollector(ollama(t, `{"version":"1"}`, `{"models":[`+long+`,`+modelJSON("ok")+`]}`).URL).modelServer(context.Background())
	if !ms.Up || len(ms.Models) != 1 || ms.Models[0].Name != "ok" || !ms.Truncated {
		t.Fatalf("%+v", ms)
	}
	// Worst case still fits the message with room to spare for everything else.
	w := strings.Repeat("é", proto.MaxModelTextBytes/2)
	m := proto.Model{Name: strings.Repeat("é", proto.MaxModelNameBytes/2), Digest: w, Size: 1 << 62, ParameterSize: w, Quantization: w, Family: w}
	all := proto.ModelServer{Kind: "ollama", Version: strings.Repeat("v", proto.MaxModelVersion)}
	for i := 0; i < proto.MaxModels; i++ {
		all.Models = append(all.Models, m)
	}
	b, _ := json.Marshal(all)
	if len(b) > 32<<10 {
		t.Fatalf("model server facts take %d bytes", len(b))
	}
}

func TestModelServerRedirectNotFollowed(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true; fmt.Fprint(w, `{"version":"9"}`) }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	ms := msCollector(srv.URL).modelServer(context.Background())
	if ms.Up || ms.Reason != proto.ModelServerStatus || hit {
		t.Fatalf("%+v hit=%v", ms, hit)
	}
}

func TestCollectCarriesModelServer(t *testing.T) {
	srv := ollama(t, `{"version":"0.5.1"}`, `{"models":[]}`)
	c := fakeCollector(srv.URL)
	f := c.Collect(context.Background(), Request{})
	if f.ModelServer == nil || !f.ModelServer.Up {
		t.Fatalf("%+v", f.ModelServer)
	}
}
