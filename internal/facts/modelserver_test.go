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

const testDigest = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809"

func modelJSON(name string) string {
	n, _ := json.Marshal(name)
	return fmt.Sprintf(`{"name":%s,"digest":"%s","size":4661224676,"details":{"family":"llama","parameter_size":"8.0B","quantization_level":"Q4_K_M"}}`, n, testDigest)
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
	if m := ms.Models[0]; m != (proto.Model{Name: "llama3:8b", Digest: testDigest, Size: 4661224676, ParameterSize: "8.0B", Quantization: "Q4_K_M", Family: "llama"}) {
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

func TestModelServerOddStringsDropModel(t *testing.T) {
	for _, bad := range []string{"a\u001b[31m", "a<b", "a>b", "a&b", "a\u2028b", "a b", "é", "a\"b", "a\\b"} {
		ms := msCollector(ollama(t, `{"version":"1"}`, `{"models":[`+modelJSON(bad)+`,`+modelJSON("ok")+`]}`).URL).modelServer(context.Background())
		if !ms.Up || len(ms.Models) != 1 || ms.Models[0].Name != "ok" || !ms.Truncated {
			t.Errorf("%q: %+v", bad, ms)
		}
	}
	for _, bad := range []string{"1<", "1 2", "é"} {
		ms := msCollector(ollama(t, `{"version":"`+bad+`"}`, `{}`).URL).modelServer(context.Background())
		if ms.Up || ms.Reason != proto.ModelServerBad {
			t.Errorf("version %q: %+v", bad, ms)
		}
	}
}

func TestModelServerDripAndSecondRequestStall(t *testing.T) {
	// A 200 whose body drips past the limit.
	done := make(chan struct{})
	defer close(done)
	drip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fl := w.(http.Flusher)
		for i := 0; i < 40; i++ {
			fmt.Fprint(w, " ")
			fl.Flush()
			select {
			case <-done:
				return
			case <-r.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}))
	defer drip.Close()
	start := time.Now()
	ms := msCollector(drip.URL).modelServer(context.Background())
	if ms.Up || time.Since(start) > ModelServerTimeout+time.Second {
		t.Fatalf("%+v after %v", ms, time.Since(start))
	}
	// The second request stalls; the whole check still ends in time.
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/version" {
			fmt.Fprint(w, `{"version":"1"}`)
			return
		}
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer stall.Close()
	start = time.Now()
	ms = msCollector(stall.URL).modelServer(context.Background())
	if ms.Up || ms.Reason != proto.ModelServerTimeout || time.Since(start) > ModelServerTimeout+time.Second {
		t.Fatalf("%+v after %v", ms, time.Since(start))
	}
}

func TestModelServerIgnoresProxyEnvironment(t *testing.T) {
	hit := make(chan string, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit <- r.URL.String() }))
	defer proxy.Close()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	// Not loopback by name, so a proxy-aware client would use the proxy for it.
	srv := ollama(t, `{"version":"1"}`, `{"models":[]}`)
	ms := msCollector(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)).modelServer(context.Background())
	select {
	case u := <-hit:
		t.Fatalf("proxy used for %s", u)
	default:
	}
	if !ms.Up {
		t.Fatalf("%+v", ms)
	}
}

func TestModelServerStopsReadingAfterTooMany(t *testing.T) {
	var parts []string
	for i := 0; i < proto.MaxModels+1; i++ {
		parts = append(parts, modelJSON(fmt.Sprintf("m%d", i)))
	}
	// Garbage after the limit is never read.
	tags := `{"models":[` + strings.Join(parts, ",") + `,{"name":<<<`
	ms := msCollector(ollama(t, `{"version":"1"}`, tags).URL).modelServer(context.Background())
	if !ms.Up || len(ms.Models) != proto.MaxModels || !ms.Truncated {
		t.Fatalf("%v %d %v", ms.Up, len(ms.Models), ms.Truncated)
	}
}

func TestModelServerWorstCaseEncodedSize(t *testing.T) {
	// The worst characters the safe set allows, at their limits, 64 models: the encoded part is
	// the same size as the raw one, since none of them is escaped.
	text := strings.Repeat("/", proto.MaxModelTextBytes)
	name := strings.Repeat("/", proto.MaxModelNameBytes)
	var parts []string
	for i := 0; i < proto.MaxModels+5; i++ {
		parts = append(parts, fmt.Sprintf(`{"name":%q,"digest":%q,"size":9223372036854775807,"details":{"family":%q,"parameter_size":%q,"quantization_level":%q}}`, name, text, text, text, text))
	}
	ver := strings.Repeat("/", proto.MaxModelVersion)
	srv := ollama(t, `{"version":"`+ver+`"}`, `{"models":[`+strings.Join(parts, ",")+`]}`)
	f := fakeCollector(srv.URL).Collect(context.Background(), Request{})
	ms := f.ModelServer
	if !ms.Up || len(ms.Models) != proto.MaxModels {
		t.Fatalf("%+v", ms)
	}
	b, err := json.Marshal(ms)
	if err != nil || len(b) > proto.MaxModelServerBytes {
		t.Fatalf("model server part takes %d bytes: %v", len(b), err)
	}
	if all, _ := JSON(f); len(all) > proto.MaxMessageBytes-4096 {
		t.Fatalf("facts take %d bytes", len(all))
	}
}

func TestModelServerHostileAnswerNeverBreaksFacts(t *testing.T) {
	// 64 models of characters json would escape to six bytes each: dropped, not sent.
	hostile := strings.Repeat("<", proto.MaxModelTextBytes)
	var parts []string
	for i := 0; i < 200; i++ {
		parts = append(parts, fmt.Sprintf(`{"name":%q,"digest":%q,"size":1,"details":{"family":%q,"parameter_size":%q,"quantization_level":%q}}`, strings.Repeat("<", 128), hostile, hostile, hostile, hostile))
	}
	srv := ollama(t, `{"version":"1"}`, `{"models":[`+strings.Join(parts, ",")+`]}`)
	f := fakeCollector(srv.URL).Collect(context.Background(), Request{})
	all, err := JSON(f)
	if err != nil || len(all) > proto.MaxEnrollBytes-2048 || len(all) > proto.MaxMessageBytes-1024 {
		t.Fatalf("facts take %d bytes: %v", len(all), err)
	}
	if f.ModelServer == nil || len(f.ModelServer.Models) != 0 || !f.ModelServer.Truncated {
		t.Fatalf("%+v", f.ModelServer)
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
