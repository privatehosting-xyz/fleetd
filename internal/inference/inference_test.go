package inference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fake is a loopback model server. The engine believes it dials 127.0.0.1:11434; the Dial hook
// takes it to the fake's port instead and records what was asked for.
type fake struct {
	srv      *httptest.Server
	clock    *clock
	e        *Engine
	tagHits  atomic.Int64
	chatHits atomic.Int64
	tags     atomic.Value // func(http.ResponseWriter, *http.Request)
	chat     atomic.Value // func(http.ResponseWriter, *http.Request)
	other    atomic.Int64 // requests to any other path

	mu    sync.Mutex
	dials []string
	last  *http.Request
	body  []byte
}

type handler = func(http.ResponseWriter, *http.Request)

func listTags(names ...string) handler {
	return func(w http.ResponseWriter, _ *http.Request) {
		var b strings.Builder
		b.WriteString(`{"models":[`)
		for i, n := range names {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"name":%q,"size":1}`, n)
		}
		b.WriteString(`]}`)
		io.WriteString(w, b.String())
	}
}

// lines streams each line, flushing after each.
func lines(ls ...string) handler {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		for _, l := range ls {
			io.WriteString(w, l+"\n")
			w.(http.Flusher).Flush()
		}
	}
}

func piece(s string) string {
	b, _ := json.Marshal(map[string]any{"message": map[string]string{"role": "assistant", "content": s}, "done": false})
	return string(b)
}

const doneLine = `{"done":true,"done_reason":"stop","total_duration":900,"load_duration":100,"prompt_eval_count":7,"prompt_eval_duration":200,"eval_count":11,"eval_duration":500}`

// hang waits until the client goes away.
func hang(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body) // the server notices the client going away only after this
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{clock: &clock{t: time.Unix(1_700_000_000, 0)}}
	f.tags.Store(listTags("llama3:latest", "qwen/coder:7b"))
	f.chat.Store(lines(piece("Hel"), piece("lo"), doneLine))
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, r *http.Request) {
		f.tagHits.Add(1)
		f.tags.Load().(handler)(w, r)
	})
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		f.chatHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.last, f.body = r, b
		f.mu.Unlock()
		f.chat.Load().(handler)(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.other.Add(1)
		io.WriteString(w, `{"models":[{"name":"llama3:latest"}]}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	d := &net.Dialer{Control: testguard.Control}
	f.e = New(Config{
		Now: f.clock.Now,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			f.dials = append(f.dials, network+" "+addr)
			f.mu.Unlock()
			return d.DialContext(ctx, "tcp", f.srv.Listener.Addr().String())
		},
	})
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, a := range f.dials {
			if a != "tcp 127.0.0.1:11434" {
				t.Errorf("dialled %q", a)
			}
		}
	})
	return f
}

func args(model string) proto.InferenceChatArgs {
	return proto.InferenceChatArgs{Model: model, Messages: []proto.ChatMessage{{Role: proto.ChatRoleUser, Content: "hi"}}}
}

func (f *fake) reserve(t *testing.T, a proto.InferenceChatArgs) *Job {
	t.Helper()
	j, rerr := f.e.Reserve(context.Background(), a)
	if rerr != nil {
		t.Fatalf("reserve: %+v", rerr)
	}
	return j
}

// run reserves, checks the model and runs a chat, returning its text and outcome.
func (f *fake) run(t *testing.T, a proto.InferenceChatArgs) (string, Outcome) {
	t.Helper()
	j := f.reserve(t, a)
	defer j.Release()
	if rerr := j.CheckModel(); rerr != nil {
		t.Fatalf("check model: %+v", rerr)
	}
	var b strings.Builder
	out := j.Run(func(s string) error { b.WriteString(s); return nil })
	return b.String(), out
}

func TestChat(t *testing.T) {
	f := newFake(t)
	a := args("llama3")
	temp := 700
	a.TemperatureMilli, a.MaxTokens, a.ContextTokens = &temp, 64, 2048
	a.Messages = append([]proto.ChatMessage{{Role: proto.ChatRoleSystem, Content: "be brief"}}, a.Messages...)
	text, out := f.run(t, a)
	if text != "Hello" || out.Stop != proto.InferenceStopStop || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
	if out.PromptTokens != 7 || out.OutputTokens != 11 || out.LoadNS != 100 || out.PromptNS != 200 ||
		out.GenerateNS != 500 || out.TotalNS != 900 || !out.Started.Equal(f.clock.Now()) {
		t.Fatalf("outcome %+v", out)
	}
	f.mu.Lock()
	r, body := f.last, f.body
	f.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/api/chat" || r.URL.RawQuery != "" || r.Host != "127.0.0.1:11434" {
		t.Errorf("request %s %s host %s", r.Method, r.URL, r.Host)
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		t.Errorf("headers %v", r.Header)
	}
	// The body holds exactly the typed fields.
	var got map[string]json.RawMessage
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	want := `{"keep_alive":"5m","messages":[{"content":"be brief","role":"system"},{"content":"hi","role":"user"}],"model":"llama3:latest","options":{"num_ctx":2048,"num_predict":64,"temperature":0.7},"stream":true,"think":false}`
	if canon(t, body) != want {
		t.Errorf("body\n got %s\nwant %s", canon(t, body), want)
	}
}

func canon(t *testing.T, b []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v) // maps marshal with sorted keys
	return string(out)
}

func TestChatDefaults(t *testing.T) {
	f := newFake(t)
	f.run(t, args("qwen/coder:7b"))
	f.mu.Lock()
	body := f.body
	f.mu.Unlock()
	want := `{"keep_alive":"5m","messages":[{"content":"hi","role":"user"}],"model":"qwen/coder:7b","options":{"num_ctx":4096,"num_predict":1024},"stream":true,"think":false}`
	if canon(t, body) != want {
		t.Errorf("body\n got %s\nwant %s", canon(t, body), want)
	}
}

func TestModelCheck(t *testing.T) {
	f := newFake(t)
	f.tags.Store(listTags("llama3:latest", "qwen/coder:7b", "Bad Name", "example.com/x/y:1"))
	check := func(model string) *proto.ResultError {
		j := f.reserve(t, args(model))
		defer j.Release()
		return j.CheckModel()
	}
	for _, m := range []string{"llama3", "llama3:latest", "qwen/coder:7b"} {
		if rerr := check(m); rerr != nil {
			t.Errorf("%s: %+v", m, rerr)
		}
	}
	for _, m := range []string{"qwen/coder", "llama3:8b", "mistral"} {
		if rerr := check(m); rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != proto.InferenceUnknownModel {
			t.Errorf("%s: %+v", m, rerr)
		}
	}
	// One fetch for all of those: the list is reused within TagsCacheTTL.
	if n := f.tagHits.Load(); n != 1 {
		t.Errorf("%d tag fetches, want 1", n)
	}
	f.tags.Store(listTags("mistral:latest"))
	f.clock.Add(TagsCacheTTL)
	if rerr := check("mistral"); rerr != nil {
		t.Errorf("after the cache ran out: %+v", rerr)
	}
	if n := f.tagHits.Load(); n != 2 {
		t.Errorf("%d tag fetches, want 2", n)
	}
	if f.chatHits.Load() != 0 {
		t.Error("a model check asked for a chat")
	}
}

func TestModelServerDown(t *testing.T) {
	f := newFake(t)
	down := func(name string, h handler) {
		t.Helper()
		f.tags.Store(h)
		f.clock.Add(TagsCacheTTL)
		j := f.reserve(t, args("llama3"))
		defer j.Release()
		if rerr := j.CheckModel(); rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != proto.InferenceModelServerDown {
			t.Errorf("%s: %+v", name, rerr)
		}
	}
	down("500", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", 500) })
	down("not json", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>") })
	down("too large", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"models":[{"name":"llama3:latest"}],"pad":"`+strings.Repeat("x", MaxTagsBytes)+`"}`)
	})
	down("redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) })
	if f.other.Load() != 0 {
		t.Error("a redirect was followed")
	}
	// A failure is not cached: the next check asks again at once.
	f.tags.Store(listTags("llama3:latest"))
	j := f.reserve(t, args("llama3"))
	defer j.Release()
	if rerr := j.CheckModel(); rerr != nil {
		t.Errorf("after recovery: %+v", rerr)
	}
}

func TestModelServerUnreachable(t *testing.T) {
	f := newFake(t)
	f.srv.Close()
	j := f.reserve(t, args("llama3"))
	if rerr := j.CheckModel(); rerr == nil || rerr.Message != proto.InferenceModelServerDown {
		t.Errorf("check: %+v", rerr)
	}
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrUnreachable {
		t.Errorf("run: %+v", out)
	}
}

func TestUpstreamFailures(t *testing.T) {
	cases := []struct {
		name string
		h    handler
		err  string
		stop string
	}{
		{"status", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, `{"error":"model 'x' not found"}`, 404) }, proto.InferenceErrStatus, ""},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, proto.InferenceErrStatus, ""},
		{"error line", lines(piece("a"), `{"error":"CUDA out of memory at /home/someone/secret"}`), proto.InferenceErrUpstream, ""},
		{"not json", lines(piece("a"), `{"message":`), proto.InferenceErrBad, ""},
		{"bad utf8", lines("{\"message\":{\"content\":\"\xff\"}}"), proto.InferenceErrBad, ""},
		{"no done", lines(piece("a"), piece("b")), proto.InferenceErrBad, ""},
		{"empty", lines(), proto.InferenceErrBad, ""},
		{"line too long", lines(piece(strings.Repeat("x", MaxLineBytes))), proto.InferenceErrBad, ""},
		{"negative", lines(`{"done":true,"eval_count":-1}`), proto.InferenceErrBad, ""},
		{"length", lines(piece("a"), `{"done":true,"done_reason":"length"}`), "", proto.InferenceStopLength},
		{"other reason", lines(`{"done":true,"done_reason":"unload <script>"}`), "", proto.InferenceStopOther},
		{"no reason", lines(`{"done":true}`), "", proto.InferenceStopStop},
		{"blank lines", lines("", piece("a"), "  ", doneLine), "", proto.InferenceStopStop},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(t)
			f.chat.Store(c.h)
			_, out := f.run(t, args("llama3"))
			if out.Error != c.err || out.Stop != c.stop {
				t.Errorf("got stop %q error %q, want %q %q", out.Stop, out.Error, c.stop, c.err)
			}
			if f.other.Load() != 0 {
				t.Error("a redirect was followed")
			}
		})
	}
}

func TestOutputCap(t *testing.T) {
	f := newFake(t)
	// 3-byte characters, so the cap falls inside one.
	chunk := strings.Repeat("€", 1000)
	var ls []string
	for n := 0; n <= proto.MaxChatOutputBytes; n += len(chunk) {
		ls = append(ls, piece(chunk))
	}
	ls = append(ls, doneLine)
	f.chat.Store(lines(ls...))
	text, out := f.run(t, args("llama3"))
	if out.Stop != proto.InferenceStopOutputCap || out.Error != "" {
		t.Fatalf("outcome %+v", out)
	}
	if len(text) > proto.MaxChatOutputBytes || len(text) < proto.MaxChatOutputBytes-3 || !utf8.ValidString(text) {
		t.Fatalf("%d bytes, valid %v", len(text), utf8.ValidString(text))
	}
}

func TestDeadline(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(hang))
	a := args("llama3")
	a.TimeoutMS = proto.MinChatTimeoutMS
	j := f.reserve(t, a)
	if j.Timeout() != time.Second {
		t.Fatalf("timeout %v", j.Timeout())
	}
	start := time.Now()
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrDeadline {
		t.Fatalf("outcome %+v", out)
	}
	if d := time.Since(start); d < time.Second || d > 5*time.Second {
		t.Fatalf("ran %v", d)
	}
}

func TestCancel(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(hang))
	j := f.reserve(t, args("llama3"))
	go func() {
		for f.chatHits.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		j.Cancel(ErrCancelled)
	}()
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrCancelled {
		t.Fatalf("outcome %+v", out)
	}
}

func TestEmitError(t *testing.T) {
	f := newFake(t)
	j := f.reserve(t, args("llama3"))
	out := j.Run(func(string) error { return ErrBackpressure })
	j.Release()
	if out.Error != proto.InferenceErrBackpressure {
		t.Fatalf("outcome %+v", out)
	}
}

func TestParentEnds(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(hang))
	ctx, cancel := context.WithCancel(context.Background())
	j, rerr := f.e.Reserve(ctx, args("llama3"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	go func() {
		for f.chatHits.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrCancelled {
		t.Fatalf("outcome %+v", out)
	}
}

func TestBusy(t *testing.T) {
	f := newFake(t)
	j := f.reserve(t, args("llama3"))
	if _, rerr := f.e.Reserve(context.Background(), args("llama3")); rerr == nil || rerr.Code != proto.ErrCodeBusy || rerr.Message != proto.InferenceBusy {
		t.Fatalf("second chat: %+v", rerr)
	}
	if !f.e.Running() {
		t.Fatal("not running")
	}
	j.Release()
	j.Release() // a second release does nothing
	if f.e.Running() {
		t.Fatal("still running")
	}
	f.reserve(t, args("llama3")).Release()
}

func TestRecipeApply(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(hang))
	j := f.reserve(t, args("llama3"))
	started := make(chan struct{})
	go func() {
		for f.chatHits.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		close(started)
	}()
	ends := make(chan func(), 1)
	go func() { <-started; ends <- f.e.BeginApply() }()
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrRecipe {
		t.Fatalf("outcome %+v", out)
	}
	end := <-ends
	for f.e.Running() {
		time.Sleep(time.Millisecond)
	}
	// While it runs, no chat is taken.
	if _, rerr := f.e.Reserve(context.Background(), args("llama3")); rerr == nil || rerr.Message != proto.InferenceRecipeRunning {
		t.Fatalf("during apply: %+v", rerr)
	}
	end()
	end() // twice does nothing
	f.reserve(t, args("llama3")).Release()

	// An apply that starts while the model is being checked refuses the chat as recipe_running.
	f.tags.Store(handler(hang))
	f.clock.Add(TagsCacheTTL)
	j = f.reserve(t, args("llama3"))
	go func() {
		for f.tagHits.Load() < 1 {
			time.Sleep(time.Millisecond)
		}
		f.e.BeginApply()()
	}()
	if rerr := j.CheckModel(); rerr == nil || rerr.Message != proto.InferenceRecipeRunning {
		t.Fatalf("check during apply: %+v", rerr)
	}
	j.Release()
}

func TestPerMinute(t *testing.T) {
	f := newFake(t)
	for range ChatsPerMinute {
		f.reserve(t, args("llama3")).Release()
		f.clock.Add(time.Second)
	}
	if _, rerr := f.e.Reserve(context.Background(), args("llama3")); rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != proto.InferenceDutyCap {
		t.Fatalf("over the minute: %+v", rerr)
	}
	f.clock.Add(time.Minute - time.Duration(ChatsPerMinute-1)*time.Second)
	f.reserve(t, args("llama3")).Release()
}

func TestHourlyGeneration(t *testing.T) {
	f := newFake(t)
	// A chat that ran almost all of the hour's budget.
	j := f.reserve(t, args("llama3"))
	f.chat.Store(lines(doneLine))
	j.Run(func(string) error { return nil })
	f.clock.Add(GenerationPerHour - 1500*time.Millisecond)
	j.Release()

	// The next is cut to what is left and ends as duty_cap when that runs out.
	f.chat.Store(handler(hang))
	j = f.reserve(t, args("llama3"))
	if j.Timeout() != 1500*time.Millisecond {
		t.Fatalf("timeout %v", j.Timeout())
	}
	out := j.Run(func(string) error { return nil })
	f.clock.Add(1500 * time.Millisecond)
	j.Release()
	if out.Error != proto.InferenceErrDutyCap {
		t.Fatalf("outcome %+v", out)
	}
	// Nothing is left: refused.
	if _, rerr := f.e.Reserve(context.Background(), args("llama3")); rerr == nil || rerr.Message != proto.InferenceDutyCap {
		t.Fatalf("over the hour: %+v", rerr)
	}
	// An hour after the first ended, it is back.
	f.clock.Add(time.Hour)
	j = f.reserve(t, args("llama3"))
	if j.Timeout() != proto.DefaultChatTimeoutMS*time.Millisecond {
		t.Fatalf("timeout %v", j.Timeout())
	}
	j.Release()
	// A chat that never ran costs nothing.
	for range 3 {
		f.reserve(t, args("llama3")).Release()
	}
	f.reserve(t, args("llama3")).Release()
}

func TestDecode(t *testing.T) {
	for raw, want := range map[string]string{
		``:                   proto.InferenceMissingArgs,
		`null`:               proto.InferenceMissingArgs,
		` null `:             proto.InferenceMissingArgs,
		`{}`:                 proto.InferenceBadModel,
		`[]`:                 proto.InferenceBadArgs,
		`{"model":"llama3"}`: proto.InferenceBadMessages,
		`{"model":"a/b/c","messages":[{"role":"user","content":"x"}]}`:                   proto.InferenceBadModel,
		`{"model":"llama3","messages":[{"role":"user","content":"x"}],"tools":[]}`:       proto.InferenceBadArgs,
		`{"model":"llama3","model":"x","messages":[{"role":"user","content":"x"}]}`:      proto.InferenceBadArgs,
		`{"model":"llama3","messages":[{"role":"user","content":"x"}],"max_tokens":1.5}`: proto.InferenceBadArgs,
	} {
		_, rerr := Decode(json.RawMessage(raw), 1)
		if rerr == nil || rerr.Code != proto.ErrCodeBadArgs || rerr.Message != want {
			t.Errorf("%s: %+v, want %s", raw, rerr, want)
		}
	}
	if _, rerr := Decode(json.RawMessage(`{"model":"llama3","messages":[{"role":"user","content":"x"}],"timeout_ms":5000}`), 1); rerr != nil {
		t.Errorf("good args: %+v", rerr)
	}
}

func TestOnlyTheModelServerIsDialled(t *testing.T) {
	e := New(Config{Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("dial hook reached")
		return nil, errors.New("no")
	}})
	tr := e.client.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Error("a proxy can be set")
	}
	for _, addr := range []string{"127.0.0.1:80", "localhost:11434", "192.0.2.1:11434", "[::1]:11434"} {
		if _, err := tr.DialContext(context.Background(), "tcp", addr); err == nil {
			t.Errorf("%s dialled", addr)
		}
	}
	if _, err := tr.DialContext(context.Background(), "udp", modelServerAddr); err == nil {
		t.Error("udp dialled")
	}
}

func TestMinCharge(t *testing.T) {
	f := newFake(t)
	// A chat that used all but 10 s of the hour.
	j := f.reserve(t, args("llama3"))
	j.Run(func(string) error { return nil })
	f.clock.Add(GenerationPerHour - 10*time.Second)
	j.Release()
	// One that asks the model and is gone at once still counts MinChargePerChat.
	j = f.reserve(t, args("llama3"))
	j.Run(func(string) error { return nil })
	j.Release()
	j = f.reserve(t, args("llama3"))
	defer j.Release()
	if want := 10*time.Second - MinChargePerChat; j.Timeout() != want {
		t.Fatalf("timeout %v, want %v", j.Timeout(), want)
	}
}

func TestModelSwitches(t *testing.T) {
	f := newFake(t)
	models := []string{"llama3", "qwen/coder:7b"}
	chat := func(ctx context.Context, model string) *proto.ResultError {
		t.Helper()
		f.clock.Add(4 * time.Second) // stay under ChatsPerMinute
		j, rerr := f.e.Reserve(ctx, args(model))
		if rerr != nil {
			return rerr
		}
		j.Run(func(string) error { return nil })
		j.Release()
		return nil
	}
	// The first chat is not a switch; each one after it that alternates is.
	for i := range ModelSwitchesPerHour + 1 {
		if rerr := chat(context.Background(), models[i%2]); rerr != nil {
			t.Fatalf("chat %d: %+v", i, rerr)
		}
	}
	last := models[ModelSwitchesPerHour%2]
	other := models[(ModelSwitchesPerHour+1)%2]
	if rerr := chat(context.Background(), other); rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != proto.InferenceModelSwitchCap {
		t.Fatalf("over the cap: %+v", rerr)
	}
	// The same model is still fine.
	if rerr := chat(context.Background(), last); rerr != nil {
		t.Fatalf("same model: %+v", rerr)
	}
	// A new session (another parent context) does not reset it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if rerr := chat(ctx, other); rerr == nil || rerr.Message != proto.InferenceModelSwitchCap {
		t.Fatalf("after a reconnect: %+v", rerr)
	}
	// Switches older than an hour no longer count.
	f.clock.Add(time.Hour)
	if rerr := chat(ctx, other); rerr != nil {
		t.Fatalf("an hour later: %+v", rerr)
	}
}

func TestDeadlineFromAccept(t *testing.T) {
	f := newFake(t)
	a := args("llama3")
	a.TimeoutMS = proto.MinChatTimeoutMS
	// The model check counts: a list that never comes is cut at the deadline.
	f.tags.Store(handler(hang))
	j := f.reserve(t, a)
	start := time.Now()
	if rerr := j.CheckModel(); rerr == nil || rerr.Code != proto.ErrCodeRefused || rerr.Message != proto.InferenceDeadline {
		t.Fatalf("check: %+v", rerr)
	}
	if d := time.Since(start); d > TagsTimeout {
		t.Fatalf("check took %v", d)
	}
	j.Release()
	// Time spent before Run counts too.
	f.tags.Store(listTags("llama3:latest"))
	f.clock.Add(TagsCacheTTL)
	f.chat.Store(handler(hang))
	// Taken before the reserve, so the deadline the reserve starts is never after it.
	start = time.Now()
	j = f.reserve(t, a)
	if rerr := j.CheckModel(); rerr != nil {
		t.Fatal(rerr)
	}
	time.Sleep(600 * time.Millisecond)
	out := j.Run(func(string) error { return nil })
	j.Release()
	if out.Error != proto.InferenceErrDeadline {
		t.Fatalf("outcome %+v", out)
	}
	if d := time.Since(start); d < time.Second || d > 1600*time.Millisecond {
		t.Fatalf("ran %v from acceptance", d)
	}
}

func thinkPiece(s string) string {
	b, _ := json.Marshal(map[string]any{"message": map[string]string{"role": "assistant", "content": "", "thinking": s}, "done": false})
	return string(b)
}

func TestThinkOffAnswered(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(piece("ok"), doneLine))
	text, out := f.run(t, args("llama3"))
	if text != "ok" || out.Stop != proto.InferenceStopStop {
		t.Fatalf("got %q %+v", text, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(string(f.body), `"think":false`) {
		t.Errorf("body %s", f.body)
	}
}

func TestThinkRejectedThenRetried(t *testing.T) {
	f := newFake(t)
	var bodies []string
	f.chat.Store(handler(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		bodies = append(bodies, string(f.body))
		n := len(bodies)
		f.mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"does not support thinking"}`)
			return
		}
		lines(piece("ok"), doneLine)(w, r)
	}))
	text, out := f.run(t, args("llama3"))
	if text != "ok" || out.Stop != proto.InferenceStopStop || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(bodies) != 2 || !strings.Contains(bodies[0], `"think":false`) || strings.Contains(bodies[1], "think") {
		t.Fatalf("bodies %q", bodies)
	}
}

func TestUnrelatedBadRequestIsNotRetried(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }))
	_, out := f.run(t, args("llama3"))
	if out.Error != proto.InferenceErrStatus || f.chatHits.Load() != 1 {
		t.Fatalf("%+v hits %d", out, f.chatHits.Load())
	}
}

func TestEmptyAnswerWithReasoning(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("hmm"), thinkPiece("well"),
		`{"done":true,"done_reason":"length","eval_count":64,"eval_duration":500}`))
	text, out := f.run(t, args("llama3"))
	if text != "" || out.Stop != proto.InferenceStopEmptyAnswer || out.Error != "" || out.OutputTokens != 64 {
		t.Fatalf("got %q %+v", text, out)
	}
}

func TestReasoningThenAnswerIsNormal(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("hmm"), piece("yes"),
		`{"done":true,"done_reason":"length","eval_count":64,"eval_duration":500}`))
	text, out := f.run(t, args("llama3"))
	if text != "yes" || out.Stop != proto.InferenceStopLength {
		t.Fatalf("got %q %+v", text, out)
	}
}

func TestWhitespaceAfterReasoningIsEmpty(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("hmm"), piece("\n\n"),
		`{"done":true,"done_reason":"length","eval_count":64,"eval_duration":500}`))
	text, out := f.run(t, args("llama3"))
	if text != "\n\n" || out.Stop != proto.InferenceStopEmptyAnswer {
		t.Fatalf("got %q %+v", text, out)
	}
}

func thinkArgs() proto.InferenceChatArgs {
	a := args("llama3")
	a.Think = true
	return a
}

func TestThinkOnPassedOn(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("hmm "), thinkPiece("well"), piece("yes"), doneLine))
	text, out := f.run(t, thinkArgs())
	if text != "<think>hmm well</think>yes" || out.Stop != proto.InferenceStopStop || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(string(f.body), `"think":true`) {
		t.Errorf("body %s", f.body)
	}
}

func TestThinkOnOnlyReasoningIsNotEmptyAnswer(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("hmm"),
		`{"done":true,"done_reason":"length","eval_count":64,"eval_duration":500}`))
	text, out := f.run(t, thinkArgs())
	if text != "<think>hmm</think>" || out.Stop != proto.InferenceStopLength || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
}

func TestThinkOnNoReasoningSendsPlainText(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(piece("yes"), doneLine))
	text, out := f.run(t, thinkArgs())
	if text != "yes" || out.Stop != proto.InferenceStopStop {
		t.Fatalf("got %q %+v", text, out)
	}
}

func TestThinkRejectedFallsBackToOff(t *testing.T) {
	f := newFake(t)
	var bodies []string
	f.chat.Store(handler(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		bodies = append(bodies, string(f.body))
		n := len(bodies)
		f.mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"\"llama3:latest\" does not support thinking"}`)
			return
		}
		lines(thinkPiece("ignored"), piece("ok"), doneLine)(w, r)
	}))
	text, out := f.run(t, thinkArgs())
	if text != "ok" || out.Stop != proto.InferenceStopStop || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(bodies) != 2 || !strings.Contains(bodies[0], `"think":true`) || !strings.Contains(bodies[1], `"think":false`) {
		t.Fatalf("bodies %q", bodies)
	}
}

func TestThinkCountsAgainstCap(t *testing.T) {
	f := newFake(t)
	chunk := strings.Repeat("€", 1000)
	var ls []string
	for n := 0; n <= proto.MaxChatOutputBytes; n += len(chunk) {
		ls = append(ls, thinkPiece(chunk))
	}
	ls = append(ls, piece("never"), doneLine)
	f.chat.Store(lines(ls...))
	text, out := f.run(t, thinkArgs())
	if out.Stop != proto.InferenceStopOutputCap || out.Error != "" {
		t.Fatalf("outcome %+v", out)
	}
	if len(text) > proto.MaxChatOutputBytes || !strings.HasSuffix(text, "</think>") || !utf8.ValidString(text) || strings.Contains(text, "never") {
		t.Fatalf("%d bytes, tail %q", len(text), text[len(text)-20:])
	}
}

func TestDecodeThinkNeedsVersion2(t *testing.T) {
	raw := json.RawMessage(`{"model":"llama3","messages":[{"role":"user","content":"x"}],"think":true}`)
	if _, rerr := Decode(raw, 1); rerr == nil || rerr.Message != proto.InferenceBadArgs {
		t.Fatalf("v1: %+v", rerr)
	}
	if a, rerr := Decode(raw, 2); rerr != nil || !a.Think {
		t.Fatalf("v2: %+v %+v", a, rerr)
	}
	if _, rerr := Decode(json.RawMessage(`{"model":"llama3","messages":[{"role":"user","content":"x"}]}`), 2); rerr != nil {
		t.Fatalf("v2 without think: %+v", rerr)
	}
}

func TestThreeStepRetry(t *testing.T) {
	f := newFake(t)
	var bodies []string
	f.chat.Store(handler(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		bodies = append(bodies, string(f.body))
		n := len(bodies)
		f.mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"think is not supported"}`)
			return
		}
		lines(piece("ok"), doneLine)(w, r)
	}))
	text, out := f.run(t, thinkArgs())
	if text != "ok" || out.Stop != proto.InferenceStopStop || out.Error != "" {
		t.Fatalf("got %q %+v", text, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(bodies) != 3 || !strings.Contains(bodies[0], `"think":true`) || !strings.Contains(bodies[1], `"think":false`) || strings.Contains(bodies[2], "think") {
		t.Fatalf("bodies %q", bodies)
	}
}

func TestThreeStepRetryStops(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"think"}`)
	}))
	_, out := f.run(t, thinkArgs())
	if out.Error != proto.InferenceErrStatus || f.chatHits.Load() != 3 {
		t.Fatalf("%+v hits %d", out, f.chatHits.Load())
	}
}

func TestThinkCapOnOpeningTag(t *testing.T) {
	room := len(thinkOpen) + len(thinkClose)
	// No room for the tags: no block is opened.
	f := newFake(t)
	f.chat.Store(lines(append(fill(proto.MaxChatOutputBytes-room), thinkPiece("x"), doneLine)...))
	text, out := f.run(t, thinkArgs())
	if out.Stop != proto.InferenceStopOutputCap || len(text) != proto.MaxChatOutputBytes-room || strings.Contains(text, "<think>") {
		t.Fatalf("%d bytes %+v", len(text), out)
	}
	// Room for the tags and one byte: the block opens, holds it and closes, within the limit.
	f = newFake(t)
	f.chat.Store(lines(append(fill(proto.MaxChatOutputBytes-room-1), thinkPiece("xyz"), doneLine)...))
	text, out = f.run(t, thinkArgs())
	if out.Stop != proto.InferenceStopOutputCap || len(text) != proto.MaxChatOutputBytes || !strings.HasSuffix(text, "<think>x</think>") {
		t.Fatalf("%d bytes %q %+v", len(text), text[len(text)-20:], out)
	}
}

func TestThinkClosedOnBrokenStream(t *testing.T) {
	for name, tail := range map[string][]string{
		"no final line": {},
		"bad line":      {"not json"},
		"upstream":      {`{"error":"boom"}`},
	} {
		f := newFake(t)
		f.chat.Store(lines(append([]string{thinkPiece("hmm")}, tail...)...))
		text, out := f.run(t, thinkArgs())
		if out.Error == "" || text != "<think>hmm</think>" {
			t.Errorf("%s: %q %+v", name, text, out)
		}
	}
}

func TestThinkClosedOnCancel(t *testing.T) {
	f := newFake(t)
	f.chat.Store(handler(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, thinkPiece("hmm")+"\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	j := f.reserve(t, thinkArgs())
	defer j.Release()
	if rerr := j.CheckModel(); rerr != nil {
		t.Fatal(rerr)
	}
	var got strings.Builder
	out := j.Run(func(s string) error {
		got.WriteString(s)
		if got.String() == "<think>hmm" {
			j.Cancel(ErrCancelled)
		}
		return nil
	})
	if out.Error != proto.InferenceErrCancelled || got.String() != "<think>hmm</think>" {
		t.Fatalf("%q %+v", got.String(), out)
	}
}

func TestThinkWhitespaceKeepsBlockOpen(t *testing.T) {
	f := newFake(t)
	f.chat.Store(lines(thinkPiece("a"), piece("\n"), thinkPiece("b"), piece("yes"), thinkPiece("late"), doneLine))
	text, out := f.run(t, thinkArgs())
	if text != "<think>a\nb</think>yes<think>late</think>" || out.Stop != proto.InferenceStopStop {
		t.Fatalf("%q %+v", text, out)
	}
}

// fill is n bytes of answer text, in pieces small enough for one line each.
func fill(n int) []string {
	var ls []string
	for ; n > 0; n -= 1000 {
		ls = append(ls, piece(strings.Repeat("a", min(n, 1000))))
	}
	return ls
}
