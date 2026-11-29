package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/inference"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// model is a fake loopback model server for the agent's engine.
type model struct {
	srv   *httptest.Server
	chat  atomic.Value // http.HandlerFunc
	chats atomic.Int64
	gone  atomic.Int64 // chat requests whose client went away
}

func newModel(t *testing.T) (*model, *inference.Engine) {
	t.Helper()
	m := &model{}
	m.chat.Store(http.HandlerFunc(streamText("Hello", ", ", "wörld")))
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"models":[{"name":"llama3:latest"},{"name":"qwen/coder:7b"}]}`)
	})
	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		m.chats.Add(1)
		m.chat.Load().(http.HandlerFunc)(w, r)
		if r.Context().Err() != nil {
			m.gone.Add(1)
		}
	})
	m.srv = httptest.NewServer(mux)
	// Close the daemon's connections first so a chat still hanging does not hold Close.
	t.Cleanup(func() {
		m.srv.CloseClientConnections()
		m.srv.Close()
	})
	d := &net.Dialer{Control: testguard.Control}
	e := inference.New(inference.Config{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "127.0.0.1:11434" {
			t.Errorf("dialled %s %s", network, addr)
		}
		return d.DialContext(ctx, "tcp", m.srv.Listener.Addr().String())
	}})
	return m, e
}

func streamText(pieces ...string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		for _, p := range pieces {
			b, _ := json.Marshal(map[string]any{"message": map[string]string{"role": "assistant", "content": p}, "done": false})
			fmt.Fprintf(w, "%s\n", b)
			w.(http.Flusher).Flush()
		}
		io.WriteString(w, `{"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":5,"total_duration":1000}`+"\n")
	}
}

// hangChat streams one piece and then waits for the client to go away.
func hangChat(w http.ResponseWriter, r *http.Request) {
	// The server only notices the client going away once the body has been read.
	io.Copy(io.Discard, r.Body)
	io.WriteString(w, `{"message":{"content":"thinking"},"done":false}`+"\n")
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func chatArgs(model string) json.RawMessage {
	b, _ := json.Marshal(proto.InferenceChatArgs{Model: model, Messages: []proto.ChatMessage{{Role: proto.ChatRoleUser, Content: "hi"}}})
	return b
}

func chatRig(t *testing.T) (*rig, *model) {
	r := newRig(t)
	m, e := newModel(t)
	r.cfg.Inference = e
	return r, m
}

// waitChat collects a chat's deltas until its done.
func waitChat(t *testing.T, s *fakefleet.Session, id string) (string, proto.InferenceDone) {
	t.Helper()
	var b strings.Builder
	var seq int64
	timeout := time.After(10 * time.Second)
	for {
		select {
		case d := <-s.Deltas:
			if d.Request != id || d.Seq != seq+1 {
				t.Fatalf("delta %+v after seq %d", d, seq)
			}
			seq = d.Seq
			b.WriteString(d.Text)
		case done := <-s.Dones:
			if done.Request != id {
				t.Fatalf("done for %s", done.Request)
			}
			// Deltas are read before the done on the connection, but come through another channel.
			for len(s.Deltas) > 0 {
				d := <-s.Deltas
				seq = d.Seq
				b.WriteString(d.Text)
			}
			if done.Deltas != seq || done.Bytes != int64(b.Len()) || done.SHA256 != sumHex(b.String()) {
				t.Fatalf("done %+v does not match %d deltas, %d bytes", done, seq, b.Len())
			}
			return b.String(), done
		case <-s.Done:
			t.Fatalf("session ended: %v", s.Err)
		case <-timeout:
			t.Fatal("no done")
		}
	}
}

func accepted(t *testing.T, res proto.Result) proto.InferenceAccepted {
	t.Helper()
	if !res.OK {
		t.Fatalf("chat refused: %+v", res.Error)
	}
	var a proto.InferenceAccepted
	if err := proto.UnmarshalStrict(res.Data, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func refusal(res proto.Result) string {
	if res.OK {
		return "ok"
	}
	return res.Error.Code + " " + res.Error.Message
}

func TestChat(t *testing.T) {
	r, m := chatRig(t)
	r.start()
	s := r.session()
	if !slices.Contains(s.Hello.Actions, "inference.chat@1") || !slices.Contains(s.Hello.Actions, "inference.chat@2") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	cmd := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	res := do(t, s, cmd)
	a := accepted(t, res)
	if a.Request != cmd.Command.ID || a.Model != "llama3:latest" || a.TimeoutMS != proto.DefaultChatTimeoutMS ||
		time.Since(time.UnixMilli(a.AcceptedMS)) > time.Minute {
		t.Fatalf("accepted %+v", a)
	}
	text, done := waitChat(t, s, cmd.Command.ID)
	if text != "Hello, wörld" || done.Stop != proto.InferenceStopStop || done.Error != "" ||
		done.PromptTokens != 3 || done.OutputTokens != 5 || done.TotalNS != 1000 || done.StartedMS < a.AcceptedMS {
		t.Fatalf("%q %+v", text, done)
	}
	eventually(t, "the slot to be free", func() bool { return !r.cfg.Inference.Running() })
	// The same command again gets its result back and does not ask the model again.
	if again := do(t, s, cmd); string(again.Data) != string(res.Data) || m.chats.Load() != 1 {
		t.Fatal("repeat ran again")
	}
	// The next chat runs: the slot was freed before the done was sent.
	cmd = s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("qwen/coder:7b"))
	accepted(t, do(t, s, cmd))
	waitChat(t, s, cmd.Command.ID)
	// Control messages still work on the same session.
	if res := do(t, s, s.NewCommand(proto.ActionPing, 1, nil)); !res.OK {
		t.Fatal("ping failed")
	}
}

func TestChatNotConfigured(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	if slices.Contains(s.Hello.Actions, "inference.chat@1") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	if got := refusal(do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3")))); got != proto.ErrCodeUnknownAction+" " {
		t.Fatalf("got %q", got)
	}
}

func TestChatRefusals(t *testing.T) {
	r, m := chatRig(t)
	r.start()
	s := r.session()
	raw := func(v string) json.RawMessage { return json.RawMessage(v) }
	for _, c := range []struct {
		args json.RawMessage
		want string
	}{
		{nil, "bad_args missing_args"},
		{raw(`null`), "bad_args missing_args"},
		{raw(`{"model":"llama3","messages":[{"role":"user","content":"hi"}],"images":["aGk="]}`), "bad_args bad_args"},
		{raw(`{"model":"llama3","messages":[{"role":"tool","content":"hi"}]}`), "bad_args bad_messages"},
		{raw(`{"model":"llama3","messages":[{"role":"user","content":"hi"}],"max_tokens":99999}`), "bad_args bad_options"},
		{raw(`{"model":"llama3","messages":[{"role":"user","content":"hi"}],"timeout_ms":3600000}`), "bad_args bad_timeout"},
		{chatArgs("registry.example.com/library/llama3"), "bad_args bad_model"},
		{chatArgs("a/b/c"), "bad_args bad_model"},
		{chatArgs("mistral"), "refused unknown_model"},
	} {
		if got := refusal(do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, c.args))); got != c.want {
			t.Errorf("%s: got %q, want %q", c.args, got, c.want)
		}
	}
	if got := refusal(do(t, s, s.NewSeqCommand(proto.ActionInferenceChat, 1, 1, chatArgs("llama3")))); got != "refused commands that change the machine are not supported" {
		t.Errorf("seq: %s", got)
	}
	if m.chats.Load() != 0 {
		t.Fatal("a refused chat reached the model")
	}
	// One at a time.
	m.chat.Store(http.HandlerFunc(hangChat))
	first := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	accepted(t, do(t, s, first))
	busy := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	if got := refusal(do(t, s, busy)); got != "busy inference_running" {
		t.Fatalf("second chat: %s", got)
	}
	// A refusal is not remembered: once the slot is free the same id runs.
	if err := s.Cancel(context.Background(), first.Command.ID); err != nil {
		t.Fatal(err)
	}
	if _, done := waitChat(t, s, first.Command.ID); done.Error != proto.InferenceErrCancelled {
		t.Fatalf("done %+v", done)
	}
	m.chat.Store(http.HandlerFunc(streamText("ok")))
	accepted(t, do(t, s, busy))
	waitChat(t, s, busy.Command.ID)
}

func TestChatCancel(t *testing.T) {
	r, m := chatRig(t)
	m.chat.Store(http.HandlerFunc(hangChat))
	r.start()
	s := r.session()
	cmd := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	accepted(t, do(t, s, cmd))
	// An unknown request id is ignored.
	if err := s.Cancel(context.Background(), "other"); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-s.Deltas:
		if d.Text != "thinking" {
			t.Fatalf("delta %+v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no delta")
	}
	s.Cancel(context.Background(), cmd.Command.ID)
	select {
	case done := <-s.Dones:
		if done.Error != proto.InferenceErrCancelled || done.Stop != "" || done.Deltas != 1 || done.SHA256 != sumHex("thinking") {
			t.Fatalf("done %+v", done)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no done")
	}
	eventually(t, "the model request to end", func() bool { return m.gone.Load() == 1 })
}

func TestChatSessionDrop(t *testing.T) {
	r, m := chatRig(t)
	m.chat.Store(http.HandlerFunc(hangChat))
	r.start()
	s := r.session()
	accepted(t, do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))))
	<-s.Deltas
	s.Conn.CloseNow()
	eventually(t, "the model request to end", func() bool { return m.gone.Load() == 1 })
	eventually(t, "the slot to be free", func() bool { return !r.cfg.Inference.Running() })
	// The next session can chat at once.
	s = r.session()
	m.chat.Store(http.HandlerFunc(streamText("again")))
	cmd := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	accepted(t, do(t, s, cmd))
	if text, _ := waitChat(t, s, cmd.Command.ID); text != "again" {
		t.Fatalf("text %q", text)
	}
}

func TestChatHostileCancel(t *testing.T) {
	r, _ := chatRig(t)
	r.start()
	s := r.session()
	if err := s.Send(context.Background(), proto.TypeInferenceCancel, map[string]any{"request": "c1", "extra": 1}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s)
	// A delta or done from the server is not something the daemon takes.
	s = r.session()
	s.Send(context.Background(), proto.TypeInferenceDelta, proto.InferenceDelta{Request: "c1", Seq: 1, Text: "x"})
	waitDone(t, s)
}

func TestChatDuringRecipe(t *testing.T) {
	r := newRecipeRig(t, true)
	m, e := newModel(t)
	r.cfg.Inference = e
	r.sys.delay = 800 * time.Millisecond
	m.chat.Store(http.HandlerFunc(hangChat))
	r.start()
	s := r.session()
	chat := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	accepted(t, do(t, s, chat))
	// An apply stops the running chat.
	apply := s.NewSeqCommand(proto.ActionRecipeApply, 1, 1, r.args(t, "8080"))
	if err := s.Send(context.Background(), proto.TypeCommand, apply); err != nil {
		t.Fatal(err)
	}
	select {
	case done := <-s.Dones:
		if done.Error != proto.InferenceErrRecipe || done.Stop != "" {
			t.Fatalf("done %+v", done)
		}
		// Drop the stopped chat's deltas, checking they are what the done counts.
		var text strings.Builder
		for range done.Deltas {
			text.WriteString((<-s.Deltas).Text)
		}
		if done.SHA256 != sumHex(text.String()) {
			t.Fatalf("done %+v for %q", done, text.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no done")
	}
	// While it runs, no chat starts.
	if got := refusal(do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3")))); got != "refused recipe_running" {
		t.Fatalf("chat during apply: %s", got)
	}
	select {
	case res := <-s.Results:
		if res.Result.ID != apply.Command.ID || !res.Result.OK {
			t.Fatalf("apply %+v", res.Result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no apply result")
	}
	// After it, chats run again.
	m.chat.Store(http.HandlerFunc(streamText("after")))
	cmd := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs("llama3"))
	accepted(t, do(t, s, cmd))
	waitChat(t, s, cmd.Command.ID)
}

// TestChatBackpressure drives a chat through a session whose connection stops taking deltas:
// the chat is stopped and its done says backpressure, with totals that match what was written.
func TestChatBackpressure(t *testing.T) {
	r, m := chatRig(t)
	// Far more than the queue holds, well under the output cap.
	m.chat.Store(http.HandlerFunc(streamText(slices.Repeat([]string{strings.Repeat("x", 1024)}, 200)...)))
	r.cfg.backpressure = 200 * time.Millisecond
	r.cfg.Logger = slog.New(slog.DiscardHandler)
	a, err := New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := newWire()
	c.deltaGate = make(chan struct{})
	w, _ := startWriter(t, c, 0)
	s := &session{a: a, w: w, id: "s1", seen: map[string]*proto.SignedResult{}, chats: map[string]*inference.Job{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := proto.Command{Machine: r.mach.ID, Session: "s1", ID: "c1", Action: proto.ActionInferenceChat, Version: 1, Args: chatArgs("llama3")}
	if err := s.acceptChat(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	// Let the held delta through only after the chat has given up on the queue.
	eventually(t, "the model to be asked", func() bool { return m.chats.Load() == 1 })
	time.Sleep(time.Second)
	if !chatRunning(s) {
		t.Fatal("the chat ended while a delta was still being written")
	}
	close(c.deltaGate)
	var done proto.SignedInferenceDone
	eventually(t, "the done", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, msg := range c.msgs {
			if msg.Type == proto.TypeInferenceDone {
				return proto.DecodeBody(msg, msg.Type, &done) == nil
			}
		}
		return false
	})
	if err := proto.VerifyInferenceDone(r.key.Public().(ed25519.PublicKey), r.mach.ID, "s1", done); err != nil {
		t.Fatal(err)
	}
	d := done.Done
	ds := c.deltas(t)
	text := joined(t, ds)
	if d.Error != proto.InferenceErrBackpressure || d.Deltas != int64(len(ds)) || d.Bytes != int64(len(text)) || d.SHA256 != sumHex(text) {
		t.Fatalf("done %+v for %d deltas, %d bytes", d, len(ds), len(text))
	}
	if d.Bytes >= 200*1024 {
		t.Fatal("everything was delivered")
	}
	types := c.types()
	if types[0] != proto.TypeResult || types[len(types)-1] != proto.TypeInferenceDone {
		t.Fatalf("order %v", types)
	}
	eventually(t, "the slot to be free", func() bool { return !a.cfg.Inference.Running() })
}

func chatRunning(s *session) bool {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	return len(s.chats) > 0
}

// TestChatModelSwitchesSurviveReconnect checks that the switch cap is the machine's, not the
// session's.
func TestChatModelSwitchesSurviveReconnect(t *testing.T) {
	r, _ := chatRig(t)
	slowHeartbeat(r)
	r.start()
	s := r.session()
	models := []string{"llama3", "qwen/coder:7b"}
	for i := range inference.ModelSwitchesPerHour + 1 {
		cmd := s.NewCommand(proto.ActionInferenceChat, 1, chatArgs(models[i%2]))
		accepted(t, do(t, s, cmd))
		waitChat(t, s, cmd.Command.ID)
		eventually(t, "the slot to be free", func() bool { return !r.cfg.Inference.Running() })
	}
	other := models[(inference.ModelSwitchesPerHour+1)%2]
	s.Conn.CloseNow()
	s = r.session()
	if got := refusal(do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, chatArgs(other)))); got != "refused model_switch_cap" {
		t.Fatalf("after a reconnect: %s", got)
	}
}

// stubSession is a session on a recording wire, for tests that need to hold the connection.
func stubSession(t *testing.T, r *rig, c *wire) (*session, context.Context) {
	t.Helper()
	r.cfg.Logger = slog.New(slog.DiscardHandler)
	a, err := New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := startWriter(t, c, 0)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &session{a: a, w: w, id: "s1", seen: map[string]*proto.SignedResult{}, chats: map[string]*inference.Job{}}, ctx
}

func wireDone(t *testing.T, c *wire) (proto.SignedInferenceDone, bool) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var done proto.SignedInferenceDone
	for _, msg := range c.msgs {
		if msg.Type == proto.TypeInferenceDone {
			return done, proto.DecodeBody(msg, msg.Type, &done) == nil
		}
	}
	return done, false
}

// TestChatDeadlineCoversBackpressure checks that a connection that stops taking deltas does not
// stretch a chat past timeout_ms: the model is stopped at the deadline counted from acceptance,
// not BackpressureTimeout later.
func TestChatDeadlineCoversBackpressure(t *testing.T) {
	r, m := chatRig(t)
	// Text that keeps coming until the daemon goes away.
	m.chat.Store(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		b, _ := json.Marshal(map[string]any{"message": map[string]string{"content": strings.Repeat("x", 1024)}, "done": false})
		for r.Context().Err() == nil {
			if _, err := fmt.Fprintf(w, "%s\n", b); err != nil {
				<-r.Context().Done()
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	}))
	c := newWire()
	c.deltaGate = make(chan struct{})
	s, ctx := stubSession(t, r, c) // backpressure is the default, far longer than the timeout
	args, _ := json.Marshal(proto.InferenceChatArgs{Model: "llama3", Messages: []proto.ChatMessage{{Role: proto.ChatRoleUser, Content: "hi"}}, TimeoutMS: proto.MinChatTimeoutMS})
	start := time.Now()
	cmd := proto.Command{Machine: r.mach.ID, Session: "s1", ID: "c1", Action: proto.ActionInferenceChat, Version: 1, Args: args}
	if err := s.acceptChat(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the model request to end", func() bool { return m.gone.Load() == 1 })
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("the model was stopped %v after acceptance", d)
	}
	close(c.deltaGate) // the one delta being written finishes
	var done proto.SignedInferenceDone
	eventually(t, "the done", func() bool { var ok bool; done, ok = wireDone(t, c); return ok })
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("done %v after acceptance", d)
	}
	ds := c.deltas(t)
	text := joined(t, ds)
	if d := done.Done; d.Error != proto.InferenceErrDeadline || d.Deltas != int64(len(ds)) || d.SHA256 != sumHex(text) {
		t.Fatalf("done %+v for %d deltas", d, len(ds))
	}
}

// TestChatModelRefusalNotRemembered checks that a refusal from the model check leaves the id
// free, like every other refusal.
func TestChatModelRefusalNotRemembered(t *testing.T) {
	r, _ := chatRig(t)
	c := newWire()
	s, ctx := stubSession(t, r, c)
	cmd := proto.Command{Machine: r.mach.ID, Session: "s1", ID: "c1", Action: proto.ActionInferenceChat, Version: 1, Args: chatArgs("mistral")}
	if err := s.acceptChat(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the refusal", func() bool { return slices.Contains(c.types(), proto.TypeResult) })
	s.mu.Lock()
	_, seen := s.seen["c1"]
	s.mu.Unlock()
	if seen {
		t.Fatal("the refusal was remembered")
	}
}

func TestChatThinkOnlyOnVersion2(t *testing.T) {
	r, _ := chatRig(t)
	r.start()
	s := r.session()
	args, _ := json.Marshal(proto.InferenceChatArgs{Model: "llama3", Think: true, Messages: []proto.ChatMessage{{Role: proto.ChatRoleUser, Content: "hi"}}})
	if got := refusal(do(t, s, s.NewCommand(proto.ActionInferenceChat, 1, args))); got != proto.ErrCodeBadArgs+" "+proto.InferenceBadArgs {
		t.Fatalf("v1: %q", got)
	}
	cmd := s.NewCommand(proto.ActionInferenceChat, 2, args)
	accepted(t, do(t, s, cmd))
	waitChat(t, s, cmd.Command.ID)
}
