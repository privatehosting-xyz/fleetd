package proto

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestValidModelName(t *testing.T) {
	good := []string{
		"llama3", "llama3:latest", "llama3.2:3b", "qwen2.5-coder:7b-instruct-q4_K_M",
		"library/llama3", "some_user/model-1:v1.0", "a", "a:B",
	}
	for _, s := range good {
		if !ValidModelName(s) {
			t.Errorf("%q refused", s)
		}
	}
	bad := []string{
		"", "Llama3", "llama3:", ":tag", "/llama3", "llama3/", "a/b/c",
		"registry.example.com/library/llama3", // a host part
		"example.com/llama3",                  // a namespace with a dot is a host
		"localhost:11434/llama3",              // a port
		"a..b", "a/..", "../a", ".a", "-a", "a b", "a\nb", "a@sha256:00", "a:tag:more",
		"http://example.com/a", "a?b", "a#b", "a%2fb", "a\\b", "é",
		strings.Repeat("a", 65), // name part over 64
		strings.Repeat("a", 63) + "/" + strings.Repeat("b", 64) + ":" + strings.Repeat("c", 10), // over 128 in all
	}
	for _, s := range bad {
		if ValidModelName(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func chatArgs() InferenceChatArgs {
	return InferenceChatArgs{Model: "llama3", Messages: []ChatMessage{{Role: ChatRoleUser, Content: "hello"}}}
}

func TestInferenceChatArgsCheck(t *testing.T) {
	ip := func(v int) *int { return &v }
	cases := []struct {
		name string
		edit func(*InferenceChatArgs)
		want string
	}{
		{"ok", func(*InferenceChatArgs) {}, ""},
		{"all options", func(a *InferenceChatArgs) {
			a.MaxTokens, a.ContextTokens, a.TemperatureMilli, a.TimeoutMS = MaxChatTokens, MaxChatContext, ip(MaxChatTemperatureMilli), MaxChatTimeoutMS
			a.Messages = append([]ChatMessage{{Role: ChatRoleSystem, Content: "be brief"}}, a.Messages...)
			a.Messages = append(a.Messages, ChatMessage{Role: ChatRoleAssistant, Content: "hi\tthere\r\n"})
		}, ""},
		{"zero temperature", func(a *InferenceChatArgs) { a.TemperatureMilli = ip(0) }, ""},
		{"bad model", func(a *InferenceChatArgs) { a.Model = "example.com/x" }, InferenceBadModel},
		{"no messages", func(a *InferenceChatArgs) { a.Messages = nil }, InferenceBadMessages},
		{"too many messages", func(a *InferenceChatArgs) {
			for len(a.Messages) <= MaxChatMessages {
				a.Messages = append(a.Messages, ChatMessage{Role: ChatRoleUser, Content: "x"})
			}
		}, InferenceBadMessages},
		{"tool role", func(a *InferenceChatArgs) { a.Messages[0].Role = "tool" }, InferenceBadMessages},
		{"empty role", func(a *InferenceChatArgs) { a.Messages[0].Role = "" }, InferenceBadMessages},
		{"empty content", func(a *InferenceChatArgs) { a.Messages[0].Content = "" }, InferenceBadMessages},
		{"control char", func(a *InferenceChatArgs) { a.Messages[0].Content = "a\x00b" }, InferenceBadMessages},
		{"escape", func(a *InferenceChatArgs) { a.Messages[0].Content = "a\x1b[2Jb" }, InferenceBadMessages},
		{"del", func(a *InferenceChatArgs) { a.Messages[0].Content = "a\x7f" }, InferenceBadMessages},
		{"bad utf8", func(a *InferenceChatArgs) { a.Messages[0].Content = "a\xffb" }, InferenceBadMessages},
		{"content at cap", func(a *InferenceChatArgs) { a.Messages[0].Content = strings.Repeat("x", MaxChatContentBytes) }, ""},
		{"content over cap", func(a *InferenceChatArgs) {
			a.Messages[0].Content = strings.Repeat("x", MaxChatContentBytes)
			a.Messages = append(a.Messages, ChatMessage{Role: ChatRoleUser, Content: "y"})
		}, InferenceBadMessages},
		{"negative tokens", func(a *InferenceChatArgs) { a.MaxTokens = -1 }, InferenceBadOptions},
		{"too many tokens", func(a *InferenceChatArgs) { a.MaxTokens = MaxChatTokens + 1 }, InferenceBadOptions},
		{"context small", func(a *InferenceChatArgs) { a.ContextTokens = MinChatContext - 1 }, InferenceBadOptions},
		{"context large", func(a *InferenceChatArgs) { a.ContextTokens = MaxChatContext + 1 }, InferenceBadOptions},
		{"negative temperature", func(a *InferenceChatArgs) { a.TemperatureMilli = ip(-1) }, InferenceBadOptions},
		{"hot temperature", func(a *InferenceChatArgs) { a.TemperatureMilli = ip(MaxChatTemperatureMilli + 1) }, InferenceBadOptions},
		{"short timeout", func(a *InferenceChatArgs) { a.TimeoutMS = MinChatTimeoutMS - 1 }, InferenceBadTimeout},
		{"negative timeout", func(a *InferenceChatArgs) { a.TimeoutMS = -5 }, InferenceBadTimeout},
		{"long timeout", func(a *InferenceChatArgs) { a.TimeoutMS = MaxChatTimeoutMS + 1 }, InferenceBadTimeout},
	}
	for _, c := range cases {
		a := chatArgs()
		c.edit(&a)
		if got := a.Check(); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestInferenceChatArgsStrict(t *testing.T) {
	// Fields the model server would act on are not part of the args at all.
	for _, extra := range []string{`"images":[]`, `"tools":[]`, `"format":"json"`, `"template":"x"`,
		`"raw":true`, `"system":"x"`, `"options":{}`, `"stream":false`, `"keep_alive":-1`} {
		raw := `{"model":"llama3","messages":[{"role":"user","content":"hi"}],` + extra + `}`
		var a InferenceChatArgs
		if UnmarshalStrict([]byte(raw), &a) == nil {
			t.Errorf("%s accepted", extra)
		}
	}
	var a InferenceChatArgs
	if UnmarshalStrict([]byte(`{"model":"llama3","messages":[{"role":"user","content":"hi","images":["x"]}]}`), &a) == nil {
		t.Error("message images accepted")
	}
}

func TestInferenceDeltaCheck(t *testing.T) {
	ok := InferenceDelta{Request: "c1", Seq: 1, Text: "hé"}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	for _, d := range []InferenceDelta{
		{Request: "", Seq: 1, Text: "a"},
		{Request: "c1", Seq: 0, Text: "a"},
		{Request: "c1", Seq: 1, Text: ""},
		{Request: "c1", Seq: 1, Text: "\xff"},
		{Request: "c1", Seq: 1, Text: strings.Repeat("a", MaxDeltaTextBytes+1)},
	} {
		if d.Check() == nil {
			t.Errorf("%+v accepted", d)
		}
	}
	// The largest delta, every byte escaped, still fits a message.
	b, err := Encode(TypeInferenceDelta, InferenceDelta{Request: strings.Repeat("c", 64), Seq: 1 << 62, Text: strings.Repeat("\x01", MaxDeltaTextBytes)})
	if err != nil || len(b) > MaxMessageBytes {
		t.Fatalf("largest delta is %d bytes (%v)", len(b), err)
	}
}

func testDone() InferenceDone {
	return InferenceDone{
		Machine: "m1", Session: "s1", Request: "c1", Deltas: 2, Bytes: 5,
		SHA256: strings.Repeat("ab", 32), Stop: InferenceStopStop, PromptTokens: 3, OutputTokens: 4,
		LoadNS: 1, PromptNS: 2, GenerateNS: 3, TotalNS: 6, StartedMS: 1_700_000_000_123, ElapsedNS: 7,
	}
}

func TestInferenceDoneSignVerify(t *testing.T) {
	k := key(t, 7)
	pub := k.Public().(ed25519.PublicKey)
	sd, err := SignInferenceDone(k, testDone())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyInferenceDone(pub, "m1", "s1", sd); err != nil {
		t.Fatal(err)
	}
	// It survives the wire.
	b, _ := json.Marshal(sd)
	var back SignedInferenceDone
	if err := UnmarshalStrict(b, &back); err != nil || VerifyInferenceDone(pub, "m1", "s1", back) != nil {
		t.Fatalf("round trip: %v", err)
	}
	if VerifyInferenceDone(pub, "m1", "s2", sd) == nil || VerifyInferenceDone(pub, "m2", "s1", sd) == nil {
		t.Error("done accepted for another session or machine")
	}
	if VerifyInferenceDone(key(t, 8).Public().(ed25519.PublicKey), "m1", "s1", sd) == nil {
		t.Error("done accepted with another key")
	}
	for name, edit := range map[string]func(*InferenceDone){
		"bytes":  func(d *InferenceDone) { d.Bytes++ },
		"deltas": func(d *InferenceDone) { d.Deltas++ },
		"sha":    func(d *InferenceDone) { d.SHA256 = strings.Repeat("cd", 32) },
		"stop":   func(d *InferenceDone) { d.Stop = InferenceStopLength },
		"tokens": func(d *InferenceDone) { d.OutputTokens++ },
	} {
		bad := sd
		edit(&bad.Done)
		if VerifyInferenceDone(pub, "m1", "s1", bad) == nil {
			t.Errorf("tampered %s accepted", name)
		}
	}
	// A signature for another purpose does not pass as a done.
	other, _ := Sign(k, PurposeResult, sd.Done)
	if VerifyInferenceDone(pub, "m1", "s1", SignedInferenceDone{Done: sd.Done, Sig: other}) == nil {
		t.Error("signature for another purpose accepted")
	}
}

func TestInferenceDoneFixedSets(t *testing.T) {
	k := key(t, 7)
	for name, edit := range map[string]func(*InferenceDone){
		"neither":         func(d *InferenceDone) { d.Stop = "" },
		"both":            func(d *InferenceDone) { d.Error = InferenceErrFailed },
		"unknown stop":    func(d *InferenceDone) { d.Stop = "eos" },
		"free error text": func(d *InferenceDone) { d.Stop, d.Error = "", "model not found" },
		"bad sha":         func(d *InferenceDone) { d.SHA256 = "x" },
		"negative":        func(d *InferenceDone) { d.TotalNS = -1 },
		"too many bytes":  func(d *InferenceDone) { d.Bytes = MaxChatOutputBytes + 1 },
		"bad request":     func(d *InferenceDone) { d.Request = "" },
	} {
		d := testDone()
		edit(&d)
		if _, err := SignInferenceDone(k, d); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	for _, e := range []string{InferenceErrCancelled, InferenceErrDeadline, InferenceErrDutyCap, InferenceErrBackpressure,
		InferenceErrRecipe, InferenceErrUnreachable, InferenceErrStatus, InferenceErrBad, InferenceErrUpstream, InferenceErrFailed} {
		d := testDone()
		d.Stop, d.Error = "", e
		if _, err := SignInferenceDone(k, d); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
}

func TestInferenceChatArgsThink(t *testing.T) {
	var a InferenceChatArgs
	if err := UnmarshalStrict([]byte(`{"model":"llama3","messages":[{"role":"user","content":"hi"}],"think":true}`), &a); err != nil || !a.Think {
		t.Fatalf("think true: %v %+v", err, a)
	}
	a = InferenceChatArgs{}
	if err := UnmarshalStrict([]byte(`{"model":"llama3","messages":[{"role":"user","content":"hi"}]}`), &a); err != nil || a.Think {
		t.Fatalf("think absent: %v %+v", err, a)
	}
}
