// Package inference runs inference.chat: one chat at a time, sent to the model server on this
// machine's loopback and read back as a stream. Only the daemon's own constants decide where the
// request goes and what it may hold: the URL, the headers and the shape of the body are fixed
// here, and the server only fills in the model, the messages and a few range-checked numbers.
package inference

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The model server is reached at one fixed loopback address. Nothing from Fleet, the policy or
// the environment reaches the host, the port, the path or the headers.
const (
	modelServerAddr = "127.0.0.1:11434"
	chatURL         = "http://" + modelServerAddr + "/api/chat"
	tagsURL         = "http://" + modelServerAddr + "/api/tags"
)

// Daemon limits. They are not part of the protocol: Fleet cannot change them.
const (
	// ChatsPerMinute caps the chats accepted in any minute.
	ChatsPerMinute = 20
	// GenerationPerHour caps the time chats may run in any hour, counted from when each starts
	// asking the model to when it ends, and at least MinChargePerChat. A chat is bounded by what
	// is left of it.
	GenerationPerHour = 30 * time.Minute
	// MinGenerationLeft is the least that must be left of GenerationPerHour to accept a chat.
	MinGenerationLeft = time.Second
	// MinChargePerChat is what a chat that asks the model counts toward GenerationPerHour at
	// least, however soon it ends: asking may load the model, which costs far more than the
	// milliseconds a cancelled chat runs.
	MinChargePerChat = 5 * time.Second
	// ModelSwitchesPerHour caps, in any hour, the chats that ask for a different model than the
	// chat that last asked the model server. Each may load a model.
	ModelSwitchesPerHour = 12
	// MaxLineBytes caps one line of the model server's streamed answer.
	MaxLineBytes = 64 << 10
	// MaxTagsBytes caps the model server's model list.
	MaxTagsBytes = 256 << 10
	// TagsTimeout bounds the model list request.
	TagsTimeout = 2 * time.Second
	// TagsCacheTTL is how long a model list is reused.
	TagsCacheTTL = 10 * time.Second
	// MaxTags caps the models read from the list.
	MaxTags = 256
	// KeepAlive is how long the model server keeps the model loaded after a chat. It is fixed.
	KeepAlive = "5m"
	// maxHeaderBytes caps the model server's response headers.
	maxHeaderBytes = 16 << 10
)

// Config is what an Engine needs. Every field may be left zero.
type Config struct {
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Dial connects to the model server. It is only ever called with "tcp" and
	// 127.0.0.1:11434 and exists so tests can reach a fake on another loopback port; nil means
	// a plain dial.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Engine runs chats, one at a time, within the daemon's limits.
type Engine struct {
	now    func() time.Time
	client *http.Client

	mu       sync.Mutex
	running  *Job
	applying int
	starts   []time.Time // when chats were accepted, the last minute
	used     []usage     // generation time of chats that ended, the last hour
	// lastModel is the model the last chat to ask the model server asked for; switches are when
	// a chat asked for another one, the last hour. Both outlive sessions.
	lastModel string
	switches  []time.Time

	tagsMu sync.Mutex
	tags   map[string]bool
	tagsAt time.Time
}

type usage struct {
	end time.Time
	d   time.Duration
}

// New returns an Engine.
func New(cfg Config) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	tr := &http.Transport{
		Proxy: nil, // never from the environment
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != modelServerAddr {
				return nil, errors.New("inference: only the loopback model server is dialled")
			}
			return dial(ctx, network, addr)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		ForceAttemptHTTP2:      false,
	}
	return &Engine{
		now: cfg.Now,
		client: &http.Client{
			Transport: tr,
			// A redirect is never followed: its 3xx answer is the answer, and is refused as a status
			// other than 200.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Cancel causes, mapped to done error codes.
var (
	// ErrCancelled is the cause when Fleet cancels a chat.
	ErrCancelled = errors.New("inference: cancelled")
	// ErrBackpressure is the cause when the connection does not take the deltas in time.
	ErrBackpressure = errors.New("inference: backpressure")
	errRecipe       = errors.New("inference: recipe apply started")
	errDuty         = errors.New("inference: hourly generation limit reached")
	errDeadline     = errors.New("inference: timeout")
	errReleased     = errors.New("inference: released")
)

// Job is one chat from Reserve to Release.
type Job struct {
	e       *Engine
	args    proto.InferenceChatArgs
	model   string
	timeout time.Duration
	dutyCut bool // the timeout was cut to what is left of the hourly limit

	ctx      context.Context // ends at the deadline, timeout after acceptance
	cancel   context.CancelCauseFunc
	stopTime context.CancelFunc
	accepted time.Time
	ran      bool
	start    time.Time
	released bool
}

func refuse(code, word string) *proto.ResultError {
	return &proto.ResultError{Code: code, Message: word}
}

// Decode decodes and checks the args of an inference.chat command of the given version, without
// any I/O. Version 1 does not have think, so a command of version 1 that sets it is bad_args.
func Decode(raw json.RawMessage, version int) (proto.InferenceChatArgs, *proto.ResultError) {
	var a proto.InferenceChatArgs
	if t := bytes.TrimSpace(raw); len(t) == 0 || string(t) == "null" {
		return a, refuse(proto.ErrCodeBadArgs, proto.InferenceMissingArgs)
	}
	if proto.UnmarshalStrict(raw, &a) != nil || (version < 2 && a.Think) {
		return a, refuse(proto.ErrCodeBadArgs, proto.InferenceBadArgs)
	}
	if w := a.Check(); w != "" {
		return a, refuse(proto.ErrCodeBadArgs, w)
	}
	return a, nil
}

// Reserve takes the one chat slot for checked args, if no other chat runs, no recipe apply runs
// and the duty limits allow it. The job lives under parent; Release must be called.
func (e *Engine) Reserve(parent context.Context, a proto.InferenceChatArgs) (*Job, *proto.ResultError) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	switch {
	case e.applying > 0:
		return nil, refuse(proto.ErrCodeRefused, proto.InferenceRecipeRunning)
	case e.running != nil:
		return nil, refuse(proto.ErrCodeBusy, proto.InferenceBusy)
	}
	e.prune(now)
	left := GenerationPerHour
	for _, u := range e.used {
		left -= u.d
	}
	if len(e.starts) >= ChatsPerMinute || left < MinGenerationLeft {
		return nil, refuse(proto.ErrCodeRefused, proto.InferenceDutyCap)
	}
	model := normalModel(a.Model)
	if e.lastModel != "" && model != e.lastModel && len(e.switches) >= ModelSwitchesPerHour {
		return nil, refuse(proto.ErrCodeRefused, proto.InferenceModelSwitchCap)
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if a.TimeoutMS == 0 {
		timeout = proto.DefaultChatTimeoutMS * time.Millisecond
	}
	j := &Job{e: e, args: a, model: model, timeout: timeout, accepted: now}
	if left < timeout {
		j.timeout, j.dutyCut = left, true
	}
	// The deadline runs from here, so the model check, the answer and the wait for the
	// connection all fall inside timeout.
	ctx, cancel := context.WithCancelCause(parent)
	j.ctx, j.stopTime = context.WithTimeoutCause(ctx, j.timeout, errDeadline)
	j.cancel = cancel
	e.starts = append(e.starts, now)
	e.running = j
	return j, nil
}

// prune drops what is outside the duty windows. e.mu is held.
func (e *Engine) prune(now time.Time) {
	i := 0
	for i < len(e.starts) && now.Sub(e.starts[i]) >= time.Minute {
		i++
	}
	e.starts = e.starts[i:]
	i = 0
	for i < len(e.used) && now.Sub(e.used[i].end) >= time.Hour {
		i++
	}
	e.used = e.used[i:]
	i = 0
	for i < len(e.switches) && now.Sub(e.switches[i]) >= time.Hour {
		i++
	}
	e.switches = e.switches[i:]
}

// BeginApply marks a recipe apply as running: the running chat, if any, is cancelled and no chat
// is accepted until the returned function is called.
func (e *Engine) BeginApply() (end func()) {
	e.mu.Lock()
	e.applying++
	if e.running != nil {
		e.running.cancel(errRecipe)
	}
	e.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Lock()
			e.applying--
			e.mu.Unlock()
		})
	}
}

// Running reports whether a chat holds the slot.
func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running != nil
}

// Context is the job's context: done when the job is cancelled, its session ends or it times
// out.
func (j *Job) Context() context.Context { return j.ctx }

// Cancel stops the job with cause (ErrCancelled, ErrBackpressure).
func (j *Job) Cancel(cause error) { j.cancel(cause) }

// Model is the model name as it is sent to the model server.
func (j *Job) Model() string { return j.model }

// Timeout is the bound the job runs under.
func (j *Job) Timeout() time.Duration { return j.timeout }

// Accepted is when the job was reserved.
func (j *Job) Accepted() time.Time { return j.accepted }

// Release frees the slot and counts the job's generation time. Calling it again does nothing.
func (j *Job) Release() {
	e := j.e
	e.mu.Lock()
	defer e.mu.Unlock()
	if j.released {
		return
	}
	j.released = true
	j.cancel(errReleased)
	j.stopTime()
	if j.ran {
		now := e.now()
		e.used = append(e.used, usage{end: now, d: max(now.Sub(j.start), MinChargePerChat)})
	}
	if e.running == j {
		e.running = nil
	}
}

// normalModel adds ":latest" to a name without a tag, as the model server does.
func normalModel(name string) string {
	if strings.Contains(name, ":") {
		return name
	}
	return name + ":latest"
}

// CheckModel asks the model server for its model list (reused for TagsCacheTTL) and refuses a
// model it does not list.
func (j *Job) CheckModel() *proto.ResultError {
	tags, ok := j.e.modelList(j.ctx)
	if j.ctx.Err() != nil {
		return refuse(proto.ErrCodeRefused, j.refusalWord())
	}
	if !ok {
		return refuse(proto.ErrCodeRefused, proto.InferenceModelServerDown)
	}
	if !tags[j.model] {
		return refuse(proto.ErrCodeRefused, proto.InferenceUnknownModel)
	}
	return nil
}

func (j *Job) refusalWord() string {
	if errors.Is(context.Cause(j.ctx), errRecipe) {
		return proto.InferenceRecipeRunning
	}
	switch j.TimeUp() {
	case proto.InferenceErrDutyCap:
		return proto.InferenceDutyCap
	case proto.InferenceErrDeadline:
		return proto.InferenceDeadline
	}
	return proto.InferenceCancelled
}

// TimeUp is the error code of a job whose time ran out, deadline or duty_cap when the hourly
// limit cut it, and "" while it has time left or ended for another reason.
func (j *Job) TimeUp() string {
	if !errors.Is(context.Cause(j.ctx), errDeadline) {
		return ""
	}
	if j.dutyCut {
		return proto.InferenceErrDutyCap
	}
	return proto.InferenceErrDeadline
}

// Deadline is when the job's time runs out.
func (j *Job) Deadline() time.Time {
	d, _ := j.ctx.Deadline()
	return d
}

// Outcome is how a chat ended.
type Outcome struct {
	Stop, Error                  string
	PromptTokens, OutputTokens   int64
	LoadNS, PromptNS, GenerateNS int64
	TotalNS                      int64
	Started                      time.Time
	Elapsed                      time.Duration
}

// The request body, built from these types only: nothing else can reach the model server.
type upstreamRequest struct {
	Model     string            `json:"model"`
	Messages  []upstreamMessage `json:"messages"`
	Stream    bool              `json:"stream"`
	KeepAlive string            `json:"keep_alive"`
	Options   upstreamOptions   `json:"options"`
	// Think is false to ask a reasoning model not to reason, so that the token limit goes to the
	// answer, or true when the chat asked for reasoning. Ollama accepts false for every model; it
	// is left out of the last retry made for another or older server that rejects the request with
	// a 400 that names it.
	Think *bool `json:"think,omitempty"`
}

type upstreamMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type upstreamOptions struct {
	NumPredict  int      `json:"num_predict"`
	NumCtx      int      `json:"num_ctx"`
	Temperature *float64 `json:"temperature,omitempty"`
}

// upstreamChunk is the part of one streamed line the daemon reads. Anything else in it is
// ignored, and nothing of it but the text pieces and the numbers leaves the daemon.
type upstreamChunk struct {
	Message *struct {
		Content string `json:"content"`
		// Thinking is the model's reasoning text. It is passed on only when the chat asked to think
		// and the model server accepted that; otherwise it is only noticed.
		Thinking string `json:"thinking"`
	} `json:"message"`
	Done               bool   `json:"done"`
	DoneReason         string `json:"done_reason"`
	Error              string `json:"error"`
	TotalDuration      int64  `json:"total_duration"`
	LoadDuration       int64  `json:"load_duration"`
	PromptEvalCount    int64  `json:"prompt_eval_count"`
	PromptEvalDuration int64  `json:"prompt_eval_duration"`
	EvalCount          int64  `json:"eval_count"`
	EvalDuration       int64  `json:"eval_duration"`
}

// thinkMode is how a request sets think: on and off send the field, omit leaves it out.
type thinkMode int

const (
	thinkOn thinkMode = iota
	thinkOff
	thinkOmit
)

const (
	thinkOpen  = "<think>"
	thinkClose = "</think>"
)

func (j *Job) body(mode thinkMode) ([]byte, error) {
	a := j.args
	req := upstreamRequest{
		Model:     j.model,
		Stream:    true,
		KeepAlive: KeepAlive,
		Options:   upstreamOptions{NumPredict: a.MaxTokens, NumCtx: a.ContextTokens},
	}
	if req.Options.NumPredict == 0 {
		req.Options.NumPredict = proto.DefaultChatTokens
	}
	if req.Options.NumCtx == 0 {
		req.Options.NumCtx = proto.DefaultChatContext
	}
	switch mode {
	case thinkOn:
		t := true
		req.Think = &t
	case thinkOff:
		f := false
		req.Think = &f
	}
	if a.TemperatureMilli != nil {
		t := float64(*a.TemperatureMilli) / 1000
		req.Options.Temperature = &t
	}
	for _, m := range a.Messages {
		req.Messages = append(req.Messages, upstreamMessage{Role: m.Role, Content: m.Content})
	}
	return json.Marshal(req)
}

// Run asks the model server and hands each piece of text to emit, in order, until the answer
// ends, a limit is reached or the job is cancelled. emit returning an error stops the chat with
// that error as the cause (ErrBackpressure).
func (j *Job) Run(emit func(text string) error) Outcome {
	e := j.e
	e.mu.Lock()
	j.ran = true
	j.start = e.now()
	if e.lastModel != j.model {
		if e.lastModel != "" {
			e.switches = append(e.switches, j.start)
		}
		e.lastModel = j.model
	}
	e.mu.Unlock()
	out := Outcome{Started: j.start}
	ctx := j.ctx
	mode := thinkOff
	if j.args.Think {
		mode = thinkOn
	}
	stop, errCode := j.stream(ctx, emit, &out, mode)
	for errCode == errRetryWithoutThink && mode != thinkOmit {
		// The server refused the request with a 400 that names think (a model that does not
		// support thinking, or another or older server); nothing was emitted, so ask again with
		// less: a chat that asked to think is asked once more with think false (no reasoning), and
		// a request with think false is asked once more without the field.
		mode++
		stop, errCode = j.stream(ctx, emit, &out, mode)
	}
	if errCode != "" {
		// The cause says why the context ended; it wins over what the read saw as a result.
		switch cause := context.Cause(ctx); {
		case ctx.Err() == nil:
		case errors.Is(cause, ErrCancelled):
			errCode = proto.InferenceErrCancelled
		case errors.Is(cause, ErrBackpressure):
			errCode = proto.InferenceErrBackpressure
		case errors.Is(cause, errRecipe):
			errCode = proto.InferenceErrRecipe
		case errors.Is(cause, errDeadline):
			errCode = j.TimeUp()
		default:
			errCode = proto.InferenceErrCancelled
		}
		out.Error = errCode
	} else {
		out.Stop = stop
	}
	out.Elapsed = max(e.now().Sub(j.start), 0)
	return out
}

// errRetryWithoutThink is stream's internal answer for a 400, to a request that set think, whose
// body mentions think.
const errRetryWithoutThink = "retry_without_think"

func (j *Job) stream(ctx context.Context, emit func(string) error, out *Outcome, mode thinkMode) (stop, errCode string) {
	body, err := j.body(mode)
	if err != nil {
		return "", proto.InferenceErrFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL, bytes.NewReader(body))
	if err != nil {
		return "", proto.InferenceErrFailed
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := j.e.client.Do(req)
	if err != nil {
		return "", proto.InferenceErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest && mode != thinkOmit {
		// Only a 400 that names think is a reason to ask again; any other is the answer.
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if strings.Contains(strings.ToLower(string(b)), "think") {
			return "", errRetryWithoutThink
		}
		return "", proto.InferenceErrStatus
	}
	if resp.StatusCode != http.StatusOK {
		return "", proto.InferenceErrStatus
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), MaxLineBytes)
	var total int
	thought, answered, open := false, false, false
	// failed is set when emit refused text; the chat is then over and nothing more is sent.
	failed := false
	put := func(text string) bool {
		if err := emit(text); err != nil {
			j.cancel(err)
			failed = true
			return false
		}
		total += len(text)
		return true
	}
	// send passes text on, up to limit bytes of the reply in all; capped is true when text was cut.
	send := func(text string, limit int) (capped, ok bool) {
		if total+len(text) > limit {
			text = cutUTF8(text, limit-total)
			capped = true
		}
		if text != "" && !put(text) {
			return false, false
		}
		return capped, true
	}
	// closeThink ends the reasoning block, if one is open. Its room is kept back from the
	// reasoning text, so the block always closes within the limit.
	closeThink := func() bool {
		if !open {
			return true
		}
		open = false
		return put(thinkClose)
	}
	// However the stream ends (a read error, a line too long, no final line, a cancellation or
	// any other failure), an open block is closed, so the reply never ends inside one. If the
	// chat is already over for the connection this send fails and is not reported.
	defer func() {
		if !failed {
			closeThink()
		}
	}()
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var c upstreamChunk
		if !utf8.Valid(line) || json.Unmarshal(line, &c) != nil {
			return "", proto.InferenceErrBad
		}
		if c.Error != "" {
			return "", proto.InferenceErrUpstream
		}
		if c.Message != nil && c.Message.Thinking != "" {
			thought = true
			if mode == thinkOn {
				if !open {
					if total+len(thinkOpen)+len(thinkClose) >= proto.MaxChatOutputBytes {
						return proto.InferenceStopOutputCap, ""
					}
					if !put(thinkOpen) {
						return "", proto.InferenceErrFailed
					}
					open = true
				}
				capped, ok := send(c.Message.Thinking, proto.MaxChatOutputBytes-len(thinkClose))
				if !ok {
					return "", proto.InferenceErrFailed
				}
				if capped {
					if !closeThink() {
						return "", proto.InferenceErrFailed
					}
					return proto.InferenceStopOutputCap, ""
				}
			}
		}
		if c.Message != nil && c.Message.Content != "" {
			piece := c.Message.Content
			limit := proto.MaxChatOutputBytes
			if strings.TrimSpace(piece) != "" {
				answered = true
				if !closeThink() {
					return "", proto.InferenceErrFailed
				}
			} else if open {
				// Whitespace between reasoning pieces does not end the block.
				limit -= len(thinkClose)
			}
			capped, ok := send(piece, limit)
			if !ok {
				return "", proto.InferenceErrFailed
			}
			if capped {
				return proto.InferenceStopOutputCap, ""
			}
		}
		if c.Done {
			if c.TotalDuration < 0 || c.LoadDuration < 0 || c.PromptEvalCount < 0 || c.PromptEvalDuration < 0 ||
				c.EvalCount < 0 || c.EvalDuration < 0 {
				return "", proto.InferenceErrBad
			}
			out.PromptTokens, out.OutputTokens = c.PromptEvalCount, c.EvalCount
			out.LoadNS, out.PromptNS, out.GenerateNS, out.TotalNS = c.LoadDuration, c.PromptEvalDuration, c.EvalDuration, c.TotalDuration
			if !closeThink() {
				return "", proto.InferenceErrFailed
			}
			if !answered && thought && mode != thinkOn && (c.DoneReason == "stop" || c.DoneReason == "length" || c.DoneReason == "") {
				// Only reasoning came back, and it was not asked for, so its text is not passed on.
				return proto.InferenceStopEmptyAnswer, ""
			}
			switch c.DoneReason {
			case "stop", "":
				return proto.InferenceStopStop, ""
			case "length":
				return proto.InferenceStopLength, ""
			default:
				return proto.InferenceStopOther, ""
			}
		}
	}
	if ctx.Err() != nil {
		return "", proto.InferenceErrFailed // replaced by the cause
	}
	// A line over MaxLineBytes, a read error, or the stream ended before its done line.
	return "", proto.InferenceErrBad
}

// cutUTF8 returns the longest prefix of s of at most n bytes that ends between characters.
func cutUTF8(s string, n int) string {
	if n >= len(s) {
		return s
	}
	if n <= 0 {
		return ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
