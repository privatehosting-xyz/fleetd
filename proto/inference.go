package proto

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"
)

// ActionInferenceChat asks the daemon to send one chat to the model server on the machine's own
// loopback (127.0.0.1:11434) and stream the answer back. It does not change the machine, so it is
// sent with Seq 0. The daemon lists inference.chat@1 in its hello only when it runs the action; a
// server must not send it to a daemon that does not. See docs/inference.md.
const ActionInferenceChat = "inference.chat"

// Message types of a running inference.chat. The daemon sends deltas and one done; the server may
// send a cancel.
const (
	TypeInferenceDelta  = "inference.delta"
	TypeInferenceDone   = "inference.done"
	TypeInferenceCancel = "inference.cancel"
)

// Limits of an inference.chat command and its answer. Fleet should check them before it sends a
// chat; the daemon refuses anything outside them.
const (
	// MaxChatMessages caps the messages in one chat.
	MaxChatMessages = 64
	// MaxChatContentBytes caps the content of all messages of one chat together.
	MaxChatContentBytes = 32 << 10
	// MaxInferenceModelBytes caps a model name.
	MaxInferenceModelBytes = 128
	// MaxChatTokens caps max_tokens; DefaultChatTokens applies when it is left out.
	MaxChatTokens     = 4096
	DefaultChatTokens = 1024
	// MinChatContext and MaxChatContext bound context_tokens; DefaultChatContext applies when it
	// is left out. The daemon always sends a context size, so the model's own default never
	// applies.
	MinChatContext     = 256
	MaxChatContext     = 8192
	DefaultChatContext = 4096
	// MaxChatTemperatureMilli caps temperature_milli (thousandths, so 700 is 0.7).
	MaxChatTemperatureMilli = 2000
	// MinChatTimeoutMS and MaxChatTimeoutMS bound timeout_ms, a duration counted from when the
	// daemon accepts the chat: the model check, the answer and the wait for the connection all
	// fall inside it. DefaultChatTimeoutMS applies when it is left out. A chat has no absolute
	// deadline, so the two clocks need not agree.
	MinChatTimeoutMS     = 1_000
	MaxChatTimeoutMS     = 300_000
	DefaultChatTimeoutMS = 120_000
	// MaxDeltaTextBytes caps the text of one delta. Even with every byte escaped as \u00XX, a
	// delta stays inside MaxMessageBytes.
	MaxDeltaTextBytes = 8 << 10
	// MaxChatOutputBytes caps the text of one answer; the daemon stops the model there.
	MaxChatOutputBytes = 256 << 10
)

// Chat roles.
const (
	ChatRoleSystem    = "system"
	ChatRoleUser      = "user"
	ChatRoleAssistant = "assistant"
)

// ChatMessage is one message of a chat: a role from the fixed set and text.
type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// InferenceChatArgs are the args of an inference.chat@1 command. Every field but Model and
// Messages may be left out for its default. There is nothing else: no images, tools, format,
// template, raw mode or model options beyond these.
type InferenceChatArgs struct {
	Model    string        `json:"model"`
	Messages []ChatMessage `json:"messages"`
	// MaxTokens is the most tokens the model may generate, 1 to MaxChatTokens.
	MaxTokens int `json:"max_tokens,omitempty"`
	// ContextTokens is the context window, MinChatContext to MaxChatContext.
	ContextTokens int `json:"context_tokens,omitempty"`
	// TemperatureMilli is the temperature in thousandths, 0 to MaxChatTemperatureMilli. Absent
	// leaves the model's own.
	TemperatureMilli *int `json:"temperature_milli,omitempty"`
	// Think asks a reasoning model to reason and pass its reasoning on, as text between <think>
	// and </think> ahead of the answer. Absent or false is the default: no reasoning.
	Think bool `json:"think,omitempty"`
	// TimeoutMS bounds the chat, MinChatTimeoutMS to MaxChatTimeoutMS.
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
}

// Refusal messages of an inference.chat result, each a fixed word. The first six come with code
// ErrCodeBadArgs, InferenceBusy with ErrCodeBusy, the rest with ErrCodeRefused.
const (
	InferenceMissingArgs     = "missing_args"      // the command has no args, or null
	InferenceBadArgs         = "bad_args"          // the args do not decode
	InferenceBadModel        = "bad_model"         // the model name is outside its grammar
	InferenceBadMessages     = "bad_messages"      // no messages, too many, a bad role or text, too large
	InferenceBadOptions      = "bad_options"       // max_tokens, context_tokens or temperature_milli out of range
	InferenceBadTimeout      = "bad_timeout"       // timeout_ms out of range
	InferenceBusy            = "inference_running" // another chat is running on this machine
	InferenceUnknownModel    = "unknown_model"     // the model server does not list the model
	InferenceModelServerDown = "model_server_down" // the model server did not answer for its model list
	InferenceDutyCap         = "duty_cap"          // the daemon's per-minute or per-hour limit is reached
	InferenceModelSwitchCap  = "model_switch_cap"  // the hour's limit of switches to another model is reached
	InferenceDeadline        = "deadline"          // timeout_ms passed before the model was asked
	InferenceRecipeRunning   = "recipe_running"    // a recipe.apply is running
	InferenceCancelled       = "cancelled"         // cancelled before the model was asked
)

var (
	// A model name is [namespace/]name[:tag]. The namespace has no dot, so it cannot be a host;
	// there is at most one slash, so no host part can be added in front of it.
	modelNameRe = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9_-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,63}(?::[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$`)
)

// ValidModelName reports whether s is a well-formed model name: [namespace/]name[:tag], with no
// host part, at most one namespace, no ".." and at most MaxInferenceModelBytes bytes.
func ValidModelName(s string) bool {
	if len(s) > MaxInferenceModelBytes || !modelNameRe.MatchString(s) {
		return false
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == '.' {
			return false
		}
	}
	return true
}

// validChatText is true for non-empty UTF-8 without control characters other than tab, newline
// and carriage return.
func validChatText(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return false
		}
	}
	return true
}

// Check reports, as one of the Inference* refusal words, why a is not acceptable; "" when it is.
func (a InferenceChatArgs) Check() string {
	if !ValidModelName(a.Model) {
		return InferenceBadModel
	}
	if len(a.Messages) == 0 || len(a.Messages) > MaxChatMessages {
		return InferenceBadMessages
	}
	total := 0
	for _, m := range a.Messages {
		switch m.Role {
		case ChatRoleSystem, ChatRoleUser, ChatRoleAssistant:
		default:
			return InferenceBadMessages
		}
		if !validChatText(m.Content) {
			return InferenceBadMessages
		}
		total += len(m.Content)
		if total > MaxChatContentBytes {
			return InferenceBadMessages
		}
	}
	if a.MaxTokens < 0 || a.MaxTokens > MaxChatTokens {
		return InferenceBadOptions
	}
	if a.ContextTokens != 0 && (a.ContextTokens < MinChatContext || a.ContextTokens > MaxChatContext) {
		return InferenceBadOptions
	}
	if a.TemperatureMilli != nil && (*a.TemperatureMilli < 0 || *a.TemperatureMilli > MaxChatTemperatureMilli) {
		return InferenceBadOptions
	}
	if a.TimeoutMS != 0 && (a.TimeoutMS < MinChatTimeoutMS || a.TimeoutMS > MaxChatTimeoutMS) {
		return InferenceBadTimeout
	}
	return ""
}

// InferenceAccepted is the data of an inference.chat@1 result once the daemon has passed every
// check and is about to ask the model. The deltas and the done follow it.
type InferenceAccepted struct {
	Request string `json:"request"` // the command id, which the deltas and the done carry
	Model   string `json:"model"`   // the model name as sent to the model server (":latest" added when no tag was given)
	// AcceptedMS is when the daemon accepted the chat, Unix milliseconds.
	AcceptedMS int64 `json:"accepted_ms"`
	// TimeoutMS is the bound the daemon applies: the one asked for, or less when the daemon's
	// hourly generation limit leaves less.
	TimeoutMS int64 `json:"timeout_ms"`
}

// InferenceDelta is the body of a TypeInferenceDelta message: the next piece of an answer. Seq
// counts from 1 in each request. Text is valid UTF-8, split only between characters. Deltas are
// not signed one by one; the signed done carries the length and SHA-256 of all their text.
type InferenceDelta struct {
	Request string `json:"request"`
	Seq     int64  `json:"seq"`
	Text    string `json:"text"`
}

// Check reports whether d is well formed.
func (d InferenceDelta) Check() error {
	switch {
	case !ValidID(d.Request) || d.Seq < 1:
		return errors.New("inference delta: bad request or seq")
	case d.Text == "" || len(d.Text) > MaxDeltaTextBytes || !utf8.ValidString(d.Text):
		return errors.New("inference delta: bad text")
	}
	return nil
}

// InferenceCancel is the body of a TypeInferenceCancel message: stop the chat with this request
// id. It is not signed: it can only stop a chat of this session, which anyone on the path could
// do by dropping the connection. An unknown request id is ignored.
type InferenceCancel struct {
	Request string `json:"request"`
}

// Stop reasons of a done that finished without an error.
const (
	InferenceStopStop      = "stop"       // the model ended its answer
	InferenceStopLength    = "length"     // the model reached max_tokens
	InferenceStopOutputCap = "output_cap" // the daemon stopped the model at MaxChatOutputBytes
	InferenceStopOther     = "other"      // the model server gave another reason
	// InferenceStopEmptyAnswer: the model sent reasoning text but no answer, usually because
	// max_tokens ran out while it reasoned. The reasoning is not passed on.
	InferenceStopEmptyAnswer = "empty_answer"
)

// Error codes of a done that did not finish. Never upstream text.
const (
	InferenceErrCancelled    = "cancelled"            // Fleet sent inference.cancel
	InferenceErrDeadline     = "deadline"             // timeout_ms passed
	InferenceErrDutyCap      = "duty_cap"             // the hourly generation limit ran out
	InferenceErrBackpressure = "backpressure"         // the connection did not take the deltas in time
	InferenceErrRecipe       = "recipe_running"       // a recipe.apply started
	InferenceErrUnreachable  = "upstream_unreachable" // the model server could not be reached
	InferenceErrStatus       = "upstream_status"      // the model server answered with a status other than 200
	InferenceErrBad          = "upstream_bad"         // the answer was malformed, a line too long, or it ended early
	InferenceErrUpstream     = "upstream_error"       // the model server reported an error
	InferenceErrFailed       = "failed"               // anything else
)

var (
	inferenceStops  = map[string]bool{InferenceStopStop: true, InferenceStopLength: true, InferenceStopOutputCap: true, InferenceStopOther: true, InferenceStopEmptyAnswer: true}
	inferenceErrors = map[string]bool{
		InferenceErrCancelled: true, InferenceErrDeadline: true, InferenceErrDutyCap: true,
		InferenceErrBackpressure: true, InferenceErrRecipe: true, InferenceErrUnreachable: true,
		InferenceErrStatus: true, InferenceErrBad: true, InferenceErrUpstream: true, InferenceErrFailed: true,
	}
)

// InferenceDone ends a chat. Deltas, Bytes and SHA256 cover exactly the text of the deltas sent
// before it, in order, so the server can tell it received all of them unchanged. It holds either
// Stop or Error. Token counts and the model server's durations are as it reported them (zero when
// it did not); StartedMS and ElapsedNS are the daemon's own measure of the request.
type InferenceDone struct {
	Machine      string `json:"machine"`
	Session      string `json:"session"`
	Request      string `json:"request"`
	Deltas       int64  `json:"deltas"`
	Bytes        int64  `json:"bytes"`
	SHA256       string `json:"sha256"`
	Stop         string `json:"stop,omitempty"`
	Error        string `json:"error,omitempty"`
	PromptTokens int64  `json:"prompt_tokens"`
	OutputTokens int64  `json:"output_tokens"`
	LoadNS       int64  `json:"load_ns"`
	PromptNS     int64  `json:"prompt_ns"`
	GenerateNS   int64  `json:"generate_ns"`
	TotalNS      int64  `json:"total_ns"`
	StartedMS    int64  `json:"started_ms"` // Unix milliseconds
	ElapsedNS    int64  `json:"elapsed_ns"`
}

// SignedInferenceDone is the body of a TypeInferenceDone message.
type SignedInferenceDone struct {
	Done InferenceDone `json:"done"`
	Sig  []byte        `json:"sig"`
}

func (d InferenceDone) check() error {
	switch {
	case !ValidID(d.Machine) || !ValidID(d.Session) || !ValidID(d.Request):
		return errors.New("inference done: bad id")
	case d.Deltas < 0 || d.Bytes < 0 || d.Bytes > MaxChatOutputBytes || !ValidHexHash(d.SHA256):
		return errors.New("inference done: bad totals")
	case (d.Stop == "") == (d.Error == ""):
		return errors.New("inference done: must hold either a stop reason or an error")
	case d.Stop != "" && !inferenceStops[d.Stop], d.Error != "" && !inferenceErrors[d.Error]:
		return errors.New("inference done: unknown stop reason or error")
	case d.PromptTokens < 0 || d.OutputTokens < 0 || d.LoadNS < 0 || d.PromptNS < 0 ||
		d.GenerateNS < 0 || d.TotalNS < 0 || d.StartedMS < 0 || d.ElapsedNS < 0:
		return errors.New("inference done: negative count or duration")
	}
	return nil
}

// SignInferenceDone signs d with the machine key.
func SignInferenceDone(machineKey ed25519.PrivateKey, d InferenceDone) (SignedInferenceDone, error) {
	if err := d.check(); err != nil {
		return SignedInferenceDone{}, err
	}
	sig, err := Sign(machineKey, PurposeInferenceDone, d)
	return SignedInferenceDone{Done: d, Sig: sig}, err
}

// VerifyInferenceDone checks a done with the machine's pinned key, for the session it was sent in.
func VerifyInferenceDone(machinePub ed25519.PublicKey, machine, session string, sd SignedInferenceDone) error {
	d := sd.Done
	if err := d.check(); err != nil {
		return err
	}
	if d.Machine != machine || d.Session != session {
		return errors.New("inference done: not for this machine and session")
	}
	if err := Verify(machinePub, PurposeInferenceDone, d, sd.Sig); err != nil {
		return fmt.Errorf("inference done: %w", err)
	}
	return nil
}
