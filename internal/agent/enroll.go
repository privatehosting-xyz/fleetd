package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/coder/websocket"

	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// EnrollConfig is what Enroll needs.
type EnrollConfig struct {
	Code       proto.Code
	Dir        state.Dir
	Version    string
	Facts      proto.Facts
	HTTPClient *http.Client
	Now        func() time.Time
	Timeout    time.Duration // default 30s
}

// ErrAlreadyEnrolled is returned when the state directory already holds an enrollment.
var ErrAlreadyEnrolled = errors.New("already enrolled; uninstall first to enroll again")

// RefusedError is a refusal from the server during enrollment.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string {
	if e.Reason == proto.ReasonBadCode {
		return "the server refused the enrollment code: it is unknown, already used or expired"
	}
	return "the server refused enrollment: " + e.Reason
}

// Enroll runs the enrollment exchange and stores the result. It is safe to run again after a
// failure: the same pending machine key is used each time until enrollment succeeds.
func Enroll(ctx context.Context, cfg EnrollConfig) (*state.Enrollment, error) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewHTTPClient(nil, nil)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if err := cfg.Code.Check(); err != nil {
		return nil, err
	}
	if cfg.Dir.Enrolled() {
		return nil, ErrAlreadyEnrolled
	}
	key, err := cfg.Dir.PendingKey()
	if err != nil {
		return nil, err
	}
	factsJSON, err := facts.JSON(cfg.Facts)
	if err != nil {
		return nil, err
	}
	if len(factsJSON) > proto.MaxEnrollBytes-2048 {
		return nil, errors.New("enroll: facts too large")
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	c, err := dial(ctx, cfg.HTTPClient, cfg.Code.URL, proto.PathEnroll)
	if err != nil {
		return nil, fmt.Errorf("enroll: connecting: %w", err)
	}
	defer c.ws.CloseNow()

	n, err := proto.NewNonce()
	if err != nil {
		return nil, err
	}
	h := proto.EnrollHello{Protocol: proto.Version, Nonce: n, Platform: proto.Platform{Daemon: cfg.Version, OS: runtime.GOOS, Arch: runtime.GOARCH}}
	if err := c.send(ctx, proto.TypeEnrollHello, h); err != nil {
		return nil, err
	}
	m, err := c.read(ctx, proto.MaxHandshakeBytes)
	if err != nil {
		return nil, err
	}
	if m.Type == proto.TypeRefused {
		return nil, enrollRefused(m)
	}
	var ch proto.EnrollChallenge
	if err := proto.DecodeBody(m, proto.TypeEnrollChallenge, &ch); err != nil {
		return nil, err
	}
	// Nothing is sent that depends on the code secret until the server shows the identity named in
	// the code; even then only a code-key signature over this exchange is sent, never the secret.
	identity, err := proto.VerifyEnrollChallenge(cfg.Code, h, ch)
	if err != nil {
		return nil, err
	}
	req, err := proto.SignEnrollRequest(key, cfg.Code, h, ch, factsJSON)
	if err != nil {
		return nil, err
	}
	if err := c.send(ctx, proto.TypeEnrollRequest, req); err != nil {
		return nil, err
	}
	m, err = c.read(ctx, proto.MaxHandshakeBytes)
	if err != nil {
		return nil, err
	}
	if m.Type == proto.TypeRefused {
		return nil, enrollRefused(m)
	}
	var done proto.Enrolled
	if err := proto.DecodeBody(m, proto.TypeEnrolled, &done); err != nil {
		return nil, err
	}
	if err := proto.VerifyEnrolled(identity, h, ch, req, done); err != nil {
		return nil, fmt.Errorf("enroll: server answer does not check: %w", err)
	}
	e := &state.Enrollment{
		Version:  1,
		Machine:  done.Machine,
		Name:     done.Name,
		Class:    done.Class,
		Role:     done.Role,
		URL:      cfg.Code.URL,
		Identity: identity,
		Enrolled: cfg.Now().Unix(),
	}
	if err := cfg.Dir.Commit(e); err != nil {
		return nil, err
	}
	c.ws.Close(websocket.StatusNormalClosure, "")
	return e, nil
}

func enrollRefused(m proto.Message) error {
	var r proto.Refused
	if err := proto.DecodeBody(m, proto.TypeRefused, &r); err != nil {
		return err
	}
	if !proto.ValidWord(r.Reason) {
		return &RefusedError{Reason: "unknown"}
	}
	return &RefusedError{Reason: r.Reason}
}
