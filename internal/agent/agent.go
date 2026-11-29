// Package agent is the daemon's connection to the server: it dials out, proves who it is, checks
// who the server is, sends heartbeats, runs the read-only actions it is sent and reconnects with
// backoff when anything goes wrong.
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/inference"
	models "github.com/privatehosting-xyz/fleetd/internal/model"
	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/selfupdate"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// ErrRemoved is returned by Run when the server says, with a valid signature, that this machine
// was removed. The daemon must not connect again.
var ErrRemoved = errors.New("machine removed by the server")

// Config is everything Run needs.
type Config struct {
	URL      string             // server base URL, https
	Identity ed25519.PublicKey  // pinned server identity key
	Machine  string             // machine id
	Key      ed25519.PrivateKey // machine key
	Version  string             // daemon version

	Facts func(ctx context.Context) proto.Facts

	// HTTPClient dials the server. Nil means NewHTTPClient(nil, nil).
	HTTPClient *http.Client
	Logger     *slog.Logger
	Now        func() time.Time

	MinBackoff, MaxBackoff     time.Duration // reconnect delay range; default 1s and 5m
	StableAfter                time.Duration // a session this long resets the backoff; default 60s
	MinHeartbeat, MaxHeartbeat time.Duration // clamp on the server's interval; default 10s and 120s
	HandshakeTimeout           time.Duration // default 15s
	ActionTimeout              time.Duration // default 30s
	Workers                    int           // concurrent actions; default 2
	Queue                      int           // queued actions beyond the workers; default 8

	// OnSession, if set, is called with the session id after each Welcome.
	OnSession func(session string)

	// Recipes applies recipe.apply commands. Nil means the daemon does not know the action.
	Recipes *recipe.Engine
	// ApplyTimeout bounds one recipe.apply; default 15m. A step that has started is let finish,
	// and each file.fetch step of the recipe adds its own bound (see recipe.Request).
	ApplyTimeout time.Duration

	// Inference runs inference.chat commands. Nil means the daemon does not know the action.
	Inference *inference.Engine

	// Models runs model.fetch and model.remove commands. Nil means the daemon does not know them.
	Models *models.Engine

	// Updates runs daemon.update commands and reports how each update goes, in every session
	// until the server has read it. Nil means the daemon does not know the action.
	Updates *selfupdate.Engine

	// Purge runs daemon.purge commands. Nil means the daemon does not know the action.
	Purge *Purge

	// Writer timings; tests shorten them. Zero means BackpressureTimeout and MinDeltaInterval.
	backpressure  time.Duration
	deltaInterval time.Duration
}

func (c *Config) defaults() {
	if c.HTTPClient == nil {
		c.HTTPClient = NewHTTPClient(nil, nil)
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Facts == nil {
		col := facts.New()
		c.Facts = func(ctx context.Context) proto.Facts { return col.Collect(ctx, facts.Request{}) }
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.MinBackoff, time.Second)
	def(&c.MaxBackoff, 5*time.Minute)
	def(&c.StableAfter, time.Minute)
	def(&c.MinHeartbeat, 10*time.Second)
	def(&c.MaxHeartbeat, 120*time.Second)
	def(&c.HandshakeTimeout, 15*time.Second)
	def(&c.ActionTimeout, 30*time.Second)
	def(&c.ApplyTimeout, 15*time.Minute)
	def(&c.backpressure, BackpressureTimeout)
	def(&c.deltaInterval, MinDeltaInterval)
	if c.Workers <= 0 {
		c.Workers = 2
	}
	if c.Queue <= 0 {
		c.Queue = 8
	}
}

// NewHTTPClient returns the client the daemon dials with: TLS 1.2 or later checked against roots
// (nil means the system roots), no proxy from the environment, and control (if not nil) run on
// every socket before it connects. Redirects are refused.
func NewHTTPClient(roots *x509.CertPool, control func(network, address string, c syscall.RawConn) error) *http.Client {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second, Control: control}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         d.DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        1,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{Transport: tr, Timeout: 0, CheckRedirect: refuseRedirect}
}

// errRedirect is returned for any redirect. The server URL is fixed by the policy; following a
// redirect could move the connection to another host or to plain HTTP.
var errRedirect = errors.New("server answered with a redirect; redirects are never followed")

func refuseRedirect(*http.Request, []*http.Request) error { return errRedirect }

func (c *Config) platform() proto.Platform {
	return proto.Platform{Daemon: c.Version, OS: runtime.GOOS, Arch: runtime.GOARCH}
}

// Actions are the read-only actions this daemon runs, as listed in the hello.
var Actions = []string{proto.ActionRef(proto.ActionPing, 1), proto.ActionRef(proto.ActionFacts, 1)}

var (
	refRecipeApply   = proto.ActionRef(proto.ActionRecipeApply, 1)
	refInferenceChat = proto.ActionRef(proto.ActionInferenceChat, 1)
	// refInferenceChat2 is inference.chat with the think arg; version 1 refuses it.
	refInferenceChat2 = proto.ActionRef(proto.ActionInferenceChat, 2)
	refModelFetch     = proto.ActionRef(proto.ActionModelFetch, 1)
	refModelRemove    = proto.ActionRef(proto.ActionModelRemove, 1)
	refDaemonUpdate   = proto.ActionRef(proto.ActionDaemonUpdate, 1)
	refDaemonPurge    = proto.ActionRef(proto.ActionDaemonPurge, 1)
)

// actions lists Actions, recipe.apply@1 when this daemon applies recipes (as root under its
// sandbox on Linux or macOS, with an owner key built in), inference.chat@1 and @2 (@2 adds think) when it runs chats and
// model.fetch@1 and model.remove@1 when it loads models (on Linux or macOS, where it applies
// recipes), and daemon.update@1 when an update job is here to hand a build to and development
// mode is on. The server sends only what the hello lists, so an older daemon is never sent an
// action it does not know.
func (c *Config) actions() []string {
	out := append([]string(nil), Actions...)
	if c.Recipes != nil && c.Recipes.Advertise() {
		out = append(out, refRecipeApply)
	}
	if c.Inference != nil {
		out = append(out, refInferenceChat, refInferenceChat2)
	}
	if c.Models != nil && c.Models.Advertise() {
		out = append(out, refModelFetch, refModelRemove)
	}
	if c.Updates.Advertise() {
		out = append(out, refDaemonUpdate)
	}
	if c.Purge.advertise() {
		out = append(out, refDaemonPurge)
	}
	return out
}

// Agent runs the connection.
type Agent struct {
	cfg      Config
	started  time.Time
	sessions atomic.Int64

	// gate keeps an update apart from recipe applies and model actions, which span sessions: an
	// update is not begun while one of them runs, and none begins while an update is in progress.
	gate      sync.Mutex
	applying  int
	modelling int
	// purging is set once a purge has started: nothing more begins that changes the machine.
	purging bool
}

// enter counts in a recipe apply or model action, unless an update or a purge is in progress:
// then it returns the refusal to answer with.
func (a *Agent) enter(n *int) *proto.ResultError {
	a.gate.Lock()
	defer a.gate.Unlock()
	switch {
	case a.purging:
		return errPurging
	case a.cfg.Updates.Active():
		return errUpdateRunning
	}
	*n++
	return nil
}

func (a *Agent) leave(n *int) {
	a.gate.Lock()
	*n--
	a.gate.Unlock()
}

var (
	errUpdateRunning = &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.UpdateRunning}
	errPurging       = &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.PurgeRunning}
)

// New returns an Agent. The config is checked here.
func New(cfg Config) (*Agent, error) {
	cfg.defaults()
	switch {
	case proto.CheckServerURL(cfg.URL) != nil:
		return nil, errors.New("agent: bad server url")
	case len(cfg.Identity) != ed25519.PublicKeySize:
		return nil, errors.New("agent: bad identity key")
	case len(cfg.Key) != ed25519.PrivateKeySize:
		return nil, errors.New("agent: bad machine key")
	case !proto.ValidID(cfg.Machine):
		return nil, errors.New("agent: bad machine id")
	case !proto.ValidVersion(cfg.Version):
		return nil, errors.New("agent: bad version")
	}
	return &Agent{cfg: cfg, started: cfg.Now()}, nil
}

// Sessions returns how many sessions have been established.
func (a *Agent) Sessions() int64 { return a.sessions.Load() }

// Run connects and stays connected until ctx is done or the server removes the machine. It returns
// ctx.Err() or ErrRemoved.
func (a *Agent) Run(ctx context.Context) error {
	log := a.cfg.Logger
	attempt := 0
	for {
		start := a.cfg.Now()
		err := a.session(ctx)
		if errors.Is(err, ErrRemoved) {
			log.Warn("server removed this machine; stopping")
			return ErrRemoved
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.cfg.Now().Sub(start) >= a.cfg.StableAfter {
			attempt = 0
		}
		wait := backoff(a.cfg.MinBackoff, a.cfg.MaxBackoff, attempt)
		attempt++
		log.Info("disconnected", "err", err, "retry_in", wait.Round(time.Millisecond))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// backoff returns a delay in [min, min*2^attempt] capped at max, chosen uniformly (full jitter).
func backoff(min, max time.Duration, attempt int) time.Duration {
	ceil := min
	for i := 0; i < attempt && ceil < max; i++ {
		ceil *= 2
	}
	if ceil > max {
		ceil = max
	}
	if ceil <= min {
		return min
	}
	return min + rand.N(ceil-min+1)
}

var errHeartbeat = errors.New("no heartbeat ack from the server")

type conn struct {
	ws  *websocket.Conn
	wmu sync.Mutex
}

func (c *conn) send(ctx context.Context, typ string, body any) error {
	b, err := proto.Encode(typ, body)
	if err != nil {
		return err
	}
	if len(b) > proto.MaxMessageBytes {
		return fmt.Errorf("%s message too large", typ)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return c.ws.Write(wctx, websocket.MessageText, b)
}

func (c *conn) read(ctx context.Context, max int) (proto.Message, error) {
	typ, data, err := c.ws.Read(ctx)
	if err != nil {
		return proto.Message{}, err
	}
	if typ != websocket.MessageText {
		return proto.Message{}, errors.New("binary message")
	}
	return proto.Decode(data, max)
}

func dial(ctx context.Context, client *http.Client, base, path string) (*conn, error) {
	u, err := proto.WebsocketURL(base, path)
	if err != nil {
		return nil, err
	}
	// Whatever client the caller gave, redirects are refused.
	nc := *client
	nc.CheckRedirect = refuseRedirect
	ws, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPClient:      &nc,
		Subprotocols:    []string{proto.Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	if ws.Subprotocol() != proto.Subprotocol {
		ws.Close(websocket.StatusProtocolError, "subprotocol")
		return nil, errors.New("server did not accept the fleetd subprotocol")
	}
	ws.SetReadLimit(proto.MaxHandshakeBytes)
	return &conn{ws: ws}, nil
}

// handshake runs hello, challenge, proof, welcome. It returns the Welcome.
func (a *Agent) handshake(ctx context.Context, c *conn) (proto.Welcome, error) {
	var w proto.Welcome
	n, err := proto.NewNonce()
	if err != nil {
		return w, err
	}
	h := proto.Hello{Protocol: proto.Version, Machine: a.cfg.Machine, Nonce: n, Platform: a.cfg.platform(), Actions: a.cfg.actions()}
	if err := c.send(ctx, proto.TypeHello, h); err != nil {
		return w, err
	}
	m, err := c.read(ctx, proto.MaxHandshakeBytes)
	if err != nil {
		return w, err
	}
	if m.Type == proto.TypeRefused {
		return w, a.refused(m, n)
	}
	var ch proto.Challenge
	if err := proto.DecodeBody(m, proto.TypeChallenge, &ch); err != nil {
		return w, err
	}
	if len(ch.Nonce) != proto.NonceSize {
		return w, errors.New("challenge: bad nonce")
	}
	p, err := proto.SignClientProof(a.cfg.Key, h, ch)
	if err != nil {
		return w, err
	}
	if err := c.send(ctx, proto.TypeProof, p); err != nil {
		return w, err
	}
	m, err = c.read(ctx, proto.MaxHandshakeBytes)
	if err != nil {
		return w, err
	}
	if m.Type == proto.TypeRefused {
		return w, a.refused(m, n)
	}
	if err := proto.DecodeBody(m, proto.TypeWelcome, &w); err != nil {
		return w, err
	}
	if err := proto.VerifyWelcome(a.cfg.Identity, h, ch, p, w); err != nil {
		return w, fmt.Errorf("server failed to prove its identity: %w", err)
	}
	return w, nil
}

func (a *Agent) refused(m proto.Message, helloNonce []byte) error {
	var r proto.Refused
	if err := proto.DecodeBody(m, proto.TypeRefused, &r); err != nil {
		return err
	}
	if r.Reason == proto.ReasonRemoved {
		if err := proto.VerifyRefused(a.cfg.Identity, a.cfg.Machine, helloNonce, r); err != nil {
			return errors.New("refused as removed, but the signature does not check; ignoring")
		}
		return ErrRemoved
	}
	if !proto.ValidWord(r.Reason) {
		return errors.New("refused")
	}
	return fmt.Errorf("refused: %s", r.Reason)
}

// session runs one connection from dial to close.
func (a *Agent) session(ctx context.Context) error {
	hctx, cancel := context.WithTimeout(ctx, a.cfg.HandshakeTimeout)
	c, err := dial(hctx, a.cfg.HTTPClient, a.cfg.URL, proto.PathConnect)
	if err != nil {
		cancel()
		return err
	}
	defer c.ws.CloseNow()
	w, err := a.handshake(hctx, c)
	cancel()
	if err != nil {
		if errors.Is(err, ErrRemoved) {
			c.ws.Close(websocket.StatusNormalClosure, "")
		} else {
			c.ws.Close(websocket.StatusPolicyViolation, "handshake")
		}
		return err
	}
	c.ws.SetReadLimit(proto.MaxMessageBytes)
	a.sessions.Add(1)
	hb := time.Duration(w.HeartbeatMS) * time.Millisecond
	hb = min(max(hb, a.cfg.MinHeartbeat), a.cfg.MaxHeartbeat)
	a.cfg.Logger.Info("connected", "session", w.Session, "heartbeat", hb)
	if a.cfg.OnSession != nil {
		a.cfg.OnSession(w.Session)
	}
	s := &session{a: a, c: c, id: w.Session, hb: hb}
	s.w = newWriter(func(ctx context.Context, b []byte) error {
		return c.ws.Write(ctx, websocket.MessageText, b)
	}, a.cfg.Now, a.cfg.deltaInterval)
	return s.run(ctx)
}

type session struct {
	a  *Agent
	c  *conn
	w  *writer // every write after the handshake goes through it
	id string
	hb time.Duration

	chatMu sync.Mutex
	chats  map[string]*inference.Job // running chats of this session, by request id

	mu      sync.Mutex
	seen    map[string]*proto.SignedResult // nil value: still running
	order   []string
	sent    atomic.Int64 // the last heartbeat number given out
	lastAck int64
	// An update report sent and not yet known read: its revision, and the heartbeat whose ack
	// says the server read it.
	ackWant bool
	ackRev  uint64
	ackN    int64
}

const maxSeen = 1024

func (s *session) run(parent context.Context) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	s.seen = map[string]*proto.SignedResult{}
	s.chats = map[string]*inference.Job{}

	go func() {
		err := s.w.run(ctx)
		if ctx.Err() == nil {
			cancel(err)
			s.c.ws.CloseNow()
		}
	}()

	// Workers are not waited for when the session ends: an action that ignores its deadline must
	// not hold up the reconnect. Its result is dropped (see runCommand).
	jobs := make(chan proto.Command, s.a.cfg.Queue)
	for range s.a.cfg.Workers {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case cmd := <-jobs:
					s.runCommand(ctx, cmd)
				}
			}
		}()
	}

	if s.a.cfg.Updates != nil {
		go s.reportUpdates(ctx, s.a.cfg.Updates)
	}

	sent := &s.sent
	go func() {
		t := time.NewTicker(s.hb)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			s.mu.Lock()
			behind := sent.Load() - s.lastAck
			s.mu.Unlock()
			if behind >= 3 {
				cancel(errHeartbeat)
				s.c.ws.CloseNow()
				return
			}
			n := sent.Add(1)
			if err := s.w.send(ctx, proto.TypeHeartbeat, proto.Heartbeat{N: n}); err != nil {
				cancel(err)
				return
			}
		}
	}()

	for {
		m, err := s.c.read(ctx, proto.MaxMessageBytes)
		if err != nil {
			if c := context.Cause(ctx); c != nil && !errors.Is(c, context.Canceled) {
				return c
			}
			return err
		}
		switch m.Type {
		case proto.TypeHeartbeatAck:
			var ack proto.HeartbeatAck
			if err := proto.DecodeBody(m, m.Type, &ack); err != nil {
				return err
			}
			s.mu.Lock()
			if ack.N > sent.Load() || ack.N < s.lastAck {
				s.mu.Unlock()
				return errors.New("heartbeat ack out of order")
			}
			s.lastAck = ack.N
			read := s.ackWant && ack.N >= s.ackN
			rev := s.ackRev
			if read {
				s.ackWant = false
			}
			s.mu.Unlock()
			if read {
				s.a.cfg.Updates.Reported(rev)
			}
		case proto.TypeCommand:
			var sc proto.SignedCommand
			if err := proto.DecodeBody(m, m.Type, &sc); err != nil {
				return err
			}
			if err := s.accept(ctx, sc, jobs); err != nil {
				return err
			}
		case proto.TypeInferenceCancel:
			var ic proto.InferenceCancel
			if err := proto.DecodeBody(m, m.Type, &ic); err != nil {
				return err
			}
			s.chatMu.Lock()
			if j := s.chats[ic.Request]; j != nil {
				j.Cancel(inference.ErrCancelled)
			}
			s.chatMu.Unlock()
		case proto.TypeGoodbye:
			var g proto.Goodbye
			if err := proto.DecodeBody(m, m.Type, &g); err != nil {
				return err
			}
			if g.Reason == proto.ReasonRemoved {
				if proto.VerifyGoodbye(s.a.cfg.Identity, s.a.cfg.Machine, s.id, g) == nil {
					s.c.ws.Close(websocket.StatusNormalClosure, "")
					return ErrRemoved
				}
				return errors.New("goodbye as removed, but the signature does not check; ignoring")
			}
			return fmt.Errorf("server said goodbye: %.32q", g.Reason)
		default:
			return fmt.Errorf("unexpected %.32q message", m.Type)
		}
	}
}

// accept checks a command and queues it. A command that fails its checks is answered with a
// refusal when it can be, and never run. It returns an error only to end the session.
func (s *session) accept(ctx context.Context, sc proto.SignedCommand, jobs chan<- proto.Command) error {
	cmd := sc.Command
	log := s.a.cfg.Logger
	if err := proto.VerifyCommand(s.a.cfg.Identity, s.a.cfg.Machine, s.id, s.a.cfg.Now(), sc); err != nil {
		log.Warn("command refused", "id", safeID(cmd.ID), "err", err)
		if errors.Is(err, proto.ErrExpired) && proto.ValidID(cmd.ID) {
			return s.reply(ctx, cmd.ID, nil, &proto.ResultError{Code: proto.ErrCodeRefused, Message: "expired"})
		}
		// A bad signature or a command for another machine or session: the server is not the
		// one we checked, or it is confused. Do not answer; end the session.
		return fmt.Errorf("command failed its checks: %w", err)
	}
	s.mu.Lock()
	if r, ok := s.seen[cmd.ID]; ok {
		s.mu.Unlock()
		if r != nil {
			return s.w.send(ctx, proto.TypeResult, *r)
		}
		return nil // still running; the result will be sent once
	}
	s.mu.Unlock()
	// Only recipe.apply changes the machine, so only it may carry a seq; the engine checks it.
	if cmd.Seq != 0 && (proto.ActionRef(cmd.Action, cmd.Version) != refRecipeApply || s.a.cfg.Recipes == nil) {
		return s.reply(ctx, cmd.ID, nil, &proto.ResultError{Code: proto.ErrCodeRefused, Message: "commands that change the machine are not supported"})
	}
	if ref := proto.ActionRef(cmd.Action, cmd.Version); (ref == refInferenceChat || ref == refInferenceChat2) && s.a.cfg.Inference != nil {
		return s.acceptChat(ctx, cmd)
	}
	if ref := proto.ActionRef(cmd.Action, cmd.Version); (ref == refModelFetch || ref == refModelRemove) && s.a.cfg.Models != nil {
		return s.acceptModel(ctx, cmd)
	}
	if proto.ActionRef(cmd.Action, cmd.Version) == refDaemonUpdate && s.a.cfg.Updates != nil {
		return s.acceptUpdate(ctx, cmd)
	}
	if proto.ActionRef(cmd.Action, cmd.Version) == refDaemonPurge && s.a.cfg.Purge.advertise() {
		return s.acceptPurge(ctx, cmd)
	}
	s.mu.Lock()
	s.remember(cmd.ID, nil)
	s.mu.Unlock()
	select {
	case jobs <- cmd:
		return nil
	default:
		s.mu.Lock()
		s.forget(cmd.ID)
		s.mu.Unlock()
		return s.reply(ctx, cmd.ID, nil, &proto.ResultError{Code: proto.ErrCodeBusy})
	}
}

func (s *session) remember(id string, r *proto.SignedResult) {
	if _, ok := s.seen[id]; !ok {
		s.order = append(s.order, id)
		if len(s.order) > maxSeen {
			old := s.order[0]
			s.order = s.order[1:]
			delete(s.seen, old)
		}
	}
	s.seen[id] = r
}

func (s *session) forget(id string) {
	delete(s.seen, id)
	for i, v := range s.order {
		if v == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

func safeID(id string) string {
	if proto.ValidID(id) {
		return id
	}
	return "(bad id)"
}

func (s *session) runCommand(ctx context.Context, cmd proto.Command) {
	var data json.RawMessage
	var rerr *proto.ResultError
	if proto.ActionRef(cmd.Action, cmd.Version) == refRecipeApply && s.a.cfg.Recipes != nil {
		// The engine bounds the apply itself: ApplyTimeout, plus what the recipe's file.fetch
		// steps need for the sizes the owner signed. No chat runs while it does, and it does not
		// run while an update is in progress.
		if e := s.a.enter(&s.a.applying); e != nil {
			rerr = e
		} else if s.a.cfg.Inference != nil {
			end := s.a.cfg.Inference.BeginApply()
			data, rerr = s.applyRecipe(ctx, cmd)
			end()
			s.a.leave(&s.a.applying)
		} else {
			data, rerr = s.applyRecipe(ctx, cmd)
			s.a.leave(&s.a.applying)
		}
	} else {
		actx, cancel := context.WithTimeout(ctx, s.a.cfg.ActionTimeout)
		data, rerr = s.a.do(actx, cmd)
		cancel()
	}
	if ctx.Err() != nil {
		return // the session is gone; this result belongs to it and is dropped
	}
	if err := s.reply(ctx, cmd.ID, data, rerr); err != nil {
		s.a.cfg.Logger.Warn("sending result", "id", cmd.ID, "err", err)
	}
}

// applyRecipe runs a recipe.apply command, sending a signed step report as each step finishes,
// before the result.
func (s *session) applyRecipe(ctx context.Context, cmd proto.Command) (json.RawMessage, *proto.ResultError) {
	report := func(name string, version int, hash string, st proto.RecipeStepStatus) {
		if ctx.Err() != nil {
			return
		}
		ss, err := proto.SignRecipeStep(s.a.cfg.Key, proto.RecipeStep{
			Machine: s.a.cfg.Machine, Session: s.id, Command: cmd.ID,
			Recipe: name, Version: version, Hash: hash, Status: st,
		})
		if err == nil {
			err = s.w.send(ctx, proto.TypeRecipeStep, ss)
		}
		if err != nil {
			s.a.cfg.Logger.Warn("sending recipe step", "id", cmd.ID, "err", err)
		}
	}
	return s.a.cfg.Recipes.Apply(ctx, recipe.Request{Seq: cmd.Seq, Args: cmd.Args, Timeout: s.a.cfg.ApplyTimeout}, report)
}

// resultRoom leaves space in a message for the envelope and signature around the data.
const resultRoom = proto.MaxMessageBytes - 1024

func (s *session) reply(ctx context.Context, id string, data json.RawMessage, rerr *proto.ResultError) error {
	if rerr == nil && len(data) > resultRoom {
		data, rerr = nil, &proto.ResultError{Code: proto.ErrCodeTooLarge}
	}
	r := proto.Result{Machine: s.a.cfg.Machine, Session: s.id, ID: id, OK: rerr == nil, Error: rerr, Data: data}
	sr, err := proto.SignResult(s.a.cfg.Key, r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if _, ok := s.seen[id]; ok {
		s.seen[id] = &sr
	}
	s.mu.Unlock()
	return s.w.send(ctx, proto.TypeResult, sr)
}

// do runs one action. Both actions in protocol 1 take no arguments. An action it does not run is
// unknown_action whatever its arguments.
func (a *Agent) do(ctx context.Context, cmd proto.Command) (json.RawMessage, *proto.ResultError) {
	ref := proto.ActionRef(cmd.Action, cmd.Version)
	if ref != proto.ActionRef(proto.ActionPing, 1) && ref != proto.ActionRef(proto.ActionFacts, 1) {
		return nil, &proto.ResultError{Code: proto.ErrCodeUnknownAction}
	}
	if !noArgs(cmd.Args) {
		return nil, &proto.ResultError{Code: proto.ErrCodeBadArgs, Message: "takes no arguments"}
	}
	var v any
	switch ref {
	case proto.ActionRef(proto.ActionPing, 1):
		now := a.cfg.Now()
		v = proto.PingResult{
			Daemon:   a.cfg.Version,
			Time:     now.Unix(),
			UptimeS:  int64(now.Sub(a.started) / time.Second),
			Platform: runtime.GOOS + "/" + runtime.GOARCH,
			Started:  a.started.Unix(),
			Sessions: a.sessions.Load(),
		}
	case proto.ActionRef(proto.ActionFacts, 1):
		v = a.cfg.Facts(ctx)
	default:
		return nil, &proto.ResultError{Code: proto.ErrCodeUnknownAction}
	}
	if ctx.Err() != nil {
		return nil, &proto.ResultError{Code: proto.ErrCodeFailed, Message: "timed out"}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, &proto.ResultError{Code: proto.ErrCodeFailed}
	}
	return b, nil
}

func noArgs(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	c, err := proto.CanonicalizeJSON(raw)
	return err == nil && (string(c) == "null" || string(c) == "{}")
}

// acceptChat checks an inference.chat command and takes the one chat slot for it. Nothing that
// needs I/O runs here, and at most one chat goroutine exists at a time, however many commands
// come. No refusal is remembered, here or from the model check in runChat, so the same id may be
// sent again once the reason is gone. A chat that is accepted is remembered.
func (s *session) acceptChat(ctx context.Context, cmd proto.Command) error {
	args, rerr := inference.Decode(cmd.Args, cmd.Version)
	if rerr != nil {
		return s.reply(ctx, cmd.ID, nil, rerr)
	}
	job, rerr := s.a.cfg.Inference.Reserve(ctx, args)
	if rerr != nil {
		return s.reply(ctx, cmd.ID, nil, rerr)
	}
	s.mu.Lock()
	s.remember(cmd.ID, nil)
	s.mu.Unlock()
	s.chatMu.Lock()
	s.chats[cmd.ID] = job
	s.chatMu.Unlock()
	go s.runChat(ctx, cmd, job)
	return nil
}

// runChat runs a reserved chat: it checks the model against the model server's list, answers
// the command with an InferenceAccepted, streams the text as deltas and ends with a signed
// inference.done. A refusal before the model is asked is the command's result instead.
func (s *session) runChat(ctx context.Context, cmd proto.Command, job *inference.Job) {
	release := func() {
		s.chatMu.Lock()
		delete(s.chats, cmd.ID)
		s.chatMu.Unlock()
		job.Release()
	}
	log := s.a.cfg.Logger
	if rerr := job.CheckModel(); rerr != nil {
		release()
		s.mu.Lock()
		s.forget(cmd.ID) // so the refusal below is not remembered either
		s.mu.Unlock()
		if ctx.Err() == nil {
			if err := s.reply(ctx, cmd.ID, nil, rerr); err != nil {
				log.Warn("sending result", "id", cmd.ID, "err", err)
			}
		}
		return
	}
	acc, err := json.Marshal(proto.InferenceAccepted{
		Request:    cmd.ID,
		Model:      job.Model(),
		AcceptedMS: job.Accepted().UnixMilli(),
		TimeoutMS:  job.Timeout().Milliseconds(),
	})
	if err != nil {
		release()
		return
	}
	// The stream is opened first, so no delta can be queued before the writer knows it; the
	// accepted result is written before Run starts, so it always arrives ahead of the deltas.
	st := s.w.open(cmd.ID)
	if err := s.reply(ctx, cmd.ID, acc, nil); err != nil {
		s.w.finish(st, 0, true)
		release()
		return
	}
	bp := s.a.cfg.backpressure
	out := job.Run(func(text string) error {
		err := s.w.push(job.Context(), st, text, bp)
		if errors.Is(err, errDeltaBackpressure) {
			return inference.ErrBackpressure
		}
		return err
	})
	// What is still waiting is written within the chat's deadline, so the done is never later
	// than timeout_ms after acceptance, plus a delta already being written.
	wait := min(bp, max(time.Until(job.Deadline()), 0))
	deltas, sent, sum, ferr := s.w.finish(st, wait, out.Error == proto.InferenceErrBackpressure)
	if ferr != nil && out.Error == "" {
		out.Stop, out.Error = "", proto.InferenceErrBackpressure
		if time.Until(job.Deadline()) <= 0 {
			out.Error = job.TimeUp()
			if out.Error == "" {
				out.Error = proto.InferenceErrDeadline
			}
		}
	}
	// The slot is free before the done is sent, so Fleet may send the next chat as soon as it
	// reads it.
	release()
	if ctx.Err() != nil {
		return
	}
	sd, err := proto.SignInferenceDone(s.a.cfg.Key, proto.InferenceDone{
		Machine: s.a.cfg.Machine, Session: s.id, Request: cmd.ID,
		Deltas: deltas, Bytes: sent, SHA256: sum,
		Stop: out.Stop, Error: out.Error,
		PromptTokens: out.PromptTokens, OutputTokens: out.OutputTokens,
		LoadNS: out.LoadNS, PromptNS: out.PromptNS, GenerateNS: out.GenerateNS, TotalNS: out.TotalNS,
		StartedMS: out.Started.UnixMilli(), ElapsedNS: out.Elapsed.Nanoseconds(),
	})
	if err == nil {
		err = s.w.send(ctx, proto.TypeInferenceDone, sd)
	}
	if err != nil {
		log.Warn("sending inference done", "id", cmd.ID, "err", err)
	}
}

// acceptModel takes the one model action slot for a model.fetch or model.remove and runs it in
// its own goroutine, outside the workers: a fetch can take hours and must not hold a worker. A
// command refused because the slot is taken is not remembered, so it may be sent again later. The
// action is bound to the session: when the session ends it is cancelled, and the same command
// sent again resumes from what the staging folder and the model server hold.
func (s *session) acceptModel(ctx context.Context, cmd proto.Command) error {
	if e := s.a.enter(&s.a.modelling); e != nil {
		return s.reply(ctx, cmd.ID, nil, e)
	}
	job, rerr := s.a.cfg.Models.Reserve()
	if rerr != nil {
		s.a.leave(&s.a.modelling)
		return s.reply(ctx, cmd.ID, nil, rerr)
	}
	s.mu.Lock()
	s.remember(cmd.ID, nil)
	s.mu.Unlock()
	go s.runModel(ctx, cmd, job)
	return nil
}

func (s *session) runModel(ctx context.Context, cmd proto.Command, job *models.Job) {
	var data json.RawMessage
	var rerr *proto.ResultError
	if cmd.Action == proto.ActionModelFetch {
		data, rerr = job.Fetch(ctx, cmd.Args)
	} else {
		data, rerr = job.Remove(ctx, cmd.Args)
	}
	// The slot is free before the result is sent, so the next model command may follow it.
	job.Release()
	s.a.leave(&s.a.modelling)
	if ctx.Err() != nil {
		return
	}
	if err := s.reply(ctx, cmd.ID, data, rerr); err != nil {
		s.a.cfg.Logger.Warn("sending result", "id", cmd.ID, "err", err)
	}
}

// acceptUpdate checks a daemon.update and runs it in its own goroutine. Its arguments are only
// the build's identity and the download token: the build is downloaded from this daemon's own
// server and nowhere else. It is refused while a recipe applies or a model action runs, and
// while another update is in progress; a refused command is not remembered, so it may be sent
// again. The download is the engine's, not the session's: it goes on if the session ends, and
// what comes of it reaches the server in an update report (see reportUpdates).
func (s *session) acceptUpdate(ctx context.Context, cmd proto.Command) error {
	var args proto.DaemonUpdateArgs
	if err := proto.UnmarshalStrict(cmd.Args, &args); err != nil || args.Check(s.a.cfg.Machine) != nil {
		return s.reply(ctx, cmd.ID, nil, &proto.ResultError{Code: proto.ErrCodeBadArgs, Message: proto.UpdateBadArgs})
	}
	a := s.a
	a.gate.Lock()
	var job *selfupdate.Job
	var rerr *proto.ResultError
	switch {
	case a.purging:
		rerr = errPurging
	case a.applying > 0:
		rerr = &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.UpdateApplyRunning}
	case a.modelling > 0:
		rerr = &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.UpdateModelRunning}
	default:
		job, rerr = a.cfg.Updates.Begin(args, cmd.ID)
	}
	a.gate.Unlock()
	if rerr != nil {
		return s.reply(ctx, cmd.ID, nil, rerr)
	}
	s.mu.Lock()
	s.remember(cmd.ID, nil)
	s.mu.Unlock()
	go func() {
		// No chat starts while the daemon is about to be replaced.
		end := func() {}
		if a.cfg.Inference != nil {
			end = a.cfg.Inference.BeginApply()
		}
		defer end()
		job.Run(func(data json.RawMessage, rerr *proto.ResultError) {
			if ctx.Err() != nil {
				return // the session is gone; the report tells the next one
			}
			if err := s.reply(ctx, cmd.ID, data, rerr); err != nil {
				a.cfg.Logger.Warn("sending result", "id", cmd.ID, "err", err)
			}
		})
	}()
	return nil
}

// reportUpdates sends the update record's report whenever it has one the server has not read:
// once at the start of each session, and again at each change. A report is known read when the
// server acks a heartbeat sent after it (the server reads a connection in order); until then it
// is sent again in the next session, a bounded number of times (see selfupdate.Engine.Sent).
func (s *session) reportUpdates(ctx context.Context, u *selfupdate.Engine) {
	for {
		changed := u.Changed()
		if r, rev, ok := u.Report(); ok {
			r.Session = s.id
			sr, err := proto.SignDaemonUpdateReport(s.a.cfg.Key, r)
			if err != nil {
				s.a.cfg.Logger.Warn("signing update report", "err", err)
			} else if err := s.w.send(ctx, proto.TypeDaemonUpdate, sr); err != nil {
				return
			} else {
				u.Sent(rev)
				// Read after the send returned: a heartbeat with this number or more is written
				// after the report.
				s.mu.Lock()
				s.ackWant, s.ackRev, s.ackN = true, rev, s.sent.Load()+1
				s.mu.Unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}
