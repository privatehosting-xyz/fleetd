package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/privatehosting-xyz/fleetd/internal/fakefleet"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

type rig struct {
	t      *testing.T
	srv    *fakefleet.Server
	key    ed25519.PrivateKey
	mach   *fakefleet.Machine
	cfg    Config
	cancel context.CancelFunc
	done   chan error
	agent  *Agent
}

func newRig(t *testing.T) *rig {
	t.Helper()
	srv := fakefleet.New()
	srv.HeartbeatMS = 1000
	t.Cleanup(srv.Close)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	mach := srv.AddMachine("worker0", "worker", key.Public().(ed25519.PublicKey))
	r := &rig{t: t, srv: srv, key: key, mach: mach}
	r.cfg = Config{
		URL: srv.URL(), Identity: srv.IdentityPub(), Machine: mach.ID, Key: key, Version: "0.1.0-test",
		HTTPClient:   NewHTTPClient(srv.Roots(), testguard.Control),
		Facts:        func(context.Context) proto.Facts { return proto.Facts{Hostname: "host.example.com"} },
		MinBackoff:   5 * time.Millisecond,
		MaxBackoff:   40 * time.Millisecond,
		MinHeartbeat: 30 * time.Millisecond,
		MaxHeartbeat: 30 * time.Millisecond,
	}
	return r
}

func (r *rig) start() {
	r.t.Helper()
	a, err := New(r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.agent = a
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	done := make(chan error, 1)
	r.done = done
	go func() { done <- a.Run(ctx) }()
	r.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			done <- err
		case <-time.After(5 * time.Second):
			r.t.Error("agent did not stop")
		}
	})
}

func (r *rig) session() *fakefleet.Session {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := r.srv.NextSession(ctx)
	if err != nil {
		r.t.Fatalf("no session: %v", err)
	}
	return s
}

func (r *rig) noSession(d time.Duration) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	if s, err := r.srv.NextSession(ctx); err == nil {
		r.t.Fatalf("session %s established, want none", s.ID)
	}
}

func do(t *testing.T, s *fakefleet.Session, sc proto.SignedCommand) proto.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := s.Do(ctx, sc)
	if err != nil {
		t.Fatal(err)
	}
	return r.Result
}

func waitDone(t *testing.T, s *fakefleet.Session) {
	t.Helper()
	select {
	case <-s.Done:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon kept the session open")
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPingAndFacts(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	if s.Hello.Platform.Daemon != "0.1.0-test" || len(s.Hello.Actions) != 2 {
		t.Fatalf("hello: %+v", s.Hello)
	}
	res := do(t, s, s.NewCommand(proto.ActionPing, 1, nil))
	if !res.OK {
		t.Fatalf("ping: %+v", res.Error)
	}
	var p proto.PingResult
	if err := proto.UnmarshalStrict(res.Data, &p); err != nil || p.Daemon != "0.1.0-test" || p.Sessions != 1 {
		t.Fatalf("ping data %s: %v", res.Data, err)
	}
	res = do(t, s, s.NewCommand(proto.ActionFacts, 1, json.RawMessage(`{}`)))
	var f proto.Facts
	if !res.OK || proto.UnmarshalStrict(res.Data, &f) != nil || f.Hostname != "host.example.com" {
		t.Fatalf("facts: %+v %s", res.Error, res.Data)
	}
}

func TestHeartbeat(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	for want := int64(1); want <= 3; want++ {
		select {
		case n := <-s.Heartbeats:
			if n != want {
				t.Fatalf("heartbeat %d, want %d", n, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no heartbeat")
		}
	}
}

func TestNoHeartbeatAckReconnects(t *testing.T) {
	r := newRig(t)
	r.srv.NoAck = true
	r.start()
	s := r.session()
	waitDone(t, s)
	r.session() // and it comes back
}

func TestServerKilledMidCommand(t *testing.T) {
	r := newRig(t)
	release := make(chan struct{})
	var calls sync.WaitGroup
	calls.Add(1)
	first := true
	var mu sync.Mutex
	r.cfg.Facts = func(ctx context.Context) proto.Facts {
		mu.Lock()
		f := first
		first = false
		mu.Unlock()
		if f {
			calls.Done()
			<-release
		}
		return proto.Facts{Hostname: "late"}
	}
	r.start()
	s := r.session()
	if err := s.Send(context.Background(), proto.TypeCommand, s.NewCommand(proto.ActionFacts, 1, nil)); err != nil {
		t.Fatal(err)
	}
	calls.Wait()
	r.srv.Kill()
	waitDone(t, s)
	s2 := r.session()
	close(release)
	// The new session works, and the old command's result is never sent on it.
	res := do(t, s2, s2.NewCommand(proto.ActionPing, 1, nil))
	if !res.OK {
		t.Fatal(res.Error)
	}
	select {
	case got := <-s2.Results:
		t.Fatalf("stray result on the new session: %+v", got.Result)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestDaemonKilledAndRestarted(t *testing.T) {
	r := newRig(t)
	block := make(chan struct{})
	r.cfg.Facts = func(ctx context.Context) proto.Facts {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return proto.Facts{}
	}
	r.start()
	s := r.session()
	if err := s.Send(context.Background(), proto.TypeCommand, s.NewCommand(proto.ActionFacts, 1, nil)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r.cancel() // the daemon goes away mid-command
	select {
	case err := <-r.done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run: %v", err)
		}
		r.done <- err // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	waitDone(t, s)
	if len(s.Results) != 0 {
		t.Fatal("a result was sent after shutdown")
	}
	close(block)
	// A new process with the same key carries on.
	r2 := *r
	r2.t = t
	r2.cfg.Facts = func(context.Context) proto.Facts { return proto.Facts{Hostname: "again"} }
	r2.start()
	s2 := r.session()
	if res := do(t, s2, s2.NewCommand(proto.ActionFacts, 1, nil)); !res.OK {
		t.Fatal(res.Error)
	}
}

func TestForgedWelcome(t *testing.T) {
	r := newRig(t)
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	r.srv.Welcome = func(w *proto.Welcome) {
		// Same fields, signed by a key that is not the pinned identity.
		w.Sig = ed25519.Sign(evil, []byte("anything"))
	}
	r.start()
	eventually(t, "retries", func() bool { return r.srv.Conns() >= 3 })
	if r.agent.Sessions() != 0 {
		t.Fatal("daemon accepted a forged welcome")
	}
}

func TestReplayedWelcome(t *testing.T) {
	r := newRig(t)
	var mu sync.Mutex
	var recorded *proto.Welcome
	r.srv.Welcome = func(w *proto.Welcome) {
		mu.Lock()
		defer mu.Unlock()
		if recorded == nil {
			c := *w
			recorded = &c
			return
		}
		*w = *recorded
	}
	r.start()
	s := r.session()
	r.srv.Kill()
	waitDone(t, s)
	eventually(t, "retries", func() bool { return r.srv.Conns() >= 4 })
	if n := r.agent.Sessions(); n != 1 {
		t.Fatalf("%d sessions, want 1: a replayed welcome was accepted", n)
	}
}

func TestImpostorServerWithoutIdentity(t *testing.T) {
	// A different server (its own TLS and identity) at the same URL cannot get a session.
	r := newRig(t)
	other := fakefleet.New()
	t.Cleanup(other.Close)
	other.AddMachine("worker0", "worker", r.key.Public().(ed25519.PublicKey))
	r.cfg.URL = other.URL()
	r.cfg.HTTPClient = NewHTTPClient(other.Roots(), testguard.Control)
	r.start()
	eventually(t, "retries", func() bool { return other.Conns() >= 3 })
	if r.agent.Sessions() != 0 {
		t.Fatal("session with a server holding another identity key")
	}
}

func TestUntrustedCertificate(t *testing.T) {
	r := newRig(t)
	r.cfg.HTTPClient = NewHTTPClient(nil, testguard.Control) // system roots only
	r.start()
	time.Sleep(100 * time.Millisecond)
	if r.srv.Conns() != 0 || r.agent.Sessions() != 0 {
		t.Fatal("connected to a server with an untrusted certificate")
	}
}

func TestForgedCommand(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	good := s.NewCommand(proto.ActionPing, 1, nil)
	forged, _ := proto.SignCommand(evil, good.Command)
	if err := s.Send(context.Background(), proto.TypeCommand, forged); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s)
	if len(s.Results) != 0 {
		t.Fatal("answered a forged command")
	}
}

func TestCommandReplayedFromEarlierSession(t *testing.T) {
	r := newRig(t)
	r.start()
	s1 := r.session()
	old := s1.NewCommand(proto.ActionPing, 1, nil)
	if res := do(t, s1, old); !res.OK {
		t.Fatal(res.Error)
	}
	r.srv.Kill()
	waitDone(t, s1)
	s2 := r.session()
	if err := s2.Send(context.Background(), proto.TypeCommand, old); err != nil {
		t.Fatal(err)
	}
	waitDone(t, s2)
	if len(s2.Results) != 0 {
		t.Fatal("ran a command recorded from another session")
	}
}

func TestCommandForAnotherMachine(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	c := s.NewCommand(proto.ActionPing, 1, nil).Command
	c.Machine = strings.Repeat("f", 32)
	sc, _ := proto.SignCommand(r.srv.Identity, c)
	_ = s.Send(context.Background(), proto.TypeCommand, sc)
	waitDone(t, s)
	if len(s.Results) != 0 {
		t.Fatal("ran a command for another machine")
	}
}

func TestCommandChecks(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	code := func(res proto.Result) string {
		if res.OK || res.Error == nil {
			return "ok"
		}
		return res.Error.Code
	}
	if got := code(do(t, s, s.NewCommand("daemon.reboot", 1, nil))); got != proto.ErrCodeUnknownAction {
		t.Errorf("unknown action: %s", got)
	}
	if got := code(do(t, s, s.NewCommand(proto.ActionPing, 2, nil))); got != proto.ErrCodeUnknownAction {
		t.Errorf("unknown version: %s", got)
	}
	if got := code(do(t, s, s.NewCommand(proto.ActionPing, 1, json.RawMessage(`{"x":1}`)))); got != proto.ErrCodeBadArgs {
		t.Errorf("args: %s", got)
	}
	// Seq above 0 means a state-changing command, which protocol 1 never runs.
	c := s.NewCommand(proto.ActionPing, 1, nil).Command
	c.Seq = 1
	sc, _ := proto.SignCommand(r.srv.Identity, c)
	if got := code(do(t, s, sc)); got != proto.ErrCodeRefused {
		t.Errorf("seq: %s", got)
	}
	// An expired command is refused, not run.
	c = s.NewCommand(proto.ActionPing, 1, nil).Command
	c.Issued, c.NotAfter = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-time.Hour+time.Minute).Unix()
	sc, _ = proto.SignCommand(r.srv.Identity, c)
	if res := do(t, s, sc); code(res) != proto.ErrCodeRefused || res.Error.Message != "expired" {
		t.Errorf("expired: %+v", res.Error)
	}
	// A repeated id gets the same result again, and is not run twice.
	dup := s.NewCommand(proto.ActionPing, 1, nil)
	a := do(t, s, dup)
	b := do(t, s, dup)
	if !bytes.Equal(a.Data, b.Data) {
		t.Errorf("repeat ran again: %s vs %s", a.Data, b.Data)
	}
	// After all that the session is still up.
	if res := do(t, s, s.NewCommand(proto.ActionPing, 1, nil)); !res.OK {
		t.Fatal(res.Error)
	}
}

func TestBusy(t *testing.T) {
	r := newRig(t)
	r.cfg.Workers, r.cfg.Queue = 1, 1
	block := make(chan struct{})
	r.cfg.Facts = func(ctx context.Context) proto.Facts {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return proto.Facts{}
	}
	r.start()
	s := r.session()
	ctx := context.Background()
	c1, c2 := s.NewCommand(proto.ActionFacts, 1, nil), s.NewCommand(proto.ActionFacts, 1, nil)
	_ = s.Send(ctx, proto.TypeCommand, c1)
	time.Sleep(20 * time.Millisecond) // c1 is running
	_ = s.Send(ctx, proto.TypeCommand, c2)
	res := do(t, s, s.NewCommand(proto.ActionFacts, 1, nil))
	if res.OK || res.Error.Code != proto.ErrCodeBusy {
		t.Fatalf("want busy, got %+v", res)
	}
	close(block)
}

func TestHostileMessages(t *testing.T) {
	cases := map[string]func(s *fakefleet.Session) error{
		"oversized": func(s *fakefleet.Session) error {
			return s.Conn.Write(context.Background(), websocket.MessageText, bytes.Repeat([]byte("a"), proto.MaxMessageBytes+10))
		},
		"unknown field": func(s *fakefleet.Session) error {
			return s.Conn.Write(context.Background(), websocket.MessageText, []byte(`{"type":"heartbeat_ack","body":{"n":0,"evil":true}}`))
		},
		"unknown envelope field": func(s *fakefleet.Session) error {
			return s.Conn.Write(context.Background(), websocket.MessageText, []byte(`{"type":"heartbeat_ack","body":{"n":0},"x":1}`))
		},
		"unknown type": func(s *fakefleet.Session) error {
			return s.Send(context.Background(), "exec", map[string]string{"cmd": "true"})
		},
		"binary": func(s *fakefleet.Session) error {
			return s.Conn.Write(context.Background(), websocket.MessageBinary, []byte(`{}`))
		},
		"ack ahead": func(s *fakefleet.Session) error {
			return s.Send(context.Background(), proto.TypeHeartbeatAck, proto.HeartbeatAck{N: 99})
		},
		"unsigned removal": func(s *fakefleet.Session) error {
			return s.Send(context.Background(), proto.TypeGoodbye, proto.Goodbye{Reason: proto.ReasonRemoved})
		},
	}
	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.start()
			s := r.session()
			if err := send(s); err != nil {
				t.Fatal(err)
			}
			waitDone(t, s)
			r.session() // it reconnects; nothing above stops it for good
		})
	}
}

func TestOversizedHandshake(t *testing.T) {
	r := newRig(t)
	r.srv.Connect = func(c *websocket.Conn) bool {
		ctx := context.Background()
		if _, err := fakefleet.Read(ctx, c); err != nil {
			return true
		}
		big := proto.Challenge{Nonce: make([]byte, proto.MaxHandshakeBytes)}
		_ = fakefleet.Send(ctx, c, proto.TypeChallenge, big)
		_, _, _ = c.Read(ctx)
		return true
	}
	r.start()
	eventually(t, "retries", func() bool { return r.srv.Conns() >= 3 })
	if r.agent.Sessions() != 0 {
		t.Fatal("session after an oversized handshake")
	}
}

func TestHandshakeTimeout(t *testing.T) {
	r := newRig(t)
	r.cfg.HandshakeTimeout = 50 * time.Millisecond
	r.srv.Connect = func(c *websocket.Conn) bool {
		_, _, _ = c.Read(context.Background()) // read the hello, then say nothing
		_, _, _ = c.Read(context.Background())
		return true
	}
	r.start()
	eventually(t, "retries", func() bool { return r.srv.Conns() >= 3 })
}

func TestRemoved(t *testing.T) {
	r := newRig(t)
	r.srv.Remove(r.mach.ID)
	r.start()
	select {
	case err := <-r.done:
		if !errors.Is(err, ErrRemoved) {
			t.Fatalf("run: %v", err)
		}
		r.done <- err
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop after a signed removal")
	}
}

func TestRemovedMidSession(t *testing.T) {
	r := newRig(t)
	r.start()
	s := r.session()
	g, _ := proto.SignGoodbye(r.srv.Identity, s.Machine, s.ID, proto.ReasonRemoved)
	_ = s.Send(context.Background(), proto.TypeGoodbye, g)
	select {
	case err := <-r.done:
		if !errors.Is(err, ErrRemoved) {
			t.Fatalf("run: %v", err)
		}
		r.done <- err
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop after a signed goodbye")
	}
}

func TestForgedRemoval(t *testing.T) {
	for name, sign := range map[string]func(r *rig, h proto.Hello) proto.Refused{
		"unsigned": func(*rig, proto.Hello) proto.Refused { return proto.Refused{Reason: proto.ReasonRemoved} },
		"wrong key": func(_ *rig, h proto.Hello) proto.Refused {
			_, evil, _ := ed25519.GenerateKey(rand.Reader)
			ref, _ := proto.SignRefused(evil, h.Machine, h.Nonce, proto.ReasonRemoved)
			return ref
		},
		"replayed": func() func(*rig, proto.Hello) proto.Refused {
			var once sync.Once
			var old proto.Refused
			return func(r *rig, h proto.Hello) proto.Refused {
				// Signed for an earlier hello nonce.
				once.Do(func() {
					old, _ = proto.SignRefused(r.srv.Identity, h.Machine, make([]byte, proto.NonceSize), proto.ReasonRemoved)
				})
				return old
			}
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.srv.Connect = func(c *websocket.Conn) bool {
				ctx := context.Background()
				m, err := fakefleet.Read(ctx, c)
				if err != nil {
					return true
				}
				var h proto.Hello
				if proto.DecodeBody(m, proto.TypeHello, &h) != nil {
					return true
				}
				_ = fakefleet.Send(ctx, c, proto.TypeRefused, sign(r, h))
				return true
			}
			r.start()
			eventually(t, "retries", func() bool { return r.srv.Conns() >= 3 })
			select {
			case err := <-r.done:
				t.Fatalf("daemon stopped on a forged removal: %v", err)
			default:
			}
		})
	}
}

func TestRevokedKeyCannotConnect(t *testing.T) {
	// The server knows the machine with a new key; the old key's proof fails.
	r := newRig(t)
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	r.srv.Machine(r.mach.ID).Key = newKey.Public().(ed25519.PublicKey)
	r.start()
	r.noSession(300 * time.Millisecond)
}

func TestBackoff(t *testing.T) {
	min, max := time.Second, 5*time.Minute
	for attempt := 0; attempt < 30; attempt++ {
		for range 50 {
			d := backoff(min, max, attempt)
			if d < min || d > max {
				t.Fatalf("attempt %d: %v", attempt, d)
			}
			if attempt == 0 && d != min {
				t.Fatalf("first retry %v", d)
			}
		}
	}
}

// Enrollment.

func enrollCfg(t *testing.T, srv *fakefleet.Server, code proto.Code) EnrollConfig {
	t.Helper()
	return EnrollConfig{
		Code: code, Dir: state.Dir{Path: filepath.Join(t.TempDir(), "state")},
		Version: "0.1.0", Facts: proto.Facts{Hostname: "new.example.com"},
		HTTPClient: NewHTTPClient(srv.Roots(), testguard.Control),
	}
}

func TestEnrollThenConnect(t *testing.T) {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	code := srv.NewCode("desk", "server", time.Hour)
	cfg := enrollCfg(t, srv, code)
	e, err := Enroll(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Class and role come from Fleet, tied to the code; the daemon never claimed them.
	if e.Name != "desk0" || e.Class != "desk" || e.Role != "server" {
		t.Fatalf("%+v", e)
	}
	if _, err := os.Stat(filepath.Join(cfg.Dir.Path, state.PendingFile)); !os.IsNotExist(err) {
		t.Fatal("pending key left behind")
	}
	key, loaded, err := cfg.Dir.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Role != "server" || loaded.Class != "desk" {
		t.Fatalf("stored %+v", loaded)
	}
	if !srv.Machine(loaded.Machine).Key.Equal(key.Public()) {
		t.Fatal("server pinned another key")
	}
	if _, err := Enroll(context.Background(), cfg); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second enroll: %v", err)
	}
	a, err := New(Config{
		URL: loaded.URL, Identity: loaded.IdentityKey(), Machine: loaded.Machine, Key: key, Version: "0.1.0",
		HTTPClient: NewHTTPClient(srv.Roots(), testguard.Control),
		Facts:      func(context.Context) proto.Facts { return proto.Facts{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	sctx, scancel := context.WithTimeout(ctx, 5*time.Second)
	defer scancel()
	s, err := srv.NextSession(sctx)
	if err != nil {
		t.Fatal(err)
	}
	if res := do(t, s, s.NewCommand(proto.ActionPing, 1, nil)); !res.OK {
		t.Fatal(res.Error)
	}
}

// A machine's name need not start with its class: Fleet picks the class from a fixed list and
// keeps the name the machine already had.
func TestEnrollNameIndependentOfClass(t *testing.T) {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	cfg := enrollCfg(t, srv, srv.NewNamedCode("box3", "inference", "server", time.Hour))
	e, err := Enroll(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "box3" || e.Class != "inference" {
		t.Fatalf("%+v", e)
	}
	_, loaded, err := cfg.Dir.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Name != "box3" || loaded.Class != "inference" {
		t.Fatalf("stored %+v", loaded)
	}
}

func isBadCode(err error) bool {
	var re *RefusedError
	return errors.As(err, &re) && re.Reason == proto.ReasonBadCode
}

func TestEnrollCodeReuse(t *testing.T) {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	code := srv.NewCode("worker", "worker-node", time.Hour)
	if _, err := Enroll(context.Background(), enrollCfg(t, srv, code)); err != nil {
		t.Fatal(err)
	}
	// Another machine (another key) with the same code is refused.
	cfg2 := enrollCfg(t, srv, code)
	if _, err := Enroll(context.Background(), cfg2); !isBadCode(err) {
		t.Fatalf("reuse: %v", err)
	}
	if cfg2.Dir.Enrolled() {
		t.Fatal("refused enrollment left a state file")
	}
}

func TestEnrollRetryIsIdempotent(t *testing.T) {
	// The answer was lost after the server stored the machine: the retry, with the same pending
	// key, gets the same machine back rather than a refusal or a second machine.
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	code := srv.NewCode("worker", "worker-node", time.Hour)
	first := enrollCfg(t, srv, code)
	e1, err := Enroll(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	retry := enrollCfg(t, srv, code)
	key, _ := os.ReadFile(filepath.Join(first.Dir.Path, state.KeyFile))
	if err := os.MkdirAll(retry.Dir.Path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(retry.Dir.Path, state.PendingFile), key, 0o600); err != nil {
		t.Fatal(err)
	}
	e2, err := Enroll(context.Background(), retry)
	if err != nil {
		t.Fatal(err)
	}
	if e1.Machine != e2.Machine || e1.Name != e2.Name {
		t.Fatalf("retry got %+v, first %+v", e2, e1)
	}
}

func TestEnrollPendingKeySurvivesFailure(t *testing.T) {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	cfg := enrollCfg(t, srv, srv.NewCode("worker", "worker-node", -time.Minute)) // already expired
	if _, err := Enroll(context.Background(), cfg); !isBadCode(err) {
		t.Fatalf("expired: %v", err)
	}
	k1, _ := os.ReadFile(filepath.Join(cfg.Dir.Path, state.PendingFile))
	cfg.Code = srv.NewCode("worker", "worker-node", time.Hour)
	if _, err := Enroll(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	k2, _ := os.ReadFile(filepath.Join(cfg.Dir.Path, state.KeyFile))
	if len(k1) == 0 || !bytes.Equal(k1, k2) {
		t.Fatal("machine key changed between attempts")
	}
}

// TestEnrollRelayImpostor puts a relay in front of the real server, as a TLS terminator holding a
// certificate the daemon trusts would be. The relay passes the handshake through, reads the
// daemon's request, and tries to enroll a key of its own with what it saw.
func TestEnrollRelayImpostor(t *testing.T) {
	real := fakefleet.New()
	t.Cleanup(real.Close)
	upstream := NewHTTPClient(real.Roots(), testguard.Control)
	_, relayKey, _ := ed25519.GenerateKey(rand.Reader)
	type attempt struct {
		name string
		res  proto.Message
		err  error
	}
	results := make(chan attempt, 4)
	dial := func(ctx context.Context) (*websocket.Conn, error) {
		u, _ := proto.WebsocketURL(real.URL(), proto.PathEnroll)
		c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: upstream, Subprotocols: []string{proto.Subprotocol}})
		return c, err
	}
	relay := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		down, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{proto.Subprotocol}})
		if err != nil {
			return
		}
		defer down.CloseNow()
		up, err := dial(ctx)
		if err != nil {
			results <- attempt{"dial", proto.Message{}, err}
			return
		}
		defer up.CloseNow()
		pass := func(from, to *websocket.Conn) []byte {
			_, b, err := from.Read(ctx)
			if err == nil {
				err = to.Write(ctx, websocket.MessageText, b)
			}
			if err != nil {
				results <- attempt{"relay", proto.Message{}, err}
			}
			return b
		}
		helloRaw := pass(down, up)
		chRaw := pass(up, down)
		_, reqRaw, err := down.Read(ctx)
		if err != nil {
			results <- attempt{"read request", proto.Message{}, err}
			return
		}
		var h proto.EnrollHello
		var ch proto.EnrollChallenge
		var req proto.EnrollRequest
		for _, x := range []struct {
			raw []byte
			typ string
			v   any
		}{{helloRaw, proto.TypeEnrollHello, &h}, {chRaw, proto.TypeEnrollChallenge, &ch}, {reqRaw, proto.TypeEnrollRequest, &req}} {
			m, err := proto.Decode(x.raw, proto.MaxEnrollBytes)
			if err == nil {
				err = proto.DecodeBody(m, x.typ, x.v)
			}
			if err != nil {
				results <- attempt{"decode", proto.Message{}, err}
				return
			}
		}
		// 1: the daemon's code id and code signature with the relay's own machine key, signed by the relay.
		junk := make([]byte, proto.SecretSize)
		_, _ = rand.Read(junk)
		swap, _ := proto.SignEnrollRequest(relayKey, proto.Code{URL: real.PublicURL, Secret: junk}, h, ch, req.Facts)
		swap.CodeID, swap.CodeSig = req.CodeID, req.CodeSig
		if b, err := proto.Encode(proto.TypeEnrollRequest, swap); err == nil {
			_ = up.Write(ctx, websocket.MessageText, b)
		}
		m, err := fakefleet.Read(ctx, up)
		results <- attempt{"swapped key", m, err}

		// 2: replay the daemon's untouched request in a fresh exchange the relay opens itself.
		up2, err := dial(ctx)
		if err != nil {
			results <- attempt{"dial", proto.Message{}, err}
			return
		}
		defer up2.CloseNow()
		h2 := h
		h2.Nonce, _ = proto.NewNonce()
		_ = fakefleet.Send(ctx, up2, proto.TypeEnrollHello, h2)
		_, _ = fakefleet.Read(ctx, up2)
		_ = up2.Write(ctx, websocket.MessageText, reqRaw)
		m, err = fakefleet.Read(ctx, up2)
		results <- attempt{"replayed request", m, err}
		down.Close(websocket.StatusPolicyViolation, "")
	}))
	relay.StartTLS()
	t.Cleanup(relay.Close)
	real.PublicURL = relay.URL // the relay answers at the address in the code
	code := real.NewCode("worker", "worker-node", time.Hour)

	cfg := enrollCfg(t, real, code)
	roots := real.Roots()
	roots.AddCert(relay.Certificate())
	cfg.HTTPClient = NewHTTPClient(roots, testguard.Control)
	if _, err := Enroll(context.Background(), cfg); err == nil {
		t.Fatal("enrollment through the relay completed")
	}
	for range 2 {
		select {
		case a := <-results:
			if a.err == nil && a.res.Type == proto.TypeEnrolled {
				t.Fatalf("%s: relay enrolled its own key", a.name)
			}
			if a.err == nil && a.res.Type != proto.TypeRefused {
				t.Fatalf("%s: unexpected %q", a.name, a.res.Type)
			}
			if a.err == nil {
				// The server parsed the request and refused the code, not the message shape.
				var ref struct {
					Reason string `json:"reason"`
				}
				if json.Unmarshal(a.res.Body, &ref) != nil || ref.Reason != proto.ReasonBadCode {
					t.Fatalf("%s: refused for %q", a.name, a.res.Body)
				}
			}
			if a.name == "dial" || a.name == "relay" || a.name == "decode" || a.name == "read request" {
				t.Fatalf("relay broke: %s %v", a.name, a.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("relay did not finish")
		}
	}
	if real.Enrolls != 0 {
		t.Fatal("the real server enrolled a key")
	}
	// The code is bound to the URL it was issued under: edited to name the server's other address,
	// it is refused there.
	moved := code
	moved.URL = real.URL()
	var ref *RefusedError
	if _, err := Enroll(context.Background(), enrollCfg(t, real, moved)); !errors.As(err, &ref) || ref.Reason != proto.ReasonBadCode {
		t.Fatalf("code used under another URL: %v", err)
	}
	// The code is still unused, so the daemon can enroll once its traffic for the code's address
	// reaches the server directly.
	relayAddr, realAddr := relay.Listener.Addr().String(), strings.TrimPrefix(real.URL(), "https://")
	direct := enrollCfg(t, real, code)
	tr := direct.HTTPClient.Transport.(*http.Transport)
	dialer := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == relayAddr {
			addr = realAddr
		}
		return dialer(ctx, network, addr)
	}
	relay.Close()
	if _, err := Enroll(context.Background(), direct); err != nil {
		t.Fatal(err)
	}
	if real.Enrolls != 1 {
		t.Fatalf("enrolls %d", real.Enrolls)
	}
}

// TestEnrollCodeBoundToURL issues a code under one address of the server and uses it at another.
func TestEnrollCodeBoundToURL(t *testing.T) {
	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	code := srv.NewCodeAt("https://fleet.example.com", "worker", "worker-node", time.Hour)
	code.URL = srv.URL()
	var ref *RefusedError
	if _, err := Enroll(context.Background(), enrollCfg(t, srv, code)); !errors.As(err, &ref) || ref.Reason != proto.ReasonBadCode {
		t.Fatalf("code used under another URL: %v", err)
	}
	if srv.Enrolls != 0 {
		t.Fatal("enrolled")
	}
}

func TestEnrollImpostorNeverGetsSecret(t *testing.T) {
	real := fakefleet.New()
	t.Cleanup(real.Close)
	impostor := fakefleet.New()
	t.Cleanup(impostor.Close)
	code := real.NewCode("worker", "worker-node", time.Hour)
	code.URL = impostor.URL() // traffic sent to a server with another identity key
	cfg := enrollCfg(t, impostor, code)
	_, err := Enroll(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "does not match the code") {
		t.Fatalf("impostor: %v", err)
	}
	if impostor.Enrolls != 0 {
		t.Fatal("impostor completed an enrollment")
	}
	// The real server still takes the code.
	code.URL = real.URL()
	if _, err := Enroll(context.Background(), enrollCfg(t, real, code)); err != nil {
		t.Fatal(err)
	}
}

// TestRedirectRefused points the daemon at a TLS server that redirects to plain HTTP. Neither
// enrollment nor the connection follows it.
func TestRedirectRefused(t *testing.T) {
	hit := make(chan string, 4)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- r.URL.Path
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(plain.Close)
	redirector := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	redirector.StartTLS()
	t.Cleanup(redirector.Close)
	roots := x509.NewCertPool()
	roots.AddCert(redirector.Certificate())

	srv := fakefleet.New()
	t.Cleanup(srv.Close)
	code := srv.NewCode("worker", "worker-node", time.Hour)
	code.URL = redirector.URL
	cfg := enrollCfg(t, srv, code)
	cfg.HTTPClient = NewHTTPClient(roots, testguard.Control)
	if _, err := Enroll(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("enroll: %v", err)
	}
	// A client made elsewhere, without the redirect rule, is still held to it.
	cfg.HTTPClient = &http.Client{Transport: cfg.HTTPClient.Transport}
	if _, err := Enroll(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("enroll with a plain client: %v", err)
	}
	c, err := dial(context.Background(), NewHTTPClient(roots, testguard.Control), redirector.URL, proto.PathConnect)
	if err == nil {
		c.ws.CloseNow()
		t.Fatal("connect followed the redirect")
	}
	select {
	case p := <-hit:
		t.Fatalf("plain HTTP server reached at %s", p)
	default:
	}
}
