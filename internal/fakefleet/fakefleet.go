// Package fakefleet is a small in-process server that speaks the fleetd protocol, for tests. It
// listens on loopback only. It follows the rules a real server must keep (well-formed hello before
// any work, small handshake reads, codes used once and expiring, results checked with the pinned
// machine key) and has hooks so tests can make it misbehave.
package fakefleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Server is the fake.
type Server struct {
	Identity    ed25519.PrivateKey
	HeartbeatMS int64
	Now         func() time.Time

	// Hooks. Each may be nil.
	//
	// Connect, if it returns true, has handled the socket itself after the upgrade.
	Connect func(c *websocket.Conn) bool
	// Welcome may change the Welcome before it is sent.
	Welcome func(w *proto.Welcome)
	// NoAck stops heartbeat acks. Set it before the daemon connects, or use SetNoAck.
	NoAck bool
	noAck atomic.Bool
	// Builds, if set, answers GET proto.BuildsPath+<sha256>, as Fleet serves a pinned build to a
	// daemon.update. Nil answers 404. Set it before the daemon connects.
	Builds http.HandlerFunc
	// PublicURL, if set, is the URL the server believes it is reached at, as behind a TLS
	// terminator; NewCode issues codes under it. Set it before issuing codes.
	PublicURL string

	mu       sync.Mutex
	machines map[string]*Machine
	codes    map[string]*code // by hex code id (see proto.EnrollVerifier)
	nextID   int
	sessions chan *Session
	conns    int
	live     map[*websocket.Conn]bool
	srv      *httptest.Server
	Enrolls  int // successful enrollment answers sent
}

// Machine is an enrolled machine as the fake knows it.
type Machine struct {
	ID      string
	Name    string
	Class   string
	Role    string
	Key     ed25519.PublicKey
	Removed bool
	Facts   json.RawMessage
}

type code struct {
	expires time.Time
	used    bool
	key     ed25519.PublicKey // the machine key it was used with
	machine *Machine
	url     string            // the URL the code was issued under
	pub     ed25519.PublicKey // the fake, like Fleet, keeps only the code id and this, never the secret
	class   string
	role    string
	name    string // the name the machine is given; "" for <class><n>
}

// New starts a fake on loopback with TLS.
func New() *Server {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		panic(err)
	}
	s := &Server{
		Identity:    ed25519.NewKeyFromSeed(seed),
		HeartbeatMS: 25_000,
		Now:         time.Now,
		machines:    map[string]*Machine{},
		codes:       map[string]*code{},
		sessions:    make(chan *Session, 64),
		live:        map[*websocket.Conn]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc(proto.PathConnect, s.connect)
	mux.HandleFunc(proto.PathEnroll, s.enroll)
	mux.HandleFunc(proto.BuildsPath, func(w http.ResponseWriter, r *http.Request) {
		if s.Builds == nil {
			http.NotFound(w, r)
			return
		}
		s.Builds(w, r)
	})
	s.srv = httptest.NewUnstartedServer(mux)
	s.srv.StartTLS()
	return s
}

// SetNoAck stops (or restarts) heartbeat acks while sessions run.
func (s *Server) SetNoAck(v bool) { s.noAck.Store(v) }

// Close stops the fake, dropping every connection.
func (s *Server) Close() {
	s.Kill()
	s.srv.Close()
}

// Kill drops every open connection at once, as if the server died. Websocket connections are
// hijacked from the HTTP server, so they are tracked and closed here.
func (s *Server) Kill() {
	s.mu.Lock()
	live := make([]*websocket.Conn, 0, len(s.live))
	for c := range s.live {
		live = append(live, c)
	}
	s.mu.Unlock()
	for _, c := range live {
		c.CloseNow()
	}
	s.srv.CloseClientConnections()
}

func (s *Server) track(c *websocket.Conn) func() {
	s.mu.Lock()
	s.live[c] = true
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.live, c)
		s.mu.Unlock()
		c.CloseNow()
	}
}

// URL is the server's https base URL.
func (s *Server) URL() string { return s.srv.URL }

func (s *Server) publicURL() string {
	if s.PublicURL != "" {
		return s.PublicURL
	}
	return s.srv.URL
}

// Roots returns a pool holding the fake's certificate.
func (s *Server) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(s.srv.Certificate())
	return p
}

// IdentityPub is the identity public key.
func (s *Server) IdentityPub() ed25519.PublicKey { return s.Identity.Public().(ed25519.PublicKey) }

// Conns returns how many websocket connections were accepted on the connect path.
func (s *Server) Conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// NewCode issues an enrollment code that expires after ttl. Class and role are tied to the code, as
// chosen in Fleet; the machine is told them in the answer.
func (s *Server) NewCode(class, role string, ttl time.Duration) proto.Code {
	return s.NewCodeAt(s.publicURL(), class, role, ttl)
}

// NewCodeAt issues a code under url, as Fleet does when it is reached at more than one address.
// Enrollment with the code checks against the URL it was issued under.
func (s *Server) NewCodeAt(url, class, role string, ttl time.Duration) proto.Code {
	return s.newCode(url, "", class, role, ttl)
}

// NewNamedCode issues a code whose machine is given name, which need not have anything to do with
// its class, as in Fleet.
func (s *Server) NewNamedCode(name, class, role string, ttl time.Duration) proto.Code {
	return s.newCode(s.publicURL(), name, class, role, ttl)
}

func (s *Server) newCode(url, name, class, role string, ttl time.Duration) proto.Code {
	secret := make([]byte, proto.SecretSize)
	if _, err := rand.Read(secret); err != nil {
		panic(err)
	}
	id, pub := proto.EnrollVerifier(secret)
	s.mu.Lock()
	s.codes[hex.EncodeToString(id)] = &code{expires: s.Now().Add(ttl), url: url, pub: pub, class: class, role: role, name: name}
	s.mu.Unlock()
	return proto.Code{URL: url, Fingerprint: proto.Fingerprint(s.IdentityPub()), Secret: secret}
}

// AddMachine registers a machine directly, without enrollment.
func (s *Server) AddMachine(name, class string, key ed25519.PublicKey) *Machine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addLocked(name, class, key)
}

func (s *Server) addLocked(name, class string, key ed25519.PublicKey) *Machine {
	s.nextID++
	m := &Machine{ID: fmt.Sprintf("%032x", s.nextID), Name: name, Class: class, Key: key}
	s.machines[m.ID] = m
	return m
}

// Remove marks a machine removed.
func (s *Server) Remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.machines[id]; m != nil {
		m.Removed = true
	}
}

// Machine returns a machine by id.
func (s *Server) Machine(id string) *Machine {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.machines[id]
}

// NextSession waits for the next established session.
func (s *Server) NextSession(ctx context.Context) (*Session, error) {
	select {
	case ss := <-s.sessions:
		return ss, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func accept(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:    []string{proto.Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	if c.Subprotocol() != proto.Subprotocol {
		c.Close(websocket.StatusPolicyViolation, "subprotocol")
		return nil, errors.New("no subprotocol")
	}
	c.SetReadLimit(proto.MaxHandshakeBytes)
	return c, nil
}

func read(ctx context.Context, c *websocket.Conn, max int) (proto.Message, error) {
	typ, data, err := c.Read(ctx)
	if err != nil {
		return proto.Message{}, err
	}
	if typ != websocket.MessageText {
		return proto.Message{}, errors.New("binary")
	}
	return proto.Decode(data, max)
}

// Send writes one message on c.
func Send(ctx context.Context, c *websocket.Conn, typ string, body any) error {
	b, err := proto.Encode(typ, body)
	if err != nil {
		return err
	}
	return c.Write(ctx, websocket.MessageText, b)
}

// Read reads one message from c, for hooks.
func Read(ctx context.Context, c *websocket.Conn) (proto.Message, error) {
	return read(ctx, c, proto.MaxMessageBytes)
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	c, err := accept(w, r)
	if err != nil {
		return
	}
	defer s.track(c)()
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	if s.Connect != nil && s.Connect(c) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	m, err := read(ctx, c, proto.MaxHandshakeBytes)
	if err != nil {
		cancel()
		return
	}
	var h proto.Hello
	if proto.DecodeBody(m, proto.TypeHello, &h) != nil || h.Check() != nil {
		cancel()
		c.Close(websocket.StatusPolicyViolation, "hello")
		return
	}
	s.mu.Lock()
	mach := s.machines[h.Machine]
	var key ed25519.PublicKey
	removed := false
	if mach != nil {
		key, removed = mach.Key, mach.Removed
	}
	s.mu.Unlock()
	if mach == nil {
		_ = Send(ctx, c, proto.TypeRefused, proto.Refused{Reason: proto.ReasonUnknown})
		cancel()
		return
	}
	if removed {
		ref, _ := proto.SignRefused(s.Identity, h.Machine, h.Nonce, proto.ReasonRemoved)
		_ = Send(ctx, c, proto.TypeRefused, ref)
		cancel()
		c.Close(websocket.StatusNormalClosure, "")
		return
	}
	n, _ := proto.NewNonce()
	ch := proto.Challenge{Nonce: n}
	if Send(ctx, c, proto.TypeChallenge, ch) != nil {
		cancel()
		return
	}
	m, err = read(ctx, c, proto.MaxHandshakeBytes)
	var p proto.Proof
	if err != nil || proto.DecodeBody(m, proto.TypeProof, &p) != nil || proto.VerifyClientProof(key, h, ch, p) != nil {
		_ = Send(ctx, c, proto.TypeRefused, proto.Refused{Reason: proto.ReasonBadProof})
		cancel()
		return
	}
	s.mu.Lock()
	s.nextID++
	sid := "s" + strconv.Itoa(s.nextID)
	s.mu.Unlock()
	wel, _ := proto.SignWelcome(s.Identity, h, ch, p, sid, s.HeartbeatMS)
	if s.Welcome != nil {
		s.Welcome(&wel)
	}
	if Send(ctx, c, proto.TypeWelcome, wel) != nil {
		cancel()
		return
	}
	cancel()
	c.SetReadLimit(proto.MaxMessageBytes)
	ss := &Session{
		srv: s, Conn: c, Machine: h.Machine, ID: sid, Hello: h, Key: key,
		Results:    make(chan proto.SignedResult, 64),
		Steps:      make(chan proto.RecipeStep, 256),
		Deltas:     make(chan proto.InferenceDelta, 4096),
		Dones:      make(chan proto.InferenceDone, 16),
		Updates:    make(chan proto.DaemonUpdateReport, 64),
		Heartbeats: make(chan int64, 64),
		Done:       make(chan struct{}),
	}
	s.sessions <- ss
	ss.loop(r.Context())
}

// Session is one established connection.
type Session struct {
	srv        *Server
	Conn       *websocket.Conn
	Machine    string
	ID         string
	Hello      proto.Hello
	Key        ed25519.PublicKey
	Results    chan proto.SignedResult
	Steps      chan proto.RecipeStep         // recipe step reports, checked
	Deltas     chan proto.InferenceDelta     // inference deltas, checked; dropped when full
	Dones      chan proto.InferenceDone      // inference dones, verified
	Updates    chan proto.DaemonUpdateReport // daemon update reports, verified; dropped when full
	Heartbeats chan int64
	Done       chan struct{}
	Err        error
	cmdN       int
}

func (ss *Session) loop(ctx context.Context) {
	defer close(ss.Done)
	for {
		m, err := read(ctx, ss.Conn, proto.MaxMessageBytes)
		if err != nil {
			ss.Err = err
			return
		}
		switch m.Type {
		case proto.TypeHeartbeat:
			var hb proto.Heartbeat
			if proto.DecodeBody(m, m.Type, &hb) != nil {
				ss.Err = errors.New("bad heartbeat")
				return
			}
			select {
			case ss.Heartbeats <- hb.N:
			default:
			}
			if !ss.srv.NoAck && !ss.srv.noAck.Load() {
				_ = Send(ctx, ss.Conn, proto.TypeHeartbeatAck, proto.HeartbeatAck{N: hb.N})
			}
		case proto.TypeResult:
			var sr proto.SignedResult
			if err := proto.DecodeBody(m, m.Type, &sr); err != nil {
				ss.Err = err
				return
			}
			if err := proto.VerifyResult(ss.Key, ss.Machine, ss.ID, sr); err != nil {
				ss.Err = err
				return
			}
			ss.Results <- sr
		case proto.TypeRecipeStep:
			var st proto.SignedRecipeStep
			if err := proto.DecodeBody(m, m.Type, &st); err != nil {
				ss.Err = err
				return
			}
			if err := proto.VerifyRecipeStep(ss.Key, ss.Machine, ss.ID, st); err != nil {
				ss.Err = err
				return
			}
			select {
			case ss.Steps <- st.Step:
			default:
			}
		case proto.TypeInferenceDelta:
			var d proto.InferenceDelta
			if err := proto.DecodeBody(m, m.Type, &d); err != nil {
				ss.Err = err
				return
			}
			if err := d.Check(); err != nil {
				ss.Err = err
				return
			}
			select {
			case ss.Deltas <- d:
			default:
			}
		case proto.TypeInferenceDone:
			var sd proto.SignedInferenceDone
			if err := proto.DecodeBody(m, m.Type, &sd); err != nil {
				ss.Err = err
				return
			}
			if err := proto.VerifyInferenceDone(ss.Key, ss.Machine, ss.ID, sd); err != nil {
				ss.Err = err
				return
			}
			ss.Dones <- sd.Done
		case proto.TypeDaemonUpdate:
			var su proto.SignedDaemonUpdateReport
			if err := proto.DecodeBody(m, m.Type, &su); err != nil {
				ss.Err = err
				return
			}
			if err := proto.VerifyDaemonUpdateReport(ss.Key, ss.Machine, ss.ID, su); err != nil {
				ss.Err = err
				return
			}
			select {
			case ss.Updates <- su.Report:
			default:
			}
		case proto.TypeGoodbye:
			return
		default:
			ss.Err = fmt.Errorf("unexpected %q", m.Type)
			return
		}
	}
}

// NewCommand builds a signed command for this session.
func (ss *Session) NewCommand(action string, version int, args json.RawMessage) proto.SignedCommand {
	ss.cmdN++
	now := ss.srv.Now().Unix()
	sc, err := proto.SignCommand(ss.srv.Identity, proto.Command{
		Machine: ss.Machine, Session: ss.ID, ID: "c" + strconv.Itoa(ss.cmdN),
		Action: action, Version: version, Args: args, Issued: now, NotAfter: now + 60,
	})
	if err != nil {
		panic(err)
	}
	return sc
}

// NewSeqCommand builds a signed command that changes the machine, with the given seq.
func (ss *Session) NewSeqCommand(action string, version int, seq int64, args json.RawMessage) proto.SignedCommand {
	c := ss.NewCommand(action, version, args).Command
	c.Seq = seq
	sc, err := proto.SignCommand(ss.srv.Identity, c)
	if err != nil {
		panic(err)
	}
	return sc
}

// Cancel sends inference.cancel for a chat.
func (ss *Session) Cancel(ctx context.Context, request string) error {
	return ss.Send(ctx, proto.TypeInferenceCancel, proto.InferenceCancel{Request: request})
}

// Send sends a message on the session.
func (ss *Session) Send(ctx context.Context, typ string, body any) error {
	return Send(ctx, ss.Conn, typ, body)
}

// Do sends a command and waits for its result.
func (ss *Session) Do(ctx context.Context, sc proto.SignedCommand) (proto.SignedResult, error) {
	if err := ss.Send(ctx, proto.TypeCommand, sc); err != nil {
		return proto.SignedResult{}, err
	}
	for {
		select {
		case r := <-ss.Results:
			if r.Result.ID == sc.Command.ID {
				return r, nil
			}
		case <-ss.Done:
			return proto.SignedResult{}, fmt.Errorf("session ended: %v", ss.Err)
		case <-ctx.Done():
			return proto.SignedResult{}, ctx.Err()
		}
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	c, err := accept(w, r)
	if err != nil {
		return
	}
	defer s.track(c)()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	m, err := read(ctx, c, proto.MaxHandshakeBytes)
	if err != nil {
		return
	}
	var h proto.EnrollHello
	if proto.DecodeBody(m, proto.TypeEnrollHello, &h) != nil || h.Check() != nil {
		c.Close(websocket.StatusPolicyViolation, "hello")
		return
	}
	n, _ := proto.NewNonce()
	ch, _ := proto.SignEnrollChallenge(s.Identity, h, n)
	if Send(ctx, c, proto.TypeEnrollChallenge, ch) != nil {
		return
	}
	c.SetReadLimit(proto.MaxEnrollBytes)
	m, err = read(ctx, c, proto.MaxEnrollBytes)
	if err != nil {
		return
	}
	var req proto.EnrollRequest
	if proto.DecodeBody(m, proto.TypeEnrollRequest, &req) != nil {
		_ = Send(ctx, c, proto.TypeRefused, proto.Refused{Reason: proto.ReasonProtocol})
		return
	}
	s.mu.Lock()
	cd := s.codes[hex.EncodeToString(req.CodeID)]
	var mach *Machine
	switch {
	case cd == nil, s.Now().After(cd.expires):
	case proto.VerifyEnrollRequest(h, ch, cd.url, cd.pub, req) != nil:
		// Not made with this code's secret, for this server and this exchange.
	case cd.used && !cd.key.Equal(ed25519.PublicKey(req.MachineKey)):
		// Used by another machine.
	case cd.used:
		mach = cd.machine // the same machine retrying: the same answer
	default:
		cd.used = true
		cd.key = ed25519.PublicKey(req.MachineKey)
		name := cd.name
		if name == "" {
			name = cd.class + strconv.Itoa(s.countClassLocked(cd.class))
		}
		mach = s.addLocked(name, cd.class, cd.key)
		mach.Role = cd.role
		mach.Facts = req.Facts
		cd.machine = mach
	}
	s.mu.Unlock()
	if mach == nil {
		_ = Send(ctx, c, proto.TypeRefused, proto.Refused{Reason: proto.ReasonBadCode})
		return
	}
	e, err := proto.SignEnrolled(s.Identity, h, ch, req, mach.ID, mach.Name, mach.Class, mach.Role)
	if err != nil {
		return
	}
	if Send(ctx, c, proto.TypeEnrolled, e) == nil {
		s.mu.Lock()
		s.Enrolls++
		s.mu.Unlock()
	}
	c.Close(websocket.StatusNormalClosure, "")
}

func (s *Server) countClassLocked(class string) int {
	n := 0
	for _, m := range s.machines {
		if m.Class == class {
			n++
		}
	}
	return n
}
