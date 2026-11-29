package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Writer limits.
const (
	// writeTimeout bounds one websocket write; a write that takes longer ends the session.
	writeTimeout = 15 * time.Second
	// BackpressureTimeout is how long a chat waits for the writer to take its deltas. Past it the
	// chat is stopped and ends with InferenceErrBackpressure.
	BackpressureTimeout = 10 * time.Second
	// MinDeltaInterval spaces the deltas of one chat, so at most about ten are sent a second;
	// text that arrives in between is merged into the next one.
	MinDeltaInterval = 100 * time.Millisecond
	// MaxPendingDeltas caps the deltas waiting to be sent for one chat, each of at most
	// proto.MaxDeltaTextBytes.
	MaxPendingDeltas = 16
)

var (
	errWriterClosed = errors.New("the connection is closed")
	errStreamClosed = errors.New("the delta stream is closed")
)

type outMsg struct {
	b    []byte
	done chan error
}

// writer is the one goroutine that writes to a session's websocket. Control messages (results,
// recipe steps, heartbeats, inference.done) always go ahead of deltas. Deltas are queued per chat
// in a bounded queue, merged while they wait and sent at most every MinDeltaInterval per chat.
type writer struct {
	write    func(ctx context.Context, b []byte) error
	now      func() time.Time
	interval time.Duration

	control chan outMsg
	wake    chan struct{}
	dead    chan struct{}
	err     error // set before dead is closed

	mu      sync.Mutex
	streams map[string]*deltaStream
}

func newWriter(write func(ctx context.Context, b []byte) error, now func() time.Time, interval time.Duration) *writer {
	return &writer{
		write: write, now: now, interval: interval,
		control: make(chan outMsg),
		wake:    make(chan struct{}, 1),
		dead:    make(chan struct{}),
		streams: map[string]*deltaStream{},
	}
}

// run writes until ctx is done or a write fails; it returns the write error.
func (w *writer) run(ctx context.Context) error {
	err := w.loop(ctx)
	if err == nil {
		err = errWriterClosed
	}
	w.mu.Lock()
	w.err = err
	close(w.dead)
	for _, st := range w.streams {
		st.closeDrained()
	}
	w.mu.Unlock()
	return err
}

func (w *writer) loop(ctx context.Context) error {
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		// Control first, whenever one is waiting.
		select {
		case m := <-w.control:
			if err := w.writeControl(ctx, m); err != nil {
				return err
			}
			continue
		case <-ctx.Done():
			return nil
		default:
		}
		st, d, wait := w.nextDelta()
		if st != nil {
			if err := w.writeDelta(ctx, st, d); err != nil {
				return err
			}
			continue
		}
		var tc <-chan time.Time
		if wait > 0 {
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				timer.Reset(wait)
			}
			tc = timer.C
		}
		select {
		case m := <-w.control:
			if err := w.writeControl(ctx, m); err != nil {
				return err
			}
		case <-w.wake:
		case <-tc:
		case <-ctx.Done():
			return nil
		}
		if timer != nil && !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

func (w *writer) writeControl(ctx context.Context, m outMsg) error {
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	err := w.write(wctx, m.b)
	cancel()
	m.done <- err
	return err
}

// send queues a control message and waits until it is written.
func (w *writer) send(ctx context.Context, typ string, body any) error {
	b, err := proto.Encode(typ, body)
	if err != nil {
		return err
	}
	if len(b) > proto.MaxMessageBytes {
		return fmt.Errorf("%s message too large", typ)
	}
	m := outMsg{b: b, done: make(chan error, 1)}
	select {
	case w.control <- m:
	case <-w.dead:
		return w.err
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-m.done:
		return err
	case <-w.dead:
		// The writer may have written it just before it stopped.
		select {
		case err := <-m.done:
			return err
		default:
			return w.err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *writer) poke() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// deltaStream is the queue of one chat's deltas. Its fields are guarded by the writer's mu.
type deltaStream struct {
	req     string
	chunks  [][]byte // waiting, each at most proto.MaxDeltaTextBytes and whole characters
	closed  bool     // no more text will come
	writing bool     // the writer holds a chunk it took from here
	seq     int64    // deltas written
	sent    int64    // bytes of text written
	sum     hash.Hash
	last    time.Time     // when the last delta was taken
	room    chan struct{} // poked when a chunk is taken
	drained chan struct{} // closed once closed and nothing is waiting or being written
	once    sync.Once
}

func (st *deltaStream) closeDrained() { st.once.Do(func() { close(st.drained) }) }

// open starts the delta queue of a chat.
func (w *writer) open(req string) *deltaStream {
	st := &deltaStream{req: req, sum: sha256.New(), room: make(chan struct{}, 1), drained: make(chan struct{})}
	w.mu.Lock()
	w.streams[req] = st
	select {
	case <-w.dead:
		st.closeDrained()
	default:
	}
	w.mu.Unlock()
	return st
}

// nextDelta takes the next delta that may be sent now. When none may, wait says how long until
// one may (0: nothing is waiting).
func (w *writer) nextDelta() (*deltaStream, []byte, time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	var wait time.Duration
	for _, st := range w.streams {
		if len(st.chunks) == 0 || st.writing {
			continue
		}
		if !st.closed && !st.last.IsZero() {
			if d := st.last.Add(w.interval).Sub(now); d > 0 {
				if wait == 0 || d < wait {
					wait = d
				}
				continue
			}
		}
		c := st.chunks[0]
		st.chunks[0] = nil
		st.chunks = st.chunks[1:]
		st.writing = true
		st.last = now
		select {
		case st.room <- struct{}{}:
		default:
		}
		return st, c, 0
	}
	return nil, nil, wait
}

func (w *writer) writeDelta(ctx context.Context, st *deltaStream, c []byte) error {
	w.mu.Lock()
	seq := st.seq + 1
	w.mu.Unlock()
	b, err := proto.Encode(proto.TypeInferenceDelta, proto.InferenceDelta{Request: st.req, Seq: seq, Text: string(c)})
	if err == nil && len(b) > proto.MaxMessageBytes {
		err = errors.New("delta message too large")
	}
	if err == nil {
		wctx, cancel := context.WithTimeout(ctx, writeTimeout)
		err = w.write(wctx, b)
		cancel()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	st.writing = false
	if err != nil {
		return err
	}
	st.seq = seq
	st.sent += int64(len(c))
	st.sum.Write(c)
	if st.closed && len(st.chunks) == 0 {
		st.closeDrained()
	}
	return nil
}

// push queues text for a chat, merging it into the last waiting delta while that has room and
// splitting it only between characters. When MaxPendingDeltas are full it waits for the writer,
// at most timeout at a time, and past that returns errDeltaBackpressure.
func (w *writer) push(ctx context.Context, st *deltaStream, text string, timeout time.Duration) error {
	for text != "" {
		w.mu.Lock()
		if st.closed {
			w.mu.Unlock()
			return errStreamClosed
		}
		text = st.fill(text)
		w.mu.Unlock()
		w.poke()
		if text == "" {
			return nil
		}
		t := time.NewTimer(timeout)
		select {
		case <-st.room:
			t.Stop()
		case <-t.C:
			return errDeltaBackpressure
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-w.dead:
			t.Stop()
			return w.err
		}
	}
	return nil
}

var errDeltaBackpressure = errors.New("the connection did not take the deltas in time")

// fill appends as much of text as fits and returns the rest. The writer's mu is held.
func (st *deltaStream) fill(text string) string {
	for text != "" {
		if n := len(st.chunks); n > 0 {
			tail := st.chunks[n-1]
			if k := cutAt(text, proto.MaxDeltaTextBytes-len(tail)); k > 0 {
				st.chunks[n-1] = append(tail, text[:k]...)
				text = text[k:]
				continue
			}
		}
		if len(st.chunks) >= MaxPendingDeltas {
			return text
		}
		k := cutAt(text, proto.MaxDeltaTextBytes)
		if k == 0 {
			return text // cannot happen: one character is at most 4 bytes
		}
		c := make([]byte, k, proto.MaxDeltaTextBytes)
		copy(c, text)
		st.chunks = append(st.chunks, c)
		text = text[k:]
	}
	return ""
}

// cutAt returns the largest k <= n at which s may be cut between characters.
func cutAt(s string, n int) int {
	if n <= 0 {
		return 0
	}
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// finish closes a chat's queue, waits up to timeout for what is waiting to be written and
// removes the queue. It returns how many deltas and bytes were written and the hex SHA-256 of
// their text. If the writer does not drain the queue in time, what is still waiting is dropped
// and the error is errDeltaBackpressure; drop drops it at once. A delta already being written is
// always waited for (the write is bounded by writeTimeout), so the totals are exactly what was
// written: the done that follows could not be written before it anyway.
func (w *writer) finish(st *deltaStream, timeout time.Duration, drop bool) (deltas, sent int64, sum string, err error) {
	w.mu.Lock()
	st.closed = true
	if drop {
		st.chunks = nil
	}
	if len(st.chunks) == 0 && !st.writing {
		st.closeDrained()
	}
	w.mu.Unlock()
	w.poke()
	t := time.NewTimer(timeout)
	select {
	case <-st.drained: // already written out: a timeout of 0 must not count as backpressure
	default:
		select {
		case <-st.drained:
		case <-t.C:
			err = errDeltaBackpressure
			w.mu.Lock()
			st.chunks = nil
			if !st.writing {
				st.closeDrained()
			}
			w.mu.Unlock()
			<-st.drained
		}
	}
	t.Stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.streams, st.req)
	return st.seq, st.sent, hex.EncodeToString(st.sum.Sum(nil)), err
}
