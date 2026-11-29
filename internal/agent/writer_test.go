package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// wire records what a writer writes. Each write waits for gate when gate is set.
type wire struct {
	mu   sync.Mutex
	msgs []proto.Message
	gate chan struct{}
	// deltaGate, when set, holds deltas only.
	deltaGate chan struct{}
	err       error
	n         chan struct{} // poked on each write
}

func newWire() *wire { return &wire{n: make(chan struct{}, 1024)} }

func (c *wire) write(ctx context.Context, b []byte) error {
	m, err := proto.Decode(b, proto.MaxMessageBytes)
	if err != nil {
		return err
	}
	c.mu.Lock()
	gate, werr := c.gate, c.err
	if m.Type == proto.TypeInferenceDelta && c.deltaGate != nil {
		gate = c.deltaGate
	}
	c.mu.Unlock()
	if werr != nil {
		return werr
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.mu.Lock()
	c.msgs = append(c.msgs, m)
	c.mu.Unlock()
	c.n <- struct{}{}
	return nil
}

func (c *wire) types() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, m := range c.msgs {
		out = append(out, m.Type)
	}
	return out
}

func (c *wire) deltas(t *testing.T) []proto.InferenceDelta {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []proto.InferenceDelta
	for _, m := range c.msgs {
		if m.Type != proto.TypeInferenceDelta {
			continue
		}
		var d proto.InferenceDelta
		if err := proto.DecodeBody(m, m.Type, &d); err != nil {
			t.Fatal(err)
		}
		if err := d.Check(); err != nil {
			t.Fatalf("delta %d: %v", d.Seq, err)
		}
		out = append(out, d)
	}
	return out
}

func startWriter(t *testing.T, c *wire, interval time.Duration) (*writer, chan error) {
	t.Helper()
	w := newWriter(c.write, time.Now, interval)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() { done <- w.run(ctx); close(stopped) }()
	t.Cleanup(func() {
		cancel()
		<-stopped
	})
	return w, done
}

// joined checks the deltas are in order and returns their text.
func joined(t *testing.T, ds []proto.InferenceDelta) string {
	t.Helper()
	var b strings.Builder
	for i, d := range ds {
		if d.Seq != int64(i+1) {
			t.Fatalf("delta %d has seq %d", i, d.Seq)
		}
		b.WriteString(d.Text)
	}
	return b.String()
}

func sumHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestWriterMergesAndSplits(t *testing.T) {
	c := newWire()
	// A long interval: after the first delta, everything waits and is merged until finish.
	w, _ := startWriter(t, c, time.Hour)
	st := w.open("c1")
	var all strings.Builder
	ctx := context.Background()
	// Mixed widths so the 8 KiB limit falls inside characters.
	for i := range 4000 {
		p := []string{"a", "é", "€", "𝄞"}[i%4] + "bc"
		all.WriteString(p)
		if err := w.push(ctx, st, p, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	n, sent, sum, err := w.finish(st, time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	ds := c.deltas(t)
	text := joined(t, ds)
	if text != all.String() || sent != int64(len(text)) || n != int64(len(ds)) || sum != sumHex(text) {
		t.Fatalf("deltas %d/%d bytes %d/%d sum ok %v", n, len(ds), sent, len(text), sum == sumHex(text))
	}
	// 4000 pieces became a handful of deltas, each full but the first and last.
	if len(ds) > 1+len(text)/proto.MaxDeltaTextBytes+1 {
		t.Fatalf("%d deltas for %d bytes", len(ds), len(text))
	}
	for _, d := range ds {
		if !utf8.ValidString(d.Text) || len(d.Text) > proto.MaxDeltaTextBytes {
			t.Fatalf("delta %d: %d bytes", d.Seq, len(d.Text))
		}
	}
}

func TestWriterOnePieceLargerThanADelta(t *testing.T) {
	c := newWire()
	w, _ := startWriter(t, c, 0)
	st := w.open("c1")
	big := strings.Repeat("€", proto.MaxDeltaTextBytes) // three deltas' worth, cut inside characters
	if err := w.push(context.Background(), st, big, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := w.finish(st, time.Second, false); err != nil {
		t.Fatal(err)
	}
	ds := c.deltas(t)
	if joined(t, ds) != big || len(ds) < 3 {
		t.Fatalf("%d deltas", len(ds))
	}
}

func TestWriterControlFirst(t *testing.T) {
	c := newWire()
	gate := make(chan struct{})
	c.gate = gate
	w, _ := startWriter(t, c, 0)
	st := w.open("c1")
	ctx := context.Background()
	// The first delta is taken and held at the gate; three more wait behind it.
	for _, p := range []string{"one", strings.Repeat("x", proto.MaxDeltaTextBytes), strings.Repeat("y", proto.MaxDeltaTextBytes), "z"} {
		if err := w.push(ctx, st, p, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	// push only wakes the writer; wait until it really holds the first delta.
	eventually(t, "the writer to hold a delta", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return st.writing
	})
	sent := make(chan error, 1)
	go func() { sent <- w.send(ctx, proto.TypeHeartbeat, proto.Heartbeat{N: 1}) }()
	time.Sleep(50 * time.Millisecond) // the heartbeat is now waiting for the writer
	close(gate)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := w.finish(st, time.Second, false); err != nil {
		t.Fatal(err)
	}
	// However the text was merged, the heartbeat went right after the delta that was held, ahead
	// of every delta that was waiting.
	types := c.types()
	if len(types) < 3 || types[0] != proto.TypeInferenceDelta || types[1] != proto.TypeHeartbeat {
		t.Fatalf("order %v", types)
	}
	for _, ty := range types[2:] {
		if ty != proto.TypeInferenceDelta {
			t.Fatalf("order %v", types)
		}
	}
	want := "one" + strings.Repeat("x", proto.MaxDeltaTextBytes) + strings.Repeat("y", proto.MaxDeltaTextBytes) + "z"
	if joined(t, c.deltas(t)) != want {
		t.Fatal("text changed")
	}
}

func TestWriterBackpressure(t *testing.T) {
	c := newWire()
	gate := make(chan struct{})
	c.gate = gate
	w, _ := startWriter(t, c, 0)
	st := w.open("c1")
	ctx := context.Background()
	chunk := strings.Repeat("x", proto.MaxDeltaTextBytes)
	// One held at the gate plus MaxPendingDeltas waiting fill it; the next push waits and gives up.
	var err error
	for i := 0; i < MaxPendingDeltas+2 && err == nil; i++ {
		err = w.push(ctx, st, chunk, 100*time.Millisecond)
	}
	if !errors.Is(err, errDeltaBackpressure) {
		t.Fatalf("push: %v", err)
	}
	// finish drops what waits, but waits for the delta being written, so the totals match it.
	go func() {
		time.Sleep(200 * time.Millisecond)
		close(gate)
	}()
	n, sent, sum, err := w.finish(st, 50*time.Millisecond, false)
	if !errors.Is(err, errDeltaBackpressure) {
		t.Fatalf("finish: %v", err)
	}
	ds := c.deltas(t)
	text := joined(t, ds)
	if n != int64(len(ds)) || sent != int64(len(text)) || sum != sumHex(text) || len(ds) != 1 {
		t.Fatalf("totals %d %d for %d deltas", n, sent, len(ds))
	}
	// The writer still works for control messages.
	if err := w.send(ctx, proto.TypeHeartbeat, proto.Heartbeat{N: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestWriterDropOnFinish(t *testing.T) {
	c := newWire()
	w, _ := startWriter(t, c, time.Hour)
	st := w.open("c1")
	ctx := context.Background()
	w.push(ctx, st, "first", time.Second)
	for len(c.types()) == 0 {
		time.Sleep(time.Millisecond)
	}
	w.push(ctx, st, "dropped", time.Second) // waits for the interval
	n, sent, sum, err := w.finish(st, time.Second, true)
	if err != nil || n != 1 || sent != 5 || sum != sumHex("first") {
		t.Fatalf("%d %d %v", n, sent, err)
	}
	if err := w.push(ctx, st, "late", time.Second); !errors.Is(err, errStreamClosed) {
		t.Fatalf("push after finish: %v", err)
	}
}

func TestWriterWriteFails(t *testing.T) {
	c := newWire()
	c.err = errors.New("broken pipe")
	w, done := startWriter(t, c, 0)
	st := w.open("c1")
	ctx := context.Background()
	w.push(ctx, st, "a", time.Second)
	if err := <-done; err == nil || err.Error() != "broken pipe" {
		t.Fatalf("run: %v", err)
	}
	if err := w.send(ctx, proto.TypeHeartbeat, proto.Heartbeat{N: 1}); err == nil {
		t.Fatal("send after the writer stopped")
	}
	if err := w.push(ctx, st, strings.Repeat("x", 1<<20), time.Hour); err == nil {
		t.Fatal("push after the writer stopped")
	}
	start := time.Now()
	w.finish(st, time.Hour, false)
	if time.Since(start) > time.Second {
		t.Fatal("finish waited on a dead writer")
	}
	// A stream opened after it stopped does not hang either.
	w.finish(w.open("c2"), time.Hour, false)
}

func TestWriterRefusesOversized(t *testing.T) {
	c := newWire()
	w, _ := startWriter(t, c, 0)
	if err := w.send(context.Background(), proto.TypeHeartbeat, map[string]string{"x": strings.Repeat("a", proto.MaxMessageBytes)}); err == nil {
		t.Fatal("oversized message sent")
	}
}
