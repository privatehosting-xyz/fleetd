//go:build linux || darwin

package loader

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestParsePurge: a purge names no unit and nothing else.
func TestParsePurge(t *testing.T) {
	for _, c := range []struct {
		req, op, word string
	}{
		{`{"op":"purge"}`, OpPurge, ""},
		{`{"op":"purge-keep-models","unit":""}`, OpPurgeKeepModels, ""},
		{`{"op":"purge","unit":"fleet-web.service"}`, "", RefuseRequest},
		{`{"op":"purge","keep_models":true}`, "", RefuseRequest},
		{`{"op":"purge","path":"/"}`, "", RefuseRequest},
		{`{"op":"Purge"}`, "", RefuseRequest},
		{`{"op":"purge"} {"op":"purge"}`, "", RefuseRequest},
	} {
		r, label, word := parseRequest([]byte(c.req))
		if word != c.word || label != "" || (word == "" && r.Op != c.op) {
			t.Errorf("%s: %q %q %+v", c.req, word, label, r)
		}
	}
}

// TestServePurge: a purge runs the hook once, with keep-models as asked, under the purge's own
// bound; without a hook it is refused. Nothing is loaded either way.
func TestServePurge(t *testing.T) {
	r := newRig(t)
	if resp := r.ask(t, OpPurge, ""); resp.Refused != RefuseNoPurge {
		t.Fatalf("%+v", resp)
	}
	var got []bool
	var fail error
	r.srv.Purge = func(ctx context.Context, keep bool) error {
		got = append(got, keep)
		if d, ok := ctx.Deadline(); !ok || time.Until(d) < opTimeout {
			t.Errorf("purge deadline %v %v", d, ok)
		}
		return fail
	}
	if resp := r.ask(t, OpPurge, ""); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	if resp := r.ask(t, OpPurgeKeepModels, ""); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	fail = errors.New("purge: 2 steps failed")
	if resp := r.ask(t, OpPurge, ""); resp.OK || resp.Error == "" {
		t.Fatalf("%+v", resp)
	}
	if len(got) != 3 || got[0] || !got[1] || got[2] {
		t.Fatalf("%v", got)
	}
	if len(r.fake.calls) != 0 {
		t.Fatalf("launchctl %v", r.fake.calls)
	}
}

// TestClientPost: Post leaves one request in the queue for the loader and does not wait; without
// the loader it is ErrMissing.
func TestClientPost(t *testing.T) {
	r := newRig(t)
	plist := filepath.Join(r.dir, "loader.plist")
	c := &Client{Queue: r.srv.Queue, Plist: plist, Sleep: func(time.Duration) {}}
	if err := c.Post(OpPurge, ""); !errors.Is(err, ErrMissing) {
		t.Fatal(err)
	}
	if err := os.WriteFile(plist, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A request a killed daemon left goes first.
	r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
	if err := c.Post(OpPurgeKeepModels, ""); err != nil {
		t.Fatal(err)
	}
	des, _ := os.ReadDir(filepath.Join(r.srv.Queue, reqDir))
	if len(des) != 1 {
		t.Fatalf("%d requests", len(des))
	}
	var keep []bool
	r.srv.Purge = func(_ context.Context, k bool) error { keep = append(keep, k); return nil }
	if err := r.srv.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(keep) != 1 || !keep[0] {
		t.Fatalf("%v", keep)
	}
}

// TestClientDoKeepsQueuedPurge: a purge Post left in the queue survives the sweep of a later Do
// (as after a daemon restart), while a stale request of another kind is swept; a second Post
// replaces the queued purge.
func TestClientDoKeepsQueuedPurge(t *testing.T) {
	r := newRig(t)
	plist := filepath.Join(r.dir, "loader.plist")
	if err := os.WriteFile(plist, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c := &Client{Queue: r.srv.Queue, Plist: plist, Timeout: time.Millisecond, Sleep: func(time.Duration) {}}
	if err := c.Post(OpPurge, ""); err != nil {
		t.Fatal(err)
	}
	r.put(t, []byte(`{"op":"load","unit":"fleet-web.service"}`))
	c.Do(context.Background(), "load", "fleet-web.service") // times out: no loader is serving
	des, _ := os.ReadDir(filepath.Join(r.srv.Queue, reqDir))
	if len(des) != 1 {
		t.Fatalf("%d requests after Do, want the purge only", len(des))
	}
	if err := c.Post(OpPurgeKeepModels, ""); err != nil {
		t.Fatal(err)
	}
	if des, _ = os.ReadDir(filepath.Join(r.srv.Queue, reqDir)); len(des) != 1 {
		t.Fatalf("%d requests after a second Post, want 1", len(des))
	}
	var keep []bool
	r.srv.Purge = func(_ context.Context, k bool) error { keep = append(keep, k); return nil }
	if err := r.srv.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(keep) != 1 || !keep[0] {
		t.Fatalf("%v", keep)
	}
}

// TestClientDoDropsAnsweredPurge: a purge request whose answer is already written was run, so the
// sweep drops it with its answer instead of leaving it to run again.
func TestClientDoDropsAnsweredPurge(t *testing.T) {
	r := newRig(t)
	plist := filepath.Join(r.dir, "loader.plist")
	if err := os.WriteFile(plist, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c := &Client{Queue: r.srv.Queue, Plist: plist, Timeout: time.Millisecond, Sleep: func(time.Duration) {}}
	if err := c.Post(OpPurge, ""); err != nil {
		t.Fatal(err)
	}
	des, _ := os.ReadDir(filepath.Join(r.srv.Queue, reqDir))
	if len(des) != 1 {
		t.Fatalf("%d requests", len(des))
	}
	if err := os.WriteFile(filepath.Join(r.srv.Queue, resDir, des[0].Name()), []byte(`{"error":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Do(context.Background(), "load", "fleet-web.service")
	if des, _ = os.ReadDir(filepath.Join(r.srv.Queue, reqDir)); len(des) != 0 {
		t.Fatalf("%d requests left", len(des))
	}
}
