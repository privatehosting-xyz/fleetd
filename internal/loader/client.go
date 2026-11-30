//go:build linux || darwin

package loader

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// clientTimeout is how long Client waits for an answer: one request the loader may still be on
// from before, and this one.
const clientTimeout = opTimeout + 15*time.Second

// Client is the daemon's side: it writes requests and waits for their answers. Only one request
// is in the queue at a time.
type Client struct {
	Queue string // Queue
	Plist string // Plist: without it the loader is not installed
	// Timeout bounds each request; 0 is clientTimeout.
	Timeout time.Duration
	Sleep   func(time.Duration)
	mu      sync.Mutex
}

// NewClient is the daemon's client of the installed loader.
func NewClient() *Client { return &Client{Queue: Queue, Plist: Plist, Sleep: time.Sleep} }

// RefusedError is a request the loader refused, with its word.
type RefusedError struct{ Word, Op, Unit string }

func (e *RefusedError) Error() string {
	return "loader refused to " + e.Op + " " + e.Unit + ": " + e.Word
}
func (e *RefusedError) Unwrap() error { return ErrRefused }

// Present reports whether the loader is installed: its property list and its queue are there.
func (c *Client) Present() bool {
	fi, err := os.Lstat(c.Plist)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	for _, d := range []string{reqDir, resDir, tmpDir} {
		if fi, err := os.Lstat(filepath.Join(c.Queue, d)); err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}

// Do asks the loader for op on unit and waits for its answer. It returns nil, a *RefusedError,
// ErrMissing, ErrTimeout, or the error launchctl gave, with what it wrote to standard error.
// Whatever happens it removes its request and its answer, and before it writes one it removes
// whatever a daemon killed while it waited left.
func (c *Client) Do(ctx context.Context, op, unit string) error {
	if !c.Present() {
		return ErrMissing
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	q, err := os.OpenRoot(c.Queue)
	if err != nil {
		return err
	}
	defer q.Close()
	c.sweep(q, true)
	timeout := c.Timeout
	if timeout == 0 {
		timeout = clientTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	b, err := json.Marshal(Request{Op: op, Unit: unit})
	if err != nil {
		return err
	}
	id := randomID()
	req := reqDir + "/" + id
	res := resDir + "/" + id
	defer func() {
		// The request first: launchd then has no reason to start the loader for it again.
		removeGone(q, req)
		removeGone(q, res)
	}()
	if err := writeAtomic(q, tmpDir+"/"+id, req, b, 0o600); err != nil {
		return err
	}
	for wait := 50 * time.Millisecond; ; wait = min(2*wait, 500*time.Millisecond) {
		r, err := readResponse(q, res)
		switch {
		case err == nil:
			switch {
			case r.OK:
				return nil
			case r.Refused != "":
				return &RefusedError{Word: r.Refused, Op: op, Unit: unit}
			case r.Error != "":
				return fmt.Errorf("loader: %s %s: %s", op, unit, r.Error)
			}
			return fmt.Errorf("loader: %s %s: an empty answer", op, unit)
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w: no answer from the loader to %s %s", ErrTimeout, op, unit)
		}
		c.Sleep(wait)
	}
}

// Post writes a request for op on unit and returns once it is in the queue, without waiting for
// an answer: for a purge, which stops the daemon. It sweeps the queue first, as Do does, and the
// request is left for the loader. It returns nil, ErrMissing, or an error writing the request.
func (c *Client) Post(op, unit string) error {
	if !c.Present() {
		return ErrMissing
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	q, err := os.OpenRoot(c.Queue)
	if err != nil {
		return err
	}
	defer q.Close()
	c.sweep(q, false) // a purge already queued is replaced by this one
	b, err := json.Marshal(Request{Op: op, Unit: unit})
	if err != nil {
		return err
	}
	id := randomID()
	return writeAtomic(q, tmpDir+"/"+id, reqDir+"/"+id, b, 0o600)
}

func readResponse(q *os.Root, p string) (Response, error) {
	var r Response
	f, err := q.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if err != nil {
		return r, err
	}
	if len(b) > maxResponse {
		return r, errors.New("loader: answer too long")
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, errors.New("loader: bad answer")
	}
	return r, nil
}

// sweep removes every request, answer and temporary file in the queue: with the lock held none
// is this daemon's, so each is left by a daemon that was killed, or that gave up on an answer.
// A request the loader is on already it finishes; its answer goes at the next sweep. Each goes
// with one unlink or rmdir that follows no link, resolved in the queue.
//
// With keepPurge, a queued purge request stays: Post leaves it for the loader and returns, so a
// daemon restarted before the loader has run it must not sweep it away. Post itself sweeps
// without keepPurge, so a new purge replaces one still queued.
func (c *Client) sweep(q *os.Root, keepPurge bool) {
	for _, d := range []string{reqDir, resDir, tmpDir} {
		f, err := q.Open(d)
		if err != nil {
			continue
		}
		des, _ := f.ReadDir(-1)
		f.Close()
		for _, de := range des {
			if keepPurge && d == reqDir && queuedPurge(q, d+"/"+de.Name()) {
				// One whose answer is written ran already (the loader was killed before it
				// removed the request): running it again would repeat a failed purge.
				if _, err := q.Lstat(resDir + "/" + de.Name()); err != nil {
					continue
				}
			}
			q.Remove(d + "/" + de.Name())
		}
	}
}

// queuedPurge reports whether the request file is a purge.
func queuedPurge(q *os.Root, name string) bool {
	f, err := q.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRequest+1))
	if err != nil {
		return false
	}
	r, _, word := parseRequest(b)
	return word == "" && (r.Op == OpPurge || r.Op == OpPurgeKeepModels)
}
