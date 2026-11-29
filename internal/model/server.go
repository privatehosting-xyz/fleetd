package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The model server is reached at one fixed loopback address, the one inference.chat uses. Nothing
// from Fleet, the list or the environment reaches the host, the port or the scheme; the paths are
// these constants and a digest or a name the list's grammar allowed.
const (
	serverAddr = "127.0.0.1:11434"
	serverBase = "http://" + serverAddr
	blobsPath  = "/api/blobs/"
	createPath = "/api/create"
	tagsPath   = "/api/tags"
	deletePath = "/api/delete"
)

// Limits of the model server's answers.
const (
	maxAnswerBytes = 64 << 10
	maxTagsBytes   = 256 << 10
	maxHeaderBytes = 16 << 10
	shortTimeout   = 30 * time.Second
)

// errTarget refuses a request to anything but the model server.
var errTarget = errors.New("model: only the loopback model server is reached")

// server talks to the model server.
type server struct {
	client *http.Client
}

func newServer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *server {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	tr := &http.Transport{
		Proxy: nil, // never from the environment
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != serverAddr {
				return nil, errTarget
			}
			return dial(ctx, network, addr)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		ForceAttemptHTTP2:      false,
	}
	return &server{client: &http.Client{
		Transport: tr,
		// A redirect is never followed: its answer is a status other than the one expected.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// do sends one request to the model server and returns the status and at most max bytes of the
// body. A request for any other scheme, host or port is refused before it is sent.
func (s *server) do(ctx context.Context, method, path, ctype string, body io.Reader, size int64, max int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, serverBase+path, body)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.ContentLength = size
		req.Header.Set("Content-Type", ctype)
	}
	return s.send(req, max)
}

func (s *server) send(req *http.Request, max int64) (int, []byte, error) {
	if req.URL.Scheme != "http" || req.URL.Host != serverAddr || req.URL.User != nil {
		return 0, nil, errTarget
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if int64(len(b)) > max {
		return resp.StatusCode, nil, errors.New("model: answer too large")
	}
	return resp.StatusCode, b, nil
}

// hasBlob reports whether the model server holds the blob with hex digest h. ok is false when it
// did not answer 200 or 404.
func (s *server) hasBlob(ctx context.Context, h string) (has bool, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	code, _, err := s.do(ctx, http.MethodHead, blobsPath+"sha256:"+h, "", nil, 0, 0)
	switch {
	case err != nil:
		return false, false
	case code == http.StatusOK:
		return true, true
	case code == http.StatusNotFound:
		return false, true
	}
	return false, false
}

// putBlob streams size bytes of r to the model server as the blob with hex digest h. The server
// checks the digest itself; the caller checks the bytes it sent.
func (s *server) putBlob(ctx context.Context, h string, r io.Reader, size int64) error {
	code, _, err := s.do(ctx, http.MethodPost, blobsPath+"sha256:"+h, "application/octet-stream", r, size, maxAnswerBytes)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return errors.New("model: blob upload refused")
	}
	return nil
}

// createRequest is the body of the create call: the model's and the projector's files and the
// draft's by digest, the small layers as text. "from" is never sent: the server makes the model
// only from blobs it holds.
type createRequest struct {
	Model      string            `json:"model"`
	Files      map[string]string `json:"files"`
	DraftFiles map[string]string `json:"draft_files,omitempty"`
	Template   string            `json:"template,omitempty"`
	System     string            `json:"system,omitempty"`
	License    string            `json:"license,omitempty"`
	Parameters json.RawMessage   `json:"parameters,omitempty"`
	Stream     bool              `json:"stream"`
}

func (s *server) create(ctx context.Context, cr createRequest) error {
	b, err := json.Marshal(cr)
	if err != nil {
		return err
	}
	code, out, err := s.do(ctx, http.MethodPost, createPath, "application/json", bytes.NewReader(b), int64(len(b)), maxAnswerBytes)
	if err != nil {
		return err
	}
	var st struct {
		Status string `json:"status"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &st) != nil || st.Status != "success" {
		return errors.New("model: create refused")
	}
	return nil
}

// served is a model the model server lists.
type served struct {
	digest string
	size   int64
}

// tags returns the models the server lists, by name. ok is false when it did not answer with a
// usable list.
func (s *server) tags(ctx context.Context) (map[string]served, bool) {
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	code, b, err := s.do(ctx, http.MethodGet, tagsPath, "", nil, 0, maxTagsBytes)
	if err != nil || code != http.StatusOK {
		return nil, false
	}
	var tags struct {
		Models []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"models"`
	}
	if json.Unmarshal(b, &tags) != nil {
		return nil, false
	}
	out := map[string]served{}
	for _, m := range tags.Models {
		if len(m.Name) > proto.MaxModelNameBytes || len(m.Digest) > proto.MaxModelTextBytes || m.Size < 0 {
			continue
		}
		out[m.Name] = served{digest: m.Digest, size: m.Size}
	}
	return out, true
}

// remove deletes the model ref. removed is false when the server answered 404: it did not hold it.
func (s *server) remove(ctx context.Context, ref string) (removed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, shortTimeout)
	defer cancel()
	b, _ := json.Marshal(struct {
		Model string `json:"model"`
	}{ref})
	code, _, err := s.do(ctx, http.MethodDelete, deletePath, "application/json", bytes.NewReader(b), int64(len(b)), maxAnswerBytes)
	switch {
	case err != nil:
		return false, err
	case code == http.StatusOK:
		return true, nil
	case code == http.StatusNotFound:
		return false, nil
	}
	return false, errors.New("model: delete refused")
}
