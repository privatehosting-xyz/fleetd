package facts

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

// The model server check is two read-only GETs to a fixed loopback address. Nothing from the
// server, the policy or the environment reaches the URL, the path or the headers.
const (
	modelServerBase = "http://127.0.0.1:11434"
	// ModelServerTimeout bounds the whole check, both requests together.
	ModelServerTimeout = 2 * time.Second
	// MaxModelBody caps the bytes read from one answer.
	MaxModelBody = 256 << 10
)

var (
	errBadAnswer = errors.New("bad answer")
	errOversize  = errors.New("oversize")
	errStatus    = errors.New("status")
)

// newModelClient is the one client of the check: no proxy, no redirects, no compression, short
// timeouts and small headers.
func newModelClient() *http.Client {
	return &http.Client{
		Timeout: ModelServerTimeout,
		Transport: &http.Transport{
			Proxy:                  nil, // never from the environment; a test asserts it
			DialContext:            (&net.Dialer{Timeout: ModelServerTimeout}).DialContext,
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 4 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// modelServer asks the local Ollama server for its version and models. It never fails: any
// problem is a not-up result with a fixed reason.
func (c *Collector) modelServer(ctx context.Context) *proto.ModelServer {
	ms := &proto.ModelServer{Kind: "ollama"}
	defer func() { ms.CheckedMS = time.Now().UnixMilli() }()
	ctx, cancel := context.WithTimeout(ctx, ModelServerTimeout)
	defer cancel()
	client := newModelClient()
	defer client.CloseIdleConnections()

	fail := func(err error) *proto.ModelServer {
		ms.Up, ms.Version, ms.Models, ms.Truncated = false, "", nil, false
		switch {
		case errors.Is(err, errOversize):
			ms.Reason = proto.ModelServerOversize
		case errors.Is(err, errStatus):
			ms.Reason = proto.ModelServerStatus
		case errors.Is(err, errBadAnswer):
			ms.Reason = proto.ModelServerBad
		case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
			ms.Reason = proto.ModelServerTimeout
		default:
			ms.Reason = proto.ModelServerDown
		}
		return ms
	}

	body, err := modelGet(ctx, client, c.modelBase+"/api/version")
	if err != nil {
		return fail(err)
	}
	var ver struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(body, &ver) != nil || ver.Version == "" || !safeText(ver.Version, proto.MaxModelVersion) {
		return fail(errBadAnswer)
	}
	body, err = modelGet(ctx, client, c.modelBase+"/api/tags")
	if err != nil {
		return fail(err)
	}
	models, truncated, err := parseTags(body)
	if err != nil {
		return fail(err)
	}
	ms.Up, ms.Version, ms.Models, ms.Truncated = true, ver.Version, models, truncated
	return ms
}

type tagModel struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Size    int64  `json:"size"`
	Details struct {
		Family            string `json:"family"`
		ParameterSize     string `json:"parameter_size"`
		QuantizationLevel string `json:"quantization_level"`
	} `json:"details"`
}

// parseTags reads the "models" array of an /api/tags answer one entry at a time and stops after
// MaxModels+1 entries. A model with a string outside the safe set or over its limit is dropped
// and truncated is set.
func parseTags(body []byte) (models []proto.Model, truncated bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, e := dec.Token(); e != nil || t != json.Delim('{') {
		return nil, false, errBadAnswer
	}
	for dec.More() {
		kt, e := dec.Token()
		key, ok := kt.(string)
		if e != nil || !ok {
			return nil, false, errBadAnswer
		}
		if key != "models" {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return nil, false, errBadAnswer
			}
			continue
		}
		if t, e := dec.Token(); e != nil || t != json.Delim('[') {
			return nil, false, errBadAnswer
		}
		for n := 0; dec.More(); n++ {
			if n >= proto.MaxModels+1 {
				// Only the existence of an entry past the limit matters, it is not read.
				return models, true, nil
			}
			var m tagModel
			if dec.Decode(&m) != nil || m.Name == "" || m.Size < 0 {
				if n == proto.MaxModels {
					// Read only to see that more follow: a bad 65th entry is just truncation.
					return models, true, nil
				}
				return nil, false, errBadAnswer
			}
			d := m.Details
			if !safeText(m.Name, proto.MaxModelNameBytes) || !safeText(m.Digest, proto.MaxModelTextBytes) ||
				!safeText(d.ParameterSize, proto.MaxModelTextBytes) || !safeText(d.QuantizationLevel, proto.MaxModelTextBytes) ||
				!safeText(d.Family, proto.MaxModelTextBytes) || len(models) >= proto.MaxModels {
				truncated = true
				continue
			}
			models = append(models, proto.Model{Name: m.Name, Digest: m.Digest, Size: m.Size,
				ParameterSize: d.ParameterSize, Quantization: d.QuantizationLevel, Family: d.Family})
		}
		return models, truncated, nil
	}
	return nil, false, errBadAnswer
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// modelGet does one GET with no headers of ours beyond the Go defaults (Host, User-Agent)
// and reads at most MaxModelBody bytes of a 200.
func modelGet(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errStatus
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxModelBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxModelBody {
		return nil, errOversize
	}
	return b, nil
}

// safeText is true for a string of at most max bytes made only of letters, digits and . _ - : / +
// (what real model names, digests and versions use). None of these is escaped by encoding/json,
// so the encoded size of a string equals its length.
func safeText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-' || c == ':' || c == '/' || c == '+':
		default:
			return false
		}
	}
	return true
}
