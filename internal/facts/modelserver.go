package facts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
	"unicode/utf8"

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

// modelServer asks the local Ollama server for its version and models. It never fails: any
// problem is a not-up result with a fixed reason.
func (c *Collector) modelServer(ctx context.Context) *proto.ModelServer {
	ms := &proto.ModelServer{Kind: "ollama"}
	defer func() { ms.CheckedMS = time.Now().UnixMilli() }()
	ctx, cancel := context.WithTimeout(ctx, ModelServerTimeout)
	defer cancel()
	client := &http.Client{
		Timeout: ModelServerTimeout,
		Transport: &http.Transport{
			Proxy:             nil, // never from the environment
			DialContext:       (&net.Dialer{Timeout: ModelServerTimeout}).DialContext,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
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
	if json.Unmarshal(body, &ver) != nil || ver.Version == "" || !validText(ver.Version) || len(ver.Version) > proto.MaxModelVersion {
		return fail(errBadAnswer)
	}
	body, err = modelGet(ctx, client, c.modelBase+"/api/tags")
	if err != nil {
		return fail(err)
	}
	var tags struct {
		Models []struct {
			Name    string `json:"name"`
			Digest  string `json:"digest"`
			Size    int64  `json:"size"`
			Details struct {
				Family            string `json:"family"`
				ParameterSize     string `json:"parameter_size"`
				QuantizationLevel string `json:"quantization_level"`
			} `json:"details"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &tags) != nil {
		return fail(errBadAnswer)
	}
	ms.Up, ms.Version = true, ver.Version
	for _, m := range tags.Models {
		strs := []struct {
			s   string
			max int
		}{{m.Name, proto.MaxModelNameBytes}, {m.Digest, proto.MaxModelTextBytes}, {m.Details.ParameterSize, proto.MaxModelTextBytes},
			{m.Details.QuantizationLevel, proto.MaxModelTextBytes}, {m.Details.Family, proto.MaxModelTextBytes}}
		tooLong := false
		for _, x := range strs {
			if !validText(x.s) || m.Size < 0 {
				return fail(errBadAnswer)
			}
			if len(x.s) > x.max {
				tooLong = true
			}
		}
		if m.Name == "" {
			return fail(errBadAnswer)
		}
		if tooLong || len(ms.Models) >= proto.MaxModels {
			ms.Truncated = true
			continue
		}
		ms.Models = append(ms.Models, proto.Model{Name: m.Name, Digest: m.Digest, Size: m.Size,
			ParameterSize: m.Details.ParameterSize, Quantization: m.Details.QuantizationLevel, Family: m.Details.Family})
	}
	return ms
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// modelGet does one GET with no headers of ours and reads at most MaxModelBody bytes of a 200.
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

// validText is true for valid UTF-8 without control characters.
func validText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}
