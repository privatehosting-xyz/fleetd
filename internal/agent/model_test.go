package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	models "github.com/privatehosting-xyz/fleetd/internal/model"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

type noDownload struct{}

func (noDownload) Download(context.Context, string, int64, [32]byte, []string, io.Writer) error {
	return errors.New("no downloads in this test")
}

// modelEngine is a model engine whose model server holds llama:8b until it is deleted.
func modelEngine(t *testing.T, supported bool) *models.Engine {
	var held atomic.Bool
	held.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/tags", func(w http.ResponseWriter, _ *http.Request) {
		if held.Load() {
			io.WriteString(w, `{"models":[{"name":"llama:8b","digest":"d","size":1}]}`)
			return
		}
		io.WriteString(w, `{"models":[]}`)
	})
	mux.HandleFunc("/api/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || !held.Load() {
			http.NotFound(w, r)
			return
		}
		held.Store(false)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	d := &net.Dialer{Control: testguard.Control}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return models.New(models.Config{
		OwnerKeys: []ed25519.PublicKey{pub}, Class: "worker", Store: state.Dir{Path: t.TempDir()},
		Supported: func() bool { return supported }, Downloader: noDownload{},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "127.0.0.1:11434" {
				t.Errorf("dialled %s", addr)
			}
			return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	})
}

// slowHeartbeat gives the session a 1 s heartbeat: the rig's 30 ms one ends a session after a
// 90 ms stall, which a loaded runner under the race detector can take.
func slowHeartbeat(r *rig) {
	r.cfg.MinHeartbeat, r.cfg.MaxHeartbeat = time.Second, time.Second
}

func TestModelActions(t *testing.T) {
	r := newRig(t)
	slowHeartbeat(r)
	r.cfg.Models = modelEngine(t, true)
	r.start()
	s := r.session()
	if !slices.Contains(s.Hello.Actions, "model.fetch@1") || !slices.Contains(s.Hello.Actions, "model.remove@1") {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	res := do(t, s, s.NewCommand(proto.ActionModelRemove, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
	var rm proto.ModelRemoveResult
	if !res.OK || proto.UnmarshalStrict(res.Data, &rm) != nil || !rm.Removed || rm.Model != "llama:8b" {
		t.Fatalf("remove: %+v %s", res.Error, res.Data)
	}
	// A list that is not signed by the owner is refused.
	args, _ := json.Marshal(proto.ModelFetchArgs{List: []byte(`{}`), Signature: "x", Name: "llama", Tag: "8b"})
	res = do(t, s, s.NewCommand(proto.ActionModelFetch, 1, args))
	if res.OK || res.Error.Code != proto.ErrCodeRefused || res.Error.Message != proto.ModelBadSig {
		t.Fatalf("fetch: %+v", res.Error)
	}
	// A model command never carries a seq.
	res = do(t, s, s.NewSeqCommand(proto.ActionModelRemove, 1, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
	if res.OK || res.Error.Code != proto.ErrCodeRefused {
		t.Fatalf("seq: %+v", res)
	}
}

func TestModelActionsNotAdvertised(t *testing.T) {
	r := newRig(t)
	slowHeartbeat(r)
	r.cfg.Models = modelEngine(t, false)
	r.start()
	s := r.session()
	if slices.Contains(s.Hello.Actions, "model.fetch@1") || len(s.Hello.Actions) != 2 {
		t.Fatalf("hello actions %v", s.Hello.Actions)
	}
	res := do(t, s, s.NewCommand(proto.ActionModelRemove, 1, json.RawMessage(`{"name":"llama","tag":"8b"}`)))
	if res.OK || res.Error.Message != proto.ModelUnsupported {
		t.Fatalf("remove: %+v", res.Error)
	}
}
