package inference

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// modelList returns the names the model server lists in /api/tags, reusing a list fetched in the
// last TagsCacheTTL. ok is false when the server did not answer with a usable list; a failure is
// not cached.
//
// This is a fetch of its own, kept small and separate so it can later share the facts' model
// server check: both read GET 127.0.0.1:11434/api/tags with the same limits.
func (e *Engine) modelList(ctx context.Context) (names map[string]bool, ok bool) {
	e.tagsMu.Lock()
	defer e.tagsMu.Unlock()
	now := e.now()
	if e.tags != nil && now.Sub(e.tagsAt) < TagsCacheTTL && now.Sub(e.tagsAt) >= 0 {
		return e.tags, true
	}
	ctx, cancel := context.WithTimeout(ctx, TagsTimeout)
	defer cancel()
	names, ok = e.fetchTags(ctx)
	if !ok {
		e.tags = nil
		return nil, false
	}
	e.tags, e.tagsAt = names, now
	return names, true
}

func (e *Engine) fetchTags(ctx context.Context) (map[string]bool, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tagsURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxTagsBytes+1))
	if err != nil || len(b) > MaxTagsBytes {
		return nil, false
	}
	var tags struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if json.Unmarshal(b, &tags) != nil {
		return nil, false
	}
	out := map[string]bool{}
	for _, m := range tags.Models {
		if len(out) >= MaxTags {
			break
		}
		// A listed name outside the grammar can never be asked for, so it is left out.
		if proto.ValidModelName(m.Name) {
			out[normalModel(m.Name)] = true
		}
	}
	return out, true
}
