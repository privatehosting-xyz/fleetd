// Package model runs model.fetch and model.remove: it loads the models an owner-signed model list
// pins, blob by blob, into the model server on this machine's loopback, and removes them again.
//
// The daemon downloads each blob itself, with file.fetch's client and limits (see
// recipe.Downloader), into a root-only staging folder in its state directory, checks its size
// and SHA-256, uploads it to the model server's blob API on 127.0.0.1:11434 and deletes it. The
// model is then made with the server's create API from those blobs, never pulled by the server
// itself, so the server needs no way out to the internet. See docs/models.md.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Namespace is the SSH signature namespace of a model list: ssh-keygen -Y sign -n fleet-model-list.
// It is not the recipes' namespace, so a recipe signature never checks as a list's, nor the
// reverse.
const Namespace = "fleet-model-list"

// Kind is the value of a model list's "kind", inside the signed bytes.
const Kind = "fleet-model-list"

// Media types of the layers a list entry may name. An entry has exactly one model layer and at most
// one projector and one draft layer: these are blobs, uploaded to the model server and named in
// the create call by digest only, under file names that are constants (see blobFiles). The others
// are small and passed to the create call as text. No other media type is loaded: an adapter, or
// any type a newer registry adds, is refused.
const (
	MediaModel     = "application/vnd.ollama.image.model"
	MediaProjector = "application/vnd.ollama.image.projector"
	MediaDraft     = "application/vnd.ollama.image.draft"
	MediaTemplate  = "application/vnd.ollama.image.template"
	MediaSystem    = "application/vnd.ollama.image.system"
	MediaParams    = "application/vnd.ollama.image.params"
	MediaLicense   = "application/vnd.ollama.image.license"
)

// Limits of a model list. They are the daemon's, not the protocol's.
const (
	MaxEntries      = 64
	MaxLayers       = 7 // the model, a projector, a draft and each of the four small kinds at most once
	MaxAllowedHosts = 16
	// MaxSmallLayerBytes caps a template, system, params or license layer: each is read whole.
	MaxSmallLayerBytes = 64 << 10
	// MaxModelLayerBytes caps one model, projector or draft layer: 1 TiB.
	MaxModelLayerBytes = 1 << 40
	maxSourceLen       = 512
)

// List is a parsed model list.
type List struct {
	Kind    string `json:"kind"`
	Format  int    `json:"format"`
	Version int64  `json:"version"`
	Class   string `json:"class"`
	// AllowedHosts are the only hosts a source URL and every redirect of a download may name.
	AllowedHosts []string `json:"allowed_hosts"`
	// MinFreeBytes is the free space the staging folder's file system must keep besides a blob.
	MinFreeBytes int64 `json:"min_free_bytes"`
	// MaxTotalBytes caps what the model server may hold once a model is loaded, as it reports
	// the sizes of its models.
	MaxTotalBytes int64   `json:"max_total_bytes"`
	Models        []Entry `json:"models"`
}

// Entry is one model of a list.
type Entry struct {
	Name string `json:"name"`
	Tag  string `json:"tag"`
	// Source is the https URL blobs are fetched under: layer d is at Source + "/blobs/" + d.
	Source string  `json:"source"`
	Layers []Layer `json:"layers"`
}

// Layer is one blob of an entry.
type Layer struct {
	Digest    string `json:"digest"` // sha256:<64 lower-case hex>
	Size      int64  `json:"size"`
	MediaType string `json:"media_type"`
}

// Ref is name:tag, as the model server names the model.
func (e *Entry) Ref() string { return e.Name + ":" + e.Tag }

// hex is the layer's digest without its "sha256:" prefix.
func (l *Layer) hex() string { return strings.TrimPrefix(l.Digest, "sha256:") }

// sum is the layer's digest as bytes.
func (l *Layer) sum() [32]byte {
	b, _ := hex.DecodeString(l.hex())
	return [32]byte(b)
}

// url is where the layer is downloaded from.
func (e *Entry) url(l *Layer) string { return e.Source + "/blobs/" + l.Digest }

// hash identifies an entry: two entries with the same hash load the same model.
func (e *Entry) hash() string {
	b, _ := json.Marshal(e)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// total is the bytes of every layer of e.
func (e *Entry) total() int64 {
	var n int64
	for _, l := range e.Layers {
		n += l.Size
	}
	return n
}

// model is e's model layer.
func (e *Entry) model() *Layer {
	for i := range e.Layers {
		if e.Layers[i].MediaType == MediaModel {
			return &e.Layers[i]
		}
	}
	return nil
}

// isBlob reports whether layers of media type m are uploaded to the model server as blobs, rather
// than read as text.
func isBlob(m string) bool { return m == MediaModel || m == MediaProjector || m == MediaDraft }

// blobs returns e's blob layers, the model first.
func (e *Entry) blobs() []*Layer {
	out := []*Layer{e.model()}
	for i := range e.Layers {
		if l := &e.Layers[i]; isBlob(l.MediaType) && l.MediaType != MediaModel {
			out = append(out, l)
		}
	}
	return out
}

// find returns the entry named exactly name:tag, or nil. A list holds no two entries that differ
// only in case, so at most one entry is the model the server knows as name:tag.
func (l *List) find(name, tag string) *Entry {
	for i := range l.Models {
		if l.Models[i].Name == name && l.Models[i].Tag == tag {
			return &l.Models[i]
		}
	}
	return nil
}

// Parse reads and checks a model list. Unknown fields, a missing or other kind and every value
// outside its grammar are refused, so a recipe is never taken for a list.
func Parse(data []byte) (*List, error) {
	if len(data) == 0 || len(data) > proto.MaxModelListBytes {
		return nil, errors.New("model list: bad size")
	}
	var l List
	if err := proto.UnmarshalStrict(data, &l); err != nil {
		return nil, fmt.Errorf("model list: %w", err)
	}
	if err := l.check(); err != nil {
		return nil, fmt.Errorf("model list: %w", err)
	}
	return &l, nil
}

func (l *List) check() error {
	switch {
	case l.Kind != Kind:
		return errors.New("kind is not " + Kind)
	case l.Format != 1:
		return errors.New("unknown format")
	case l.Version < 1:
		return errors.New("version must be 1 or more")
	case !proto.ValidClass(l.Class):
		return errors.New("bad class")
	case len(l.AllowedHosts) == 0 || len(l.AllowedHosts) > MaxAllowedHosts:
		return errors.New("allowed_hosts must name 1 to 16 hosts")
	case l.MinFreeBytes < 0:
		return errors.New("min_free_bytes must not be negative")
	case l.MaxTotalBytes < 1:
		return errors.New("max_total_bytes must be set")
	case len(l.Models) == 0 || len(l.Models) > MaxEntries:
		return errors.New("models must hold 1 to 64 entries")
	}
	hosts := map[string]bool{}
	for _, h := range l.AllowedHosts {
		// Lower case only, so the list says each host one way; an address is not a host name.
		if h != strings.ToLower(h) || !recipe.ValidHostname(h) || isAddress(h) || hosts[h] {
			return fmt.Errorf("bad allowed host %q", h)
		}
		hosts[h] = true
	}
	seen := map[string]bool{}
	for i := range l.Models {
		e := &l.Models[i]
		if err := e.check(hosts); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		// The model server compares refs without case: two entries that differ only in case
		// would be one model.
		key := proto.ModelRefKey(e.Ref())
		if seen[key] {
			return fmt.Errorf("entry %d: %s listed twice", i, e.Ref())
		}
		seen[key] = true
		if e.total() > l.MaxTotalBytes {
			return fmt.Errorf("entry %d: larger than max_total_bytes", i)
		}
	}
	return nil
}

func (e *Entry) check(hosts map[string]bool) error {
	if !proto.ValidModelListName(e.Name) || !proto.ValidModelListTag(e.Tag) {
		return errors.New("bad name or tag")
	}
	if len(e.Source) > maxSourceLen || recipe.CheckFetchURL(e.Source) != nil {
		return errors.New("source must be an https URL")
	}
	u, err := url.Parse(e.Source)
	if err != nil || u.RawQuery != "" || u.ForceQuery || strings.HasSuffix(e.Source, "/") ||
		!hosts[u.Hostname()] || strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") ||
		!utf8.ValidString(u.Path) {
		return errors.New("source must be an https URL on an allowed host, with no query and no trailing slash")
	}
	if len(e.Layers) == 0 || len(e.Layers) > MaxLayers {
		return errors.New("bad layer count")
	}
	kinds := map[string]bool{}
	digests := map[string]bool{}
	for _, l := range e.Layers {
		h, ok := strings.CutPrefix(l.Digest, "sha256:")
		if !ok || !proto.ValidHexHash(h) {
			return fmt.Errorf("bad digest %q", l.Digest)
		}
		if digests[h] {
			return fmt.Errorf("digest %s listed twice", l.Digest)
		}
		digests[h] = true
		switch l.MediaType {
		case MediaModel, MediaProjector, MediaDraft:
			if l.Size < 1 || l.Size > MaxModelLayerBytes {
				return fmt.Errorf("bad %s layer size", l.MediaType)
			}
		case MediaTemplate, MediaSystem, MediaParams, MediaLicense:
			if l.Size < 0 || l.Size > MaxSmallLayerBytes {
				return fmt.Errorf("%s layer larger than %d bytes", l.MediaType, MaxSmallLayerBytes)
			}
		default:
			return fmt.Errorf("media type %q is not loaded", l.MediaType)
		}
		if kinds[l.MediaType] {
			return fmt.Errorf("two %s layers", l.MediaType)
		}
		kinds[l.MediaType] = true
	}
	if !kinds[MediaModel] {
		return errors.New("no model layer")
	}
	return nil
}

// isAddress reports whether h is an IPv4 address written as a host name (digits and dots only).
func isAddress(h string) bool {
	return strings.Trim(h, "0123456789.") == ""
}
