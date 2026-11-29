package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// fakeDigest is a well-formed digest of nothing in particular.
func fakeDigest(n int) string { return fmt.Sprintf("sha256:%064x", n) }

// parseEntry parses a list of one entry name:tag with layers, and a second entry when extra is set.
func parseEntry(tag string, layers []Layer, extra *Entry) error {
	l := List{
		Kind: Kind, Format: 1, Version: 1, Class: "inference",
		AllowedHosts: []string{regHost}, MaxTotalBytes: 1 << 40,
		Models: []Entry{{Name: "qwen3.5", Tag: tag, Source: "https://" + regHost + "/v2/library/qwen3.5", Layers: layers}},
	}
	if extra != nil {
		l.Models = append(l.Models, *extra)
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = Parse(b)
	return err
}

func baseLayers() []Layer {
	return []Layer{
		{Digest: fakeDigest(1), Size: 5629109120, MediaType: MediaModel},
		{Digest: fakeDigest(2), Size: 13, MediaType: MediaTemplate},
		{Digest: fakeDigest(3), Size: 65, MediaType: MediaParams},
	}
}

func TestListTagGrammar(t *testing.T) {
	for tag, ok := range map[string]bool{
		"9b-q4_K_M":                   true,
		"e4b-it-q4_K_M":               true,
		"4b-q8_0":                     true,
		"Latest":                      true,
		"A":                           true,
		"1.5b":                        true,
		strings.Repeat("K", 64):       true,
		strings.Repeat("K", 65):       false,
		"":                            false,
		"..":                          false,
		"a..b":                        false,
		"9b/q4":                       false,
		"../x":                        false,
		".hidden":                     false,
		"-x":                          false,
		"_x":                          false,
		"x y":                         false,
		"x:y":                         false,
		"x\\y":                        false,
		"x\n":                         false,
		"9b-q4_K_M":                   false, // the Kelvin sign, which folds to k
		"é":                           false,
		"9B-Q4_K_M\x00":               false,
		"x%2fy":                       false,
		strings.Repeat("a", 63) + "Z": true,
	} {
		if got := proto.ValidModelListTag(tag); got != ok {
			t.Errorf("ValidModelListTag(%q) = %v", tag, got)
		}
		if err := parseEntry(tag, baseLayers(), nil); (err == nil) != ok {
			t.Errorf("list with tag %q: %v", tag, err)
		}
	}
	// Names stay lower case.
	for _, name := range []string{"Qwen3.5", "QWEN", "a/b", "..", ".x"} {
		if proto.ValidModelListName(name) {
			t.Errorf("ValidModelListName(%q)", name)
		}
	}
}

// TestListCaseDuplicates: the model server compares refs without case, so two entries that
// differ only in the case of the tag are one model and the list is refused.
func TestListCaseDuplicates(t *testing.T) {
	other := func(tag string) *Entry {
		return &Entry{Name: "qwen3.5", Tag: tag, Source: "https://" + regHost + "/v2/library/qwen3.5", Layers: []Layer{
			{Digest: fakeDigest(9), Size: 10, MediaType: MediaModel},
		}}
	}
	for tag, ok := range map[string]bool{
		"9b-q4_k_m": false,
		"9B-Q4_K_M": false,
		"9b-q4_K_M": false,
		"9b-q8_0":   true,
	} {
		if err := parseEntry("9b-q4_K_M", baseLayers(), other(tag)); (err == nil) != ok {
			t.Errorf("second entry with tag %q: %v", tag, err)
		}
	}
}

func TestListMediaTypes(t *testing.T) {
	with := func(extra ...Layer) []Layer { return append(baseLayers(), extra...) }
	proj := Layer{Digest: fakeDigest(4), Size: 921704832, MediaType: MediaProjector}
	draft := Layer{Digest: fakeDigest(5), Size: 98653280, MediaType: MediaDraft}
	all := with(proj, draft,
		Layer{Digest: fakeDigest(6), Size: 11343, MediaType: MediaLicense},
		Layer{Digest: fakeDigest(7), Size: 15, MediaType: MediaSystem})
	cases := map[string]struct {
		layers []Layer
		ok     bool
	}{
		"projector":           {with(proj), true},
		"draft":               {with(draft), true},
		"projector and draft": {with(proj, draft), true},
		"every kind once":     {all, true},
		"eight layers":        {append(slices.Clone(all), Layer{Digest: fakeDigest(8), Size: 1, MediaType: MediaDraft}), false},
		"two projectors":      {with(proj, Layer{Digest: fakeDigest(8), Size: 1, MediaType: MediaProjector}), false},
		"two drafts":          {with(draft, Layer{Digest: fakeDigest(8), Size: 1, MediaType: MediaDraft}), false},
		"empty projector":     {with(Layer{Digest: fakeDigest(4), Size: 0, MediaType: MediaProjector}), false},
		"huge projector":      {with(Layer{Digest: fakeDigest(4), Size: MaxModelLayerBytes + 1, MediaType: MediaProjector}), false},
		"negative draft":      {with(Layer{Digest: fakeDigest(5), Size: -1, MediaType: MediaDraft}), false},
		"projector digest":    {with(Layer{Digest: "sha256:" + strings.Repeat("A", 64), Size: 1, MediaType: MediaProjector}), false},
		"projector as model":  {with(Layer{Digest: fakeDigest(1), Size: 1, MediaType: MediaProjector}), false},
		"adapter":             {with(Layer{Digest: fakeDigest(8), Size: 1, MediaType: "application/vnd.ollama.image.adapter"}), false},
		"messages":            {with(Layer{Digest: fakeDigest(8), Size: 1, MediaType: "application/vnd.ollama.image.messages"}), false},
		"projector upper":     {with(Layer{Digest: fakeDigest(8), Size: 1, MediaType: "application/vnd.ollama.image.Projector"}), false},
		"projector suffix":    {with(Layer{Digest: fakeDigest(8), Size: 1, MediaType: MediaProjector + "+gguf"}), false},
		"only a projector":    {[]Layer{proj}, false},
	}
	for name, c := range cases {
		if err := parseEntry("9b-q4_K_M", c.layers, nil); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The projector and the draft count towards max_total_bytes.
	l := List{
		Kind: Kind, Format: 1, Version: 1, Class: "inference", AllowedHosts: []string{regHost},
		MaxTotalBytes: 5629109120 + 13 + 65 + 921704832 - 1,
		Models:        []Entry{{Name: "qwen3.5", Tag: "9b-q4_K_M", Source: "https://" + regHost + "/x", Layers: with(proj)}},
	}
	b, _ := json.Marshal(l)
	if _, err := Parse(b); err == nil {
		t.Error("an entry whose projector takes it over max_total_bytes was taken")
	}
	l.MaxTotalBytes++
	b, _ = json.Marshal(l)
	if _, err := Parse(b); err != nil {
		t.Error(err)
	}
}

// projList is r.list with a projector and a draft layer, and the tag in mixed case.
func (r *rig) projList(v int64, mode, tag string) *List {
	l := r.list(v, mode)
	l.Models[0].Tag = tag
	l.Models[0].Layers = append(l.Models[0].Layers, layer(r.proj, MediaProjector), layer(r.draft, MediaDraft))
	return l
}

func (r *rig) addProjector() {
	r.proj = randomBytes(r.t, 200<<10)
	r.draft = randomBytes(r.t, 50<<10)
	r.reg.add(r.proj)
	r.reg.add(r.draft)
}

// TestFetchProjectorAndDraft loads an entry with a projector and a draft: both are downloaded,
// checked and uploaded like the model layer, and the create call names each by digest under a
// fixed file name, the draft in draft_files.
func TestFetchProjectorAndDraft(t *testing.T) {
	r := newRig(t)
	r.addProjector()
	const tag = "9b-q4_K_M"
	res, rerr := r.fetchRaw(r.engine(), r.args(encodeList(t, r.projList(1, "plain", tag)), Namespace, "llama", tag))
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	if res.Model != "llama:"+tag || res.Fetched != 6 || res.Uploaded != 3 || res.Skipped != 0 ||
		res.Bytes != int64(len(r.weight)+len(r.tmpl)+len(r.params)+len(r.system)+len(r.proj)+len(r.draft)) {
		t.Fatalf("%+v", res)
	}
	m, ok := r.srv.has("llama:" + tag)
	if !ok {
		t.Fatal("not loaded")
	}
	files, _ := m.req["files"].(map[string]any)
	drafts, _ := m.req["draft_files"].(map[string]any)
	if len(files) != 2 || files["model.gguf"] != "sha256:"+hexSum(r.weight) || files["mmproj.gguf"] != "sha256:"+hexSum(r.proj) ||
		len(drafts) != 1 || drafts["draft.gguf"] != "sha256:"+hexSum(r.draft) {
		t.Fatalf("created with %v", m.req)
	}
	for _, b := range [][]byte{r.weight, r.proj, r.draft} {
		if string(r.srv.blobs[hexSum(b)]) != string(b) {
			t.Fatal("a blob the server holds is not the pinned one")
		}
	}
	if s := r.staged(); len(s) != 0 {
		t.Fatalf("staging left %v", s)
	}
	// Again: present.
	hits := r.reg.total()
	res, rerr = r.fetchRaw(r.engine(), r.args(encodeList(t, r.projList(1, "plain", tag)), Namespace, "llama", tag))
	if rerr != nil || !res.Present || r.reg.total() != hits {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	// The model goes behind the daemon's back: the blobs the server holds are not fetched again.
	delete(r.srv.models, "llama:"+tag)
	res, rerr = r.fetchRaw(r.engine(), r.args(encodeList(t, r.projList(1, "plain", tag)), Namespace, "llama", tag))
	if rerr != nil || res.Present || res.Skipped != 3 || res.Uploaded != 0 || r.reg.hit("plain", hexSum(r.proj)) != 1 {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	// An entry without a draft sends no draft_files.
	l := r.list(2, "plain")
	l.Models[0].Layers = append(l.Models[0].Layers, layer(r.proj, MediaProjector))
	if _, rerr := r.fetch(r.engine(), l); rerr != nil {
		t.Fatal(word(rerr))
	}
	m, _ = r.srv.has("llama:8b")
	if _, ok := m.req["draft_files"]; ok {
		t.Fatalf("created with %v", m.req)
	}
}

// TestFetchProjectorMismatch: a projector or draft that is not the size or the hash pinned fails
// the fetch; nothing is created and nothing is left staged.
func TestFetchProjectorMismatch(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(r *rig, l *List)
		want string
	}{
		"projector size":  {func(r *rig, l *List) { l.Models[0].Layers[4].Size++ }, proto.ModelSizeMismatch},
		"projector short": {func(r *rig, l *List) { l.Models[0].Layers[4].Size-- }, proto.ModelSizeMismatch},
		"projector hash": {func(r *rig, l *List) {
			// The registry serves other bytes of the same size under the projector's digest.
			r.reg.put(hexSum(r.proj), randomBytes(r.t, len(r.proj)))
		}, proto.ModelHashMismatch},
		"draft hash": {func(r *rig, l *List) {
			r.reg.put(hexSum(r.draft), randomBytes(r.t, len(r.draft)))
		}, proto.ModelHashMismatch},
		"projector missing": {func(r *rig, l *List) {
			l.Models[0].Layers[4].Digest = fakeDigest(42)
		}, proto.ModelDownload},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.addProjector()
			l := r.projList(1, "plain", "8b")
			c.edit(r, l)
			_, rerr := r.fetch(r.engine(), l)
			if word(rerr) != proto.ErrCodeFailed+"/"+c.want {
				t.Fatalf("got %s, want %s", word(rerr), c.want)
			}
			if len(r.srv.models) != 0 {
				t.Fatal("a model was created")
			}
			if _, ok := r.srv.blobs[hexSum(r.proj)]; ok && name != "draft hash" {
				t.Fatal("the projector was uploaded")
			}
			if _, ok := r.srv.blobs[hexSum(r.draft)]; ok {
				t.Fatal("the draft was uploaded")
			}
			for _, s := range r.staged() {
				if s == hexSum(r.proj) || s == hexSum(r.draft) || strings.HasSuffix(s, ".part") {
					t.Fatalf("staging left %v", r.staged())
				}
			}
		})
	}
}

// TestFetchCaseMatching: the server keeps the spelling of a model it held already under another
// case of the ref; the daemon matches it without case when it looks for the model it created, when
// it decides the model is loaded, when it names the unlisted models and when it checks a removal.
func TestFetchCaseMatching(t *testing.T) {
	r := newRig(t)
	r.srv.models["llama:9b-q4_k_m"] = fakeModel{digest: "old", size: 10}
	const tag = "9b-q4_K_M"
	l := r.list(1, "plain")
	l.Models[0].Tag = tag
	raw := r.args(encodeList(t, l), Namespace, "llama", tag)
	res, rerr := r.fetchRaw(r.engine(), raw)
	if rerr != nil {
		t.Fatal(word(rerr))
	}
	if res.Model != "llama:"+tag || len(res.Unlisted) != 0 {
		t.Fatalf("%+v", res)
	}
	m, ok := r.srv.models["llama:9b-q4_k_m"]
	if !ok || m.digest == "old" || len(r.srv.models) != 1 {
		t.Fatalf("server holds %v", r.srv.models)
	}
	// The server lists it in its own spelling; the daemon still knows it as loaded.
	if res, rerr = r.fetchRaw(r.engine(), raw); rerr != nil || !res.Present {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	st, _ := r.engine().load()
	if _, ok := st.Loaded["llama:9b-q4_k_m"]; !ok || len(st.Loaded) != 1 {
		t.Fatalf("state %+v", st.Loaded)
	}
	// The size of the model being replaced is not counted as another model's, whatever its
	// spelling: with max_total_bytes at the entry's own size, a reload still fits.
	l2 := r.list(2, "plain")
	l2.Models[0].Tag = tag
	l2.MaxTotalBytes = l2.Models[0].total()
	m = r.srv.models["llama:9b-q4_k_m"]
	m.digest = "changed"
	r.srv.models["llama:9b-q4_k_m"] = m
	if res, rerr := r.fetchRaw(r.engine(), r.args(encodeList(t, l2), Namespace, "llama", tag)); rerr != nil || res.Present {
		t.Fatalf("%s %+v", word(rerr), res)
	}
	m = r.srv.models["llama:9b-q4_k_m"]
	if _, rerr := r.fetchRaw(r.engine(), r.args(encodeList(t, l2), Namespace, "llama", tag)); rerr != nil {
		t.Fatal(word(rerr))
	}
	// A server that lists the ref twice, in two spellings, never has the model taken as loaded.
	r.srv.models["llama:9B-Q4_K_M"] = m
	if _, rerr := r.fetchRaw(r.engine(), r.args(encodeList(t, l2), Namespace, "llama", tag)); word(rerr) != "failed/"+proto.ModelNotVisible {
		t.Fatal(word(rerr))
	}
	delete(r.srv.models, "llama:9B-Q4_K_M")
	// A removal in any case removes it, and one the server ignores is caught in any case.
	r.srv.sticky = true
	if _, rerr := r.remove(r.engine(), "llama", "9B-Q4_K_M"); word(rerr) != "failed/"+proto.ModelStillPresent {
		t.Fatal(word(rerr))
	}
	r.srv.sticky = false
	rres, rerr := r.remove(r.engine(), "llama", "9B-Q4_K_M")
	if rerr != nil || !rres.Removed || len(r.srv.models) != 0 {
		t.Fatalf("%s %+v %v", word(rerr), rres, r.srv.models)
	}
	st, _ = r.engine().load()
	if len(st.Loaded) != 0 {
		t.Fatalf("state %+v", st.Loaded)
	}
}

// TestDevelopmentModeSameGrammar: an unsigned list taken in development mode has the grammar of
// a signed one. Its projector and mixed-case tag load; an adapter, a second projector or a case
// duplicate is refused just the same, and the mode off refuses the unsigned list outright.
func TestDevelopmentModeSameGrammar(t *testing.T) {
	r := newRig(t)
	r.addProjector()
	var on atomic.Bool
	on.Store(true)
	e := r.devEngine(&on, nil)
	const tag = "9b-q4_K_M"
	mod := func(v int64, f func(*List)) []byte {
		l := r.projList(v, "plain", tag)
		f(l)
		return encodeList(t, l)
	}
	for name, data := range map[string][]byte{
		"adapter":        mod(1, func(l *List) { l.Models[0].Layers[5].MediaType = "application/vnd.ollama.image.adapter" }),
		"two projectors": mod(1, func(l *List) { l.Models[0].Layers[5].MediaType = MediaProjector }),
		"case duplicate": mod(1, func(l *List) { l.Models = append(l.Models, l.Models[0]); l.Models[1].Tag = "9B-Q4_K_M" }),
		"bad tag":        mod(1, func(l *List) { l.Models[0].Tag = "-" + tag }),
	} {
		if _, rerr := r.fetchRaw(e, argsSig(data, "", "llama", tag)); word(rerr) != "refused/"+proto.ModelBadList {
			t.Errorf("%s: got %s", name, word(rerr))
		}
	}
	data := mod(1, func(*List) {})
	on.Store(false)
	if _, rerr := r.fetchRaw(e, argsSig(data, "", "llama", tag)); word(rerr) != "refused/"+proto.ModelBadArgs {
		t.Fatal(word(rerr))
	}
	on.Store(true)
	if res, rerr := r.fetchRaw(e, argsSig(data, "", "llama", tag)); rerr != nil || res.Uploaded != 3 {
		t.Fatalf("%s %+v", word(rerr), res)
	}
}
