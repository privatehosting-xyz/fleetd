package model

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Store keeps the model state file and names the lock and the staging folder. state.Dir is the
// real one.
type Store interface {
	// ReadModelState returns the file, or nil when there is none yet.
	ReadModelState() ([]byte, error)
	// WriteModelState replaces the file atomically.
	WriteModelState([]byte) error
	// ModelLockPath is the file locked while a model action runs.
	ModelLockPath() string
	// ModelStagingPath is the staging folder.
	ModelStagingPath() string
}

// Downloader fetches one pinned blob. recipe.Downloader is the daemon's: it runs inside the
// daemon, with file.fetch's client and limits. The interface is this small so that a download
// run by another account can take its place.
type Downloader interface {
	// Download writes the file at url to w and checks that it is size bytes with SHA-256 sum.
	// The URL and every redirect must name one of hosts. A returned error is one of recipe's
	// download errors (see recipe.DownloadWord); what was written is then the caller's to discard.
	Download(ctx context.Context, url string, size int64, sum [32]byte, hosts []string, w io.Writer) error
}

// Config is what an Engine needs.
type Config struct {
	// OwnerKeys are the keys a model list must be signed with. With none, every fetch is refused.
	OwnerKeys []ed25519.PublicKey
	// Development reports whether development mode is on. While it is, a model list with no
	// signature, or with one that does not verify against OwnerKeys, is taken (and the held list
	// used) as if the owner had signed it, and every other check stays. It is asked again each
	// time the held list is read, so a list taken unsigned is not used once the mode is off. Nil
	// means off. The daemon sets it from root's file only (see policy.DevelopmentMode).
	Development func() bool
	// Class is the machine class fixed at enrollment. A list for another class is refused.
	Class string
	Store Store
	// Supported reports whether models are loaded here. The daemon loads models where it applies
	// recipes (Linux or macOS, as root, under the sandbox: recipe.Engine.Supported). Nil means never.
	Supported func() bool
	// Downloader fetches blobs. Nil means models are not loaded here.
	Downloader Downloader
	// Dial connects to the model server. It is only ever called with "tcp" and 127.0.0.1:11434
	// and exists so tests can reach a fake on another loopback port; nil means a plain dial.
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Logger *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	// In tests: called at each point where a crash is simulated; how free space is measured
	// (nil: the file system's); the slowest rate a blob is given time for (zero: minRate).
	hook      func(point string)
	freeSpace func(fd int) (uint64, error)
	rate      int64
}

// Bounds of a fetch. Each blob is given blobBase plus its size at minRate to download, and as long
// again to upload; the create call createBase plus the model's size at createRate. A whole fetch
// stops at maxFetch.
const (
	minRate    = 1 << 20 // bytes a second, file.fetch's slowest
	blobBase   = 2 * time.Minute
	createBase = 5 * time.Minute
	createRate = 16 << 20
	maxFetch   = 24 * time.Hour
	// maxLoaded caps the models the state remembers loading.
	maxLoaded = 256
	// maxStagingNames caps the names the start-up sweep reads.
	maxStagingNames = 4096
)

// Engine runs model actions, one at a time.
type Engine struct {
	cfg Config
	srv *server
	mu  sync.Mutex
}

// New returns an Engine for cfg.
func New(cfg Config) *Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.rate <= 0 {
		cfg.rate = minRate
	}
	return &Engine{cfg: cfg, srv: newServer(cfg.Dial)}
}

// Advertise reports whether this daemon lists model.fetch@1 and model.remove@1 in its hello.
func (e *Engine) Advertise() bool { return e.supported() && len(e.cfg.OwnerKeys) > 0 }

// development reports whether development mode is on now.
func (e *Engine) development() bool { return e.cfg.Development != nil && e.cfg.Development() }

func (e *Engine) supported() bool {
	return e.cfg.Supported != nil && e.cfg.Downloader != nil && e.cfg.Store != nil && e.cfg.Supported()
}

func refuse(word string) *proto.ResultError {
	return &proto.ResultError{Code: proto.ErrCodeRefused, Message: word}
}

func failed(word string) *proto.ResultError {
	return &proto.ResultError{Code: proto.ErrCodeFailed, Message: word}
}

func (e *Engine) at(point string) {
	if e.cfg.hook != nil {
		e.cfg.hook(point)
	}
}

// Job holds the one model action slot from Reserve to Release.
type Job struct {
	e      *Engine
	unlock func()
}

// Reserve takes the one slot model actions share, or refuses: unsupported, no_owner_key, or
// model_running (with ErrCodeBusy) while another runs here or in another daemon on this state
// directory. Nothing is read or written before it succeeds.
func (e *Engine) Reserve() (*Job, *proto.ResultError) {
	if !e.supported() {
		return nil, refuse(proto.ModelUnsupported)
	}
	if len(e.cfg.OwnerKeys) == 0 {
		return nil, refuse(proto.ModelNoOwnerKey)
	}
	if !e.mu.TryLock() {
		return nil, &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.ModelBusy}
	}
	unlock, err := recipe.LockFile(e.cfg.Store.ModelLockPath())
	if err != nil {
		e.mu.Unlock()
		if errors.Is(err, recipe.ErrLocked) {
			return nil, &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.ModelBusy}
		}
		e.cfg.Logger.Warn("model lock", "err", err)
		return nil, refuse(proto.ModelStateError)
	}
	return &Job{e: e, unlock: unlock}, nil
}

// Release frees the slot. It may be called more than once.
func (j *Job) Release() {
	if j.unlock != nil {
		j.unlock()
		j.unlock = nil
		j.e.mu.Unlock()
	}
}

// Persisted state: the held list as the owner signed it, and what was loaded from it. Nothing
// else about the machine is kept.
type stateFile struct {
	Version     int    `json:"version"`
	List        []byte `json:"list,omitempty"`
	Signature   string `json:"signature,omitempty"`
	ListVersion int64  `json:"list_version"`
	ListHash    string `json:"list_hash,omitempty"`
	// Loaded is, by name:tag in lower case (proto.ModelRefKey), the entry each model was last
	// created from and the digest the model server then listed it with. Lists before upper-case
	// tags were allowed held lower-case refs only, so their keys are already in this form.
	Loaded map[string]loaded `json:"loaded"`
}

type loaded struct {
	Entry  string `json:"entry"`
	Digest string `json:"digest"`
}

const stateVersion = 1

func (e *Engine) load() (*stateFile, error) {
	b, err := e.cfg.Store.ReadModelState()
	if err != nil {
		return nil, err
	}
	st := &stateFile{Version: stateVersion, Loaded: map[string]loaded{}}
	if b == nil {
		return st, nil
	}
	if err := proto.UnmarshalStrict(b, st); err != nil {
		return nil, err
	}
	if st.Version != stateVersion || len(st.Loaded) > maxLoaded || (len(st.List) == 0) != (st.ListVersion == 0) {
		return nil, errors.New("model state: bad file")
	}
	if st.Loaded == nil {
		st.Loaded = map[string]loaded{}
	}
	return st, nil
}

func (e *Engine) save(st *stateFile) error {
	b, err := proto.Canonical(st)
	if err != nil {
		return err
	}
	return e.cfg.Store.WriteModelState(append(b, '\n'))
}

// held returns the list st holds, checked again as when it was taken: signature, grammar, class
// and hash. A held list that no longer checks (an owner key was rotated out, say, or the list was
// taken unsigned in development mode and the mode is now off) is an error.
func (e *Engine) held(st *stateFile) (*List, error) {
	if len(st.List) == 0 {
		return nil, nil
	}
	if sha(st.List) != st.ListHash {
		return nil, errors.New("model state: held list hash")
	}
	if _, err := sshsig.Verify([]byte(st.Signature), st.List, Namespace, e.cfg.OwnerKeys); err != nil && !e.development() {
		return nil, err
	}
	l, err := Parse(st.List)
	if err != nil {
		return nil, err
	}
	if l.Class != e.cfg.Class || l.Version != st.ListVersion {
		return nil, errors.New("model state: held list does not match")
	}
	return l, nil
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Fetch runs one model.fetch: it checks the list and takes it as the held list when it is newer,
// then loads the entry name:tag into the model server, unless it is already loaded from the same
// entry. Each blob the server lacks is downloaded to the staging folder, checked, uploaded and
// deleted; the model is then created from the blobs. A fetch run again after a failure or a
// crash at any point reuses what the last one left and converges on the same model.
func (j *Job) Fetch(ctx context.Context, raw json.RawMessage) (json.RawMessage, *proto.ResultError) {
	e := j.e
	log := e.cfg.Logger
	start := e.cfg.Now()
	dev := e.development()
	var args proto.ModelFetchArgs
	if len(raw) == 0 || proto.UnmarshalStrict(raw, &args) != nil ||
		len(args.List) == 0 || len(args.List) > proto.MaxModelListBytes ||
		(len(args.Signature) == 0 && !dev) || len(args.Signature) > proto.MaxModelListSignatureBytes ||
		!proto.ValidModelListName(args.Name) || !proto.ValidModelListTag(args.Tag) {
		return nil, refuse(proto.ModelBadArgs)
	}
	unsigned := false
	if _, err := sshsig.Verify([]byte(args.Signature), args.List, Namespace, e.cfg.OwnerKeys); err != nil {
		if !dev {
			return nil, refuse(proto.ModelBadSig)
		}
		unsigned = true
	}
	list, err := Parse(args.List)
	if err != nil {
		// Signed by the owner but not valid for this daemon (a newer format, perhaps).
		log.Warn("signed model list refused", "err", err)
		return nil, refuse(proto.ModelBadList)
	}
	if list.Class != e.cfg.Class {
		return nil, refuse(proto.ModelWrongClass)
	}
	if unsigned {
		log.Warn("development mode: taking a model list without a valid owner signature", "version", list.Version, "model", args.Name+":"+args.Tag)
	}
	// Every refusal but over_total comes before the list is taken, so such a refused fetch changes
	// nothing. over_total is refused after a newer list is stored: it needs the model server's
	// answer. The stored list is one the owner signed or, in development mode, one taken without a
	// valid signature, which is used only while the mode stays on (see held).
	entry := list.find(args.Name, args.Tag)
	if entry == nil {
		return nil, refuse(proto.ModelNotInList)
	}
	ref := entry.Ref()
	st, err := e.load()
	if err != nil {
		log.Warn("model state", "err", err)
		return nil, refuse(proto.ModelStateError)
	}
	switch h := sha(args.List); {
	case list.Version < st.ListVersion:
		return nil, refuse(proto.ModelRollback)
	case list.Version == st.ListVersion && h != st.ListHash:
		return nil, refuse(proto.ModelReused)
	case list.Version > st.ListVersion:
		st.List, st.Signature, st.ListVersion, st.ListHash = args.List, args.Signature, list.Version, h
		if err := e.save(st); err != nil {
			log.Warn("model state", "err", err)
			return nil, refuse(proto.ModelStateError)
		}
		log.Info("model list taken", "version", list.Version)
		e.at("list-saved")
	}

	tags, ok := e.srv.tags(ctx)
	if !ok {
		return nil, failed(proto.ModelServerFailed)
	}
	res := proto.ModelFetchResult{Model: ref, ListVersion: st.ListVersion, StartedMS: start.UnixMilli()}
	finish := func() (json.RawMessage, *proto.ResultError) {
		res.Unlisted = unlisted(tags, list)
		res.ElapsedMS = e.cfg.Now().Sub(start).Milliseconds()
		b, err := json.Marshal(res)
		if err != nil {
			return nil, failed(proto.ModelStateError)
		}
		return b, nil
	}
	sg, err := openStaging(e.cfg.Store.ModelStagingPath())
	if err != nil {
		log.Warn("model staging", "err", err)
		return nil, refuse(proto.ModelStateError)
	}
	defer sg.close()

	key := proto.ModelRefKey(ref)
	if l, ok := st.Loaded[key]; ok && l.Entry == entry.hash() && lookup(tags, ref).digest == l.Digest && l.Digest != "" {
		// Loaded from this entry already. Copies a crash left before they were deleted go now.
		e.dropStaged(sg, entry)
		res.Present = true
		return finish()
	}
	var others int64
	for name, m := range tags {
		if !proto.SameModelRef(name, ref) {
			others += m.size
		}
	}
	if others+entry.total() > list.MaxTotalBytes {
		return nil, refuse(proto.ModelOverTotal)
	}

	// Bound the whole fetch by the sizes the owner signed.
	blobs := entry.blobs()
	var blobBytes int64
	for _, l := range blobs {
		blobBytes += l.Size
	}
	bound := createBase + atRate(blobBytes, createRate)
	var largest int64
	for _, l := range entry.Layers {
		bound += 2 * (blobBase + atRate(l.Size, e.cfg.rate))
		largest = max(largest, l.Size)
	}
	ctx, cancel := context.WithTimeout(ctx, min(bound, maxFetch))
	defer cancel()
	if err := e.checkFree(sg, list, largest); err != nil {
		return nil, err
	}

	// The small layers first: they are needed as text for the create call.
	cr := createRequest{Model: ref, Files: map[string]string{}}
	for i := range entry.Layers {
		l := &entry.Layers[i]
		if isBlob(l.MediaType) {
			continue
		}
		fetched, rerr := e.stage(ctx, sg, list, entry, l)
		if rerr != nil {
			return nil, rerr
		}
		if fetched {
			res.Fetched++
			res.Bytes += l.Size
		}
		if rerr := readSmall(sg, l, &cr); rerr != nil {
			return nil, rerr
		}
	}

	// The blob layers, the model first: each is skipped when the server holds it, else staged,
	// uploaded and deleted, one at a time.
	for _, l := range blobs {
		blobFile(&cr, l)
		if rerr := e.blob(ctx, sg, list, entry, l, &res); rerr != nil {
			return nil, rerr
		}
	}
	e.at("blobs-done")

	// The held list is read again just before the create call: the model is created only from an
	// entry the list on disk still holds as it is.
	st2, err := e.load()
	if err != nil {
		return nil, failed(proto.ModelStateError)
	}
	l2, err := e.held(st2)
	if err != nil || l2 == nil {
		log.Warn("held model list", "err", err)
		return nil, failed(proto.ModelListChanged)
	}
	if again := l2.find(args.Name, args.Tag); again == nil || again.hash() != entry.hash() {
		return nil, failed(proto.ModelListChanged)
	}
	cctx, ccancel := context.WithTimeout(ctx, createBase+atRate(blobBytes, createRate))
	err = e.srv.create(cctx, cr)
	ccancel()
	if err != nil {
		log.Warn("model create", "model", ref, "err", err)
		return nil, failed(proto.ModelCreate)
	}
	e.at("created")
	tags, ok = e.srv.tags(ctx)
	if !ok {
		return nil, failed(proto.ModelServerFailed)
	}
	// Matched without case: the server may keep the case of a model it already held under
	// another spelling of the ref.
	got := lookup(tags, ref)
	if got.digest == "" {
		return nil, failed(proto.ModelNotVisible)
	}
	if _, had := st2.Loaded[key]; !had && len(st2.Loaded) >= maxLoaded {
		return nil, failed(proto.ModelStateError)
	}
	st2.Loaded[key] = loaded{Entry: entry.hash(), Digest: got.digest}
	if err := e.save(st2); err != nil {
		log.Warn("model state", "err", err)
		return nil, failed(proto.ModelStateError)
	}
	e.at("saved")
	e.dropStaged(sg, entry)
	log.Info("model loaded", "model", ref, "list", list.Version, "fetched", res.Fetched, "bytes", res.Bytes)
	return finish()
}

// blobFile names blob layer l in the create call, by digest, under a file name that is a constant:
// the model and the projector in files (the model server tells them apart by their GGUF metadata),
// the draft in draft_files, which the model server records as a draft layer. Nothing the list
// supplies but the digest reaches the call.
func blobFile(cr *createRequest, l *Layer) {
	switch l.MediaType {
	case MediaModel:
		cr.Files["model.gguf"] = l.Digest
	case MediaProjector:
		cr.Files["mmproj.gguf"] = l.Digest
	case MediaDraft:
		cr.DraftFiles = map[string]string{"draft.gguf": l.Digest}
	}
}

// blob makes the model server hold blob layer l: skipped when it holds it already, else staged,
// checked, uploaded, confirmed and deleted from the staging folder.
func (e *Engine) blob(ctx context.Context, sg *staging, list *List, entry *Entry, l *Layer, res *proto.ModelFetchResult) *proto.ResultError {
	has, ok := e.srv.hasBlob(ctx, l.hex())
	if !ok {
		return failed(proto.ModelServerFailed)
	}
	if has {
		res.Skipped++
		if sg.remove(l.hex()) != nil || sg.sync() != nil {
			return failed(proto.ModelIO)
		}
		return nil
	}
	fetched, rerr := e.stage(ctx, sg, list, entry, l)
	if rerr != nil {
		return rerr
	}
	if fetched {
		res.Fetched++
		res.Bytes += l.Size
	}
	// The staged copy stays on disk while the model server writes its own, so the floor must
	// hold for a second copy before the upload starts.
	if rerr := e.checkFree(sg, list, l.Size); rerr != nil {
		return rerr
	}
	e.at("upload-start")
	if rerr := e.upload(ctx, sg, l); rerr != nil {
		return rerr
	}
	res.Uploaded++
	e.at("uploaded")
	if sg.remove(l.hex()) != nil || sg.sync() != nil {
		return failed(proto.ModelIO)
	}
	return nil
}

// checkFree fails with no_space when the staging folder's file system has less than the list's
// floor plus n bytes free.
func (e *Engine) checkFree(sg *staging, list *List, n int64) *proto.ResultError {
	free, err := sg.free(e.cfg.freeSpace)
	if err != nil {
		return failed(proto.ModelIO)
	}
	if free < uint64(list.MinFreeBytes)+uint64(n) {
		return failed(proto.ModelNoSpace)
	}
	return nil
}

// stage makes the staging folder hold layer l, checked: a staged copy is kept when its size and
// hash are the pinned ones, else it is downloaded. fetched says a download ran.
func (e *Engine) stage(ctx context.Context, sg *staging, list *List, entry *Entry, l *Layer) (bool, *proto.ResultError) {
	h := l.hex()
	// A download a crash or a failure left is never resumed.
	if sg.remove(partName(h)) != nil {
		return false, failed(proto.ModelIO)
	}
	if sg.verified(h, l.Size, l.sum()) {
		return false, nil
	}
	if rerr := e.checkFree(sg, list, l.Size); rerr != nil {
		return false, rerr
	}
	f, err := sg.create(partName(h))
	if err != nil {
		return false, failed(proto.ModelIO)
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			sg.remove(partName(h))
		}
	}()
	e.at("download-open")
	dctx, cancel := context.WithTimeout(ctx, blobBase+atRate(l.Size, e.cfg.rate))
	defer cancel()
	// The bytes are counted and hashed here too, whatever the downloader says.
	cw := &countWriter{w: f, h: sha256.New()}
	if err := e.cfg.Downloader.Download(dctx, entry.url(l), l.Size, l.sum(), list.AllowedHosts, cw); err != nil {
		e.cfg.Logger.Warn("model blob download", "digest", l.Digest, "err", err)
		return false, failed(recipe.DownloadWord(err))
	}
	if cw.n != l.Size {
		return false, failed(proto.ModelSizeMismatch)
	}
	if [32]byte(cw.h.Sum(nil)) != l.sum() {
		return false, failed(proto.ModelHashMismatch)
	}
	if f.Sync() != nil {
		return false, failed(proto.ModelIO)
	}
	e.at("download-written")
	if sg.commit(h) != nil {
		return false, failed(proto.ModelIO)
	}
	ok = true
	e.at("staged")
	return true, nil
}

// upload sends the staged layer l to the model server, hashing what it reads, and checks that the
// server then holds it.
func (e *Engine) upload(ctx context.Context, sg *staging, l *Layer) *proto.ResultError {
	f, n, ok := sg.open(l.hex())
	if !ok || n != l.Size {
		return failed(proto.ModelIO)
	}
	defer f.Close()
	uctx, cancel := context.WithTimeout(ctx, blobBase+atRate(l.Size, e.cfg.rate))
	defer cancel()
	h := sha256.New()
	r := io.TeeReader(io.LimitReader(f, l.Size), h)
	if err := e.srv.putBlob(uctx, l.hex(), r, l.Size); err != nil {
		e.cfg.Logger.Warn("model blob upload", "digest", l.Digest, "err", err)
		return failed(proto.ModelUpload)
	}
	if [32]byte(h.Sum(nil)) != l.sum() {
		// The staged file changed after it was checked; the server checks the digest too.
		return failed(proto.ModelHashMismatch)
	}
	if has, ok := e.srv.hasBlob(ctx, l.hex()); !ok || !has {
		return failed(proto.ModelUpload)
	}
	return nil
}

// readSmall reads the staged small layer l into cr.
func readSmall(sg *staging, l *Layer, cr *createRequest) *proto.ResultError {
	f, n, ok := sg.open(l.hex())
	if !ok || n != l.Size {
		return failed(proto.ModelIO)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxSmallLayerBytes+1))
	if err != nil || int64(len(b)) != l.Size || [32]byte(sha256.Sum256(b)) != l.sum() {
		return failed(proto.ModelIO)
	}
	if l.MediaType == MediaParams {
		if !json.Valid(b) || len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' {
			return failed(proto.ModelCreate)
		}
		cr.Parameters = json.RawMessage(b)
		return nil
	}
	if !utf8.Valid(b) {
		return failed(proto.ModelCreate)
	}
	switch l.MediaType {
	case MediaTemplate:
		cr.Template = string(b)
	case MediaSystem:
		cr.System = string(b)
	case MediaLicense:
		cr.License = string(b)
	}
	return nil
}

// dropStaged deletes every staged copy of entry's layers.
func (e *Engine) dropStaged(sg *staging, entry *Entry) {
	for _, l := range entry.Layers {
		sg.remove(l.hex())
		sg.remove(partName(l.hex()))
	}
	sg.sync()
}

type countWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.h.Write(p[:n])
	return n, err
}

// Remove runs one model.remove: it asks the model server to delete name:tag and checks that the
// server no longer lists it. A model the server does not hold is removed already. The list is not
// needed: a model may be removed whether a list names it or not.
func (j *Job) Remove(ctx context.Context, raw json.RawMessage) (json.RawMessage, *proto.ResultError) {
	e := j.e
	start := e.cfg.Now()
	var args proto.ModelRemoveArgs
	if len(raw) == 0 || proto.UnmarshalStrict(raw, &args) != nil ||
		!proto.ValidModelListName(args.Name) || !proto.ValidModelListTag(args.Tag) {
		return nil, refuse(proto.ModelBadArgs)
	}
	ref := args.Name + ":" + args.Tag
	st, err := e.load()
	if err != nil {
		e.cfg.Logger.Warn("model state", "err", err)
		return nil, refuse(proto.ModelStateError)
	}
	removed, err := e.srv.remove(ctx, ref)
	if err != nil {
		e.cfg.Logger.Warn("model delete", "model", ref, "err", err)
		return nil, failed(proto.ModelDelete)
	}
	e.at("deleted")
	tags, ok := e.srv.tags(ctx)
	if !ok {
		return nil, failed(proto.ModelServerFailed)
	}
	// Matched without case, as the model server matches the ref it was asked to delete.
	if _, still := find(tags, ref); still {
		return nil, failed(proto.ModelStillPresent)
	}
	key := proto.ModelRefKey(ref)
	if _, had := st.Loaded[key]; had {
		delete(st.Loaded, key)
		if err := e.save(st); err != nil {
			e.cfg.Logger.Warn("model state", "err", err)
			return nil, failed(proto.ModelStateError)
		}
	}
	list, _ := e.held(st)
	e.cfg.Logger.Info("model removed", "model", ref, "held", removed)
	b, err := json.Marshal(proto.ModelRemoveResult{
		Model: ref, Removed: removed, Unlisted: unlisted(tags, list),
		StartedMS: start.UnixMilli(), ElapsedMS: e.cfg.Now().Sub(start).Milliseconds(),
	})
	if err != nil {
		return nil, failed(proto.ModelStateError)
	}
	return b, nil
}

// unlisted names, sorted, the models tags holds that list does not, at most proto.MaxModels.
func unlisted(tags map[string]served, list *List) []string {
	out := []string{}
	for name := range tags {
		if list == nil || !listed(list, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	if len(out) > proto.MaxModels {
		out = out[:proto.MaxModels]
	}
	return out
}

// listed reports whether list has an entry for the model the server lists as ref, compared without
// case as the server compares them.
func listed(list *List, ref string) bool {
	for i := range list.Models {
		if proto.SameModelRef(list.Models[i].Ref(), ref) {
			return true
		}
	}
	return false
}

// find returns what tags holds under ref, compared without case, and whether it holds it at all.
// When the server lists the ref under more than one spelling, which it never should, the answer
// has no digest, so the model is never taken as loaded from the list.
func find(tags map[string]served, ref string) (served, bool) {
	var out served
	n := 0
	for name, m := range tags {
		if proto.SameModelRef(name, ref) {
			out = m
			n++
		}
	}
	if n > 1 {
		out.digest = ""
	}
	return out, n > 0
}

// lookup is find without the second answer: a model the server does not list has no digest.
func lookup(tags map[string]served, ref string) served {
	m, _ := find(tags, ref)
	return m
}

// Cleanup runs at daemon start, before any command is taken: it removes from the staging folder
// every download a crash left unfinished and every name that is not a staged blob of the held
// list. A staged blob of the held list is kept; the next fetch checks it again before using it.
func (e *Engine) Cleanup() {
	if !e.supported() {
		return
	}
	log := e.cfg.Logger
	// The same locks as a fetch, so a sweep never removes a blob a running fetch has staged.
	if !e.mu.TryLock() {
		log.Warn("model cleanup: a model action is running; skipped")
		return
	}
	defer e.mu.Unlock()
	unlock, err := recipe.LockFile(e.cfg.Store.ModelLockPath())
	if err != nil {
		log.Warn("model cleanup: lock", "err", err)
		return
	}
	defer unlock()
	keep := map[string]bool{}
	if st, err := e.load(); err == nil {
		if l, err := e.held(st); err == nil && l != nil {
			for _, m := range l.Models {
				for _, ly := range m.Layers {
					keep[ly.hex()] = true
				}
			}
		}
	}
	sg, err := openStaging(e.cfg.Store.ModelStagingPath())
	if err != nil {
		log.Warn("model staging folder not usable", "err", err)
		return
	}
	defer sg.close()
	names, err := sg.names(maxStagingNames)
	if err != nil && !errors.Is(err, io.EOF) {
		log.Warn("model staging folder not read", "err", err)
	}
	removed := 0
	for _, n := range names {
		if blobName(n) && keep[n] {
			continue
		}
		if sg.isDir(n) {
			log.Warn("model staging folder holds a directory; left alone", "name", n)
			continue
		}
		if sg.remove(n) == nil {
			removed++
		}
	}
	if removed > 0 {
		sg.sync()
		log.Info("model staging leftovers removed", "count", removed)
	}
}

// atRate is how long n bytes take at rate bytes a second, rounded up to a whole second.
func atRate(n, rate int64) time.Duration {
	return time.Duration((n+rate-1)/rate) * time.Second
}
