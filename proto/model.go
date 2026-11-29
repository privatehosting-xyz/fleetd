package proto

import (
	"regexp"
	"strings"
)

// Model actions load models into, and remove them from, the model server on the machine's
// loopback. model.fetch takes an owner-signed model list and the name and tag of one of its
// entries; model.remove takes a name and a tag. Neither carries a seq: each converges on the
// same state however often it is sent. See docs/models.md.
const (
	ActionModelFetch  = "model.fetch"
	ActionModelRemove = "model.remove"
)

// MaxModelListBytes caps a model list file. With base64 and the command around it, a fetch still
// fits in MaxMessageBytes.
const MaxModelListBytes = 32 << 10

// MaxModelListSignatureBytes caps the armored SSH signature over a model list.
const MaxModelListSignatureBytes = 4 << 10

// ModelFetchArgs are the args of a model.fetch@1 command. List holds the exact bytes the owner
// signed; Signature is the armored output of ssh-keygen -Y sign -n fleet-model-list over them.
// Name and Tag pick the entry to load.
type ModelFetchArgs struct {
	List      []byte `json:"list"`
	Signature string `json:"signature"`
	Name      string `json:"name"`
	Tag       string `json:"tag"`
}

// ModelRemoveArgs are the args of a model.remove@1 command.
type ModelRemoveArgs struct {
	Name string `json:"name"`
	Tag  string `json:"tag"`
}

// ModelFetchResult is the data of a model.fetch@1 result that succeeded.
type ModelFetchResult struct {
	Model       string `json:"model"`        // name:tag
	ListVersion int64  `json:"list_version"` // the version of the list the daemon now holds
	// Present is set when the model was already loaded from the same entry: nothing was fetched.
	Present bool `json:"present"`
	// Fetched counts the blobs downloaded, Bytes their bytes; Uploaded counts those sent to the
	// model server and Skipped those it already had.
	Fetched  int   `json:"fetched"`
	Uploaded int   `json:"uploaded"`
	Skipped  int   `json:"skipped"`
	Bytes    int64 `json:"bytes"`
	// Unlisted names the models the model server holds that the held list does not, at most
	// MaxModels.
	Unlisted  []string `json:"unlisted"`
	StartedMS int64    `json:"started_ms"` // Unix milliseconds
	ElapsedMS int64    `json:"elapsed_ms"`
}

// ModelRemoveResult is the data of a model.remove@1 result that succeeded.
type ModelRemoveResult struct {
	Model string `json:"model"` // name:tag
	// Removed is false when the model server did not hold the model.
	Removed   bool     `json:"removed"`
	Unlisted  []string `json:"unlisted"`
	StartedMS int64    `json:"started_ms"`
	ElapsedMS int64    `json:"elapsed_ms"`
}

// Messages of a model.fetch or model.remove result that did not succeed. Each is a fixed word.
// ModelBusy goes with ErrCodeBusy; the words from ModelDownload on go with ErrCodeFailed, the
// rest with ErrCodeRefused. A refusal changed nothing; a failure may have left a staged or an
// uploaded blob, which the next fetch reuses (see docs/models.md).
const (
	ModelUnsupported  = "unsupported"    // this daemon does not load models (see docs/models.md)
	ModelNoOwnerKey   = "no_owner_key"   // the build has no owner key, so it loads nothing
	ModelBadArgs      = "bad_args"       // the args are malformed or too large, or the name or tag is not allowed
	ModelBadSig       = "bad_signature"  // the signature does not check against an owner key as a model list
	ModelBadList      = "bad_list"       // the signed list is not a valid model list
	ModelWrongClass   = "wrong_class"    // the list is for another machine class
	ModelRollback     = "rollback"       // the list's version is lower than the one held
	ModelReused       = "version_reused" // the list has the held version but other bytes
	ModelNotInList    = "not_in_list"    // the list has no entry with this name and tag
	ModelOverTotal    = "over_total"     // loading it would hold more than the list's max_total_bytes
	ModelStateError   = "state_error"    // the daemon could not read or write its model state or staging folder
	ModelBusy         = "model_running"  // another model.fetch or model.remove is running
	ModelDownload     = "download"       // a blob could not be downloaded
	ModelSizeMismatch = "size_mismatch"  // a blob is not the size pinned
	ModelHashMismatch = "hash_mismatch"  // a blob is not the one pinned
	ModelNoSpace      = "no_space"       // too little free space for a blob and the list's floor
	ModelTimeout      = "timeout"        // a download stalled, was too slow or ran out of time
	ModelIO           = "io"             // the staging folder could not be written or read
	ModelServerFailed = "server_down"    // the model server did not answer as expected
	ModelUpload       = "upload"         // the model server did not take a blob
	ModelCreate       = "create"         // the model server did not create the model
	ModelNotVisible   = "not_visible"    // the model server did not list the model it created
	ModelListChanged  = "list_changed"   // the held list changed before the model was created
	ModelDelete       = "delete"         // the model server did not delete the model
	ModelStillPresent = "still_present"  // the model server still lists the model after deleting it
)

var (
	modelListNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	modelListTagRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ValidModelListName reports whether s may name a model in a model list: lower-case letters,
// digits, '.', '_' and '-', starting with a letter or digit, at most 64 bytes, with no "..". It
// has no '/' and no host part, so the model server can file it only under its own namespace.
func ValidModelListName(s string) bool { return modelListNameRe.MatchString(s) && !hasDotDot(s) }

// ValidModelListTag reports whether s may be a model's tag in a model list: ASCII letters of
// either case, digits, '.', '_' and '-', starting with a letter or digit, at most 64 bytes, with
// no "..". Upper case is allowed because registries publish tags such as 9b-q4_K_M; it can name
// nothing outside the model server's own store, as the tag holds no '/' and never forms a path
// on the daemon's side. The model server compares names and tags without case, so a list may not
// hold two refs that differ only in case, and the daemon matches the refs the model server lists
// to list entries without case too (see SameModelRef).
func ValidModelListTag(s string) bool { return modelListTagRe.MatchString(s) && !hasDotDot(s) }

// SameModelRef reports whether two name:tag refs name the same model to the model server, which
// compares them without case (Unicode simple folding, as strings.EqualFold).
func SameModelRef(a, b string) bool { return strings.EqualFold(a, b) }

// ModelRefKey is the form two refs that passed ValidModelListName and ValidModelListTag share
// exactly when SameModelRef holds: such refs are ASCII, so lower-casing them is all the folding
// there is. Refs the model server reports are matched with SameModelRef instead.
func ModelRefKey(ref string) string { return strings.ToLower(ref) }

func hasDotDot(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '.' && s[i+1] == '.' {
			return true
		}
	}
	return false
}
