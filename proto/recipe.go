package proto

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"regexp"
)

// ActionRecipeApply asks the daemon to apply one owner-signed recipe. It is the only action that
// changes the machine, so it is the only one sent with Seq above 0. See docs/recipes.md.
const ActionRecipeApply = "recipe.apply"

// MaxRecipeBytes caps a recipe file. With base64 and the command around it, an apply still fits in
// MaxMessageBytes.
const MaxRecipeBytes = 32 << 10

// MaxRecipeSignatureBytes caps the armored SSH signature over a recipe.
const MaxRecipeSignatureBytes = 4 << 10

// RecipeApplyArgs are the args of a recipe.apply@1 command. Recipe holds the exact bytes the owner
// signed; Signature is the armored output of ssh-keygen -Y sign -n fleet-recipe over them. Values
// gives every value the recipe declares, by name, and nothing else.
type RecipeApplyArgs struct {
	Recipe    []byte            `json:"recipe"`
	Signature string            `json:"signature"`
	Values    map[string]string `json:"values"`
}

// Refusal messages of a recipe.apply result with code ErrCodeRefused. Each is a fixed word.
const (
	RecipeUnsupported   = "unsupported"    // this platform does not apply recipes
	RecipeNoOwnerKey    = "no_owner_key"   // the build has no owner key, so it applies nothing
	RecipeBadArgs       = "bad_args"       // the args are malformed or too large
	RecipeBadSig        = "bad_signature"  // the signature does not check against an owner key
	RecipeBadRecipe     = "bad_recipe"     // the signed recipe is not a valid recipe
	RecipeWrongClass    = "wrong_class"    // the recipe is for another machine class
	RecipeWrongPlatform = "wrong_platform" // the recipe is for another os or architecture
	RecipeRollback      = "rollback"       // the version is lower than the last one applied
	RecipeBadValues     = "bad_values"     // a value is missing, extra or outside its grammar
	RecipeReplayed      = "replayed"       // the command's seq is not above the last one accepted
	RecipeStateError    = "state_error"    // the daemon could not read or write its recipe state
	RecipeNeedsSeq      = "seq_required"   // the command was sent with seq 0
	RecipeBusy          = "apply_running"  // another apply is running (code ErrCodeBusy)
	RecipeStepFailed    = "step_failed"    // a step failed (code ErrCodeFailed); the steps say which
	RecipeInterrupted   = "interrupted"    // the session ended between steps (code ErrCodeFailed)
	RecipeTooManyFiles  = "too_many_files" // the recipe would hold more fingerprints than the state keeps
)

// Step statuses.
const (
	StepChanged   = "changed"   // the step changed the machine
	StepUnchanged = "unchanged" // the machine was already as the step asks
	StepFailed    = "failed"    // the step failed; Error says how, with a fixed word
)

// RecipeStepStatus is the outcome of one step. SHA256 is the hex SHA-256 of the bytes the step
// wrote or found in place (file.put and unit.put only). Nothing else about the machine is reported.
type RecipeStepStatus struct {
	Index  int    `json:"index"`
	Step   string `json:"step"`
	Action string `json:"action"`
	Status string `json:"status"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

// RecipeStep is sent, signed, as each step of an apply finishes, before the command's result.
type RecipeStep struct {
	Machine string           `json:"machine"`
	Session string           `json:"session"`
	Command string           `json:"command"` // the recipe.apply command id
	Recipe  string           `json:"recipe"`
	Version int              `json:"version"`
	Hash    string           `json:"hash"`
	Status  RecipeStepStatus `json:"status"`
}

// SignedRecipeStep is the body of a TypeRecipeStep message.
type SignedRecipeStep struct {
	Step RecipeStep `json:"step"`
	Sig  []byte     `json:"sig"`
}

// RecipeApplyResult is the data of a recipe.apply@1 result once the recipe passed every check:
// both when every step finished (OK) and when a step failed (error code ErrCodeFailed). A refusal
// before any step runs has no data.
type RecipeApplyResult struct {
	Recipe  string             `json:"recipe"`
	Version int                `json:"version"`
	Hash    string             `json:"hash"`
	Done    bool               `json:"done"`
	Steps   []RecipeStepStatus `json:"steps"`
}

var (
	hexHashRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	recipeRe    = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
	stepIDRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	stepStatRes = map[string]bool{StepChanged: true, StepUnchanged: true, StepFailed: true}
)

// ValidRecipeName reports whether s is a well-formed recipe name: a lower-case letter, then up to
// 15 letters and digits. It has no hyphen, so the accounts and units named after it
// (fleet-<recipe>-<suffix>) say unambiguously which recipe they belong to.
func ValidRecipeName(s string) bool { return recipeRe.MatchString(s) }

// ValidStepID reports whether s is a well-formed step id.
func ValidStepID(s string) bool { return stepIDRe.MatchString(s) }

// ValidHexHash reports whether s is a lower-case hex SHA-256.
func ValidHexHash(s string) bool { return hexHashRe.MatchString(s) }

// Check reports whether s is well formed.
func (s RecipeStepStatus) Check() error {
	switch {
	case s.Index < 0 || !ValidStepID(s.Step) || !ValidAction(s.Action) || !stepStatRes[s.Status]:
		return errors.New("recipe step: bad status")
	case s.SHA256 != "" && !ValidHexHash(s.SHA256):
		return errors.New("recipe step: bad sha256")
	case (s.Status == StepFailed) != (s.Error != ""), s.Error != "" && !ValidWord(s.Error):
		return errors.New("recipe step: bad error")
	}
	return nil
}

func (s RecipeStep) check() error {
	switch {
	case !ValidID(s.Machine) || !ValidID(s.Session) || !ValidID(s.Command):
		return errors.New("recipe step: bad id")
	case !ValidRecipeName(s.Recipe) || s.Version < 1 || !ValidHexHash(s.Hash):
		return errors.New("recipe step: bad recipe")
	}
	return s.Status.Check()
}

// SignRecipeStep signs s with the machine key.
func SignRecipeStep(machineKey ed25519.PrivateKey, s RecipeStep) (SignedRecipeStep, error) {
	if err := s.check(); err != nil {
		return SignedRecipeStep{}, err
	}
	sig, err := Sign(machineKey, PurposeRecipeStep, s)
	return SignedRecipeStep{Step: s, Sig: sig}, err
}

// VerifyRecipeStep checks a step report with the machine's pinned key, for the session it was sent
// in.
func VerifyRecipeStep(machinePub ed25519.PublicKey, machine, session string, ss SignedRecipeStep) error {
	s := ss.Step
	if err := s.check(); err != nil {
		return err
	}
	if s.Machine != machine || s.Session != session {
		return errors.New("recipe step: not for this machine and session")
	}
	if err := Verify(machinePub, PurposeRecipeStep, s, ss.Sig); err != nil {
		return fmt.Errorf("recipe step: %w", err)
	}
	return nil
}
