package recipe

import (
	"context"
	"errors"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Step error words, beside the file errors in files_unix.go.
var (
	errNoAccount       = errors.New("no_account")
	errAccountMismatch = errors.New("account_mismatch")
	errSystem          = errors.New("system")
	errTimeout         = errors.New("timeout")
)

// runState is one apply in progress.
type runState struct {
	e       *Engine
	recipe  *Recipe
	done    int  // the last step a crashed or earlier run of the same hash finished
	changed bool // whether any step of this run changed the machine
	tree    *fileTree
	root    Account
}

// begin finds the owner of system files, which owns the directories file.put walks through.
func (r *runState) begin() error {
	root, ok, err := r.e.cfg.System.LookupAccount("root")
	if err != nil || !ok {
		return errors.New("recipe: no root account")
	}
	r.root = root
	r.tree = &fileTree{Root: r.e.cfg.Root, DirUID: root.UID, DirGID: root.GID, hook: r.e.cfg.hook}
	return nil
}

// step runs step i and returns its status. Only a fixed word leaves on failure.
func (r *runState) step(ctx context.Context, i int, s Step, content []byte) proto.RecipeStepStatus {
	st := proto.RecipeStepStatus{Index: i, Step: s.ID, Action: s.Action}
	changed, sum, err := r.do(ctx, i, s, content)
	if err == nil && ctx.Err() != nil {
		err = errTimeout
	}
	if err != nil {
		st.Status = proto.StepFailed
		st.Error = word(err)
		return st
	}
	st.SHA256 = sum
	st.Status = proto.StepUnchanged
	if changed {
		st.Status = proto.StepChanged
		r.changed = true
	}
	return st
}

// word turns an error into its fixed word; anything unexpected becomes "system".
func word(err error) string {
	for _, w := range []error{errSymlink, errNotDirectory, errNotRegular, errUnsafeDir, errMissingParent, errIO,
		errNoAccount, errAccountMismatch, errTimeout} {
		if errors.Is(err, w) {
			return w.Error()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errTimeout.Error()
	}
	return errSystem.Error()
}

func (r *runState) do(ctx context.Context, i int, s Step, content []byte) (bool, string, error) {
	sys := r.e.cfg.System
	switch s.Action {
	case ActFilePut:
		f := s.File
		owner, err := r.owner(f.Owner)
		if err != nil {
			return false, "", err
		}
		mode, _ := parseMode(f.Mode)
		fixed, _ := filePathRoot(r.recipe.Name, f.Path)
		return r.tree.put(f.Path, fixed, fileState{data: content, mode: mode, uid: owner.UID, gid: owner.GID})
	case ActAccountEnsure:
		return r.ensureAccount(ctx, s.Account)
	case ActUnitPut:
		user, err := r.owner(s.Unit.User)
		if err != nil {
			return false, "", err
		}
		if user.UID == 0 {
			return false, "", errAccountMismatch
		}
		p, fixed := unitPath(s.Unit.Name)
		return r.tree.put(p, fixed, fileState{data: content, mode: 0o644, uid: r.root.UID, gid: r.root.GID})
	case ActUnitEnable:
		// Reload first, so systemd knows the unit file an earlier step wrote.
		if err := sys.DaemonReload(ctx); err != nil {
			return false, "", err
		}
		on, err := sys.UnitEnabled(ctx, s.Name)
		if err != nil || on {
			return false, "", err
		}
		return true, "", sys.EnableUnit(ctx, s.Name)
	case ActUnitRestart:
		active, err := sys.UnitActive(ctx, s.Name)
		if err != nil {
			return false, "", err
		}
		if active && !r.changed && i <= r.done {
			return false, "", nil
		}
		if err := sys.DaemonReload(ctx); err != nil {
			return false, "", err
		}
		return true, "", sys.RestartUnit(ctx, s.Name)
	}
	return false, "", errSystem
}

// owner resolves a file owner or unit user: root, or an account an earlier step ensured.
func (r *runState) owner(name string) (Account, error) {
	if name == "root" {
		return r.root, nil
	}
	a, ok, err := r.e.cfg.System.LookupAccount(name)
	if err != nil {
		return Account{}, err
	}
	if !ok {
		return Account{}, errNoAccount
	}
	if err := r.checkAccount(a, ""); err != nil {
		return Account{}, err
	}
	return a, nil
}

// checkAccount reports whether a is an account this package would have made: not root, its own
// primary group, no login, no other group, and (when home is set) that home.
func (r *runState) checkAccount(a Account, home string) error {
	if a.UID == 0 || a.GID == 0 || a.Group != a.Name || !r.e.cfg.System.NologinShell(a.Shell) ||
		len(a.Groups) != 0 || (home != "" && a.Home != home) {
		return errAccountMismatch
	}
	return nil
}

// ensureAccount makes the account if it is missing. An account of that name that is not as the
// recipe says is never changed: the step fails instead.
func (r *runState) ensureAccount(ctx context.Context, spec *AccountSpec) (bool, string, error) {
	sys := r.e.cfg.System
	a, ok, err := sys.LookupAccount(spec.Name)
	if err != nil {
		return false, "", err
	}
	if ok {
		return false, "", r.checkAccount(a, spec.Home)
	}
	if err := sys.CreateAccount(ctx, spec.Name, spec.Home); err != nil {
		return false, "", err
	}
	r.e.at("account")
	a, ok, err = sys.LookupAccount(spec.Name)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, "", errNoAccount
	}
	return true, "", r.checkAccount(a, spec.Home)
}
