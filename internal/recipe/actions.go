package recipe

import (
	"context"
	"errors"
	"fmt"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Step error words, beside the file errors in files_unix.go.
var (
	errNoAccount       = errors.New("no_account")
	errAccountMismatch = errors.New("account_mismatch")
	errSystem          = errors.New("system")
	errTimeout         = errors.New("timeout")
	errUnitExists      = errors.New("unit_exists")
	// errUnitChanged: the unit file is not what the signed recipe says, just before systemd reads
	// it. Something other than this apply changed it after the step that wrote it.
	errUnitChanged = errors.New("unit_changed")
)

// runState is one apply in progress.
type runState struct {
	e       *Engine
	recipe  *Recipe
	done    int  // the last step a crashed or earlier run of the same hash finished
	changed bool // whether any step of this run changed the machine
	tree    *fileTree
	root    Account
	// files are the fingerprints of the files this recipe wrote, by path (see fileTree.same);
	// dirty is set when one changed and the state must be saved.
	files map[string]string
	dirty bool
	// units are the unit files this run wrote, by unit name, as the signed recipe has them.
	units map[string]unitFile
}

// unitFile is one unit file a unit.put step wrote.
type unitFile struct {
	path string
	want fileState
}

// pinned checks, just before systemd is asked to act on a unit, that its file still holds what
// the signed recipe says. A unit no unit.put of this run wrote is refused (Parse lets no step name
// one).
func (r *runState) pinned(unit string) error {
	u, ok := r.units[unit]
	if !ok {
		return errSystem
	}
	r.e.at("pin")
	return r.tree.verify(u.path, u.want)
}

// begin reads the accounts and unit links afresh and finds the owner of system files, which owns
// the directories file.put walks through.
func (r *runState) begin(ctx context.Context) error {
	if err := r.e.cfg.System.Refresh(ctx); err != nil {
		return err
	}
	root, ok, err := r.e.cfg.System.LookupAccount("root")
	if err != nil || !ok {
		return errors.New("recipe: no root account")
	}
	r.root = root
	r.tree = &fileTree{Root: r.e.cfg.Root, DirUID: root.UID, DirGID: root.GID, hook: r.e.cfg.hook}
	return nil
}

// step runs step i and returns its status. Only a fixed word leaves on failure.
// step runs one step and returns its status, and for a step that failed the real error behind
// its word, for the local log only.
func (r *runState) step(ctx context.Context, i int, s Step, content []byte) (proto.RecipeStepStatus, error) {
	st := proto.RecipeStepStatus{Index: i, Step: s.ID, Action: s.Action}
	changed, sum, err := r.do(ctx, i, s, content)
	// A step that ran out of time fails with "timeout", whatever its last error was: a command
	// killed at the deadline returns its own error, not the context's.
	if ctx.Err() != nil {
		if err == nil {
			err = errTimeout
		} else if !errors.Is(err, errTimeout) {
			err = fmt.Errorf("%w (%v)", errTimeout, err)
		}
	}
	if err != nil {
		st.Status = proto.StepFailed
		st.Error = word(err)
		return st, err
	}
	st.SHA256 = sum
	st.Status = proto.StepUnchanged
	if changed {
		st.Status = proto.StepChanged
		r.changed = true
	}
	return st, nil
}

// word turns an error into its fixed word; anything unexpected becomes "system".
func word(err error) string {
	for _, w := range []error{errSymlink, errNotDirectory, errNotRegular, errUnsafeDir, errMissingParent, errIO,
		errNoAccount, errAccountMismatch, errTimeout, errUnitExists, errUnitChanged, errDownload, errSize, errHash,
		errNoSpace, errArchive, errArchiveBig, errDataInUse, loader.ErrMissing, loader.ErrRefused, loader.ErrTimeout} {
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
		fixed, _ := filePathRoot(r.recipe.OS, r.recipe.Name, f.Path)
		res, err := r.put(f.Path, fixed, fileState{data: content, mode: mode, uid: owner.UID, gid: owner.GID})
		return res.changed, res.hash, err
	case ActFileFetch:
		return r.fetch(ctx, s.Fetch)
	case ActAccountEnsure:
		return r.ensureAccount(ctx, s.Account)
	case ActUnitPut, ActUnitEnable, ActUnitRestart, ActUnitRemove:
		if r.recipe.OS == "darwin" {
			return r.doLaunchd(ctx, i, s, content)
		}
	}
	switch s.Action {
	case ActUnitPut:
		user, err := r.owner(s.Unit.User)
		if err != nil {
			return false, "", err
		}
		if user.UID == 0 {
			return false, "", errAccountMismatch
		}
		// The data directory comes first, so the unit file never names a directory that is not
		// there: systemd refuses to start a unit whose ReadWritePaths= is missing.
		dataChanged := false
		if s.Unit.DataDir {
			dataChanged, err = r.tree.ensureDataDir(dataDir(r.recipe.Name), 1, user.UID, user.GID)
			if err != nil {
				return false, "", err
			}
		}
		p, fixed := unitPath(r.recipe.OS, r.recipe.Name, s.Unit.Name)
		want := fileState{data: content, mode: 0o644, uid: r.root.UID, gid: r.root.GID}
		res, err := r.put(p, fixed, want)
		if err != nil {
			return false, "", err
		}
		res.changed = res.changed || dataChanged
		if r.units == nil {
			r.units = map[string]unitFile{}
		}
		r.units[s.Unit.Name] = unitFile{path: p, want: want}
		// The daemon cannot write /etc/systemd/system; systemd makes the link there itself. A unit
		// of that name that is not this link (a file someone else put there) is left alone.
		linked, err := sys.UnitLinked(s.Unit.Name, p)
		if err != nil {
			return false, "", err
		}
		if !linked {
			if err := r.pinned(s.Unit.Name); err != nil {
				return false, "", err
			}
			r.e.at("link")
			if err := sys.LinkUnit(ctx, p); err != nil {
				return false, "", err
			}
			res.changed = true
		}
		return res.changed, res.hash, nil
	case ActUnitEnable:
		// Reload first, so systemd knows the unit file an earlier step wrote. The file is checked
		// against the recipe before each call that has systemd read it.
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		if err := sys.DaemonReload(ctx); err != nil {
			return false, "", err
		}
		on, err := sys.UnitEnabled(ctx, s.Name)
		if err != nil || on {
			return false, "", err
		}
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		return true, "", sys.EnableUnit(ctx, s.Name)
	case ActUnitRestart:
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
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
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		return true, "", sys.RestartUnit(ctx, s.Name)
	case ActUnitRemove:
		return r.removeUnit(ctx, s.Name)
	}
	return false, "", errSystem
}

// removeUnit stops, disables and unlinks the recipe's unit, deletes its file and has systemd
// reload. Each part checks the machine first and does nothing when it is done already, so a run
// after a crash at any point finishes the job. The data directory and the account stay.
//
// The unit is this recipe's when it is linked to the recipe's file, or when the state still has
// that file's fingerprint: a crash after the link went may leave the unit running. A unit of that
// name linked to anything else is someone else's, and the step fails before anything is touched.
// The state entry goes last, once the unit is seen stopped after the reload, so until then every
// apply stops it again.
func (r *runState) removeUnit(ctx context.Context, name string) (bool, string, error) {
	sys := r.e.cfg.System
	p, _ := unitPath(r.recipe.OS, r.recipe.Name, name)
	linked, err := sys.UnitLinked(name, p)
	if err != nil {
		return false, "", err
	}
	fp, known := r.files[p]
	ours := linked || known
	changed := false
	if ours {
		// Stopped whatever is-active says: a unit waiting to restart after a crash is not active,
		// and systemd would start it again. stop also drops that restart.
		if changed, err = r.stopUnit(ctx, name); err != nil {
			return false, "", err
		}
	}
	if linked {
		// disable reads the file's [Install] section, so the file must be the one this recipe
		// wrote: its fingerprint is the one the state has.
		r.e.at("pin")
		if err := r.tree.matches(p, fp); err != nil {
			return false, "", err
		}
		r.e.at("disable")
		// disable removes the enablement links and the link LinkUnit made.
		if err := sys.DisableUnit(ctx, name); err != nil {
			return false, "", err
		}
		if err := sys.Refresh(ctx); err != nil {
			return false, "", err
		}
		if linked, err = sys.UnitLinked(name, p); err != nil {
			return false, "", err
		}
		if linked {
			return false, "", errSystem
		}
		changed = true
	}
	removed, err := r.tree.remove(p)
	if err != nil {
		return false, "", err
	}
	changed = changed || removed
	r.e.at("reload")
	if err := sys.DaemonReload(ctx); err != nil {
		return false, "", err
	}
	if ours {
		// Once more after the reload: anything that started it after the first stop, before its
		// file went, left it running with no file. Now nothing can start it again.
		again, err := r.stopUnit(ctx, name)
		if err != nil {
			return false, "", err
		}
		changed = changed || again
	}
	if known {
		delete(r.files, p)
		r.dirty = true
	}
	delete(r.units, name)
	return changed, "", nil
}

// stopUnit stops the unit and checks that it is stopped, and reports whether it was not before.
func (r *runState) stopUnit(ctx context.Context, name string) (bool, error) {
	sys := r.e.cfg.System
	was, err := sys.UnitStopped(ctx, name)
	if err != nil {
		return false, err
	}
	r.e.at("stop")
	if err := sys.StopUnit(ctx, name); err != nil {
		return false, err
	}
	stopped, err := sys.UnitStopped(ctx, name)
	if err != nil {
		return false, err
	}
	if !stopped {
		return false, errSystem
	}
	return !was, nil
}

// put writes one file, keeping its fingerprint for the next run.
func (r *runState) put(p string, fixed int, want fileState) (putResult, error) {
	want.known = r.files[p]
	res, err := r.tree.put(p, fixed, want)
	if err != nil {
		return res, err
	}
	if r.files[p] != res.fp {
		r.files[p] = res.fp
		r.dirty = true
	}
	return res, nil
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
