package recipe

import "context"

// doLaunchd runs the unit steps on macOS, where a unit is a launchd job in the system domain: its
// property list, from renderPlist, is /Library/LaunchDaemons/xyz.privatehosting.<unit>.plist,
// which launchd reads at boot.
//
//   - unit.put writes the property list, after disabling the job when this recipe has no
//     fingerprint of it yet, so a new job is not loaded at the next boot before unit.enable.
//   - unit.enable clears that override.
//   - unit.restart unloads the job if it is loaded and loads it again from its file, which starts
//     it; it does nothing when the job runs and nothing changed, as on Linux.
//   - unit.remove disables and unloads the job, deletes its file and checks it is gone.
//
// Each checks the machine first and does only what differs, so a run after a crash at any point
// finishes the job. The file is checked against the signed recipe before each call that has
// launchd read it.
func (r *runState) doLaunchd(ctx context.Context, i int, s Step, content []byte) (bool, string, error) {
	lsys, ok := r.e.cfg.System.(Launchd)
	if !ok {
		return false, "", errSystem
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
		dataChanged := false
		if s.Unit.DataDir {
			dataChanged, err = r.tree.ensureDataDir(dataDir(r.recipe.Name), 1, user.UID, user.GID)
			if err != nil {
				return false, "", err
			}
		}
		p, fixed := unitPath(r.recipe.OS, r.recipe.Name, s.Unit.Name)
		changed := dataChanged
		if _, known := r.files[p]; !known {
			// RunAtLoad is set, so launchd would start a job it finds at boot. A disabled one it
			// does not load. With no fingerprint the file is new, or a crash came before its
			// fingerprint was saved; either way unit.enable has not run for it.
			r.e.at("disable")
			if err := lsys.DisableJob(ctx, jobLabel(s.Unit.Name)); err != nil {
				return false, "", err
			}
		}
		want := fileState{data: content, mode: 0o644, uid: r.root.UID, gid: r.root.GID}
		res, err := r.put(p, fixed, want)
		if err != nil {
			return false, "", err
		}
		if r.units == nil {
			r.units = map[string]unitFile{}
		}
		r.units[s.Unit.Name] = unitFile{path: p, want: want}
		return res.changed || changed, res.hash, nil
	case ActUnitEnable:
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		off, err := lsys.JobDisabled(ctx, jobLabel(s.Name))
		if err != nil || !off {
			return false, "", err
		}
		return true, "", lsys.EnableJob(ctx, jobLabel(s.Name))
	case ActUnitRestart:
		label := jobLabel(s.Name)
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		loaded, running, err := lsys.JobState(ctx, label)
		if err != nil {
			return false, "", err
		}
		if running && !r.changed && i <= r.done {
			return false, "", nil
		}
		if loaded {
			r.e.at("bootout")
			if err := lsys.BootoutJob(ctx, label); err != nil {
				return false, "", err
			}
		}
		// launchd reads the file now: it must be what the recipe says.
		if err := r.pinned(s.Name); err != nil {
			return false, "", err
		}
		p := r.units[s.Name].path
		return true, "", lsys.BootstrapJob(ctx, p)
	case ActUnitRemove:
		return r.removeJob(ctx, lsys, s.Name)
	}
	return false, "", errSystem
}

// removeJob is unit.remove on macOS. The label is in this recipe's own name space
// (xyz.privatehosting.fleet-<recipe>...), so whatever launchd has under it, or the file at its
// path, is this recipe's. The job is disabled before it is unloaded, so a restart of the machine
// half way does not load it from the file again; the file then goes, and the job is checked once
// more, since something may have loaded it again before its file went. The fingerprint goes last.
// The disabled override, the account and the data directory stay.
func (r *runState) removeJob(ctx context.Context, lsys Launchd, name string) (bool, string, error) {
	label := jobLabel(name)
	p, _ := unitPath(r.recipe.OS, r.recipe.Name, name)
	_, known := r.files[p]
	loaded, _, err := lsys.JobState(ctx, label)
	if err != nil {
		return false, "", err
	}
	if known || loaded {
		r.e.at("disable")
		if err := lsys.DisableJob(ctx, label); err != nil {
			return false, "", err
		}
	}
	if loaded {
		r.e.at("stop")
		if err := lsys.BootoutJob(ctx, label); err != nil {
			return false, "", err
		}
	}
	removed, err := r.tree.remove(p)
	if err != nil {
		return false, "", err
	}
	r.e.at("removed")
	again, _, err := lsys.JobState(ctx, label)
	if err != nil {
		return false, "", err
	}
	if again {
		if err := lsys.BootoutJob(ctx, label); err != nil {
			return false, "", err
		}
	}
	if known {
		delete(r.files, p)
		r.dirty = true
	}
	delete(r.units, name)
	return loaded || removed || again, "", nil
}
