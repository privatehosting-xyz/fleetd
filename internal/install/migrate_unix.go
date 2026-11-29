//go:build unix

package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// A state directory written by an older fleetd belongs to its daemon user (OldUser); the
// root daemon trusts only root's files. migrateState moves it to root in place, keeping the
// machine key and the enrollment, so the machine stays the same one in Fleet.
//
// Nothing is followed and nothing is trusted that the old user could have put there: the directory
// and every file in it must be root's or the old user's, every name must be one the daemon writes,
// and the files the root daemon alone writes must already be root's. The directory is then given
// to root and closed to everyone else, so the old user can change nothing in it from then on, and
// checked again. Each file not yet root's is copied to a new root-owned file that is renamed over
// it: a new inode, so a descriptor or a hard link the old user kept reaches only the old copy.
// Each step can be run again, so a move that stops part way is finished by running install again.

// stateNames are the files a state directory may hold that the old daemon user wrote.
var stateNames = []string{state.KeyFile, state.PendingFile, state.StateFile}

// rootNames are the files only the root daemon writes, which must be root's already.
var rootNames = []string{state.RecipeFile, state.RecipeLock, state.ModelFile, state.ModelLock, state.LedgerFile, state.LedgerLock}

// rootDirs are the folders only the root daemon or install makes: the model staging folder and
// the update job's exchange directory. Each must be a real directory (not a link), root's, mode
// 0700. Its contents are left as they are: staged blobs and update files are checked again before
// use (opened without following links), and a crash's leftovers are removed by whoever made them,
// so install neither reads nor changes anything inside it.
var rootDirs = []string{state.ModelStaging, ExchangeName}

// maxStateFile caps a file migrateState copies; the daemon reads none larger.
const maxStateFile = 16 << 10

// maxModelStateFile caps models.json, which holds a signed model list (state.maxModelFileBytes).
const maxModelStateFile = 128 << 10

// copyLimit is the most migrateState copies of the state file name.
func copyLimit(name string) int {
	if name == state.ModelFile {
		return maxModelStateFile
	}
	return maxStateFile
}

// migrateHook is called after each step of migrateState that changes something. Tests make it
// fail to stop a move part way, as a kill would.
var migrateHook = func(step string) error { return nil }

type stateEntry struct {
	name string
	fi   fs.FileInfo
	temp bool // a temporary file of an atomic write that did not finish
}

// oldUID is the uid of the older installs' daemon user, or -1 when there is none (or it is root,
// which is then simply trusted).
func (o *Options) oldUID() int {
	if o.Layout.OldUser == "" {
		return -1
	}
	uid, _, err := o.lookup(o.Layout.OldUser)
	if err != nil || uid == 0 || uid == o.trustedUID() {
		return -1
	}
	return uid
}

// stateOwnerOK reports whether a file in the state directory may be taken over: root's, or the
// old daemon user's when old is not -1.
func (o *Options) stateOwnerOK(fi fs.FileInfo, old int) bool {
	uid, _ := owner(fi)
	return uid == o.trustedUID() || (old >= 0 && uid == old)
}

// checkStateDir checks the state directory itself and returns its information.
func (o *Options) checkStateDir(old int) (fs.FileInfo, error) {
	p := o.Layout.StateDir
	fi, err := os.Lstat(o.path(p))
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("install: %s is not a directory; fleetd will not use it", p)
	}
	if !o.stateOwnerOK(fi, old) {
		uid, _ := owner(fi)
		return nil, fmt.Errorf("install: %s is owned by uid %d, neither root nor %s; fleetd will not use it", p, uid, o.Layout.OldUser)
	}
	// A mount point is refused: what is mounted there, and whether it stays, is not install's to
	// say, and the daemon's sandbox binds the directory, not what is mounted on it.
	mounted, err := o.stateMounted(fi)
	if err != nil {
		return nil, fmt.Errorf("install: checking whether %s is a mount point: %w", p, err)
	}
	if mounted {
		return nil, fmt.Errorf("install: %s is a mount point; fleetd will not use it", p)
	}
	return fi, nil
}

// stateMounted reports whether the state directory fi describes is a mount point: on another
// device than its parent, or listed as one by the kernel.
func (o *Options) stateMounted(fi fs.FileInfo) (bool, error) {
	full := o.path(o.Layout.StateDir)
	pfi, err := os.Stat(filepath.Dir(full))
	if err != nil {
		return false, err
	}
	if devOf(fi) != devOf(pfi) {
		return true, nil
	}
	return isMountPoint(full)
}

func devOf(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev)
	}
	return 0
}

// stateEntries checks every entry of the state directory and returns them.
func (o *Options) stateEntries(old int) ([]stateEntry, error) {
	p := o.Layout.StateDir
	full := o.path(p)
	list, err := os.ReadDir(full)
	if err != nil {
		return nil, err
	}
	var out []stateEntry
	for _, de := range list {
		name := de.Name()
		e := stateEntry{name: name}
		base := name
		if n, ok := tempOf(name); ok {
			e.temp, base = true, n
		}
		refuse := func(why string) error {
			return fmt.Errorf("install: %s/%s %s; fleetd will not move a state directory it cannot account for, so move that away and run install again", p, name, why)
		}
		if !slices.Contains(stateNames, base) && !slices.Contains(rootNames, base) && !slices.Contains(rootDirs, base) {
			return nil, refuse("is not a file fleetd writes")
		}
		if e.fi, err = os.Lstat(filepath.Join(full, name)); err != nil {
			return nil, err
		}
		if slices.Contains(rootDirs, base) {
			uid, _ := owner(e.fi)
			if e.temp || e.fi.Mode()&fs.ModeSymlink != 0 || !e.fi.IsDir() || uid != o.trustedUID() || e.fi.Mode().Perm() != 0o700 {
				return nil, refuse("is not a real directory owned by root with mode 0700, which only the root daemon makes")
			}
			out = append(out, e)
			continue
		}
		if !e.fi.Mode().IsRegular() {
			return nil, refuse("is not a regular file")
		}
		uid, _ := owner(e.fi)
		switch {
		case uid == o.trustedUID() && linkCount(e.fi) > 1:
			// A root file with another name elsewhere: the daemon would trust whatever that other
			// name is, which may not be fleetd's.
			return nil, refuse("is root's and has another name (a hard link)")
		case slices.Contains(rootNames, base) && uid != o.trustedUID():
			return nil, refuse(fmt.Sprintf("is owned by uid %d, but only the root daemon writes it", uid))
		case !o.stateOwnerOK(e.fi, old):
			return nil, refuse(fmt.Sprintf("is owned by uid %d, neither root nor %s", uid, o.Layout.OldUser))
		}
		out = append(out, e)
	}
	return out, nil
}

// tempOf returns the file a temporary name such as ".state.json.tmp-123" belongs to.
func tempOf(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, ".")
	if !ok {
		return "", false
	}
	base, _, ok := strings.Cut(rest, ".tmp-")
	return base, ok && base != ""
}

// planMigrate checks the state directory and everything in it, changing nothing. It returns false
// when there is no state directory yet.
func (o *Options) planMigrate() (bool, error) {
	old := o.oldUID()
	if _, err := o.checkStateDir(old); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	_, err := o.stateEntries(old)
	return true, err
}

// migrateState makes the state directory, or moves the one there to root (see the top of this
// file).
func (o *Options) migrateState() error {
	l := o.Layout
	there, err := o.planMigrate()
	if err != nil {
		return err
	}
	if !there {
		if err := o.mkdir(l.StateDir, 0o700, "root"); err != nil || o.DryRun {
			return err
		}
		// A new directory takes the default ACL of its parent, if it has one.
		d, err := os.OpenFile(o.path(l.StateDir), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer d.Close()
		return stripACL(d)
	}
	if err := o.parents(filepath.Dir(l.StateDir), filepath.Base(l.StateDir)); err != nil {
		return err
	}
	o.say("  move  %s to root, keeping the machine key and enrollment", l.StateDir)
	if o.DryRun {
		return nil
	}
	old := o.oldUID()
	full := o.path(l.StateDir)
	fi, err := o.checkStateDir(old)
	if err != nil {
		return err
	}
	d, err := os.OpenFile(full, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("install: opening %s: %w", l.StateDir, err)
	}
	defer d.Close()
	dfi, err := d.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(fi, dfi) || !o.stateOwnerOK(dfi, old) {
		return fmt.Errorf("install: %s changed while install looked at it; run install again", l.StateDir)
	}
	// Locked: from here on only root can add, remove or open anything in it.
	if err := o.fchown(d, "root"); err != nil {
		return err
	}
	if err := d.Chmod(0o700); err != nil {
		return err
	}
	// No ACL may let anyone else in, nor give the files made in it from now on an ACL.
	if err := stripACL(d); err != nil {
		return fmt.Errorf("install: removing the ACL of %s: %w", l.StateDir, err)
	}
	if err := d.Sync(); err != nil {
		return err
	}
	if err := migrateHook("locked"); err != nil {
		return err
	}
	// Checked again: the old user could have changed the entries until the lock.
	entries, err := o.stateEntries(old)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.temp {
			continue
		}
		if err := os.Remove(filepath.Join(full, e.name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := d.Sync(); err != nil {
		return err
	}
	for _, e := range entries {
		if e.temp {
			continue
		}
		if e.fi.IsDir() {
			// Root's already (checked above); only its ACL is removed, nothing inside is touched.
			if err := o.stripFileACL(full, e); err != nil {
				return fmt.Errorf("install: removing the ACL of %s/%s: %w", l.StateDir, e.name, err)
			}
			continue
		}
		if uid, _ := owner(e.fi); uid == o.trustedUID() && e.fi.Mode().Perm() == 0o600 && linkCount(e.fi) == 1 {
			// Kept as it is, but with no ACL.
			if err := o.stripFileACL(full, e); err != nil {
				return fmt.Errorf("install: removing the ACL of %s/%s: %w", l.StateDir, e.name, err)
			}
			continue
		}
		if err := o.copyToRoot(d, full, e); err != nil {
			return fmt.Errorf("install: moving %s/%s to root: %w", l.StateDir, e.name, err)
		}
		if err := migrateHook("moved " + e.name); err != nil {
			return err
		}
	}
	return nil
}

// copyToRoot replaces the file e in the locked state directory with a root-owned 0600 copy.
func (o *Options) copyToRoot(d *os.File, full string, e stateEntry) error {
	p := filepath.Join(full, e.name)
	data, err := readNoFollow(p, e.fi, copyLimit(e.name))
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(full, "."+e.name+".tmp-migrate")
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpPath)
		}
	}()
	if err := o.fchown(tmp, "root"); err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		return err
	}
	ok = true
	return d.Sync()
}

// stripFileACL removes any ACL from the file e of the locked state directory.
func (o *Options) stripFileACL(full string, e stateEntry) error {
	p := filepath.Join(full, e.name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(e.fi, ffi) {
		return errors.New("changed while install looked at it")
	}
	return stripACL(f)
}

// readNoFollow reads the regular file p, which must still be the file fi describes, without
// following a link and without blocking on a FIFO.
func readNoFollow(p string, fi fs.FileInfo, limit int) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() || (fi != nil && !os.SameFile(fi, ffi)) {
		return nil, errors.New("changed while install read it")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("too large")
	}
	return data, nil
}

// readStateFile reads a file of the state directory after checking the directory and the file
// as migrateState does: no links, owned by root or, when old is not -1, by the old daemon user.
func (o *Options) readStateFile(name string, old int) ([]byte, error) {
	if _, err := o.checkStateDir(old); err != nil {
		return nil, err
	}
	p := filepath.Join(o.path(o.Layout.StateDir), name)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("install: %s/%s is not a regular file", o.Layout.StateDir, name)
	}
	if !o.stateOwnerOK(fi, old) {
		uid, _ := owner(fi)
		return nil, fmt.Errorf("install: %s/%s is owned by uid %d, neither root nor %s", o.Layout.StateDir, name, uid, o.Layout.OldUser)
	}
	data, err := readNoFollow(p, fi, maxStateFile)
	if err != nil {
		return nil, fmt.Errorf("install: %s/%s: %w", o.Layout.StateDir, name, err)
	}
	return data, nil
}

// existingEnrollment returns the enrollment in the state directory, or nil when there is none: a
// fresh machine, or an install that stopped before enrollment finished.
func (o *Options) existingEnrollment() (*state.Enrollment, error) {
	data, err := o.readStateFile(state.StateFile, o.oldUID())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil && o.DryRun:
		o.say("  note  cannot tell whether this machine is enrolled (%v)", err)
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("install: checking for an enrollment: %w", err)
	}
	enr, err := state.ParseEnrollment(data)
	if err != nil {
		return nil, fmt.Errorf("install: %s holds an enrollment fleetd cannot read (%v); run fleetd uninstall first, then install with a new code", o.Layout.StateDir, err)
	}
	return enr, nil
}
