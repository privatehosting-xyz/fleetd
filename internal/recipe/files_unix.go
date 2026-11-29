//go:build unix

package recipe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

// File errors. Each maps to a fixed word in a step's status.
var (
	errSymlink       = errors.New("symlink")
	errNotDirectory  = errors.New("not_directory")
	errNotRegular    = errors.New("not_regular")
	errUnsafeDir     = errors.New("unsafe_directory")
	errMissingParent = errors.New("missing_parent")
	errIO            = errors.New("io")
	// errDataInUse: the data directory is there already, holds something and is not the
	// account's, as one an older daemon or another recipe step filled may be. It is not given to
	// the account, which would hand it files it never had.
	errDataInUse = errors.New("data_in_use")
)

// fileTree writes files under Root (the real "/" in the daemon, a temporary directory in tests),
// walking every path one component at a time with openat and O_NOFOLLOW, so no symbolic link is
// followed anywhere in a path.
type fileTree struct {
	Root string
	// DirUID and DirGID own the directories it makes, and must own every directory it walks
	// through: root in the daemon.
	DirUID, DirGID int
	hook           func(point string)
}

func (t *fileTree) at(point string) {
	if t.hook != nil {
		t.hook(point)
	}
}

// fileState is what a put wants at the path.
type fileState struct {
	data     []byte
	mode     uint32
	uid, gid int
	// size, when above 0, is the length of a file whose content is not in data (file.fetch); ctx
	// then bounds the reading of it.
	size int64
	ctx  context.Context
	// known is the fingerprint the last put of this path recorded, or "". It stands in for the
	// content when the daemon may not read the file (see same).
	known string
}

// putResult is what a put did.
type putResult struct {
	changed bool
	hash    string // SHA-256 of the file now at the path
	fp      string // its fingerprint, to keep for the next put
}

// put makes p hold want, atomically: a temporary file in the same directory, written, moded,
// owned and synced, then renamed over p, then the directory synced. The first fixed components of
// p must exist; later missing directories are made, mode 0755, owned by DirUID:DirGID.
func (t *fileTree) put(p string, fixed int, want fileState) (putResult, error) {
	sum := sha256.Sum256(want.data)
	hash := hex.EncodeToString(sum[:])
	dir, name, changed, err := t.walkParent(p, fixed, true)
	if err != nil {
		return putResult{}, err
	}
	defer unix.Close(dir)
	fp, err := t.same(dir, name, want, sum)
	if err != nil {
		return putResult{}, err
	}
	if fp != "" {
		return putResult{changed: changed, hash: hash, fp: fp}, nil
	}
	if fp, err = t.replace(dir, name, want, sum); err != nil {
		return putResult{}, err
	}
	return putResult{changed: true, hash: hash, fp: fp}, nil
}

// walkParent opens the directory that holds p's last component, walking from Root one component
// at a time as openDir does, and returns it with that last component. With create set, a missing
// directory past the first fixed components is made; made reports whether one was.
func (t *fileTree) walkParent(p string, fixed int, create bool) (dir int, name string, made bool, err error) {
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(comps) < 2 || (create && fixed >= len(comps)) {
		return -1, "", false, errMissingParent
	}
	dir, err = unix.Open(t.Root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", false, errIO
	}
	for i, c := range comps[:len(comps)-1] {
		next, m, err := t.openDir(dir, c, create && i >= fixed)
		unix.Close(dir)
		if err != nil {
			return -1, "", false, err
		}
		dir = next
		made = made || m
	}
	return dir, comps[len(comps)-1], made, nil
}

// verify reports whether p holds want now, without changing anything: no directory is made and
// nothing written. Every directory on the way is checked as put checks it. A path that does not
// hold want is errUnitChanged; one that cannot be walked is the error put would give.
func (t *fileTree) verify(p string, want fileState) error {
	sum := sha256.Sum256(want.data)
	dir, name, _, err := t.walkParent(p, 0, false)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fp, err := t.same(dir, name, want, sum)
	if err != nil {
		return err
	}
	if fp == "" {
		return errUnitChanged
	}
	return nil
}

// fingerprintRe matches what fingerprint returns.
var fingerprintRe = regexp.MustCompile(`^[0-9]{1,20}:[0-9]{1,20}:-?[0-9]{1,20}\.[0-9]{9}:[0-9]{1,20}:[0-7]{1,6}:[0-9]{1,10}:[0-9]{1,10}:[0-9a-f]{64}$`)

// fingerprint names one version of a file: its device, inode, change time, size, mode and owner,
// and the SHA-256 of what was written to it. Any write, chmod, chown or rename of the file sets a
// new change time, and only the kernel sets it, so a file with the same fingerprint still holds
// what was written.
func fingerprint(st *unix.Stat_t, sum [32]byte) string {
	return fmt.Sprintf("%d:%d:%d.%09d:%d:%o:%d:%d:%x", uint64(st.Dev), uint64(st.Ino), int64(st.Ctim.Sec), int64(st.Ctim.Nsec), st.Size,
		uint32(st.Mode)&0o7777, st.Uid, st.Gid, sum)
}

// openDir opens the directory c in dir without following a link. If it is missing and create is
// set, it makes it. An existing directory is used as it is, never changed: it must be owned by
// DirUID and not writable by group or others, or it is refused, because whoever controls it could
// swap what lies below. Only the mode bits are checked: on macOS an ACL entry on the directory could
// still let another user write in it. fleetd adds none, and only root can add one to a directory
// that is root's.
func (t *fileTree) openDir(dir int, c string, create bool) (int, bool, error) {
	made := false
	fd, err := unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		if !create {
			return -1, false, errMissingParent
		}
		if err := t.mkdir(dir, c); err != nil {
			return -1, false, err
		}
		made = true
		fd, err = unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return -1, false, classify(dir, c)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, false, errIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		unix.Close(fd)
		return -1, false, errNotDirectory
	}
	if int(st.Uid) != t.DirUID || st.Mode&0o022 != 0 {
		unix.Close(fd)
		return -1, false, errUnsafeDir
	}
	return fd, made, nil
}

// mkdir makes the directory c in dir, mode 0755 and owned by DirUID:DirGID, atomically: it is made
// and set up under a temporary name, then renamed into place, so c never exists half set up. A
// temporary directory left by a crash is removed first.
func (t *fileTree) mkdir(dir int, c string) error {
	return t.mkdirAs(dir, c, 0o755, t.DirUID, t.DirGID)
}

// mkdirAs is mkdir with the mode and owner given.
func (t *fileTree) mkdirAs(dir int, c string, mode uint32, uid, gid int) error {
	tmp := "." + c + ".fleet-dir"
	if err := unix.Unlinkat(dir, tmp, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return errIO
	}
	t.at("mkdir")
	if err := unix.Mkdirat(dir, tmp, 0o700); err != nil {
		return errIO
	}
	fail := func() error {
		unix.Unlinkat(dir, tmp, unix.AT_REMOVEDIR)
		return errIO
	}
	fd, err := unix.Openat(dir, tmp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail()
	}
	// Mode first, while the directory is still the daemon's own, then owner, as in replace: the
	// daemon has no CAP_FOWNER.
	err = unix.Fchmod(fd, mode)
	if err == nil {
		err = unix.Fchown(fd, uid, gid)
	}
	if err == nil {
		err = syncDir(fd)
	}
	unix.Close(fd)
	if err != nil {
		return fail()
	}
	t.at("mkdir-rename")
	// The rename never replaces a name that appeared meanwhile; the caller then opens and checks
	// what is there.
	if err := renameNoReplace(dir, tmp, c); err != nil {
		fail()
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return errIO
	}
	if syncDir(dir) != nil {
		return errIO
	}
	return nil
}

// classify says why an openat of c in dir failed.
func classify(dir int, c string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, c, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errIO
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return errSymlink
	case unix.S_IFDIR:
		return errIO
	}
	return errNotDirectory
}

// same returns the fingerprint of name in dir if it is already a regular file with want's bytes,
// owner and mode, and "" if it must be written.
//
// The daemon has no CAP_DAC_OVERRIDE, so it cannot read a file it gave to an account with a mode
// that does not let others read. Such a file is taken to be unchanged when its fingerprint is the
// one the last put recorded for the same bytes; with no fingerprint (a crash between the write
// and the state save, or state from before) it is written again.
func (t *fileTree) same(dir int, name string, want fileState, sum [32]byte) (string, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return "", nil
	}
	if err != nil {
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return "", errIO
		}
		switch {
		case st.Mode&unix.S_IFMT == unix.S_IFLNK:
			return "", errSymlink
		case st.Mode&unix.S_IFMT != unix.S_IFREG:
			return "", errNotRegular
		case !errors.Is(err, unix.EACCES):
			return "", errIO
		}
		if fp := fingerprint(&st, sum); want.known != "" && fp == want.known && t.sameMeta(&st, want) {
			return fp, nil
		}
		return "", nil
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", errIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", errNotRegular
	}
	if !t.sameMeta(&st, want) {
		return "", nil
	}
	h := sha256.New()
	var src io.Reader = f
	if want.ctx != nil {
		src = ctxReader{want.ctx, f}
	}
	if _, err := io.Copy(h, io.LimitReader(src, want.length()+1)); err != nil {
		return "", errIO
	}
	if [32]byte(h.Sum(nil)) != sum {
		return "", nil
	}
	return fingerprint(&st, sum), nil
}

// sameMeta reports whether st has want's owner, mode and size.
func (t *fileTree) sameMeta(st *unix.Stat_t, want fileState) bool {
	return int(st.Uid) == want.uid && int(st.Gid) == want.gid && uint32(st.Mode)&0o7777 == want.mode &&
		st.Size == want.length()
}

// length is the size the file must have.
func (w fileState) length() int64 {
	if w.size > 0 {
		return w.size
	}
	return int64(len(w.data))
}

// ctxReader stops reading once its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// replace writes want to a temporary name in dir and renames it over name. It returns the new
// file's fingerprint.
func (t *fileTree) replace(dir int, name string, want fileState, sum [32]byte) (string, error) {
	tmp := "." + name + ".fleet-tmp"
	if err := unix.Unlinkat(dir, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return "", errIO
	}
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", errIO
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	// On an error the temporary file is removed. After a crash it is left, and the next put
	// removes it first.
	fail := func() (string, error) {
		unix.Unlinkat(dir, tmp, 0)
		return "", errIO
	}
	t.at("write")
	if _, err := f.Write(want.data); err != nil {
		return fail()
	}
	// Mode first, while the file is still the daemon's own: without CAP_FOWNER it may not chmod a
	// file once it belongs to an account. The mode never has a setuid or setgid bit (parseMode),
	// so the chown, which would clear those, changes no mode bit.
	if unix.Fchmod(fd, want.mode) != nil || unix.Fchown(fd, want.uid, want.gid) != nil || f.Sync() != nil {
		return fail()
	}
	t.at("rename")
	if err := unix.Renameat(dir, tmp, dir, name); err != nil {
		return fail()
	}
	t.at("dirsync")
	if syncDir(dir) != nil {
		return "", errIO
	}
	// Taken through the descriptor after the rename, which sets the change time.
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return "", errIO
	}
	return fingerprint(&st, sum), nil
}

// dataMode is the mode of a recipe's data directory.
const dataMode = 0o700

// ensureDataDir makes p a directory owned by uid:gid with mode 0700, and reports whether it
// changed anything. The first fixed components of p must exist; missing directories above it are
// made as put makes them. A missing p is made as mkdir makes a directory, under a temporary name
// and renamed into place. Anything at p that is not a directory (a symbolic link among them) is
// refused and left alone. An existing directory gets its owner and mode back if they differ; what
// it holds is never looked at, as it belongs to the service.
//
// The daemon cannot open a directory of another owner with mode 0700 (it has no
// CAP_DAC_READ_SEARCH), so p is changed by name in its parent. The parent was opened without
// following a link and checked to be root's and not writable by group or others, so only root can
// put something else at that name between the check and the change.
func (t *fileTree) ensureDataDir(p string, fixed, uid, gid int) (bool, error) {
	dir, name, changed, err := t.walkParent(p, fixed, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(dir)
	var st unix.Stat_t
	err = unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if err := t.mkdirAs(dir, name, dataMode, uid, gid); err != nil {
			return false, err
		}
		changed = true
		err = unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	}
	if err != nil {
		return false, errIO
	}
	if err := dataDirKind(&st); err != nil {
		return false, err
	}
	if int(st.Uid) == uid && int(st.Gid) == gid && st.Mode&0o7777 == dataMode {
		return changed, nil
	}
	// A directory that is not the account's is given to it only when it is empty. One that is
	// root's with the account's group is the account's on the way (see below), not one to refuse.
	if int(st.Uid) != uid && (int(st.Uid) != t.DirUID || int(st.Gid) != gid || gid == t.DirGID) {
		if err := t.emptyDir(dir, name); err != nil {
			return false, err
		}
	}
	// Without CAP_FOWNER the daemon may chmod only its own directory: it takes the directory
	// back (root's, with the account's group), sets the mode and then gives it to the account. A
	// crash on the way leaves it root's with the account's group, with its old mode or 0700; the
	// next apply sees that and finishes the job.
	t.at("datadir")
	if unix.Fchownat(dir, name, t.DirUID, gid, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false, errIO
	}
	t.at("datadir-mode")
	// fchmodat follows a link (Linux takes no AT_SYMLINK_NOFOLLOW there), so the name is checked
	// to be a directory again first.
	if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false, errIO
	}
	if err := dataDirKind(&st); err != nil {
		return false, err
	}
	if unix.Fchmodat(dir, name, dataMode, 0) != nil ||
		unix.Fchownat(dir, name, uid, gid, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false, errIO
	}
	if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false, errIO
	}
	if err := dataDirKind(&st); err != nil {
		return false, err
	}
	if int(st.Uid) != uid || int(st.Gid) != gid || st.Mode&0o7777 != dataMode {
		return false, errIO
	}
	return true, nil
}

// emptyDir checks that the directory name in dir holds nothing, and is errDataInUse when it
// holds something or cannot be read (the daemon cannot list a directory of another owner's that
// does not let others read it).
func (t *fileTree) emptyDir(dir int, name string) error {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.EACCES):
		return errDataInUse
	case errors.Is(err, unix.ELOOP):
		return errSymlink
	case errors.Is(err, unix.ENOTDIR):
		return errNotDirectory
	case err != nil:
		return errIO
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	switch names, err := f.Readdirnames(1); {
	case len(names) > 0:
		return errDataInUse
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return errIO
	}
	return nil
}

// matches reports whether the file p is the one whose fingerprint is fp, and is errUnitChanged
// when it is not, or when fp is "". A missing p matches: nothing is there to read.
func (t *fileTree) matches(p, fp string) error {
	dir, name, _, err := t.walkParent(p, 0, false)
	if errors.Is(err, errMissingParent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil
	case errors.Is(err, unix.ELOOP):
		return errSymlink
	case err != nil:
		return errIO
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return errIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errNotRegular
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, st.Size)); err != nil {
		return errIO
	}
	sum := [32]byte(h.Sum(nil))
	// Stat again after the read: a write while it read would have set a new change time.
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return errIO
	}
	if fp == "" || fingerprint(&st, sum) != fp || fingerprint(&after, sum) != fp {
		return errUnitChanged
	}
	return nil
}

// dataDirKind refuses anything but a directory.
func dataDirKind(st *unix.Stat_t) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return nil
	case unix.S_IFLNK:
		return errSymlink
	}
	return errNotDirectory
}

// remove deletes the file p, and the temporary file a crash in put may have left beside it, and
// reports whether p was there. A missing p, or a missing directory on the way, is no error: the
// file is gone already. Every directory on the way is checked as put checks it. A directory at p
// is refused; a link is removed itself, never followed.
func (t *fileTree) remove(p string) (bool, error) {
	dir, name, _, err := t.walkParent(p, 0, false)
	if errors.Is(err, errMissingParent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(dir)
	if err := unix.Unlinkat(dir, "."+name+".fleet-tmp", 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, errIO
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return false, nil
	case err != nil:
		return false, errIO
	case st.Mode&unix.S_IFMT == unix.S_IFDIR:
		return false, errNotRegular
	}
	t.at("unlink")
	if err := unix.Unlinkat(dir, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, errIO
	}
	if syncDir(dir) != nil {
		return false, errIO
	}
	return true, nil
}
