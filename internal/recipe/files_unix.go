//go:build unix

package recipe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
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
}

// put makes p hold want, atomically: a temporary file in the same directory, written, owned,
// moded and synced, then renamed over p, then the directory synced. The first fixed components of
// p must exist; later missing directories are made, mode 0755, owned by DirUID:DirGID. It returns
// whether anything changed and the SHA-256 of the file now at p.
func (t *fileTree) put(p string, fixed int, want fileState) (bool, string, error) {
	sum := sha256.Sum256(want.data)
	hash := hex.EncodeToString(sum[:])
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(comps) < 2 || fixed >= len(comps) {
		return false, "", errMissingParent
	}
	dir, err := unix.Open(t.Root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, "", errIO
	}
	defer func() { unix.Close(dir) }()
	changed := false
	for i, c := range comps[:len(comps)-1] {
		next, made, err := t.openDir(dir, c, i >= fixed)
		if err != nil {
			return false, "", err
		}
		unix.Close(dir)
		dir = next
		changed = changed || made
	}
	name := comps[len(comps)-1]
	same, err := t.same(dir, name, want, sum)
	if err != nil {
		return false, "", err
	}
	if same {
		return changed, hash, nil
	}
	if err := t.replace(dir, name, want); err != nil {
		return false, "", err
	}
	return true, hash, nil
}

// openDir opens the directory c in dir without following a link. If it is missing and create is
// set, it makes it. An existing directory is used as it is, never changed: it must be owned by
// DirUID and not writable by group or others, or it is refused, because whoever controls it could
// swap what lies below.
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
	// Owner first, then mode: a chown may clear mode bits.
	err = unix.Fchown(fd, t.DirUID, t.DirGID)
	if err == nil {
		err = unix.Fchmod(fd, 0o755)
	}
	if err == nil {
		err = unix.Fsync(fd)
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
	if unix.Fsync(dir) != nil {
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

// same reports whether name in dir is already a regular file with want's bytes, owner and mode.
func (t *fileTree) same(dir int, name string, want fileState, sum [32]byte) (bool, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return false, errSymlink
		}
		return false, errIO
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, errIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, errNotRegular
	}
	if int(st.Uid) != want.uid || int(st.Gid) != want.gid || uint32(st.Mode)&0o7777 != want.mode || st.Size != int64(len(want.data)) {
		return false, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, int64(len(want.data))+1)); err != nil {
		return false, errIO
	}
	return [32]byte(h.Sum(nil)) == sum, nil
}

// replace writes want to a temporary name in dir and renames it over name.
func (t *fileTree) replace(dir int, name string, want fileState) error {
	tmp := "." + name + ".fleet-tmp"
	if err := unix.Unlinkat(dir, tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return errIO
	}
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return errIO
	}
	f := os.NewFile(uintptr(fd), tmp)
	// On an error the temporary file is removed. After a crash it is left, and the next put
	// removes it first.
	fail := func() error {
		f.Close()
		unix.Unlinkat(dir, tmp, 0)
		return errIO
	}
	t.at("write")
	if _, err := f.Write(want.data); err != nil {
		return fail()
	}
	// Owner first, then mode: a chown may clear mode bits.
	if unix.Fchown(fd, want.uid, want.gid) != nil || unix.Fchmod(fd, want.mode) != nil || f.Sync() != nil {
		return fail()
	}
	if f.Close() != nil {
		unix.Unlinkat(dir, tmp, 0)
		return errIO
	}
	t.at("rename")
	if err := unix.Renameat(dir, tmp, dir, name); err != nil {
		unix.Unlinkat(dir, tmp, 0)
		return errIO
	}
	t.at("dirsync")
	if unix.Fsync(dir) != nil {
		return errIO
	}
	return nil
}
