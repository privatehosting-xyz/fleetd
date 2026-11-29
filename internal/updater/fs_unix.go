//go:build unix

package updater

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openFlags open a file to read without following a link at its last name, without blocking on a
// FIFO and without becoming its controlling terminal.
const openFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY | syscall.O_CLOEXEC

// openDir opens the directory p as a root, after checking it is a directory and not a link,
// owned by uid and writable by no one else; private also asks for mode 0700. The root is checked
// to be the directory that was looked at.
func openDir(p string, uid int, private bool) (*os.Root, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if err := checkDirInfo(fi, uid, private); err != nil {
		return nil, fmt.Errorf("updater: %s %w", p, err)
	}
	r, err := os.OpenRoot(p)
	if err != nil {
		return nil, err
	}
	rfi, err := r.Stat(".")
	if err != nil || !os.SameFile(fi, rfi) {
		r.Close()
		return nil, fmt.Errorf("updater: %s changed while it was opened", p)
	}
	return r, nil
}

// openDirNoFollow is openDir for a path none of whose names may be a link: it walks p from / one
// name at a time, each looked at in the directory before it, opened, and checked to be what was
// looked at. Only the last is checked as openDir checks it; the others need only be directories.
func openDirNoFollow(p string, uid int, private bool) (*os.Root, error) {
	if !strings.HasPrefix(p, "/") || filepath.Clean(p) != p || p == "/" {
		return nil, fmt.Errorf("updater: %s is not a clean absolute path", p)
	}
	r, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	names := strings.Split(p[1:], "/")
	for i, n := range names {
		fi, err := r.Lstat(n)
		if err != nil {
			r.Close()
			return nil, err
		}
		if !fi.IsDir() {
			r.Close()
			return nil, fmt.Errorf("updater: %s: %s is a link or not a directory", p, n)
		}
		if i == len(names)-1 {
			if err := checkDirInfo(fi, uid, private); err != nil {
				r.Close()
				return nil, fmt.Errorf("updater: %s %w", p, err)
			}
		}
		next, err := r.OpenRoot(n)
		r.Close()
		if err != nil {
			return nil, err
		}
		nfi, err := next.Stat(".")
		if err != nil || !os.SameFile(fi, nfi) {
			next.Close()
			return nil, fmt.Errorf("updater: %s changed while it was opened", p)
		}
		r = next
	}
	return r, nil
}

func checkDirInfo(fi fs.FileInfo, uid int, private bool) error {
	switch {
	case !fi.IsDir():
		return errors.New("is not a directory")
	case ownerOf(fi) != uid:
		return errors.New("is not root's")
	case fi.Mode().Perm()&0o022 != 0:
		return errors.New("is writable by others")
	case private && fi.Mode().Perm() != 0o700:
		return errors.New("is not mode 700")
	}
	return nil
}

// subDir makes the directory name in r if it is missing, with mode, and checks it as openDir does.
func subDir(r *os.Root, name string, mode fs.FileMode, uid int) error {
	if err := r.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := r.Lstat(name)
	if err != nil {
		return err
	}
	if err := checkDirInfo(fi, uid, mode == 0o700); err != nil {
		return fmt.Errorf("updater: %s %w", name, err)
	}
	return nil
}

func ownerOf(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func linksOf(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 0
}

// openTrusted opens name in r to read and checks what was opened: a regular file with one link,
// owned by uid, writable by no one else, of at most max bytes. A check that fails is a Refusal of
// the staging kind; a missing file is fs.ErrNotExist.
func openTrusted(r *os.Root, name string, uid int, max int64) (*os.File, fs.FileInfo, error) {
	f, err := r.OpenFile(name, openFlags, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fs.ErrNotExist
		}
		// A link is refused here whatever the open said of it: ELOOP, or that it escapes r.
		if fi, lerr := r.Lstat(name); errors.Is(err, syscall.ELOOP) || (lerr == nil && !fi.Mode().IsRegular()) {
			return nil, nil, StagingNotRegular
		}
		return nil, nil, IOError
	}
	fi, err := f.Stat()
	var why error
	switch {
	case err != nil:
		why = IOError
	case !fi.Mode().IsRegular() || linksOf(fi) != 1:
		why = StagingNotRegular
	case ownerOf(fi) != uid || fi.Mode().Perm()&0o022 != 0:
		why = StagingOwner
	case fi.Size() > max:
		why = StagingSize
	}
	if why != nil {
		f.Close()
		return nil, nil, why
	}
	return f, fi, nil
}

// readSmall reads the small trusted file name in r (see openTrusted).
func readSmall(r *os.Root, name string, uid int, max int64) ([]byte, error) {
	f, _, err := openTrusted(r, name, uid, max)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, IOError
	}
	if int64(len(b)) > max {
		return nil, StagingSize
	}
	return b, nil
}

// writeAtomic puts b at name in r: a new temporary file, synced, renamed over name, and the
// directory synced. A run killed part way leaves at most the temporary file, which sweep removes.
func writeAtomic(r *os.Root, name string, b []byte, mode fs.FileMode) error {
	tmp := tempName(name)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, name)
	}
	if err != nil {
		r.Remove(tmp)
		return err
	}
	return syncDir(r, ".")
}

// tempName is a temporary name for name, in the same directory: ".<base>.tmp-<random>".
func tempName(name string) string {
	dir, base := "", name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		dir, base = name[:i+1], name[i+1:]
	}
	return dir + "." + base + tempMark + randomID()
}

// tempMark is in the name of every temporary file or directory the updater makes.
const tempMark = ".tmp-"

func isTemp(name string) bool {
	return strings.HasPrefix(name, ".") && strings.Contains(name, tempMark)
}

func syncDir(r *os.Root, name string) error {
	d, err := r.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func randomID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// hashOpen hashes an open file to its end, reading at most max+1 bytes.
func hashOpen(f *os.File, max int64) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return "", n, IOError
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// SHA256 returns the hash of b as the updater writes it.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
