package model

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Staging errors.
var (
	errUnsafe = errors.New("staging folder is not a root-only directory")
	errIO     = errors.New("io")
)

// staging is the root-only folder blobs are downloaded to, held open: every name in it is
// reached from this descriptor, never through a link, so a link or a directory planted under a
// blob's name is removed, not followed.
type staging struct {
	fd int
}

// partName is the name a blob is downloaded to; hexName is the name of a blob whose size and hash
// were checked.
func partName(h string) string { return h + ".part" }

// openStaging makes the folder at path when it is missing and opens it. Its parent is the state
// directory, which the daemon already trusts; the folder itself is opened without following a
// link and must be a directory owned by the daemon's user with no access for group or others.
func openStaging(path string) (*staging, error) {
	parent, name := filepath.Split(path)
	pfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errUnsafe
	}
	defer unix.Close(pfd)
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, errUnsafe
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errUnsafe
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
		int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		unix.Close(fd)
		return nil, errUnsafe
	}
	return &staging{fd: fd}, nil
}

func (s *staging) close() { unix.Close(s.fd) }

// remove deletes name, a file, a link or anything else but a directory; a missing name is no
// error.
func (s *staging) remove(name string) error {
	err := unix.Unlinkat(s.fd, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return errIO
}

// sync makes the folder's names durable.
func (s *staging) sync() error {
	if unix.Fsync(s.fd) != nil {
		return errIO
	}
	return nil
}

// free is the space left on the staging folder's file system for an unprivileged writer.
func (s *staging) free(measure func(fd int) (uint64, error)) (uint64, error) {
	if measure != nil {
		return measure(s.fd)
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(s.fd, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// create opens name for a new download: whatever is there first, a file or a link, is removed,
// and the name is made afresh, never through a link.
func (s *staging) create(name string) (*os.File, error) {
	if err := s.remove(name); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(s.fd, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, errIO
	}
	return os.NewFile(uintptr(fd), name), nil
}

// open opens a staged blob for reading: a regular file reached without a link. ok is false when
// there is none, or what is there is not a regular file; it is then removed.
func (s *staging) open(name string) (*os.File, int64, bool) {
	fd, err := unix.Openat(s.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			s.remove(name)
		}
		return nil, 0, false
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		s.remove(name)
		return nil, 0, false
	}
	return os.NewFile(uintptr(fd), name), st.Size, true
}

// verified reports whether the staged blob h holds size bytes with SHA-256 sum. A staged blob that
// does not is removed.
func (s *staging) verified(h string, size int64, sum [32]byte) bool {
	f, n, ok := s.open(h)
	if !ok {
		return false
	}
	defer f.Close()
	if n != size {
		s.remove(h)
		return false
	}
	d := sha256.New()
	if m, err := io.Copy(d, io.LimitReader(f, size+1)); err != nil || m != size || [32]byte(d.Sum(nil)) != sum {
		s.remove(h)
		return false
	}
	return true
}

// commit renames the checked download of blob h to its final name.
func (s *staging) commit(h string) error {
	if unix.Renameat(s.fd, partName(h), s.fd, h) != nil {
		return errIO
	}
	return s.sync()
}

// names lists the folder, at most max names.
func (s *staging) names(max int) ([]string, error) {
	fd, err := unix.Dup(s.fd)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), "staging")
	defer d.Close()
	if _, err := d.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return d.Readdirnames(max)
}

// isDir reports whether name is a directory (not followed through a link).
func (s *staging) isDir(name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(s.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR
}

// blobName reports whether n is a final staged blob name: 64 lower-case hex digits.
func blobName(n string) bool {
	if len(n) != 64 {
		return false
	}
	return strings.Trim(n, "0123456789abcdef") == ""
}
