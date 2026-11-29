//go:build unix

package recipe

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

// Unpack errors.
var (
	errArchive    = errors.New("bad_archive")       // an entry is refused, or the archive is damaged
	errArchiveBig = errors.New("archive_too_large") // more entries or bytes than the recipe allows
)

// Limits of one unpacked tree, beside the ones the recipe sets.
const (
	unpackMaxName    = 4096 // bytes of an entry's name or a link's target
	unpackMaxDepth   = 64   // components of an entry's name
	unpackMaxHops    = 40   // links followed while checking where one link leads
	removeMaxDepth   = 128
	zstdMaxMemory    = 256 << 20
	zstdMaxWindow    = 128 << 20
	unpackCopyBuffer = 256 << 10
)

// unpackTemp is the name a tree is unpacked to, beside the directory it replaces.
func unpackTemp(name string) string { return "." + name + ".fleet-unpack" }

// unpackMarker stands in for the content of an unpacked tree in its directory's fingerprint: the
// archive and every setting it was unpacked with.
func unpackMarker(f *FetchSpec) [32]byte {
	u := f.Unpack
	return sha256.Sum256([]byte(fmt.Sprintf("fleet-unpack\x00%s\x00%s\x00%d\x00%d\x00%s", f.SHA256, u.Format,
		u.MaxEntries, u.MaxBytes, u.Dir)))
}

// unpack makes Unpack.Dir hold the tree of the archive at f.Path, which fetch has just checked. The
// tree is unpacked into a temporary directory beside Dir, checked, and swapped into place in one
// rename; the tree it replaces is then removed. A directory whose fingerprint is the one the last
// unpack of the same archive and settings recorded is left as it is.
func (r *runState) unpack(ctx context.Context, f *FetchSpec, sum [32]byte) (bool, error) {
	u := f.Unpack
	t := r.tree
	fixed, _ := filePathRoot(r.recipe.OS, r.recipe.Name, u.Dir)
	dir, name, made, err := t.walkParent(u.Dir, fixed, true)
	if err != nil {
		return false, err
	}
	defer unix.Close(dir)
	tmp := unpackTemp(name)
	if err := removeTree(dir, tmp, 0); err != nil {
		return false, errIO
	}
	marker := unpackMarker(f)
	exists := false
	var st unix.Stat_t
	switch err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return false, errIO
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return false, errSymlink
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return false, errNotDirectory
	default:
		exists = true
		if known := r.files[u.Dir]; known != "" && fingerprint(&st, marker) == known {
			return made, nil
		}
	}

	arch, err := t.openArchive(ctx, f, sum, r.root.UID)
	if err != nil {
		return false, err
	}
	defer arch.Close()

	// The new tree sits beside the old one until the swap, so its whole declared size must fit.
	if err := checkFree(r.e.cfg.freeSpace, dir, u.MaxBytes); err != nil {
		return false, err
	}
	t.at("unpack-start")
	if err := unix.Mkdirat(dir, tmp, 0o700); err != nil {
		return false, errIO
	}
	ok := false
	defer func() {
		if !ok {
			removeTree(dir, tmp, 0)
		}
	}()
	tfd, err := unix.Openat(dir, tmp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, errIO
	}
	defer unix.Close(tfd)
	x := &extractor{ctx: ctx, root: tfd, uid: r.root.UID, gid: r.root.GID, maxEntries: u.MaxEntries,
		maxBytes: u.MaxBytes, hook: t.at}
	if err := x.run(arch, u.Format); err != nil {
		return false, err
	}
	if err := x.checkLinks(); err != nil {
		return false, err
	}
	if unix.Fchmod(tfd, 0o755) != nil || unix.Fchown(tfd, r.root.UID, r.root.GID) != nil || syncTree(tfd) != nil {
		return false, errIO
	}
	t.at("unpack-swap")
	if exists {
		err = renameExchange(dir, tmp, name)
	} else {
		err = renameNoReplace(dir, tmp, name)
	}
	if err != nil {
		return false, errIO
	}
	// The new tree is in place; tmp now holds the old one, if there was one.
	ok = true
	if syncDir(dir) != nil {
		return false, errIO
	}
	if exists {
		t.at("unpack-swapped")
		if err := removeTree(dir, tmp, 0); err != nil {
			r.e.cfg.Logger.Warn("recipe: old unpacked tree left behind", "dir", u.Dir, "err", err)
		}
	}
	if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return false, errIO
	}
	if fp := fingerprint(&st, marker); r.files[u.Dir] != fp {
		r.files[u.Dir] = fp
		r.dirty = true
	}
	return true, nil
}

// openArchive opens the fetched archive again and checks, over the whole file, that it is still
// the one the recipe pins and owned by root, so nothing is unpacked from a file that changed
// after it was checked.
func (t *fileTree) openArchive(ctx context.Context, f *FetchSpec, sum [32]byte, rootUID int) (*os.File, error) {
	dir, name, _, err := t.walkParent(f.Path, 0, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, classifyFile(dir, name)
	}
	arch := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		arch.Close()
		return nil, errIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		arch.Close()
		return nil, errNotRegular
	}
	if st.Size != f.Size || int(st.Uid) != rootUID || st.Mode&0o022 != 0 {
		arch.Close()
		return nil, errHash
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(ctxReader{ctx, arch}, f.Size+1)); err != nil {
		arch.Close()
		return nil, errIO
	}
	if [32]byte(h.Sum(nil)) != sum {
		arch.Close()
		return nil, errHash
	}
	if _, err := arch.Seek(0, io.SeekStart); err != nil {
		arch.Close()
		return nil, errIO
	}
	return arch, nil
}

// classifyFile says why an openat of a file failed.
func classifyFile(dir int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return errIO
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return errSymlink
	}
	return errIO
}

// extractor writes one archive's entries below root, a directory only the daemon can reach.
type extractor struct {
	ctx        context.Context
	root       int
	uid, gid   int
	maxEntries int
	maxBytes   int64
	hook       func(string)

	entries int
	bytes   int64
	links   []string // the symbolic links made, by name below root
}

// run reads every entry of the archive.
func (x *extractor) run(arch io.Reader, format string) error {
	src := io.Reader(ctxReader{x.ctx, arch})
	switch format {
	case FormatTarGz:
		z, err := gzip.NewReader(src)
		if err != nil {
			return errArchive
		}
		defer z.Close()
		src = z
	case FormatTarZst:
		z, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(zstdMaxMemory),
			zstd.WithDecoderMaxWindow(zstdMaxWindow))
		if err != nil {
			return errArchive
		}
		defer z.Close()
		src = z
	default:
		return errSystem
	}
	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return x.readErr(err)
		}
		x.entries++
		if x.entries > x.maxEntries {
			return errArchiveBig
		}
		if err := x.entry(hdr, tr); err != nil {
			return err
		}
	}
}

// readErr names a failure to read the archive.
func (x *extractor) readErr(err error) error {
	if x.ctx.Err() != nil {
		return errTimeout
	}
	return errArchive
}

// entryName checks an entry's name and returns its components below the root; none for the root.
func entryName(n string) ([]string, error) {
	if n == "" || len(n) > unpackMaxName || strings.ContainsRune(n, 0) || strings.HasPrefix(n, "/") {
		return nil, errArchive
	}
	n = strings.TrimSuffix(n, "/")
	for strings.HasPrefix(n, "./") {
		n = n[2:]
	}
	if n == "." || n == "" {
		return nil, nil
	}
	comps := strings.Split(n, "/")
	if len(comps) > unpackMaxDepth {
		return nil, errArchive
	}
	for _, c := range comps {
		if c == "" || c == "." || c == ".." {
			return nil, errArchive
		}
	}
	return comps, nil
}

// entry writes one entry. Only directories, regular files and symbolic links are taken.
func (x *extractor) entry(hdr *tar.Header, tr io.Reader) error {
	if hdr.Typeflag == tar.TypeXGlobalHeader {
		return nil
	}
	comps, err := entryName(hdr.Name)
	if err != nil {
		return err
	}
	if len(comps) == 0 {
		if hdr.Typeflag != tar.TypeDir {
			return errArchive
		}
		return nil // the root, set up once the tree is complete
	}
	parent, err := x.parent(comps[:len(comps)-1])
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	name := comps[len(comps)-1]
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeRegA:
		return x.file(parent, name, hdr, tr)
	case tar.TypeDir:
		return x.dir(parent, name, uint32(hdr.Mode))
	case tar.TypeSymlink:
		target := hdr.Linkname
		if target == "" || len(target) > unpackMaxName || strings.ContainsRune(target, 0) || strings.HasPrefix(target, "/") {
			return errArchive
		}
		if err := unix.Symlinkat(target, parent, name); err != nil {
			return createErr(err)
		}
		if unix.Fchownat(parent, name, x.uid, x.gid, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return errIO
		}
		x.links = append(x.links, strings.Join(comps, "/"))
		return nil
	}
	// Hard links, devices, fifos, sparse files and anything else.
	return errArchive
}

// createErr names a failure to make an entry.
func createErr(err error) error {
	switch {
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return errNoSpace
	case errors.Is(err, unix.EEXIST), errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR),
		errors.Is(err, unix.EISDIR), errors.Is(err, unix.ENAMETOOLONG), errors.Is(err, unix.EINVAL):
		return errArchive
	}
	return errIO
}

// parent opens the directory comps names below root, making any that is missing. No link is
// followed: an entry below a link the archive made is refused.
func (x *extractor) parent(comps []string) (int, error) {
	dir, err := unix.Dup(x.root)
	if err != nil {
		return -1, errIO
	}
	for _, c := range comps {
		next, err := unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			if err := x.mkdir(dir, c, 0o755); err != nil {
				unix.Close(dir)
				return -1, err
			}
			next, err = unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		unix.Close(dir)
		if err != nil {
			return -1, createErr(err)
		}
		dir = next
	}
	return dir, nil
}

// mkdir makes c in dir, or sets the mode of the directory already there.
func (x *extractor) mkdir(dir int, c string, mode uint32) error {
	if err := unix.Mkdirat(dir, c, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return createErr(err)
	}
	fd, err := unix.Openat(dir, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return createErr(err)
	}
	defer unix.Close(fd)
	// The owner keeps every right, so the rest of the tree can be written and removed; group and
	// others never get write.
	if unix.Fchmod(fd, mode&0o755|0o700) != nil || unix.Fchown(fd, x.uid, x.gid) != nil {
		return errIO
	}
	return nil
}

// dir makes a directory entry.
func (x *extractor) dir(parent int, name string, mode uint32) error {
	return x.mkdir(parent, name, mode)
}

// file writes a regular file entry: a new file, never one already there, with the entry's
// execute and read bits but no write for group or others and no setuid, setgid or sticky bit.
func (x *extractor) file(parent int, name string, hdr *tar.Header, tr io.Reader) error {
	if hdr.Size < 0 {
		return errArchive
	}
	x.bytes += hdr.Size
	if x.bytes > x.maxBytes {
		return errArchiveBig
	}
	fd, err := unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return createErr(err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	buf := make([]byte, unpackCopyBuffer)
	left := hdr.Size
	for left > 0 {
		n, rerr := tr.Read(buf[:min(int64(len(buf)), left)])
		if n > 0 {
			if _, err := f.Write(buf[:n]); err != nil {
				return createErr(err)
			}
			left -= int64(n)
		}
		if left > 0 && rerr != nil {
			return x.readErr(rerr)
		}
	}
	if unix.Fchmod(fd, uint32(hdr.Mode)&0o755) != nil || unix.Fchown(fd, x.uid, x.gid) != nil || syncFile(fd) != nil {
		return errIO
	}
	return nil
}

// checkLinks refuses the tree if any symbolic link in it leads outside it, following each link
// the way the kernel would, through every link it meets.
func (x *extractor) checkLinks() error {
	for _, l := range x.links {
		if err := x.inside(l); err != nil {
			return err
		}
	}
	return nil
}

// inside checks one link, named by its path below root.
func (x *extractor) inside(link string) error {
	comps := strings.Split(link, "/")
	stack := append([]string(nil), comps[:len(comps)-1]...)
	// real is how many leading components of stack exist and were checked: the rest are not on
	// disk, so they are followed by name only.
	real := len(stack)
	target, err := readlinkat(x.root, link)
	if err != nil {
		return errIO
	}
	queue := strings.Split(target, "/")
	hops := 0
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return errArchive
			}
			stack = stack[:len(stack)-1]
			real = min(real, len(stack))
			continue
		}
		stack = append(stack, c)
		if len(stack) > unpackMaxDepth*2 {
			return errArchive
		}
		if real != len(stack)-1 {
			continue
		}
		p := strings.Join(stack, "/")
		var st unix.Stat_t
		if err := unix.Fstatat(x.root, p, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue // missing, or below a file: nothing on disk to follow
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			real = len(stack)
			continue
		}
		hops++
		if hops > unpackMaxHops {
			return errArchive
		}
		next, err := readlinkat(x.root, p)
		if err != nil {
			return errIO
		}
		if strings.HasPrefix(next, "/") {
			return errArchive
		}
		stack = stack[:len(stack)-1]
		queue = append(strings.Split(next, "/"), queue...)
	}
	return nil
}

func readlinkat(dir int, p string) (string, error) {
	buf := make([]byte, unpackMaxName+1)
	n, err := unix.Readlinkat(dir, p, buf)
	if err != nil {
		return "", err
	}
	if n > unpackMaxName {
		return "", errArchive
	}
	return string(buf[:n]), nil
}

// removeTree removes name in dir and everything below it, without following any link. A name
// that is missing is no error.
func removeTree(dir int, name string, depth int) error {
	if depth > removeMaxDepth {
		return errIO
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Unlinkat(dir, name, 0)
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	d := os.NewFile(uintptr(fd), name)
	names, err := d.Readdirnames(-1)
	if err == nil {
		for _, n := range names {
			if err = removeTree(fd, n, depth+1); err != nil {
				break
			}
		}
	}
	d.Close()
	if err != nil {
		return err
	}
	return unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
}
