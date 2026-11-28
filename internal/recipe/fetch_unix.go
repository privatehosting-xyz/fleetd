//go:build unix

package recipe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// file.fetch errors.
var (
	errDownload = errors.New("download")      // the server could not be reached or refused the file
	errSize     = errors.New("size_mismatch") // the file is not the size the recipe says
	errHash     = errors.New("hash_mismatch") // the file is not the one the recipe says
	errNoSpace  = errors.New("no_space")      // too little free space for the file or its tree
)

// Limits of one download.
const (
	fetchMaxRedirects = 3
	fetchDialTimeout  = 30 * time.Second
	fetchTLSTimeout   = 30 * time.Second
	fetchHeaderWait   = 60 * time.Second
	fetchMaxHeader    = 64 << 10
)

// fetchTemp is the name a file is downloaded to, in the directory of the destination.
func fetchTemp(name string) string { return "." + name + ".fleet-fetch" }

// fetchClient returns the HTTP client of one download: HTTPS only, TLS 1.2 or later against the
// system's certificate authorities, no proxy, no cookies, no compression, and at most a few
// redirects, each to https and without user info.
func (e *Engine) fetchClient() *http.Client {
	d := &net.Dialer{Timeout: fetchDialTimeout, Control: e.cfg.dialControl}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: e.cfg.fetchRoots},
		TLSHandshakeTimeout:    fetchTLSTimeout,
		ResponseHeaderTimeout:  fetchHeaderWait,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: fetchMaxHeader,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > fetchMaxRedirects {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("redirect is not plain https")
			}
			// No header of the first request is one a server needs to see again, and none is
			// a credential; keep it that way for the next hop.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

// fetch runs one file.fetch step: the file at Path is made to be the one the recipe pins, by size
// and SHA-256, downloading it only when it is not already there; then, with Unpack set, the
// archive is unpacked.
func (r *runState) fetch(ctx context.Context, f *FetchSpec) (bool, string, error) {
	owner, err := r.owner(f.Owner)
	if err != nil {
		return false, "", err
	}
	mode, _ := parseMode(f.Mode)
	fixed, _ := filePathRoot(r.recipe.Name, f.Path)
	sum, err := hex.DecodeString(f.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return false, "", errSystem
	}
	want := fileState{mode: mode, uid: owner.UID, gid: owner.GID, size: f.Size, ctx: ctx, known: r.files[f.Path]}
	changed, fp, err := r.tree.fetch(ctx, r.e.fetchClient(), r.e.cfg.freeSpace, r.e.cfg.fetchStall, f.URL, f.Path, fixed,
		want, [32]byte(sum))
	if err != nil {
		return false, "", err
	}
	if r.files[f.Path] != fp {
		r.files[f.Path] = fp
		r.dirty = true
	}
	if f.Unpack != nil {
		u, err := r.unpack(ctx, f, [32]byte(sum))
		if err != nil {
			return false, "", err
		}
		changed = changed || u
	}
	return changed, f.SHA256, nil
}

// fetch makes p the file pinned by want and sum, downloading it from url to a temporary file in
// p's directory first when it is not already there. It returns whether it changed anything and the
// file's fingerprint.
func (t *fileTree) fetch(ctx context.Context, c *http.Client, free func(int) (uint64, error), stall time.Duration,
	url, p string, fixed int, want fileState, sum [32]byte) (bool, string, error) {
	dir, name, made, err := t.walkParent(p, fixed, true)
	if err != nil {
		return false, "", err
	}
	defer unix.Close(dir)
	// A download a crash or a failed run left is removed first.
	if err := unix.Unlinkat(dir, fetchTemp(name), 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return false, "", errIO
	}
	// A file whose fingerprint is the one the last fetch recorded is that file still (see
	// fingerprint), so a large file is not read again on every apply. Otherwise it is hashed whole.
	var st unix.Stat_t
	if want.known != "" && unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		st.Mode&unix.S_IFMT == unix.S_IFREG && t.sameMeta(&st, want) && fingerprint(&st, sum) == want.known {
		return made, want.known, nil
	}
	fp, err := t.same(dir, name, want, sum)
	if err != nil {
		return false, "", err
	}
	if fp != "" {
		return made, fp, nil
	}
	if err := checkFree(free, dir, want.size); err != nil {
		return false, "", err
	}
	fp, err = t.download(ctx, c, stall, dir, name, url, want, sum)
	if err != nil {
		return false, "", err
	}
	return true, fp, nil
}

// checkFree fails with errNoSpace when the file system of dir has less than n bytes free.
func checkFree(free func(int) (uint64, error), dir int, n int64) error {
	if free == nil {
		free = freeSpace
	}
	if got, err := free(dir); err != nil {
		return errIO
	} else if got < uint64(n) {
		return errNoSpace
	}
	return nil
}

// download writes the file at url to a temporary name in dir, checks its size and hash over the
// whole file, sets its mode and owner and renames it over name. On any failure the temporary
// file is removed and name is left as it was. A download that receives no byte for stall fails
// with errTimeout, however much of the step's deadline is left.
func (t *fileTree) download(ctx context.Context, c *http.Client, stall time.Duration, dir int, name, url string,
	want fileState, sum [32]byte) (string, error) {
	tmp := fetchTemp(name)
	fd, err := unix.Openat(dir, tmp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", errIO
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer f.Close()
	ok := false
	defer func() {
		if !ok {
			unix.Unlinkat(dir, tmp, 0)
		}
	}()
	t.at("fetch-open")

	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(stall, cancel)
	defer timer.Stop()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		return "", errDownload
	}
	req.Header.Set("User-Agent", "fleetd")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.Do(req)
	if err != nil {
		if rctx.Err() != nil {
			return "", errTimeout
		}
		return "", errDownload
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errDownload
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return "", errDownload
	}
	if resp.ContentLength >= 0 && resp.ContentLength != want.size {
		return "", errSize
	}
	// At most one byte more than the recipe says is read, so a server that sends more is caught
	// without filling the disk.
	h := sha256.New()
	body := stallReader{r: ctxReader{rctx, resp.Body}, timer: timer, stall: stall}
	n, err := copyTo(io.MultiWriter(f, h), io.LimitReader(body, want.size+1))
	if err != nil {
		return "", err
	}
	t.at("fetch-written")
	if n != want.size {
		return "", errSize
	}
	if [32]byte(h.Sum(nil)) != sum {
		return "", errHash
	}
	// Mode first, then owner, as in replace.
	if unix.Fchmod(fd, want.mode) != nil || unix.Fchown(fd, want.uid, want.gid) != nil || f.Sync() != nil {
		return "", errIO
	}
	t.at("fetch-rename")
	if err := unix.Renameat(dir, tmp, dir, name); err != nil {
		return "", errIO
	}
	ok = true
	if unix.Fsync(dir) != nil {
		return "", errIO
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return "", errIO
	}
	return fingerprint(&st, sum), nil
}

// stallReader restarts timer, which cancels the download, each time a read returns bytes.
type stallReader struct {
	r     io.Reader
	timer *time.Timer
	stall time.Duration
}

func (s stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.timer.Reset(s.stall)
	}
	return n, err
}

// copyTo copies src to dst, telling a read failure (errDownload) from a write one (errIO).
func copyTo(dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 256<<10)
	var n int64
	for {
		m, rerr := src.Read(buf)
		if m > 0 {
			if _, err := dst.Write(buf[:m]); err != nil {
				if errors.Is(err, unix.ENOSPC) {
					return n, errNoSpace
				}
				return n, errIO
			}
			n += int64(m)
		}
		if rerr == io.EOF {
			return n, nil
		}
		if rerr != nil {
			if errors.Is(rerr, context.DeadlineExceeded) || errors.Is(rerr, context.Canceled) {
				return n, errTimeout
			}
			return n, fmt.Errorf("%w: %v", errDownload, rerr)
		}
	}
}

// freeSpace returns the bytes an unprivileged writer may still use on the file system of fd. The
// daemon writes as root, which may use a little more; that reserve is left alone.
func freeSpace(fd int) (uint64, error) {
	var s unix.Statfs_t
	if err := unix.Fstatfs(fd, &s); err != nil {
		return 0, err
	}
	return uint64(s.Bavail) * uint64(s.Bsize), nil
}

// sweep removes the temporary download and unpacked tree a crash or a failed run may have left
// beside each of paths. The directories are walked as put walks them; one that is missing or not
// safe is skipped.
func (t *fileTree) sweep(paths map[string]string, log interface{ Warn(string, ...any) }) {
	for p := range paths {
		dir, name, _, err := t.walkParent(p, 0, false)
		if err != nil {
			continue
		}
		if err := unix.Unlinkat(dir, fetchTemp(name), 0); err != nil && !errors.Is(err, unix.ENOENT) {
			log.Warn("recipe: download left behind", "path", p, "err", err)
		}
		if err := removeTree(dir, unpackTemp(name), 0); err != nil {
			log.Warn("recipe: unpacked tree left behind", "path", p, "err", err)
		}
		unix.Close(dir)
	}
}

// Limits of the start-up sweep of one recipe's directory.
const (
	sweepMaxDepth   = 16 // a recipe path has at most 16 components
	sweepMaxEntries = 1 << 16
)

// sweepRecipe removes every download and unpacked tree a crash left anywhere below
// /opt/fleet/<recipe>/, including beside a path the recipe state does not name yet (a crash in the
// first fetch of a file). Only directories put would write in are entered: owned by DirUID, not
// writable by group or others, and never through a link. The trees in skip (the unpacked
// directories the state names) are not entered, so the sweep reads only the recipe's own
// directories, and it stops after sweepMaxEntries names.
func (t *fileTree) sweepRecipe(recipe string, skip map[string]string, log interface{ Warn(string, ...any) }) {
	dir, _, _, err := t.walkParent(rootOpt+"/"+recipe+"/x", 0, false)
	if err != nil {
		return
	}
	left := sweepMaxEntries
	t.sweepDir(dir, rootOpt+"/"+recipe, 0, skip, &left, log)
	unix.Close(dir)
	if left <= 0 {
		log.Warn("recipe: start-up sweep stopped early", "recipe", recipe)
	}
}

// sweepDir sweeps dir, which is path, and the directories below it; it closes nothing it was given.
func (t *fileTree) sweepDir(dir int, path string, depth int, skip map[string]string, left *int,
	log interface{ Warn(string, ...any) }) {
	fd, err := unix.Dup(dir)
	if err != nil {
		return
	}
	d := os.NewFile(uintptr(fd), path)
	defer d.Close()
	for *left > 0 {
		names, err := d.Readdirnames(256)
		for _, n := range names {
			if *left--; *left < 0 {
				return
			}
			var st unix.Stat_t
			if unix.Fstatat(dir, n, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
				continue
			}
			isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
			switch {
			case strings.HasPrefix(n, ".") && strings.HasSuffix(n, ".fleet-fetch") && !isDir:
				if err := unix.Unlinkat(dir, n, 0); err != nil && !errors.Is(err, unix.ENOENT) {
					log.Warn("recipe: download left behind", "path", path+"/"+n, "err", err)
				}
			case strings.HasPrefix(n, ".") && strings.HasSuffix(n, ".fleet-unpack"):
				if err := removeTree(dir, n, 0); err != nil {
					log.Warn("recipe: unpacked tree left behind", "path", path+"/"+n, "err", err)
				}
			case isDir && depth+1 < sweepMaxDepth:
				if _, ok := skip[path+"/"+n]; ok {
					continue
				}
				sub, _, err := t.openDir(dir, n, false)
				if err != nil {
					continue // not a directory put would write in
				}
				t.sweepDir(sub, path+"/"+n, depth+1, skip, left, log)
				unix.Close(sub)
			}
		}
		if err != nil {
			return
		}
	}
}
