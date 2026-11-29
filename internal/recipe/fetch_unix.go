//go:build unix

package recipe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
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
// system's certificate authorities, no proxy, no cookies, no compression, at most a few
// redirects, each to https and without user info, and every connection, the first and each
// redirect's, only to a public address (see fetchDialControl).
func (e *Engine) fetchClient() *http.Client {
	return newFetchClient(fetchOpts{roots: e.cfg.fetchRoots, control: e.fetchDialControl, maxRedirects: fetchMaxRedirects})
}

// fetchOpts are what tells one download client from another. file.fetch sets roots, control and
// maxRedirects only; a Downloader also sets hosts.
type fetchOpts struct {
	roots        *x509.CertPool
	control      func(network, address string, c syscall.RawConn) error
	maxRedirects int
	// hosts, when not nil, are the only host names a redirect may lead to.
	hosts map[string]bool
	// resolve, in tests only, rewrites the host:port each connection dials.
	resolve func(addr string) string
}

func newFetchClient(o fetchOpts) *http.Client {
	d := &net.Dialer{Timeout: fetchDialTimeout, Control: o.control}
	dial := d.DialContext
	if o.resolve != nil && testing.Testing() {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, o.resolve(addr))
		}
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.roots},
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
			if len(via) > o.maxRedirects {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.User != nil {
				return errors.New("redirect is not plain https")
			}
			if o.hosts != nil && !o.hosts[strings.ToLower(req.URL.Hostname())] {
				return errors.New("redirect to a host not allowed")
			}
			// No header of the first request is one a server needs to see again, and none is
			// a credential; keep it that way for the next hop.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

// errNotPublic refuses a connection to an address that is not a public one.
var errNotPublic = errors.New("not a public address")

// fetchDialControl runs on every connection of a download, with the address the name resolved
// to, so neither a redirect nor a name that resolves somewhere else (DNS rebinding) reaches the
// machine itself or its networks. allowLocal lets tests reach their loopback server; it is an
// unexported field and is honoured only inside a test binary.
func (e *Engine) fetchDialControl(network, address string, c syscall.RawConn) error {
	if !e.cfg.allowLocal || !testing.Testing() {
		if err := publicAddress(address); err != nil {
			return err
		}
	}
	if e.cfg.dialControl != nil {
		return e.cfg.dialControl(network, address, c)
	}
	return nil
}

// Address ranges refused besides those netip names: "this network", shared address space
// (carrier NAT), IETF protocol assignments, benchmarking, IPv6 site-local, and NAT64, whose
// embedded IPv4 address is checked instead.
var (
	notPublic = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("fec0::/10"),
	}
	nat64 = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48")}
)

// publicAddress refuses an ip:port that is not a public unicast address: loopback, private,
// link-local, unspecified, multicast, broadcast and the ranges above.
func publicAddress(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errNotPublic
	}
	a := ap.Addr().Unmap().WithZone("")
	for _, p := range nat64 {
		if p.Contains(a) {
			b := a.As16()
			a = netip.AddrFrom4([4]byte(b[12:]))
		}
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return errNotPublic
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return errNotPublic
		}
	}
	return nil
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
	fixed, _ := filePathRoot(r.recipe.OS, r.recipe.Name, f.Path)
	sum, err := hex.DecodeString(f.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return false, "", errSystem
	}
	want := fileState{mode: mode, uid: owner.UID, gid: owner.GID, size: f.Size, ctx: ctx, known: r.files[f.Path]}
	pace := pace{stall: r.e.cfg.fetchStall, floor: r.e.cfg.fetchFloor}
	changed, fp, err := r.tree.fetch(ctx, r.e.fetchClient(), r.e.cfg.freeSpace, pace, f.URL, f.Path, fixed,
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
func (t *fileTree) fetch(ctx context.Context, c *http.Client, free func(int) (uint64, error), pace pace,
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
	fp, err = t.download(ctx, c, pace, dir, name, url, want, sum)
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
// file is removed and name is left as it was. A download that receives no byte for pace.stall,
// or less than pace.floor bytes in any pace.stall, fails with errTimeout, however much of the
// step's deadline is left.
func (t *fileTree) download(ctx context.Context, c *http.Client, pace pace, dir int, name, url string,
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

	if err := getPinned(ctx, c, pace, url, want.size, sum, f, func() { t.at("fetch-written") }); err != nil {
		return "", err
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

// getPinned writes the file at url to w and checks that it is size bytes with SHA-256 sum. At
// most one byte more than size is read, so a server that sends more is caught without filling
// the disk; what was written before a failure is the caller's to discard. A download that
// receives no byte for pace.stall, or less than pace.floor bytes in any pace.stall, fails with
// errTimeout. written, if not nil, is called once the body is read, before it is checked.
func getPinned(ctx context.Context, c *http.Client, pace pace, url string, size int64, sum [32]byte,
	w io.Writer, written func()) error {
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := time.AfterFunc(pace.stall, cancel)
	defer timer.Stop()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, url, nil)
	if err != nil {
		return errDownload
	}
	req.Header.Set("User-Agent", "fleetd")
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.Do(req)
	if err != nil {
		if rctx.Err() != nil {
			return errTimeout
		}
		return errDownload
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errDownload
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return errDownload
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return errSize
	}
	h := sha256.New()
	body := &paceReader{r: ctxReader{rctx, resp.Body}, timer: timer, pace: pace, since: time.Now()}
	n, err := copyTo(io.MultiWriter(w, h), io.LimitReader(body, size+1))
	if err != nil {
		return err
	}
	if written != nil {
		written()
	}
	if n != size {
		return errSize
	}
	if [32]byte(h.Sum(nil)) != sum {
		return errHash
	}
	return nil
}

// pace is how slow a download may be: it fails after stall with no byte, or with fewer than
// floor bytes in any stall.
type pace struct {
	stall time.Duration
	floor int64
}

// errTooSlow is a download below its floor; copyTo reports it as errTimeout.
var errTooSlow = fmt.Errorf("download below its floor: %w", context.DeadlineExceeded)

// paceReader restarts timer, which cancels the download, each time a read returns bytes, and
// counts the bytes of each window of pace.stall: a window that ends with fewer than pace.floor
// fails the read, so a server that sends a byte now and then cannot keep the step running.
type paceReader struct {
	r     io.Reader
	timer *time.Timer
	pace  pace
	since time.Time // start of the current window
	got   int64     // bytes in it
}

func (s *paceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.timer.Reset(s.pace.stall)
		s.got += int64(n)
	}
	if err == nil {
		if now := time.Now(); now.Sub(s.since) >= s.pace.stall {
			if s.got < s.pace.floor {
				return n, errTooSlow
			}
			s.since, s.got = now, 0
		}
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
// safe is skipped, and so is anything in a recipe's data directory, which is the service's.
func (t *fileTree) sweep(paths map[string]string, log interface{ Warn(string, ...any) }) {
	for p := range paths {
		if inDataDir(p) {
			continue
		}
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
// directories, and it stops after sweepMaxEntries names. The recipe's data directory is never
// entered: what is in it is the service's.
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
				if _, ok := skip[path+"/"+n]; ok || inDataDir(path+"/"+n) {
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

// inDataDir reports whether p is a recipe's data directory or below one.
func inDataDir(p string) bool {
	rest, ok := strings.CutPrefix(p, rootOpt+"/")
	if !ok {
		return false
	}
	_, rest, ok = strings.Cut(rest, "/")
	return ok && (rest == dataName || strings.HasPrefix(rest, dataName+"/"))
}
