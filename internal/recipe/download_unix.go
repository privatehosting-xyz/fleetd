//go:build unix

package recipe

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Errors of a Downloader, as fixed words: the ones file.fetch fails with.
var (
	ErrDownload = errDownload // the server could not be reached, refused the file or sent it in a way not allowed
	ErrSize     = errSize     // the file is not the size pinned
	ErrHash     = errHash     // the file is not the one pinned
	ErrTimeout  = errTimeout  // the download stalled, was too slow or ran out of time
	ErrNoSpace  = errNoSpace  // the writer ran out of space
	ErrIO       = errIO       // the writer failed
)

// DownloadMaxRedirects is how many redirects a Downloader follows: more than file.fetch's, since a
// model registry sends a blob on to its storage, which may send it on again.
const DownloadMaxRedirects = 5

// DownloaderConfig is what a Downloader needs. Every field may be left zero.
type DownloaderConfig struct {
	// Roots are the certificate authorities trusted; nil means the system's.
	Roots *x509.CertPool

	// The fields below are honoured only inside a test binary (testing.Testing), so a daemon
	// cannot be configured to reach its own machine or its networks.
	//
	// AllowLocal lets a download reach a loopback test server.
	AllowLocal bool
	// Control runs on every connection after the address check, as file.fetch's does.
	Control func(network, address string, c syscall.RawConn) error
	// Resolve rewrites the host:port of each connection, so a test can serve named hosts.
	Resolve func(addr string) string
	// Stall and Floor replace fetchStallTimeout and fetchMinBytes.
	Stall time.Duration
	Floor int64
}

// Downloader is file.fetch's download offered to other engines: the same client (HTTPS only,
// TLS 1.2 or later, no proxy, no cookies, no compression, connections only to public addresses),
// the same stall and floor, the same size and hash check while the body streams, plus a list of
// the only hosts the URL and each redirect may name, and DownloadMaxRedirects.
type Downloader struct {
	cfg DownloaderConfig
}

// NewDownloader returns a Downloader for cfg.
func NewDownloader(cfg DownloaderConfig) *Downloader {
	if !testing.Testing() {
		cfg = DownloaderConfig{Roots: cfg.Roots}
	}
	if cfg.Stall <= 0 {
		cfg.Stall = fetchStallTimeout
	}
	if cfg.Floor <= 0 {
		cfg.Floor = fetchMinBytes
	}
	return &Downloader{cfg: cfg}
}

// Download writes the file at rawURL to w and checks that it is size bytes with SHA-256 sum. The
// URL and every redirect must name one of hosts (host names, compared without case). The caller
// bounds the whole download with ctx and discards what was written when an error is returned. The
// error is one of the Err values above, possibly wrapped.
func (d *Downloader) Download(ctx context.Context, rawURL string, size int64, sum [32]byte, hosts []string, w io.Writer) error {
	allowed := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		allowed[strings.ToLower(h)] = true
	}
	if CheckFetchURL(rawURL) != nil || size < 0 {
		return errDownload
	}
	if u, err := url.Parse(rawURL); err != nil || !allowed[strings.ToLower(u.Hostname())] {
		return errDownload
	}
	control := func(network, address string, c syscall.RawConn) error {
		if !d.cfg.AllowLocal || !testing.Testing() {
			if err := publicAddress(address); err != nil {
				return err
			}
		}
		if d.cfg.Control != nil {
			return d.cfg.Control(network, address, c)
		}
		return nil
	}
	c := newFetchClient(fetchOpts{roots: d.cfg.Roots, control: control, maxRedirects: DownloadMaxRedirects,
		hosts: allowed, resolve: d.cfg.Resolve})
	err := getPinned(ctx, c, pace{stall: d.cfg.Stall, floor: d.cfg.Floor}, rawURL, size, sum, w, nil)
	if err != nil && errors.Is(err, context.DeadlineExceeded) {
		return errTimeout
	}
	return err
}

// DownloadWord is the fixed word of a Downloader error: download, size_mismatch, hash_mismatch,
// timeout, no_space or io.
func DownloadWord(err error) string {
	for _, w := range []error{errSize, errHash, errTimeout, errNoSpace, errIO, errDownload} {
		if errors.Is(err, w) {
			return w.Error()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errTimeout.Error()
	}
	return errDownload.Error()
}

// CheckFetchURL is file.fetch's URL rule: https://host[:port]/path, printable ASCII, no user info
// and no fragment.
func CheckFetchURL(s string) error { return checkFetchURL(s) }

// ValidHostname reports whether s is a host name file.fetch accepts in a URL.
func ValidHostname(s string) bool { return validHostname(s) }
