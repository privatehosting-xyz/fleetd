//go:build unix

package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// The daemon's side of the exchange directory.

// WriteConfirmed says, for the update job, that the daemon running the build sha came up and
// reached Fleet. It does nothing when the exchange directory is missing (an install that has no
// update job).
func WriteConfirmed(exchange, sha string) error {
	if !ValidSHA256(sha) {
		return errors.New("updater: not a build hash")
	}
	r, err := openDir(exchange, os.Getuid(), true)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.Close()
	return writeAtomic(r, ConfirmedFile, []byte("confirmed "+sha+"\n"), 0o600)
}

// ReadResult returns the update job's last result; fs.ErrNotExist when there is none.
func ReadResult(exchange string) (Result, error) {
	r, err := openDir(exchange, os.Getuid(), true)
	if err != nil {
		return Result{}, err
	}
	defer r.Close()
	b, err := readSmall(r, ResultFile, os.Getuid(), maxRequest)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if err := proto.UnmarshalStrict(b, &res); err != nil {
		return Result{}, fmt.Errorf("updater: the update result is damaged")
	}
	return res, nil
}

// HashExecutable returns the SHA-256 of the file at path, read as the updater reads a build.
func HashExecutable(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sha, n, err := hashOpen(f, MaxBinary)
	if err != nil {
		return "", err
	}
	if n > MaxBinary {
		return "", StagingSize
	}
	return sha, nil
}

// OpenExchange opens the exchange directory as the daemon uses it: its own, mode 0700, not a
// link.
func OpenExchange(exchange string) (*os.Root, error) { return openDir(exchange, os.Getuid(), true) }

// Stage puts the build the daemon downloaded at StagingFile: a new temporary file, mode 0600,
// that fill writes, synced and renamed into place only when fill returns nil, and the directory
// synced. A daemon killed part way leaves at most the temporary file, which Clear removes.
func Stage(exchange string, fill func(w io.Writer) error) error {
	r, err := OpenExchange(exchange)
	if err != nil {
		return err
	}
	defer r.Close()
	tmp := tempName(StagingFile)
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	err = fill(f)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, StagingFile)
	}
	if err != nil {
		r.Remove(tmp)
		return err
	}
	return syncDir(r, ".")
}

// WriteRequest writes the daemon's request for the build it staged. The manifest is checked as
// ParseRequest checks it, so the update job is never handed one it would refuse as malformed.
func WriteRequest(exchange string, req Request) error {
	if err := req.Manifest.check(); err != nil {
		return err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if len(b) > maxRequest {
		return BadRequest
	}
	r, err := OpenExchange(exchange)
	if err != nil {
		return err
	}
	defer r.Close()
	return writeAtomic(r, RequestFile, b, 0o600)
}

// HasRequest reports whether a request is waiting for the update job.
func HasRequest(exchange string) (bool, error) {
	r, err := OpenExchange(exchange)
	if err != nil {
		return false, err
	}
	defer r.Close()
	_, err = r.Lstat(RequestFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Clear removes what the daemon put in the exchange directory for an update: the request, the
// staged build and the daemon's own temporary files. It is for when no request of the daemon's can
// be waiting: at start, after a download that stopped, or once the update job answered.
func Clear(exchange string) error {
	r, err := OpenExchange(exchange)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.Remove(RequestFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return removeDaemonFiles(r)
}

// Withdraw takes back the request the daemon wrote, if the update job has not taken it: the
// request is removed, and then the staged build. When the request is already gone the update job
// took it, so the staged build is left for it, its result is still to come, and taken is true.
func Withdraw(exchange string) (taken bool, err error) {
	r, err := OpenExchange(exchange)
	if err != nil {
		return false, err
	}
	defer r.Close()
	err = r.Remove(RequestFile)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, removeDaemonFiles(r)
}

// removeDaemonFiles removes the staged build and the daemon's temporary files: those of a staged
// build, a request and a confirmation. The update job's own are its to sweep.
func removeDaemonFiles(r *os.Root) error {
	errs := []error{r.RemoveAll(StagingFile)}
	d, err := r.OpenFile(".", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	errs = append(errs, err)
	for _, n := range names {
		for _, f := range []string{StagingFile, RequestFile, ConfirmedFile} {
			if isTemp(n) && strings.HasPrefix(n, "."+f+tempMark) {
				errs = append(errs, r.RemoveAll(n))
			}
		}
	}
	errs = append(errs, syncDir(r, "."))
	return errors.Join(errs...)
}

// RemoveResult removes the update job's last result, so the next one read is the answer to the
// request the daemon is about to write.
func RemoveResult(exchange string) error {
	r, err := OpenExchange(exchange)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.Remove(ResultFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(r, ".")
}
