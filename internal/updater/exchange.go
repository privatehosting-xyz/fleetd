//go:build unix

package updater

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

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
