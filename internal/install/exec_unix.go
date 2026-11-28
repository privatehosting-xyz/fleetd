//go:build unix

package install

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Exec is the real Runner. A command with AsUser runs with that user's uid and gid, no
// supplementary groups and a minimal environment.
func Exec(lookup func(string) (int, int, error)) Runner {
	return func(ctx context.Context, c Cmd) ([]byte, error) {
		if len(c.Argv) == 0 {
			return nil, errors.New("empty command")
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...)
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
		cmd.Dir = "/"
		if c.Stdin != "" {
			cmd.Stdin = strings.NewReader(c.Stdin)
		}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = os.Stderr
		if c.AsUser != "" {
			uid, gid, err := lookup(c.AsUser)
			if err != nil {
				return nil, err
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}},
			}
		}
		err := cmd.Run()
		return out.Bytes(), err
	}
}

// openNoFollow opens p for appending, making it if needed, and fails if p is a symbolic link.
func openNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
}

// linkCount returns the number of hard links of a file, or 0 if it cannot tell.
func linkCount(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 0
}
