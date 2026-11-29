//go:build unix

package audiomit

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// FileStore is the record in the state directory: state.AudioFile, written atomically and
// durably, beside state.AudioLock, which is locked with flock while it is read and written. The
// lock goes with the process, so a daemon killed while it holds it does not keep it.
type FileStore struct{ Dir state.Dir }

// Read implements Store.
func (s FileStore) Read() ([]byte, error) { return s.Dir.ReadAudioState() }

// Write implements Store.
func (s FileStore) Write(b []byte) error { return s.Dir.WriteAudioState(b) }

// lockPoll is how often Lock tries again while another process holds the lock.
const lockPoll = 50 * time.Millisecond

// Lock implements Store. It does not make the state directory: with none there is no record.
func (s FileStore) Lock(wait time.Duration) (func(), error) {
	f, err := os.OpenFile(s.Dir.AudioLockPath(), os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				unix.Flock(int(f.Fd()), unix.LOCK_UN)
				f.Close()
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			f.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			f.Close()
			return nil, ErrLocked
		}
		time.Sleep(lockPoll)
	}
}
