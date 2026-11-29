// Package state keeps the daemon's own files in its state directory: the machine key and what
// enrollment returned. Every write is atomic (temporary file, fsync, rename, fsync of the
// directory), so a crash leaves the old file or the new one, never half of either.
package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// File names inside the state directory.
const (
	KeyFile     = "machine.key"
	PendingFile = "pending.key"
	StateFile   = "state.json"
	RecipeFile  = "recipes.json"
	RecipeLock  = "recipes.lock"
	ModelFile   = "models.json"
	ModelLock   = "models.lock"
	// ModelStaging is the folder model.fetch downloads blobs to before it uploads them.
	ModelStaging = "models"
	// UpdateFile is the daemon's record of the daemon.update it was last sent.
	UpdateFile = "update.json"
	// AudioFile records the stops the audio daemon mitigation made, and AudioLock is locked
	// while it or a fleetd command reads and writes it.
	AudioFile = "audio-stops.json"
	AudioLock = "audio-stops.lock"
	// LedgerFile is the install ledger (see internal/ledger), and LedgerLock is locked while it
	// is written.
	LedgerFile = "ledger.json"
	LedgerLock = "ledger.lock"
)

const maxFileBytes = 16 << 10

// maxModelFileBytes caps ModelFile, which holds a signed model list (proto.MaxModelListBytes, in
// base64) besides what the daemon loaded from it.
const maxModelFileBytes = 128 << 10

// ErrNotEnrolled is returned by Load when the machine has not finished enrollment.
var ErrNotEnrolled = errors.New("not enrolled; run fleetd enroll")

// ErrRemoved is returned by Load when the server removed this machine.
var ErrRemoved = errors.New("this machine was removed from Fleet; run fleetd uninstall, then fleetd install with a new code to enroll it again")

// Dir is a state directory.
type Dir struct {
	Path string
	// SkipModeCheck turns off the permission checks, for tests on file systems that ignore modes.
	SkipModeCheck bool
	// RootOwned refuses any file not owned by root. The Linux daemon, which runs as root, sets it,
	// so a file left by another user (such as the daemon user of an older install) is never trusted.
	RootOwned bool
}

// Enrollment is what enrollment returned, kept in StateFile.
type Enrollment struct {
	Version  int    `json:"version"`
	Machine  string `json:"machine"`
	Name     string `json:"name"`
	Class    string `json:"class"` // assigned by Fleet
	Role     string `json:"role"`  // assigned by Fleet
	URL      string `json:"url"`
	Identity []byte `json:"identity"` // server identity public key
	Enrolled int64  `json:"enrolled"` // Unix seconds
	Removed  bool   `json:"removed,omitempty"`
}

// ParseEnrollment reads a state file's contents and checks them as Load does. A removed machine
// parses; its Removed is set.
func ParseEnrollment(b []byte) (*Enrollment, error) {
	var e Enrollment
	if err := proto.UnmarshalStrict(b, &e); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if err := e.check(); err != nil {
		return nil, err
	}
	return &e, nil
}

func (e *Enrollment) check() error {
	switch {
	case e.Version != 1:
		return fmt.Errorf("state: version %d not supported", e.Version)
	case !proto.ValidID(e.Machine), !proto.ValidName(e.Name), !proto.ValidClass(e.Class), !proto.ValidRole(e.Role):
		return errors.New("state: bad machine id, name, class or role")
	case len(e.Identity) != ed25519.PublicKeySize:
		return errors.New("state: bad identity key")
	}
	return proto.CheckServerURL(e.URL)
}

// IdentityKey returns the pinned server identity key.
func (e *Enrollment) IdentityKey() ed25519.PublicKey { return ed25519.PublicKey(e.Identity) }

// Load returns the machine key and enrollment. It fails with ErrNotEnrolled or ErrRemoved when the
// daemon should not connect.
func (d Dir) Load() (ed25519.PrivateKey, *Enrollment, error) {
	data, err := d.read(StateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, nil, err
	}
	e, err := ParseEnrollment(data)
	if err != nil {
		return nil, nil, err
	}
	if e.Removed {
		return nil, nil, ErrRemoved
	}
	key, err := d.readKey(KeyFile)
	if err != nil {
		return nil, nil, err
	}
	return key, e, nil
}

// PendingKey returns the key for an enrollment in progress, making it the first time. A retry
// after a crash or a dropped connection reuses the same key, so the server sees the same machine.
func (d Dir) PendingKey() (ed25519.PrivateKey, error) {
	k, err := d.readKey(PendingFile)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, k, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	enc := base64.StdEncoding.EncodeToString(k.Seed()) + "\n"
	if err := d.write(PendingFile, []byte(enc), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Commit finishes enrollment: the pending key becomes the machine key and the state file is
// written. The state file is written last, so a crash before it leaves the machine not enrolled
// and the retry still holds the same key.
func (d Dir) Commit(e *Enrollment) error {
	if err := e.check(); err != nil {
		return err
	}
	k, err := d.readKey(PendingFile)
	if err != nil {
		return fmt.Errorf("state: no pending key: %w", err)
	}
	enc := base64.StdEncoding.EncodeToString(k.Seed()) + "\n"
	if err := d.write(KeyFile, []byte(enc), 0o600); err != nil {
		return err
	}
	if err := d.writeState(e); err != nil {
		return err
	}
	return d.remove(PendingFile)
}

// MarkRemoved records that the server removed this machine. The key is destroyed.
func (d Dir) MarkRemoved() error {
	data, err := d.read(StateFile)
	if err != nil {
		return err
	}
	var e Enrollment
	if err := proto.UnmarshalStrict(data, &e); err != nil {
		return err
	}
	e.Removed = true
	if err := d.writeState(&e); err != nil {
		return err
	}
	return d.remove(KeyFile)
}

// Enrolled reports whether a state file exists, removed or not.
func (d Dir) Enrolled() bool {
	_, err := os.Lstat(filepath.Join(d.Path, StateFile))
	return err == nil
}

// ReadRecipeState returns the recipe state file, or nil when there is none yet. The recipe
// package owns its format.
func (d Dir) ReadRecipeState() ([]byte, error) {
	b, err := d.read(RecipeFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// WriteRecipeState replaces the recipe state file atomically.
func (d Dir) WriteRecipeState(b []byte) error { return d.write(RecipeFile, b, 0o600) }

// RecipeLockPath is the file the recipe engine locks while it applies.
func (d Dir) RecipeLockPath() string { return filepath.Join(d.Path, RecipeLock) }

// ReadModelState returns the model state file, or nil when there is none yet. The model package
// owns its format.
func (d Dir) ReadModelState() ([]byte, error) {
	b, err := d.readMax(ModelFile, maxModelFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// WriteModelState replaces the model state file atomically.
func (d Dir) WriteModelState(b []byte) error {
	if len(b) > maxModelFileBytes {
		return fmt.Errorf("state: %s would be too large", ModelFile)
	}
	return d.write(ModelFile, b, 0o600)
}

// ModelLockPath is the file the model engine locks while a model action runs.
func (d Dir) ModelLockPath() string { return filepath.Join(d.Path, ModelLock) }

// ModelStagingPath is the folder model.fetch stages blobs in. The model package makes it and
// opens it without following links.
func (d Dir) ModelStagingPath() string { return filepath.Join(d.Path, ModelStaging) }

// ReadUpdateState returns the update record, or nil when there is none yet. The selfupdate
// package owns its format.
func (d Dir) ReadUpdateState() ([]byte, error) {
	b, err := d.read(UpdateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// WriteUpdateState replaces the update record atomically.
func (d Dir) WriteUpdateState(b []byte) error { return d.write(UpdateFile, b, 0o600) }

// ReadAudioState returns the audio mitigation record, or nil when there is none yet. The
// audiomit package owns its format.
func (d Dir) ReadAudioState() ([]byte, error) {
	b, err := d.read(AudioFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// WriteAudioState replaces the audio mitigation record atomically and durably.
func (d Dir) WriteAudioState(b []byte) error { return d.write(AudioFile, b, 0o600) }

// AudioLockPath is the file locked while the audio mitigation record is read and written.
func (d Dir) AudioLockPath() string { return filepath.Join(d.Path, AudioLock) }

// LedgerPath and LedgerLockPath are the install ledger and its lock (see internal/ledger).
func (d Dir) LedgerPath() string     { return filepath.Join(d.Path, LedgerFile) }
func (d Dir) LedgerLockPath() string { return filepath.Join(d.Path, LedgerLock) }

func (d Dir) writeState(e *Enrollment) error {
	b, err := proto.Canonical(e)
	if err != nil {
		return err
	}
	return d.write(StateFile, append(b, '\n'), 0o600)
}

func (d Dir) readKey(name string) (ed25519.PrivateKey, error) {
	data, err := d.read(name)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("state: %s is damaged", name)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func (d Dir) read(name string) ([]byte, error) { return d.readMax(name, maxFileBytes) }

func (d Dir) readMax(name string, max int) ([]byte, error) {
	p := filepath.Join(d.Path, name)
	// O_NONBLOCK: opening a FIFO put in place of the file returns at once instead of hanging.
	f, err := os.OpenFile(p, os.O_RDONLY|oNoFollow|oNonBlock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("state: %s is not a regular file", name)
	}
	if d.RootOwned && fileOwner(fi) != 0 {
		return nil, fmt.Errorf("state: %s is not owned by root; run fleetd install again to move the state to root", name)
	}
	if !d.SkipModeCheck && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("state: %s must not be readable by group or others", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, fmt.Errorf("state: %s is too large", name)
	}
	return data, nil
}

func (d Dir) write(name string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.Path, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(d.Path, name)); err != nil {
		return err
	}
	ok = true
	return d.syncDir()
}

func (d Dir) remove(name string) error {
	err := os.Remove(filepath.Join(d.Path, name))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return d.syncDir()
}

func (d Dir) syncDir() error {
	f, err := os.Open(d.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
