// Package ledger is the record of what fleetd put on a machine: the accounts recipes made, the
// units and launchd jobs they wrote, and the directories fleetd and its recipes own. Each is
// written down before it is made, so a crash between the two leaves the record and never the
// thing alone. The ledger is a file in the daemon's state directory, root's and 0600.
//
// The ledger is a list of hints for fleetd purge, never an authority: purge removes only what
// is inside the paths and names fleetd itself would make (see internal/install), whatever the
// ledger says. A ledger someone wrote by hand cannot widen what purge removes.
package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// The kinds of entry.
const (
	KindAccount = "account" // a system account (and its group of the same name)
	KindUnit    = "unit"    // a systemd unit name, or on macOS the unit a launchd job is named from
	KindPath    = "path"    // an absolute path fleetd made
)

// Bounds. A ledger past them is not written, and not read.
const (
	MaxEntries = 4096
	maxName    = 512
	maxBytes   = 1 << 20
)

// Entry is one thing fleetd made.
type Entry struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

func (e Entry) String() string { return e.Kind + " " + e.Name }

// Valid reports whether e is an entry the ledger keeps: a known kind, and a name of at most 512
// bytes with no control character in it; a path is absolute and clean.
func (e Entry) Valid() bool {
	if len(e.Name) == 0 || len(e.Name) > maxName || strings.ContainsFunc(e.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}
	switch e.Kind {
	case KindAccount, KindUnit:
		return !strings.ContainsAny(e.Name, "/ ")
	case KindPath:
		return filepath.IsAbs(e.Name) && filepath.Clean(e.Name) == e.Name && e.Name != "/"
	}
	return false
}

type file struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// File is a ledger at Path, written under a lock on the file Lock.
type File struct {
	Path, Lock string
}

// mu keeps the writers of one process apart; lock (see lock_unix.go) keeps processes apart: the
// daemon and an install run at the same time.
var mu sync.Mutex

// Add records entries that are not in the ledger yet, making it if there is none. An entry that
// is not Valid is an error, and nothing is written.
func (f File) Add(entries ...Entry) error {
	for _, e := range entries {
		if !e.Valid() {
			return fmt.Errorf("ledger: bad entry %q", e.String())
		}
	}
	mu.Lock()
	defer mu.Unlock()
	unlock, err := lock(f.Lock)
	if err != nil {
		return err
	}
	defer unlock()
	have, err := Read(f.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// A ledger that cannot be read is not written over: what it held would be lost.
		return err
	}
	n := len(have)
	for _, e := range entries {
		if !slices.Contains(have, e) {
			have = append(have, e)
		}
	}
	if len(have) == n {
		return nil
	}
	if len(have) > MaxEntries {
		return errors.New("ledger: full")
	}
	b, err := json.MarshalIndent(file{Version: 1, Entries: have}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(f.Path, append(b, '\n'))
}

// Read returns the entries of the ledger at p. A missing ledger is fs.ErrNotExist. It is read
// without following a link; one that is not a regular file, is too large or does not parse is an
// error. Entries that are not Valid are dropped.
func Read(p string) ([]Entry, error) {
	fd, err := os.OpenFile(p, os.O_RDONLY|oNoFollow|oNonBlock, 0)
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	fi, err := fd.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("ledger: %s is not a regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(fd, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("ledger: %s is too large", p)
	}
	var lf file
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&lf); err != nil {
		return nil, fmt.Errorf("ledger: %s: %w", p, err)
	}
	if lf.Version != 1 {
		return nil, fmt.Errorf("ledger: %s: version %d not supported", p, lf.Version)
	}
	out := lf.Entries[:0]
	for _, e := range lf.Entries {
		if e.Valid() && !slices.Contains(out, e) {
			out = append(out, e)
		}
		if len(out) == MaxEntries {
			break
		}
	}
	return out, nil
}

func writeAtomic(p string, b []byte) error {
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(p)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, p); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
