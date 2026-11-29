package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/audiomit"
	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// audioFake is a process table with one stopped audiomxd. Nothing real is signalled.
type audioFake struct {
	proc    audiomit.Proc
	sent    []syscall.Signal
	sigErr  error
	finds   int
	headErr error
}

func (f *audioFake) Headless() (bool, error) { return true, f.headErr }
func (f *audioFake) Find() ([]audiomit.Proc, error) {
	f.finds++
	return []audiomit.Proc{f.proc}, nil
}
func (f *audioFake) Lookup(pid int) (audiomit.Proc, error) {
	if pid != f.proc.PID {
		return audiomit.Proc{}, audiomit.ErrGone
	}
	return f.proc, nil
}
func (f *audioFake) CPUTime(context.Context, int) (time.Duration, error) { return 0, nil }
func (f *audioFake) Signal(pid int, sig syscall.Signal) error {
	if f.sigErr != nil {
		return f.sigErr
	}
	f.sent = append(f.sent, sig)
	f.proc.Stopped = sig == syscall.SIGSTOP
	return nil
}

func newAudioFake() *audioFake {
	return &audioFake{proc: audiomit.Proc{Identity: audiomit.Identity{PID: 4242, Start: 77}, Path: audiomit.Target, UID: 202, PPID: 1, Stopped: true}}
}

// recordStop writes a record of a stop of f's process into dir.
func recordStop(t *testing.T, dir string, _ *audioFake) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b := []byte(`{"version":1,"stops":[{"pid":4242,"start_us":77,"at_ms":1}]}`)
	if err := os.WriteFile(filepath.Join(dir, state.AudioFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAudioResume(t *testing.T) {
	var out bytes.Buffer
	dir := filepath.Join(t.TempDir(), "state")
	mk := func(goos string, euid int, f *audioFake) *env {
		out.Reset()
		return &env{goos: goos, stdout: &out, stderr: &out, geteuid: func() int { return euid },
			skipOwnerCheck: true, skipModeCheck: true, audioSys: f}
	}
	args := []string{"audio-resume", "--state", dir}

	for _, tc := range []struct {
		goos string
		euid int
		want int
		says string
	}{
		{"linux", 0, exitUsage, "macOS only"},
		{"darwin", 501, exitUsage, "must run as root"},
		{"darwin", 0, exitOK, "no state directory"},
	} {
		f := newAudioFake()
		if st := mk(tc.goos, tc.euid, f).main(context.Background(), args); st != tc.want || !strings.Contains(out.String(), tc.says) {
			t.Errorf("%s %d: %d %q", tc.goos, tc.euid, st, out.String())
		}
		if len(f.sent) != 0 {
			t.Errorf("%s %d: signalled %v", tc.goos, tc.euid, f.sent)
		}
	}
	if st := mk("darwin", 0, newAudioFake()).main(context.Background(), []string{"audio-resume", "extra"}); st != exitUsage {
		t.Errorf("extra argument: %d", st)
	}

	// A recorded stop is resumed and spared.
	f := newAudioFake()
	recordStop(t, dir, f)
	if st := mk("darwin", 0, f).main(context.Background(), args); st != exitOK || !strings.Contains(out.String(), "resumed pid 4242") {
		t.Fatalf("resume: %d %q", st, out.String())
	}
	if len(f.sent) != 1 || f.sent[0] != syscall.SIGCONT {
		t.Fatalf("signals %v", f.sent)
	}
	b, _ := os.ReadFile(filepath.Join(dir, state.AudioFile))
	rec, err := audiomit.ParseRecord(b)
	if err != nil || len(rec.Stops) != 0 || len(rec.Spared) != 1 {
		t.Fatalf("record after resume: %s %v", b, err)
	}
	// Nothing more to do the second time.
	if st := mk("darwin", 0, f).main(context.Background(), args); st != exitOK || !strings.Contains(out.String(), "no stop is recorded") {
		t.Fatalf("second resume: %d %q", st, out.String())
	}

	// A refused SIGCONT fails and keeps the record.
	f = newAudioFake()
	f.sigErr = syscall.EPERM
	recordStop(t, dir, f)
	if st := mk("darwin", 0, f).main(context.Background(), args); st != exitFail {
		t.Fatalf("refused: %d %q", st, out.String())
	}
	b, _ = os.ReadFile(filepath.Join(dir, state.AudioFile))
	if rec, _ := audiomit.ParseRecord(b); len(rec.Stops) != 1 {
		t.Fatalf("record dropped: %s", b)
	}

	// A record that cannot be read still resumes the stopped target, and is left as it is.
	f = newAudioFake()
	if err := os.WriteFile(filepath.Join(dir, state.AudioFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := mk("darwin", 0, f).main(context.Background(), args); st != exitOK || !strings.Contains(out.String(), "cannot be read") || !strings.Contains(out.String(), "resumed pid 4242") {
		t.Fatalf("unreadable: %d %q", st, out.String())
	}
	if len(f.sent) != 1 || f.sent[0] != syscall.SIGCONT {
		t.Fatalf("unreadable: signals %v", f.sent)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, state.AudioFile)); string(b) != "{not json" {
		t.Fatalf("unreadable record rewritten: %s", b)
	}
}

func TestAudioUninstall(t *testing.T) {
	var out bytes.Buffer
	dir := filepath.Join(t.TempDir(), "state")
	f := newAudioFake()
	recordStop(t, dir, f)
	e := &env{goos: "darwin", stdout: &out, stderr: &out, skipOwnerCheck: true, skipModeCheck: true, audioSys: f}
	if err := e.audioUninstall(dir)(); err != nil || len(f.sent) != 1 || !strings.Contains(out.String(), "  resumed pid 4242") {
		t.Fatalf("%v %v %q", err, f.sent, out.String())
	}
	// No state directory: nothing to do, no error.
	if err := e.audioUninstall(filepath.Join(dir, "none"))(); err != nil {
		t.Fatal(err)
	}
}

func TestStartAudio(t *testing.T) {
	dir := state.Dir{Path: t.TempDir(), SkipModeCheck: true}
	for _, tc := range []struct {
		goos string
		root bool
	}{{"linux", true}, {"darwin", false}} {
		e := &env{goos: tc.goos, audioSys: newAudioFake()}
		status, stop := e.startAudio(context.Background(), quietLog(), dir, tc.root)
		stop()
		if status != nil {
			t.Errorf("%s root %v: started", tc.goos, tc.root)
		}
	}

	// On a Mac as root: the start resumes a recorded stop, and the switch is read.
	f := newAudioFake()
	recordStop(t, dir.Path, f)
	switched := 0
	e := &env{goos: "darwin", audioSys: f, audioSwitch: func() (bool, error) { switched++; return true, nil }}
	status, stop := e.startAudio(context.Background(), quietLog(), dir, true)
	if status == nil {
		t.Fatal("not started")
	}
	stop()
	if len(f.sent) != 1 || f.sent[0] != syscall.SIGCONT || switched == 0 {
		t.Fatalf("signals %v, switch read %d times", f.sent, switched)
	}
	if st := status(); st.Enabled || st.LastAction != audiomit.ActionResume {
		t.Fatalf("status %+v", st)
	}
}

func TestAudioOffFailsTowardOff(t *testing.T) {
	// A system with no layout has no switch file to read: off.
	e := &env{goos: "windows"}
	if off, _ := e.audioOff(); !off {
		t.Fatal("no layout but on")
	}
}
