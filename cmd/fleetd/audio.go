package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/audiomit"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// audioStopWait is how long the daemon waits, as it exits, for the audio mitigation to resume
// what it stopped. launchd allows a job 20 seconds after SIGTERM.
const audioStopWait = 10 * time.Second

// audioSystem is the System the audio mitigation uses; tests replace it.
func (e *env) audioSystem() audiomit.System {
	if e.audioSys != nil {
		return e.audioSys
	}
	return audiomit.NewSystem()
}

// audioOff reports whether the audio mitigation is switched off: anything at the layout's
// AudioOffFile. A file that is there but fails the checks the development mode file gets still
// switches it off, so that a doubt ends in the daemon stopping nothing.
func (e *env) audioOff() (bool, error) {
	if e.audioSwitch != nil {
		return e.audioSwitch()
	}
	l, err := e.layout()
	if err != nil || l.AudioOffFile == "" {
		return true, err
	}
	on, err := policy.DevelopmentMode(l.AudioOffFile)
	return on || err != nil, err
}

// startAudio starts the audio mitigation of a macOS daemon running as root. status is nil
// elsewhere. stop ends it and waits, at most audioStopWait, for it to resume what it stopped.
func (e *env) startAudio(ctx context.Context, log *slog.Logger, dir state.Dir, root bool) (status func() proto.AudioMitigation, stop func()) {
	if e.goos != "darwin" || !root {
		return nil, func() {}
	}
	if off, err := e.audioOff(); off {
		log.Info("audio mitigation is switched off", "event", "audio_mitigation", "err", err)
	}
	eng := audiomit.New(audiomit.Config{
		System:   e.audioSystem(),
		Store:    audiomit.FileStore{Dir: dir},
		Disabled: func() bool { off, _ := e.audioOff(); return off },
		Logger:   log,
	})
	ctx, cancel := context.WithCancel(ctx)
	done := eng.Start(ctx)
	return eng.Status, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(audioStopWait):
			log.Error("audio mitigation: still resuming as the daemon exits; the record stays and the next start resumes", "event", "audio_mitigation")
		}
	}
}

// audioResume is fleetd audio-resume: root resumes by hand what the daemon's audio mitigation
// stopped, and the daemon then leaves that instance alone.
func (e *env) audioResume(args []string) int {
	_, stateDir, err := e.paths("audio-resume", args)
	if err != nil {
		return exitUsage
	}
	if e.goos != "darwin" {
		return e.fail(exitUsage, "audio-resume is for macOS only")
	}
	if e.geteuid() != 0 {
		return e.fail(exitUsage, "audio-resume must run as root")
	}
	dir := state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck, RootOwned: !e.skipOwnerCheck}
	lines, err := audiomit.ResumeRecorded(e.audioSystem(), audiomit.FileStore{Dir: dir}, audiomit.ReasonByHand, true, nil)
	for _, l := range lines {
		fmt.Fprintln(e.stdout, l)
	}
	if err != nil {
		if errors.Is(err, audiomit.ErrLocked) {
			return e.fail(exitFail, "the record is locked by the daemon; try again")
		}
		return e.fail(exitFail, "%v", err)
	}
	return exitOK
}

// audioUninstall is install.Options.ResumeAudio for fleetd uninstall on macOS.
func (e *env) audioUninstall(stateDir string) func() error {
	return func() error {
		dir := state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck, RootOwned: !e.skipOwnerCheck}
		lines, err := audiomit.ResumeRecorded(e.audioSystem(), audiomit.FileStore{Dir: dir}, audiomit.ReasonUninstall, false, nil)
		for _, l := range lines {
			fmt.Fprintln(e.stdout, "  "+l)
		}
		return err
	}
}
