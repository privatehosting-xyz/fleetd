package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/selfupdate"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// applyUpdate is the update job (Linux): fleetd-update.service runs it as root, outside the
// daemon's sandbox, from its own copy of fleetd. It applies the update the daemon asked for,
// commits it once the new daemon confirms, rolls it back at the deadline or when the daemon fails,
// and writes the result for the daemon (see internal/updater and docs/updates.md).
func (e *env) applyUpdate(ctx context.Context, args []string) int {
	if len(args) != 0 {
		return e.fail(exitUsage, "fleetd apply-update takes no argument and is run by systemd on Linux")
	}
	if e.goos != "linux" {
		return e.fail(exitUsage, "fleetd apply-update is run by systemd on Linux only")
	}
	if e.geteuid() != 0 {
		return e.fail(exitFail, "fleetd apply-update must run as root, as its systemd unit runs it")
	}
	l, err := e.layout()
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	systemctl := "/usr/bin/systemctl"
	if _, err := os.Stat(systemctl); err != nil {
		systemctl = "/bin/systemctl"
	}
	run := e.runTool
	if run == nil {
		run = runTool
	}
	u, err := updater.New(updateConfig(l, systemctl, run))
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	if err := u.Run(ctx); err != nil {
		return e.fail(exitFail, "%v", err)
	}
	if res, err := updater.ReadResult(l.Exchange()); err == nil && res.Outcome != "" {
		slog.New(slog.NewTextHandler(e.stderr, nil)).Info("update", "outcome", res.Outcome, "reason", res.Reason,
			"from", res.From, "to", res.To, "sequence", res.Sequence)
	}
	return exitOK
}

// updateConfig is the update job's configuration: root-owned paths of the layout, including the
// development mode file the updater checks itself, and systemctl to restart the daemon.
func updateConfig(l install.Layout, systemctl string, run func(context.Context, ...string) error) updater.Config {
	return updater.Config{
		Paths: updater.Paths{
			Programs: l.ProgramDir, Update: l.UpdateDir, Exchange: l.Exchange(), DevelopmentFile: l.DevelopmentFile,
		},
		UID:      0,
		SelfCopy: true,
		Restart: func(ctx context.Context) error {
			// A daemon systemd gave up on is not restarted until it is reset.
			run(ctx, systemctl, "reset-failed", install.Linux.Label)
			return run(ctx, systemctl, "--no-block", "restart", install.Linux.Label)
		},
		DaemonFailed: func(ctx context.Context) bool {
			return run(ctx, systemctl, "is-failed", "--quiet", install.Linux.Label) == nil
		},
	}
}

// runTool runs a system tool with a fixed environment and a time limit; nil when it exits 0.
func runTool(ctx context.Context, argv ...string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Dir = "/"
	return cmd.Run()
}

// updateHooks are the daemon's side of updates: at start it logs the update job's last result,
// and once it has reached Fleet it confirms the build it runs, so a pending update of it is
// committed. The update job is fleetd-update.service on Linux and the loader on macOS; elsewhere
// the hooks do nothing.
type updateHooks struct {
	log      *slog.Logger
	exchange string
	once     sync.Once
	// self is the running binary; tests replace it.
	self func() (string, error)
}

func (e *env) updateHooks(log *slog.Logger) *updateHooks {
	if e.goos != "linux" && e.goos != "darwin" {
		return nil
	}
	l, err := e.layout()
	if err != nil {
		return nil
	}
	h := &updateHooks{log: log, exchange: l.Exchange(), self: func() (string, error) { return "/proc/self/exe", nil }}
	if e.goos == "darwin" {
		// macOS has no /proc. The path the daemon was started by goes through the link current,
		// which an update may point elsewhere while it runs; it is resolved now, at start, to the
		// build this daemon runs.
		p, err := executable()
		h.self = func() (string, error) { return p, err }
	}
	if e.updateExchange != "" {
		h.exchange = e.updateExchange
	}
	if e.selfPath != nil {
		h.self = e.selfPath
	}
	return h
}

// executable returns the running binary's path with every link in it resolved.
func executable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// logLast logs the update job's last result, if there is one.
func (h *updateHooks) logLast() {
	if h == nil {
		return
	}
	res, err := updater.ReadResult(h.exchange)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		h.log.Warn("could not read the last update result", "err", err)
	default:
		h.log.Info("last update", "outcome", res.Outcome, "reason", res.Reason, "from", res.From, "to", res.To, "sequence", res.Sequence)
	}
}

// confirm, on the first session only, writes the confirmation for the build this daemon runs.
// It returns at once; the hash is taken in the background. done, if set, is called after.
func (h *updateHooks) confirm(done func(error)) {
	if h == nil {
		return
	}
	h.once.Do(func() {
		go func() {
			err := h.writeConfirmed()
			if err != nil {
				h.log.Warn("could not confirm the running build for the update job", "err", err)
			}
			if done != nil {
				done(err)
			}
		}()
	})
}

func (h *updateHooks) writeConfirmed() error {
	p, err := h.self()
	if err != nil {
		return err
	}
	sha, err := updater.HashExecutable(p)
	if err != nil {
		return err
	}
	return updater.WriteConfirmed(h.exchange, sha)
}

// updateEngine runs daemon.update: it downloads a build Fleet pinned from the enrolled server,
// stages it in the exchange directory and hands it to the update job (see internal/selfupdate).
// It is nil where there is no update job (not Linux or macOS, or no layout). It is offered only
// as root, with the exchange directory in place and root's, on macOS with the loader installed,
// and in development mode, as builds are not signed yet.
func (e *env) updateEngine(log *slog.Logger, dir state.Dir, machine, url string, client *http.Client, h *updateHooks, development func() bool) *selfupdate.Engine {
	if h == nil {
		return nil
	}
	l, err := e.layout()
	if err != nil {
		return nil
	}
	cfg := selfupdate.Config{
		Machine: machine, URL: url, HTTPClient: client, Exchange: h.exchange, Programs: l.ProgramDir,
		Store: dir, Development: development, Logger: log,
		Available: func() bool {
			if e.geteuid() != 0 {
				return false
			}
			r, err := updater.OpenExchange(h.exchange)
			if err != nil {
				return false
			}
			r.Close()
			return e.goos != "darwin" || e.loaderPresent()
		},
		Self: func() (string, error) {
			p, err := h.self()
			if err != nil {
				return "", err
			}
			return updater.HashExecutable(p)
		},
	}
	if e.goos == "darwin" {
		// The loader's update op runs the update job; its restart of the daemon ends this process.
		cfg.Handover = loaderUpdate
	}
	return selfupdate.New(cfg)
}
