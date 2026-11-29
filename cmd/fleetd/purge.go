package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/agent"
	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/state"
)

// purge is fleetd purge (see docs/purge.md): it takes fleetd, and everything it and its recipes
// put on the machine, off it. It prints the plan first; with --dry-run that is all it does.
// Otherwise it goes on only with --yes, or once the machine's name is typed in.
func (e *env) purge(ctx context.Context, args []string) int {
	l, err := e.layout()
	if err != nil {
		return e.fail(exitUsage, "%v", err)
	}
	o := install.Options{Layout: l, Out: e.stdout}
	var yes bool
	fs := flag.NewFlagSet("fleetd purge", flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.BoolVar(&o.DryRun, "dry-run", false, "print the plan and change nothing")
	fs.BoolVar(&o.KeepModels, "keep-models", false, "keep each recipe's model files")
	fs.BoolVar(&yes, "yes", false, "do not ask for the machine's name")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		return e.fail(exitUsage, "unexpected argument %q", fs.Arg(0))
	}
	// A dry run reads root's files too (the ledger, the made-directories marker), so it is root
	// only as well.
	if e.geteuid() != 0 {
		return e.fail(exitUsage, "purge must run as root")
	}
	o.Run = install.Exec()
	if e.installOpts != nil {
		e.installOpts(&o)
	}
	if e.goos == "darwin" && o.ResumeAudio == nil {
		o.ResumeAudio = e.audioUninstall(filepath.Join(o.Root, o.Layout.StateDir))
	}
	return e.runPurge(ctx, &o, yes)
}

// runPurge plans, prints, confirms and runs a purge; the loader runs it with yes.
func (e *env) runPurge(ctx context.Context, o *install.Options, yes bool) int {
	plan, err := install.PlanPurge(ctx, o)
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	plan.Print(e.stdout)
	if o.DryRun {
		fmt.Fprintln(e.stdout, "dry run: nothing was changed")
		return exitOK
	}
	if !yes {
		name := e.machineName(o)
		fmt.Fprintf(e.stdout, "This cannot be undone. Type the machine's name (%s) to purge it: ", name)
		typed, err := readLine(e.stdin)
		fmt.Fprintln(e.stdout)
		if err != nil || typed != name {
			return e.fail(exitFail, "purge: not confirmed; nothing was changed")
		}
	}
	rep := install.Purge(ctx, o, plan)
	rep.Print(e.stdout)
	if !rep.OK() {
		return exitFail
	}
	return exitOK
}

// machineName is the name the machine enrolled with, or, where there is no enrollment to read, its
// host name up to the first dot.
func (e *env) machineName(o *install.Options) string {
	dir := state.Dir{Path: filepath.Join(o.Root, o.Layout.StateDir), SkipModeCheck: e.skipModeCheck, RootOwned: !e.skipOwnerCheck}
	if _, enr, err := dir.Load(); err == nil && enr.Name != "" {
		return enr.Name
	}
	h, _ := os.Hostname()
	h, _, _ = strings.Cut(h, ".")
	if h == "" {
		return "this-machine"
	}
	return h
}

// purgeTool is runTool with SYSTEMD_IN_CHROOT=0, as for the snapshot helper: in the daemon's
// sandbox systemd-run would otherwise take itself to be in a chroot and do nothing.
func purgeTool(ctx context.Context, argv ...string) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "SYSTEMD_IN_CHROOT=0"}
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(argv[0]), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// loaderPurge is the purge the loader runs, on macOS (OpPurge): the loader's own job goes last.
// What it did goes to the loader's log.
func (e *env) loaderPurge(ctx context.Context, keepModels bool) error {
	l, err := e.layout()
	if err != nil {
		return err
	}
	o := install.Options{Layout: l, Out: e.stderr, Run: install.Exec(), KeepModels: keepModels, PurgeSelf: true}
	if e.installOpts != nil {
		e.installOpts(&o)
	}
	if o.ResumeAudio == nil {
		o.ResumeAudio = e.audioUninstall(filepath.Join(o.Root, o.Layout.StateDir))
	}
	plan, err := install.PlanPurge(ctx, &o)
	if err != nil {
		return err
	}
	plan.Print(e.stderr)
	rep := install.Purge(ctx, &o, plan)
	rep.Print(e.stderr)
	if !rep.OK() {
		return fmt.Errorf("purge: %d steps failed", len(rep.Failed))
	}
	return nil
}

func readLine(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("no input")
	}
	line, err := bufio.NewReader(io.LimitReader(r, 256)).ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// purgeConfig is daemon.purge for the daemon: available as root, in an install a purge job can
// be started for, and started outside the daemon. On Linux that is a transient unit, on macOS
// the loader.
func (e *env) purgeConfig(name string) *agent.Purge {
	if e.goos != "linux" && e.goos != "darwin" {
		return nil
	}
	l, err := e.layout()
	if err != nil {
		return nil
	}
	p := &agent.Purge{Name: name}
	switch e.goos {
	case "linux":
		p.Available = func() bool {
			if e.geteuid() != 0 {
				return false
			}
			fi, err := os.Stat(l.Binary)
			return err == nil && fi.Mode().IsRegular()
		}
		p.Start = func(keep bool) error {
			sdrun := "/usr/bin/systemd-run"
			if _, err := os.Stat(sdrun); err != nil {
				sdrun = "/bin/systemd-run"
			}
			run := e.runTool
			if run == nil {
				run = purgeTool
			}
			return run(context.Background(), install.PurgeJobArgv(sdrun, l.Binary, keep)...)
		}
	case "darwin":
		p.Available = func() bool { return e.geteuid() == 0 && e.loaderPresent() }
		p.Start = loaderStartPurge
	}
	return p
}
