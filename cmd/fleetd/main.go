// Command fleetd is the Fleet daemon. It keeps one outbound websocket to the Fleet server, proves
// which machine it is, and answers the read-only actions the server signs.
//
//	fleetd install [--mount PATH]... [--service NAME]... [--sandbox full|minimal] [--dry-run] < code
//	fleetd uninstall [--dry-run]
//	fleetd purge [--dry-run] [--keep-models] [--yes]
//	fleetd run [--policy FILE] [--state DIR] [--launchd]
//	fleetd enroll [--policy FILE] [--state DIR] < code
//	fleetd fingerprint [--state DIR]
//	fleetd snapshot
//	fleetd apply-update
//	fleetd audio-resume [--state DIR]
//	fleetd version
//
// fleetd snapshot is run by the daemon itself, in a transient unit (see internal/snapshot); it
// takes no argument. fleetd apply-update is the update job on Linux, run by systemd as
// fleetd-update.service from its own copy of fleetd (see internal/updater); it takes no argument.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/agent"
	"github.com/privatehosting-xyz/fleetd/internal/audiomit"
	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/inference"
	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/ledger"
	"github.com/privatehosting-xyz/fleetd/internal/model"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/recipe"
	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// commit is the full hash of the commit this binary was built from, set at build time by
// scripts/release-build.sh with -ldflags "-X main.commit=...". There are no version numbers: a
// build is named by its commit, and that is also the version the daemon reports to Fleet.
var commit = "dev"

// version is what the daemon reports as its version: the commit it was built from.
var version = commit

// Exit statuses.
const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = install.ExitConfig
)

// env is what a command may touch; tests replace parts of it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	goos           string
	// skipOwnerCheck and skipModeCheck are for tests, which cannot make root-owned files.
	skipOwnerCheck bool
	skipModeCheck  bool
	// agentConfig, enrollCfg and installOpts let tests point at a fake server or a temporary root.
	agentConfig func(*agent.Config)
	enrollCfg   func(*agent.EnrollConfig)
	installOpts func(*install.Options)
	geteuid     func() int
	// collect gathers facts; nil means this machine's.
	collect func(context.Context, facts.Request) proto.Facts
	// openSelf opens the running fleetd binary for install; nil means selfExecutable.
	openSelf func() (*os.File, error)
	// readProc reads a file of /proc/self ("status", "mountinfo"); nil means the real one.
	readProc func(name string) ([]byte, error)
	// listProcs lists the processes /proc shows, with the daemon's pid; nil means the real ones.
	listProcs func() (self int, procs []install.Proc, err error)
	// noDump makes the snapshot helper not dumpable; nil means the real one.
	noDump func() error
	// helperSnap runs the snapshot helper for the daemon; nil means helperSnapshot.
	helperSnap func(context.Context) *snapshot.Snapshot
	// development reads the development mode file; nil means policy.DevelopmentMode on the
	// layout's DevelopmentFile. There is no flag or environment variable for it.
	development func() (bool, error)
	// readDir lists a directory for the macOS sandbox check; nil means os.ReadDir.
	readDir func(string) ([]fs.DirEntry, error)
	// hasLoader reports whether the macOS loader job is installed; nil means the real check.
	hasLoader func() bool
	// runTool runs systemctl for the update job; nil means runTool.
	runTool func(ctx context.Context, argv ...string) error
	// updateExchange replaces the exchange directory the daemon confirms its build in, and selfPath
	// the running binary it hashes; confirmDone is called once the confirmation is written. For tests.
	updateExchange string
	selfPath       func() (string, error)
	confirmDone    func(error)
	// audioSys and audioSwitch replace the audio mitigation's view of the processes and its
	// switch file. For tests.
	audioSys    audiomit.System
	audioSwitch func() (bool, error)
}

// loaderMissing is the facts error of a Mac whose install has no loader job.
const loaderMissing = "loader_missing"

func (e *env) loaderPresent() bool {
	if e.hasLoader != nil {
		return e.hasLoader()
	}
	return loaderInstalled()
}

// loaderErrors adds loaderMissing to the facts errors of a Mac whose install has no loader job:
// one from before it, on which unit.restart and unit.remove fail with loader_missing until fleetd
// install is run again.
func (e *env) loaderErrors(errs []string) []string {
	if e.goos == "darwin" && !e.loaderPresent() {
		return append(errs, loaderMissing)
	}
	return errs
}

// developmentMode reports whether root's development mode file is in place and passes its checks,
// read afresh on each call, and why a file that is there does not count.
func (e *env) developmentMode() (bool, error) {
	if e.development != nil {
		return e.development()
	}
	l, err := e.layout()
	if err != nil {
		return false, err
	}
	return policy.DevelopmentMode(l.DevelopmentFile)
}

// facts gathers the facts. helper says the mounts are measured by the snapshot helper: the full
// sandbox does not show the daemon the mounts the policy names.
func (e *env) facts(ctx context.Context, req facts.Request, helper bool) proto.Facts {
	if e.collect != nil {
		return e.collect(ctx, req)
	}
	c := facts.New()
	if helper {
		c.Disks = helperDisks
	}
	return c.Collect(ctx, req)
}

// helperDisks measures the mounts with the snapshot helper.
func helperDisks(ctx context.Context, mounts []string) []proto.Disk {
	var got []proto.Disk
	if s := helperSnapshot(ctx); s != nil {
		got = s.Disks
	}
	out := make([]proto.Disk, 0, len(mounts))
	for _, m := range mounts {
		d := proto.Disk{Mount: m, Error: facts.ErrDisk}
		for _, g := range got {
			if g.Mount == m {
				d = g
			}
		}
		out = append(out, d)
	}
	return out
}

// helperSnapshot runs the snapshot helper at most once a minute and returns what it saw, or nil
// when it failed. The facts take the disks from it and the sandbox check the root threads.
func helperSnapshot(ctx context.Context) *snapshot.Snapshot {
	helperCache.Lock()
	defer helperCache.Unlock()
	if helperCache.at.IsZero() || time.Since(helperCache.at) > time.Minute {
		helperCache.snap, helperCache.at = nil, time.Now()
		sdrun, systemctl := "/usr/bin/systemd-run", "/usr/bin/systemctl"
		if _, err := os.Stat(sdrun); err != nil {
			sdrun = "/bin/systemd-run"
		}
		if _, err := os.Stat(systemctl); err != nil {
			systemctl = "/bin/systemctl"
		}
		l, _ := install.LayoutFor("linux")
		run := func(ctx context.Context, argv []string) (int, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "SYSTEMD_IN_CHROOT=0"}
			cmd.Dir = "/"
			err := cmd.Run()
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.Exited() {
				return ee.ExitCode(), nil
			}
			return 0, err
		}
		if s, err := snapshot.Refresh(ctx, run, sdrun, systemctl, l.Binary, snapshot.Dir); err == nil {
			helperCache.snap = s
		}
	}
	return helperCache.snap
}

var helperCache struct {
	sync.Mutex
	at   time.Time
	snap *snapshot.Snapshot
}

func main() {
	e := &env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, goos: runtime.GOOS, geteuid: os.Geteuid}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := e.main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func (e *env) main(ctx context.Context, args []string) int {
	if len(args) == 0 {
		e.usage()
		return exitUsage
	}
	switch args[0] {
	case "run":
		return e.run(ctx, args[1:])
	case "enroll":
		return e.enroll(ctx, args[1:])
	case "install":
		return e.install(ctx, args[1:])
	case "uninstall":
		return e.uninstall(ctx, args[1:])
	case "purge":
		return e.purge(ctx, args[1:])
	case "fingerprint":
		return e.fingerprint(args[1:])
	case "snapshot":
		return e.snapshot(args[1:])
	case "loader":
		return e.loader(ctx, args[1:])
	case "apply-update":
		return e.applyUpdate(ctx, args[1:])
	case "audio-resume":
		return e.audioResume(args[1:])
	case "version", "--version", "-v":
		fmt.Fprintln(e.stdout, versionLine())
		return exitOK
	case "help", "--help", "-h":
		e.usage()
		return exitOK
	}
	fmt.Fprintf(e.stderr, "fleetd: unknown command %q\n", args[0])
	e.usage()
	return exitUsage
}

// versionLine is what fleetd version prints: the build (the short commit, which names its release),
// the full commit, the Go version that built it and the target. Each part is fixed at build time,
// so two builds of one commit with one Go version print the same line.
func versionLine() string {
	return fmt.Sprintf("fleetd build %s commit %s %s %s/%s", shortCommit(commit), commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// shortCommit is the first 12 characters of a commit hash, as in a release's build-<short> tag.
func shortCommit(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

func (e *env) usage() {
	fmt.Fprint(e.stderr, `usage:
  fleetd install [--mount PATH]... [--service NAME]... [--sandbox full|minimal] [--dry-run] < code
  fleetd uninstall [--dry-run]
  fleetd purge [--dry-run] [--keep-models] [--yes]  (root: remove fleetd and all it installed)
  fleetd run [--policy FILE] [--state DIR] [--launchd]
  fleetd loader --launchd          (macOS: started by launchd, not by hand)
  fleetd apply-update              (Linux: the update job, started by systemd, not by hand)
  fleetd enroll [--policy FILE] [--state DIR] < code
  fleetd fingerprint [--state DIR]
  fleetd audio-resume [--state DIR] (macOS, root: resume the audio daemon the daemon stopped)
  fleetd version
`)
}

func (e *env) fail(status int, format string, args ...any) int {
	fmt.Fprintf(e.stderr, "fleetd: "+format+"\n", args...)
	return status
}

func (e *env) layout() (install.Layout, error) { return install.LayoutFor(e.goos) }

// paths parses --policy and --state for run, enroll and fingerprint, and any flags extra adds.
func (e *env) paths(name string, args []string, extra ...func(*flag.FlagSet)) (policyFile, stateDir string, err error) {
	l, err := e.layout()
	if err != nil {
		return "", "", err
	}
	fs := flag.NewFlagSet("fleetd "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.StringVar(&policyFile, "policy", l.PolicyFile, "policy file")
	fs.StringVar(&stateDir, "state", l.StateDir, "state directory")
	for _, f := range extra {
		f(fs)
	}
	if err := fs.Parse(args); err != nil {
		return "", "", err
	}
	if fs.NArg() != 0 {
		return "", "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return policyFile, stateDir, nil
}

func (e *env) loadPolicy(path string) (*policy.Policy, error) {
	return policy.Load(path, policy.Options{SkipOwnerCheck: e.skipOwnerCheck})
}

func (e *env) run(ctx context.Context, args []string) int {
	var launchd bool
	policyFile, stateDir, err := e.paths("run", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&launchd, "launchd", false, "running under launchd: exit 0 on errors a restart cannot fix")
	})
	if err != nil {
		return exitUsage
	}
	log := slog.New(slog.NewTextHandler(e.stderr, nil))
	// configErr ends the run on an error that restarting will not fix. systemd leaves exit status
	// 3 alone; launchd would restart it every 30 seconds, so under launchd it exits 0.
	configErr := func(format string, args ...any) int {
		if launchd {
			e.fail(exitOK, format+"; not restarting until this is fixed and the job is kickstarted", args...)
			return exitOK
		}
		return e.fail(exitConfig, format, args...)
	}
	// The daemon is the systemd service on Linux and the launchd job on macOS, which both run it
	// as root so recipes can change the machine; started as anyone else it would only refuse
	// every recipe, so it does not start. Under the job of an install from before macOS ran it as
	// root, which an upgrade replaces last, it so exits 0 and waits for the new job. Anywhere
	// else it never runs as root.
	root := e.geteuid() == 0
	switch {
	case e.goos == "linux" && !root:
		return configErr("fleetd run must run as root, as its systemd unit runs it")
	case e.goos == "darwin" && !root:
		return configErr("fleetd run must run as root, as its launchd job runs it")
	case e.goos != "linux" && e.goos != "darwin" && root:
		return configErr("fleetd run does not run as root here")
	}
	pol, err := e.loadPolicy(policyFile)
	if err != nil {
		return configErr("%v", err)
	}
	// As root, every state file must be root's: one left by the daemon user of an older install
	// is moved to root by fleetd install, not trusted here.
	dir := state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck, RootOwned: root && !e.skipOwnerCheck}
	// The audio mitigation runs whatever happens to the enrollment, so that the record of a
	// daemon killed while it held a stop is reconciled at once, and every return below resumes.
	audioStatus, stopAudio := e.startAudio(ctx, log, dir, root)
	defer stopAudio()
	key, enr, err := dir.Load()
	if errors.Is(err, state.ErrRemoved) {
		// Exit 0 so the service manager does not start it again.
		log.Info("not starting", "reason", err.Error())
		return exitOK
	}
	if err != nil {
		return configErr("%v", err)
	}
	// The root-owned policy names the server; the daemon's own state must agree with it, so a
	// compromised daemon user cannot point the daemon at another server.
	if proto.Fingerprint(enr.IdentityKey()) != pol.Fleet.Identity || enr.URL != pol.Fleet.URL {
		return configErr("the enrollment in %s does not match the server in %s", stateDir, policyFile)
	}
	req := facts.Request{Mounts: pol.Report.Mounts, Services: pol.Report.Services}
	l, layoutErr := e.layout()
	// Development mode is read from root's file each time it matters: at each recipe, model list
	// and facts report. A file that fails its checks counts as absent.
	development := func() bool { on, _ := e.developmentMode(); return on }
	devOn, devErr := e.developmentMode()
	switch {
	case devOn:
		log.Warn("development mode is on: recipes and model lists are taken without a valid owner signature while this file stays", "file", l.DevelopmentFile)
	case layoutErr != nil:
		// No layout, so no development mode file to look for: nothing is wrong with one.
	case devErr != nil:
		log.Warn("development mode is off: the file is there but not usable", "err", devErr)
	}
	sys, sysErr := recipe.NewSystem(l.Binary)
	if sysErr != nil && !errors.Is(sysErr, recipe.ErrUnsupported) {
		log.Warn("recipes disabled", "err", sysErr)
	}
	// The sandbox is checked again for each report and each recipe: on Linux a mount that appears
	// later where none may be ends recipes from then on, on macOS a home folder it can list.
	sandboxed := func() bool {
		sb, _ := e.sandbox(context.Background())
		return sb == recipeSandbox(e.goos)
	}
	recipes := recipeEngine(log, dir, enr.Class, sys, sandboxed, development)
	updates := e.updateHooks(log)
	updates.logLast()
	cfg := agent.Config{
		URL: enr.URL, Identity: enr.IdentityKey(), Machine: enr.Machine, Key: key, Version: version,
		Facts: func(ctx context.Context) proto.Facts {
			// The disks are measured by the helper wherever the daemon is in the full sandbox as
			// its own /proc shows it, which hides them; the root threads the helper counts may
			// still make the sandbox not full.
			sb, why := e.ownSandbox()
			f := e.facts(ctx, req, sb == proto.SandboxFull && sysErr == nil)
			sb, why = e.withThreads(ctx, sb, why)
			f.Privileged = root
			f.Sandbox = sb
			// The class Fleet gave at enrollment, as stored here; Fleet shows it next to its own
			// record and never acts on it.
			f.Class = enr.Class
			f.DevelopmentMode = development()
			if audioStatus != nil {
				st := audioStatus()
				f.AudioMitigation = &st
			}
			if why != "" {
				// Why the full sandbox is not in force, as a fixed word: sandbox_processes and so on.
				f.Errors = append(f.Errors, "sandbox_"+why)
			}
			f.Errors = e.loaderErrors(f.Errors)
			sort.Strings(f.Errors)
			return f
		},
		Logger:  log,
		Recipes: recipes,
		// Models are loaded where recipes are applied, from owner-signed model lists only.
		Models: modelEngine(log, dir, enr.Class, e.goos, recipes, development),
		// Chats go to the model server on this machine's loopback only.
		Inference: inference.New(inference.Config{}),
		// Reaching Fleet is what confirms a new build to the update job.
		OnSession: func(string) { updates.confirm(e.confirmDone) },
		Purge:     e.purgeConfig(enr.Name),
	}
	if e.agentConfig != nil {
		e.agentConfig(&cfg)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = agent.NewHTTPClient(nil, nil)
	}
	if cfg.Updates == nil {
		// A new build comes from the enrolled server only, over the daemon's own client.
		cfg.Updates = e.updateEngine(log, dir, cfg.Machine, cfg.URL, cfg.HTTPClient, updates, development)
	}
	a, err := agent.New(cfg)
	if err != nil {
		return configErr("%v", err)
	}
	cfg.Updates.Start(ctx)
	log.Info("starting", "version", version, "machine", enr.Name, "server", enr.URL, "development_mode", devOn)
	err = a.Run(ctx)
	switch {
	case errors.Is(err, agent.ErrRemoved):
		if merr := dir.MarkRemoved(); merr != nil {
			log.Error("could not record the removal", "err", merr)
		}
		log.Info("stopped for good: the server removed this machine")
		return exitOK
	case ctx.Err() != nil:
		log.Info("stopped")
		return exitOK
	case err != nil:
		return e.fail(exitFail, "%v", err)
	}
	return exitOK
}

// sandbox is the sandbox the daemon runs under: on Linux the systemd one, proto.SandboxFull,
// proto.SandboxMinimal or "", and for "" why (install.NotFull...); on macOS proto.SandboxSeatbelt
// or "" and why (seatbelt.Check). Nothing the unit or the job says is believed. It is "" anywhere
// else.
func (e *env) sandbox(ctx context.Context) (level, why string) {
	level, why = e.ownSandbox()
	return e.withThreads(ctx, level, why)
}

// withThreads takes the full sandbox for not full unless the snapshot helper, which sees the
// host's whole /proc, counted no root thread the daemon could reach but its own: one that dropped
// its capabilities in a process whose leader kept them, which the daemon's /proc does not list.
// A count above 0 is install.NotFullProcesses; a helper that failed or could not count, or a
// snapshot without the count, is install.NotFullHelper.
func (e *env) withThreads(ctx context.Context, level, why string) (string, string) {
	if level != proto.SandboxFull {
		return level, why
	}
	snap := e.helperSnap
	if snap == nil {
		snap = helperSnapshot
	}
	s := snap(ctx)
	switch {
	case s.Clear():
		return level, why
	case s == nil || s.RootThreads == nil || *s.RootThreads < 0:
		return "", install.NotFullHelper
	default:
		return "", install.NotFullProcesses
	}
}

// recipeSandbox is the sandbox recipes are applied in on goos.
func recipeSandbox(goos string) string {
	if goos == "darwin" {
		return proto.SandboxSeatbelt
	}
	return proto.SandboxFull
}

// ownSandbox is the sandbox as the daemon itself sees it: on Linux its own /proc
// (install.CheckSandbox), on macOS what it may list (seatbelt.Check).
func (e *env) ownSandbox() (level, why string) {
	if e.goos == "darwin" {
		readDir := e.readDir
		if readDir == nil {
			readDir = os.ReadDir
		}
		return seatbelt.Check(readDir)
	}
	if e.goos != "linux" {
		return "", ""
	}
	read := e.readProc
	if read == nil {
		read = func(name string) ([]byte, error) { return os.ReadFile("/proc/self/" + name) }
	}
	status, err := read("status")
	if err != nil {
		return "", install.NotFullFilter
	}
	mountinfo, err := read("mountinfo")
	if err != nil {
		return "", install.NotFullMounts
	}
	list := e.listProcs
	if list == nil {
		list = func() (int, []install.Proc, error) {
			procs, err := install.ReadProcs("/proc")
			return os.Getpid(), procs, err
		}
	}
	return install.Linux.CheckSandbox(status, mountinfo, list)
}

// loader is the macOS loader job (see internal/loader): launchd starts it, as root and with no
// sandbox, when the daemon puts a request in its queue, and it exits once the queue is empty.
func (e *env) loader(ctx context.Context, args []string) int {
	if len(args) != 1 || args[0] != "--launchd" || e.goos != "darwin" {
		return e.fail(exitUsage, "fleetd loader is run by launchd on macOS, with --launchd")
	}
	if e.geteuid() != 0 {
		return e.fail(exitFail, "loader: must run as root")
	}
	if err := serveLoader(ctx, slog.New(slog.NewTextHandler(e.stderr, nil)), e.loaderPurge); err != nil {
		return e.fail(exitFail, "loader: %v", err)
	}
	return exitOK
}

// snapshot is the helper the daemon runs in a transient unit: it writes what the sandbox hides
// from the daemon to snapshot.Dir. It takes no argument and reads nothing from the daemon.
func (e *env) snapshot(args []string) int {
	if len(args) != 0 || e.goos != "linux" {
		return e.fail(exitUsage, "fleetd snapshot takes no argument and is run by the daemon on Linux")
	}
	nd := e.noDump
	if nd == nil {
		nd = noDump
	}
	if err := nd(); err != nil {
		return e.fail(exitFail, "snapshot: %v", err)
	}
	read := e.readProc
	if read == nil {
		read = func(name string) ([]byte, error) { return os.ReadFile("/proc/self/" + name) }
	}
	status, err := read("status")
	if err == nil {
		err = snapshot.CheckHelper(status)
	}
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	l := install.Linux
	pol, err := e.loadPolicy(l.PolicyFile)
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	s, err := snapshot.Take("/", l.Label, pol.Report.Mounts, facts.MeasureDisk)
	if err == nil {
		err = snapshot.Write(snapshot.Dir, s)
	}
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	return exitOK
}

// readCode reads one enrollment code from standard input. Empty input gives "". When standard
// input is a terminal it asks for the code first and does not show what is typed.
func (e *env) readCode() (string, error) {
	if e.stdin == nil {
		return "", nil
	}
	if f, ok := e.stdin.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			restore, err := noEcho(f)
			if err != nil {
				return "", fmt.Errorf("turning off echo: %w", err)
			}
			if restore != nil {
				defer restore()
				fmt.Fprint(e.stderr, "enrollment code (not shown): ")
			}
		}
	}
	r := bufio.NewReader(io.LimitReader(e.stdin, 4096))
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (e *env) enroll(ctx context.Context, args []string) int {
	policyFile, stateDir, err := e.paths("enroll", args)
	if err != nil {
		return exitUsage
	}
	pol, err := e.loadPolicy(policyFile)
	if err != nil {
		return e.fail(exitConfig, "%v", err)
	}
	raw, err := e.readCode()
	if err != nil {
		return e.fail(exitFail, "reading the code: %v", err)
	}
	code, err := proto.ParseCode(raw)
	if err != nil {
		return e.fail(exitUsage, "%v (give the enrollment code on standard input)", err)
	}
	if code.Fingerprint != pol.Fleet.Identity || code.URL != pol.Fleet.URL {
		return e.fail(exitConfig, "the enrollment code is for another server than %s names", policyFile)
	}
	cfg := agent.EnrollConfig{
		Code: code, Dir: state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck}, Version: version,
		Facts: e.facts(ctx, facts.Request{Mounts: pol.Report.Mounts, Services: pol.Report.Services}, false),
	}
	if e.enrollCfg != nil {
		e.enrollCfg(&cfg)
	}
	enr, err := agent.Enroll(ctx, cfg)
	if errors.Is(err, agent.ErrAlreadyEnrolled) {
		return e.fail(exitConfig, "%v", err)
	}
	if err != nil {
		return e.fail(exitFail, "%v", err)
	}
	key, _, err := cfg.Dir.Load()
	if err != nil {
		return e.fail(exitFail, "enrolled, but reading the machine key back failed: %v", err)
	}
	fmt.Fprintf(e.stdout, "enrolled as %s (class %s, role %s)\nmachine key %s\n", enr.Name, enr.Class, enr.Role,
		proto.Fingerprint(key.Public().(ed25519.PublicKey)))
	return exitOK
}

func (e *env) fingerprint(args []string) int {
	_, stateDir, err := e.paths("fingerprint", args)
	if err != nil {
		return exitUsage
	}
	key, enr, err := state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck}.Load()
	if err != nil {
		return e.fail(exitConfig, "%v", err)
	}
	fmt.Fprintf(e.stdout, "%s %s\n", enr.Name, proto.Fingerprint(key.Public().(ed25519.PublicKey)))
	return exitOK
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func (e *env) installOptions(name string, args []string, forInstall bool) (install.Options, bool, error) {
	l, err := e.layout()
	if err != nil {
		return install.Options{}, false, err
	}
	o := install.Options{Layout: l, Out: e.stdout}
	fs := flag.NewFlagSet("fleetd "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.BoolVar(&o.DryRun, "dry-run", false, "print the plan and change nothing")
	var mounts, services stringList
	if forInstall {
		fs.Var(&mounts, "mount", "a mount point to report on (repeatable)")
		fs.Var(&services, "service", "a systemd unit or launchd label to report on (repeatable)")
		fs.StringVar(&o.Sandbox, "sandbox", "full", "linux: full, or minimal (no recipes, and the daemon can read all data)")
	}
	if err := fs.Parse(args); err != nil {
		return o, false, err
	}
	if fs.NArg() != 0 {
		return o, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	o.Mounts, o.Services = mounts, services
	if !o.DryRun && e.geteuid() != 0 {
		return o, true, errors.New(name + " must run as root (or use --dry-run)")
	}
	if !o.DryRun {
		o.Run = install.Exec()
	}
	return o, true, nil
}

func (e *env) install(ctx context.Context, args []string) int {
	o, parsed, err := e.installOptions("install", args, true)
	if !parsed {
		return exitUsage
	}
	if err != nil {
		return e.fail(exitUsage, "%v", err)
	}
	open := e.openSelf
	if open == nil {
		open = selfExecutable
	}
	self, err := open()
	if err != nil {
		return e.fail(exitFail, "opening the running fleetd binary: %v", err)
	}
	defer self.Close()
	o.Source = self
	if o.Code, err = e.readCode(); err != nil {
		return e.fail(exitFail, "reading the code: %v", err)
	}
	if e.installOpts != nil {
		e.installOpts(&o)
	}
	if err := install.Install(ctx, o); err != nil {
		return e.fail(exitFail, "%v", err)
	}
	if !o.DryRun {
		fmt.Fprintln(e.stdout, "fleetd is installed and running")
	}
	return exitOK
}

// selfExecutable opens the binary this process runs from, for install to copy. On Linux that is
// /proc/self/exe, which is the running image whatever has since happened to its path. macOS has no
// such file, so the path is opened once, at the start of install, and checked (see checkSelf); the
// copy is read from that descriptor.
func selfExecutable() (*os.File, error) {
	if runtime.GOOS == "linux" {
		return os.Open("/proc/self/exe")
	}
	p, err := os.Executable()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		err = checkSelf(p, fi, os.Geteuid(), os.Getenv("SUDO_UID"))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// checkSelf reports whether the binary install is about to copy is safe to read: a regular file
// that only its owner can write, owned by root, by the user running install, or, under sudo, by
// the user who ran sudo. Anyone else could change it while it is copied.
func checkSelf(p string, fi os.FileInfo, euid int, sudoUID string) error {
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not a regular file writable only by its owner", p)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot read its owner", p)
	}
	owner := int(st.Uid)
	if owner == 0 || owner == euid || (euid == 0 && sudoUID != "" && sudoUID == strconv.Itoa(owner)) {
		return nil
	}
	return fmt.Errorf("%s is owned by uid %d, not by root or the user running install; copy it somewhere you own first", p, owner)
}

func (e *env) uninstall(ctx context.Context, args []string) int {
	o, parsed, err := e.installOptions("uninstall", args, false)
	if !parsed {
		return exitUsage
	}
	if err != nil {
		return e.fail(exitUsage, "%v", err)
	}
	if e.installOpts != nil {
		e.installOpts(&o)
	}
	if e.goos == "darwin" && o.ResumeAudio == nil {
		o.ResumeAudio = e.audioUninstall(filepath.Join(o.Root, o.Layout.StateDir))
	}
	if err := install.Uninstall(ctx, o); err != nil {
		return e.fail(exitFail, "%v", err)
	}
	if !o.DryRun {
		fmt.Fprintln(e.stdout, "fleetd is removed; remove the machine in Fleet too")
	}
	return exitOK
}

// recipeEngine returns the engine for recipe.apply. It fails closed: with no owner key built in,
// or a malformed key file, it trusts no key and refuses every recipe, in development mode too;
// where recipes are not applied (anything but Linux and macOS) it refuses every recipe as
// unsupported.
// development is root's file only (env.developmentMode).
func recipeEngine(log *slog.Logger, dir state.Dir, class string, sys recipe.System, sandboxed, development func() bool) *recipe.Engine {
	keys, err := recipe.EmbeddedOwnerKeys()
	if err != nil {
		log.Error("owner keys built into this binary are malformed; refusing every recipe", "err", err)
		keys = nil
	}
	eng := recipe.NewEngine(recipe.Config{
		OwnerKeys: keys, Class: class, Store: dir, System: sys, LockPath: dir.RecipeLockPath(), Logger: log,
		Sandboxed: sandboxed, Development: development,
		// What each step makes is written down first, for fleetd purge.
		Ledger: ledger.File{Path: dir.LedgerPath(), Lock: dir.LedgerLockPath()}.Add,
	})
	// Downloads and unpacked trees a crash left behind are removed before any command is taken.
	eng.Cleanup()
	return eng
}

// modelsSupported reports whether models are loaded here: on Linux and macOS, where recipes
// are applied (recipesOK), and nowhere else.
func modelsSupported(goos string, recipesOK bool) bool {
	return (goos == "linux" || goos == "darwin") && recipesOK
}

// modelEngine returns the engine for model.fetch and model.remove. It trusts the same owner keys
// as recipes, fails closed the same way, and loads models on Linux and macOS, where recipes are
// applied: as root, in the sandbox the platform has. The macOS sandbox is the weaker one, and the
// model server on loopback has no sign-in on either. The daemon downloads blobs itself, with
// file.fetch's client.
func modelEngine(log *slog.Logger, dir state.Dir, class, goos string, recipes *recipe.Engine, development func() bool) *model.Engine {
	keys, err := recipe.EmbeddedOwnerKeys()
	if err != nil {
		keys = nil // already logged by recipeEngine
	}
	eng := model.New(model.Config{
		OwnerKeys: keys, Class: class, Store: dir,
		Supported:  func() bool { return modelsSupported(goos, recipes.Supported()) },
		Downloader: recipe.NewDownloader(recipe.DownloaderConfig{}), Logger: log, Development: development,
	})
	// Staged blobs a crash left that the held list does not pin are removed before any command.
	eng.Cleanup()
	return eng
}
