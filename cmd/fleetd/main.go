// Command fleetd is the Fleet daemon. It keeps one outbound websocket to the Fleet server, proves
// which machine it is, and answers the read-only actions the server signs.
//
//	fleetd install [--mount PATH]... [--service NAME]... [--sandbox auto|full|minimal] [--dry-run] < code
//	fleetd uninstall [--dry-run]
//	fleetd run [--policy FILE] [--state DIR] [--launchd]
//	fleetd enroll [--policy FILE] [--state DIR] < code
//	fleetd fingerprint [--state DIR]
//	fleetd version
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/privatehosting-xyz/fleetd/internal/agent"
	"github.com/privatehosting-xyz/fleetd/internal/facts"
	"github.com/privatehosting-xyz/fleetd/internal/install"
	"github.com/privatehosting-xyz/fleetd/internal/policy"
	"github.com/privatehosting-xyz/fleetd/internal/recipe"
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
	// getenv reads the environment; nil means os.Getenv.
	getenv func(string) string
	// readProc reads a file of /proc/self ("status", "mountinfo"); nil means the real one.
	readProc func(name string) ([]byte, error)
}

func (e *env) facts(ctx context.Context, req facts.Request) proto.Facts {
	if e.collect != nil {
		return e.collect(ctx, req)
	}
	return facts.New().Collect(ctx, req)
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
	case "fingerprint":
		return e.fingerprint(args[1:])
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
  fleetd install [--mount PATH]... [--service NAME]... [--sandbox auto|full|minimal] [--dry-run] < code
  fleetd uninstall [--dry-run]
  fleetd run [--policy FILE] [--state DIR] [--launchd]
  fleetd enroll [--policy FILE] [--state DIR] < code
  fleetd fingerprint [--state DIR]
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
	// On Linux the daemon is the systemd service, which runs as root so recipes can change the
	// machine; started as anyone else it would only refuse every recipe, so it does not start. The
	// macOS daemon runs as its own user and never as root.
	root := e.geteuid() == 0
	switch {
	case e.goos == "linux" && !root:
		return configErr("fleetd run must run as root, as its systemd unit runs it")
	case e.goos != "linux" && root:
		return configErr("fleetd run does not run as root; the service runs it as its own user")
	}
	pol, err := e.loadPolicy(policyFile)
	if err != nil {
		return configErr("%v", err)
	}
	// As root, every state file must be root's: one left by the daemon user of an older install
	// is moved to root by fleetd install, not trusted here.
	dir := state.Dir{Path: stateDir, SkipModeCheck: e.skipModeCheck, RootOwned: root && !e.skipOwnerCheck}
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
	sandbox := e.sandbox()
	cfg := agent.Config{
		URL: enr.URL, Identity: enr.IdentityKey(), Machine: enr.Machine, Key: key, Version: version,
		Facts: func(ctx context.Context) proto.Facts {
			f := e.facts(ctx, req)
			f.Privileged = root
			f.Sandbox = sandbox
			return f
		},
		Logger:  log,
		Recipes: recipeEngine(log, dir, enr.Class),
	}
	if e.agentConfig != nil {
		e.agentConfig(&cfg)
	}
	a, err := agent.New(cfg)
	if err != nil {
		return configErr("%v", err)
	}
	log.Info("starting", "version", version, "machine", enr.Name, "server", enr.URL)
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

// sandbox is the systemd sandbox the daemon runs under: what the unit says, once the restrictions
// it names are seen in force in /proc. It is "" on macOS, when the unit says nothing fleetd knows
// (started by hand) or when /proc does not bear the unit out.
func (e *env) sandbox() string {
	if e.goos != "linux" {
		return ""
	}
	get := e.getenv
	if get == nil {
		get = os.Getenv
	}
	read := e.readProc
	if read == nil {
		read = func(name string) ([]byte, error) { return os.ReadFile("/proc/self/" + name) }
	}
	claimed := get("FLEETD_SANDBOX")
	if claimed != proto.SandboxFull && claimed != proto.SandboxMinimal {
		return ""
	}
	status, err := read("status")
	if err != nil {
		return ""
	}
	var mountinfo []byte
	if claimed == proto.SandboxFull {
		if mountinfo, err = read("mountinfo"); err != nil {
			return ""
		}
	}
	return verifySandbox(claimed, status, mountinfo)
}

// sandboxCaps are the capabilities the unit leaves in the bounding set: CAP_CHOWN (0),
// CAP_DAC_OVERRIDE (1) and CAP_FOWNER (3).
const sandboxCaps = 1<<0 | 1<<1 | 1<<3

// verifySandbox returns claimed if /proc/self/status (and, for the full sandbox, mountinfo) show
// its restrictions in force, and "" if not. Both levels have no_new_privs set, a seccomp filter
// and no capability outside sandboxCaps in the bounding set; the full one also has / mounted
// read-only, as ProtectSystem=strict does.
func verifySandbox(claimed string, status, mountinfo []byte) string {
	nnp, seccomp, capsOK := false, false, false
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "NoNewPrivs":
			nnp = v == "1"
		case "Seccomp":
			seccomp = v == "2"
		case "CapBnd":
			bnd, err := strconv.ParseUint(v, 16, 64)
			capsOK = err == nil && bnd&^sandboxCaps == 0
		}
	}
	if !nnp || !seccomp || !capsOK {
		return ""
	}
	switch claimed {
	case proto.SandboxMinimal:
		return claimed
	case proto.SandboxFull:
		if rootReadOnly(mountinfo) {
			return claimed
		}
	}
	return ""
}

// rootReadOnly reports whether the last mount of / in a mountinfo file, the one in effect, is
// read-only. Each line is: id parent major:minor root mountpoint options ...
func rootReadOnly(mountinfo []byte) bool {
	ro := false
	for _, line := range strings.Split(string(mountinfo), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[4] != "/" {
			continue
		}
		ro = slices.Contains(strings.Split(f[5], ","), "ro")
	}
	return ro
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
		Facts: e.facts(ctx, facts.Request{Mounts: pol.Report.Mounts, Services: pol.Report.Services}),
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
		fs.StringVar(&o.Sandbox, "sandbox", "auto", "linux: auto, full or minimal")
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
	if err := install.Uninstall(ctx, o); err != nil {
		return e.fail(exitFail, "%v", err)
	}
	if !o.DryRun {
		fmt.Fprintln(e.stdout, "fleetd is removed; remove the machine in Fleet too")
	}
	return exitOK
}

// recipeEngine returns the engine for recipe.apply. It fails closed: with no owner key built in,
// or a malformed key file, it trusts no key and refuses every recipe; where recipes are not
// applied (anything but Linux) it refuses every recipe as unsupported.
func recipeEngine(log *slog.Logger, dir state.Dir, class string) *recipe.Engine {
	keys, err := recipe.EmbeddedOwnerKeys()
	if err != nil {
		log.Error("owner keys built into this binary are malformed; refusing every recipe", "err", err)
		keys = nil
	}
	sys, err := recipe.NewSystem()
	if err != nil && !errors.Is(err, recipe.ErrUnsupported) {
		log.Warn("recipes disabled", "err", err)
	}
	return recipe.NewEngine(recipe.Config{
		OwnerKeys: keys, Class: class, Store: dir, System: sys, LockPath: dir.RecipeLockPath(), Logger: log,
	})
}
