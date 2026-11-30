//go:build unix

package install

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/ledger"
	"github.com/privatehosting-xyz/fleetd/internal/loader"
	"github.com/privatehosting-xyz/fleetd/internal/snapshot"
	"github.com/privatehosting-xyz/fleetd/internal/state"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// Purge takes fleetd off a machine and everything it put there: the daemon and its jobs, the
// units and launchd jobs recipes wrote, the files recipes wrote under /opt/fleet (and on Linux
// /etc/fleet and /var/lib/fleet), the accounts recipes made, and last the program directory with
// the binary. Unlike Uninstall, it leaves nothing of the recipes behind.
//
// What it removes is fixed by the layout and by the names recipes are held to (fleet-<recipe>
// accounts and units, /opt/fleet/<recipe>/...), found on the machine itself, so an install from
// before the ledger is purged as fully. The ledger (internal/ledger) only adds hints: a unit to
// stop that has no file any more, an account whose name the scan would not try. Each hint passes
// the same checks as what the scan finds; a ledger path outside the known list is refused and
// reported, never removed. An Ollama, or anything else, fleetd did not install is left alone.
//
// Each step can be run again, so a purge cut off part way (a crash, a power cut) is finished by
// running it again: it plans again from what is left.

// purgeRecipeRoots are the directories recipes write under, by OS: each holds a directory per
// recipe.
func (l Layout) purgeRecipeRoots() []string {
	if l.OS == "darwin" {
		return []string{"/opt/fleet"}
	}
	return []string{"/etc/fleet", "/opt/fleet", "/var/lib/fleet"}
}

// ModelsDir is where a recipe keeps its model files, which purge --keep-models keeps:
// /opt/fleet/<recipe>/data/models.
func ModelsDir(recipe string) string { return "/opt/fleet/" + recipe + "/data/models" }

// foreignOllama are where an Ollama fleetd did not install would be. Purge never touches them;
// it says it saw them.
var foreignOllama = map[string][]string{
	"linux": {"/usr/local/bin/ollama", "/usr/bin/ollama", "/usr/local/lib/ollama", "/usr/share/ollama",
		"/etc/systemd/system/ollama.service"},
	"darwin": {"/Applications/Ollama.app", "/usr/local/bin/ollama", "/opt/homebrew/bin/ollama", "/opt/homebrew/opt/ollama"},
}

// PurgeUnit is the transient unit a purge Fleet asks for runs in on Linux: outside the daemon's
// own, so stopping the daemon does not stop it. Purge never stops it.
const PurgeUnit = "fleetd-purge.service"

// PurgeJobArgv is the systemd-run command that starts a purge in PurgeUnit, for the daemon: with
// --no-block it returns once systemd has the job, before the purge stops the daemon.
func PurgeJobArgv(sdrun, binary string, keepModels bool) []string {
	argv := []string{sdrun, "--quiet", "--collect", "--no-ask-password", "--no-block",
		"--unit=" + PurgeUnit, "--description=fleetd: purge of fleetd from this machine",
		"--", binary, "purge", "--yes"}
	if keepModels {
		argv = append(argv, "--keep-models")
	}
	return argv
}

// The kinds of step of a purge.
const (
	StepStop    = "stop"    // stop a unit or boot out a launchd job
	StepRemove  = "remove"  // remove a file or directory, and all in it
	StepRmdir   = "rmdir"   // remove a directory if it is empty
	StepAccount = "account" // delete an account and its group
	StepRun     = "run"     // run a command (daemon-reload, the audio resume)
	StepCheck   = "check"   // check that a unit or job no longer runs
	StepKeep    = "keep"    // kept, as asked (--keep-models)
	StepLeave   = "leave"   // seen and left alone: not fleetd's
	StepRefuse  = "refuse"  // a ledger entry refused: outside what fleetd installs
)

// PurgeStep is one step of a purge.
type PurgeStep struct {
	Kind, Name string
	Note       string
	do         func(ctx context.Context) (gone bool, err error)
}

func (s PurgeStep) String() string {
	t := fmt.Sprintf("  %-8s %s", s.Kind, s.Name)
	if s.Note != "" {
		t += " (" + s.Note + ")"
	}
	return t
}

// PurgePlan is everything a purge would do, in order.
type PurgePlan struct {
	OS    string
	Steps []PurgeStep
}

// Print writes the plan.
func (p *PurgePlan) Print(w io.Writer) {
	fmt.Fprintf(w, "fleetd purge, on %s, in this order:\n", p.OS)
	for _, s := range p.Steps {
		fmt.Fprintln(w, s.String())
	}
}

// PurgeReport is what a purge did.
type PurgeReport struct {
	Done    []string // stopped, removed, deleted
	Gone    []string // already not there
	Failed  []string // could not be done, with why
	Kept    []string // kept as asked
	Left    []string // not fleetd's, left alone
	Refused []string // ledger entries refused
}

// OK reports whether nothing failed.
func (r *PurgeReport) OK() bool { return len(r.Failed) == 0 }

// Print writes the report.
func (r *PurgeReport) Print(w io.Writer) {
	part := func(title string, xs []string) {
		if len(xs) == 0 {
			return
		}
		fmt.Fprintf(w, "%s (%d):\n", title, len(xs))
		for _, x := range xs {
			fmt.Fprintf(w, "  %s\n", x)
		}
	}
	part("done", r.Done)
	part("already gone", r.Gone)
	part("kept", r.Kept)
	part("left alone, not fleetd's", r.Left)
	part("ledger entries refused", r.Refused)
	part("FAILED", r.Failed)
	if r.OK() {
		fmt.Fprintln(w, "fleetd is purged from this machine.")
	} else {
		fmt.Fprintln(w, "fleetd purge did not finish: fix what failed and run it again; it carries on from where it is.")
	}
}

// PlanPurge works out a purge from what is on the machine and in the ledger. It changes nothing;
// it may run commands that only read (dscl -list and -read on macOS).
func PlanPurge(ctx context.Context, o *Options) (*PurgePlan, error) {
	l := o.Layout
	if l.OS != "linux" && l.OS != "darwin" {
		return nil, fmt.Errorf("purge: %s is not supported", l.OS)
	}
	if o.Run == nil && !o.DryRun {
		return nil, errors.New("purge: no runner")
	}
	pl := &purgePlanner{o: o, plan: &PurgePlan{OS: l.OS}}
	pl.readLedger()
	pl.findRecipes()
	switch l.OS {
	case "linux":
		pl.linux(ctx)
	case "darwin":
		pl.darwin(ctx)
	}
	return pl.plan, nil
}

// Purge runs the plan and reports what it did. Every step runs, whatever failed before it, except
// that on macOS in the loader (PurgeSelf) the loader's own job goes last of all.
func Purge(ctx context.Context, o *Options, p *PurgePlan) *PurgeReport {
	r := &PurgeReport{}
	for _, s := range p.Steps {
		what := s.Kind + " " + s.Name
		switch s.Kind {
		case StepKeep:
			r.Kept = append(r.Kept, s.Name)
			continue
		case StepLeave:
			r.Left = append(r.Left, s.Name+": "+s.Note)
			continue
		case StepRefuse:
			r.Refused = append(r.Refused, s.Name+": "+s.Note)
			continue
		}
		o.say("%s", s.String())
		if s.do == nil {
			continue
		}
		gone, err := s.do(ctx)
		switch {
		case errors.Is(err, errLeft):
			r.Left = append(r.Left, s.Name+": "+strings.TrimPrefix(err.Error(), errLeft.Error()+": "))
		case err != nil:
			r.Failed = append(r.Failed, what+": "+err.Error())
		case o.DryRun:
		case gone:
			r.Gone = append(r.Gone, what)
		default:
			r.Done = append(r.Done, what)
		}
	}
	return r
}

// errLeft is a step that found something it leaves, as it should: a directory not empty.
var errLeft = errors.New("left")

type purgePlanner struct {
	o       *Options
	plan    *PurgePlan
	recipes []string // the recipes found, sorted
	// From the ledger: hints only, each checked as what the scan finds is.
	ledgerUnits, ledgerAccounts []string
	ledgerPaths                 []string
}

func (pl *purgePlanner) add(s PurgeStep) { pl.plan.Steps = append(pl.plan.Steps, s) }

// real is p without the links macOS keeps at /etc, /var and /tmp, to /private: removeNoFollow
// refuses a link on the way. Only those exact links are taken: /etc a link to private/etc.
func (o *Options) real(p string) string {
	if o.Layout.OS != "darwin" {
		return p
	}
	for _, top := range []string{"/etc", "/var", "/tmp"} {
		if p != top && !strings.HasPrefix(p, top+"/") {
			continue
		}
		to, err := os.Readlink(o.path(top))
		if err == nil && (to == "private"+top || to == "/private"+top) {
			return "/private" + p
		}
	}
	return p
}

// exists reports whether something is at p, not following a link at p.
func (o *Options) exists(p string) bool {
	_, err := os.Lstat(o.path(o.real(p)))
	return err == nil
}

// read runs a command that changes nothing, in a dry run too.
func (o *Options) read(ctx context.Context, argv ...string) ([]byte, error) {
	if o.Run == nil {
		return nil, errors.New("no runner")
	}
	return o.Run(ctx, Cmd{Argv: argv})
}

// change runs a command that changes the machine; a dry run only says it.
func (o *Options) change(ctx context.Context, argv ...string) error {
	if o.DryRun {
		return nil
	}
	_, err := o.Run(ctx, Cmd{Argv: argv})
	if err != nil {
		return fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	return nil
}

// removeStep removes p and all in it, without following a link anywhere on the way.
func (pl *purgePlanner) removeStep(p, note string) {
	o := pl.o
	pl.add(PurgeStep{Kind: StepRemove, Name: p, Note: note, do: func(context.Context) (bool, error) {
		if !o.exists(p) {
			return true, nil
		}
		if o.DryRun {
			return false, nil
		}
		return false, o.removeNoFollowQuiet(o.real(p))
	}})
}

// rmdirStep removes the directory p if it is empty by then.
func (pl *purgePlanner) rmdirStep(p, note string) {
	o := pl.o
	pl.add(PurgeStep{Kind: StepRmdir, Name: p, Note: note, do: func(context.Context) (bool, error) {
		full := o.path(o.real(p))
		fi, err := os.Lstat(full)
		if errors.Is(err, fs.ErrNotExist) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("%w: not a directory", errLeft)
		}
		if o.DryRun {
			return false, nil
		}
		err = os.Remove(full)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: not empty", errLeft)
		}
		return false, nil
	}})
}

func (pl *purgePlanner) readLedger() {
	o := pl.o
	d := state.Dir{Path: o.path(o.real(o.Layout.StateDir))}
	es, err := ledger.Read(d.LedgerPath())
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			pl.add(PurgeStep{Kind: StepRefuse, Name: "the ledger", Note: "it does not read: " + err.Error() + "; purging from the known list alone"})
		}
		return
	}
	for _, e := range es {
		switch e.Kind {
		case ledger.KindUnit:
			if _, ok := loader.UnitLabel(e.Name); ok {
				pl.ledgerUnits = append(pl.ledgerUnits, e.Name)
			} else {
				pl.add(PurgeStep{Kind: StepRefuse, Name: e.String(), Note: "not a recipe's unit"})
			}
		case ledger.KindAccount:
			if _, ok := accountRecipe(e.Name); ok {
				pl.ledgerAccounts = append(pl.ledgerAccounts, e.Name)
			} else {
				pl.add(PurgeStep{Kind: StepRefuse, Name: e.String(), Note: "not a recipe's account"})
			}
		case ledger.KindPath:
			if pl.known(e.Name) {
				pl.ledgerPaths = append(pl.ledgerPaths, e.Name)
			} else {
				pl.add(PurgeStep{Kind: StepRefuse, Name: e.String(), Note: "outside what fleetd installs; not removed"})
			}
		}
	}
}

// known reports whether p is at or under a path purge removes: one of the layout's own, or a
// recipe's directory under one of the recipe roots.
func (pl *purgePlanner) known(p string) bool {
	l := pl.o.Layout
	for _, own := range pl.ownPaths() {
		if p == own || strings.HasPrefix(p, own+"/") {
			return true
		}
	}
	for _, root := range l.purgeRecipeRoots() {
		if p == root {
			return true
		}
		rest, ok := strings.CutPrefix(p, root+"/")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, "/")
		if proto.ValidRecipeName(name) {
			return true
		}
	}
	return false
}

// ownPaths are the daemon's own files and directories on this OS.
func (pl *purgePlanner) ownPaths() []string {
	l := pl.o.Layout
	var out []string
	for _, p := range []string{l.ProgramDir, l.UpdateDir, l.OldUpdateDir, l.PolicyDir, l.StateDir, l.LogDir, l.Service,
		l.NewsysConf, l.Sysusers, l.LoaderService, l.LoaderQueue, l.LoaderCopies} {
		if p != "" {
			out = append(out, p)
		}
	}
	if l.OS == "linux" {
		out = append(out, snapshot.Dir)
		for _, u := range l.updateUnits() {
			out = append(out, u.path)
		}
		for _, d := range l.dropIns(true) {
			out = append(out, filepath.Dir(d.path))
		}
	}
	return out
}

// findRecipes lists the recipes that have a directory under a recipe root, a ledger entry, or (on
// macOS) a job.
func (pl *purgePlanner) findRecipes() {
	o := pl.o
	var rs []string
	for _, root := range o.Layout.purgeRecipeRoots() {
		des, _ := os.ReadDir(o.path(root))
		for _, de := range des {
			if proto.ValidRecipeName(de.Name()) {
				rs = append(rs, de.Name())
			}
		}
	}
	for _, p := range pl.ledgerPaths {
		for _, root := range o.Layout.purgeRecipeRoots() {
			if rest, ok := strings.CutPrefix(p, root+"/"); ok {
				if name, _, _ := strings.Cut(rest, "/"); proto.ValidRecipeName(name) {
					rs = append(rs, name)
				}
			}
		}
	}
	for _, u := range pl.ledgerUnits {
		if r, ok := unitRecipe(u); ok {
			rs = append(rs, r)
		}
	}
	slices.Sort(rs)
	pl.recipes = slices.Compact(rs)
}

// unitRecipe returns the recipe a unit name fleet-<recipe>[-suffix].service belongs to.
func unitRecipe(unit string) (string, bool) {
	if _, ok := loader.UnitLabel(unit); !ok {
		return "", false
	}
	rest := strings.TrimPrefix(strings.TrimSuffix(unit, ".service"), "fleet-")
	name, _, _ := strings.Cut(rest, "-")
	return name, true
}

// accountRecipe returns the recipe an account name fleet-<recipe>[-suffix] belongs to.
func accountRecipe(n string) (string, bool) {
	rest, ok := strings.CutPrefix(n, "fleet-")
	if !ok {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "-")
	if !proto.ValidRecipeName(name) || !loader.AccountOK(name, n) {
		return "", false
	}
	return name, true
}

// recipeFiles plans the removal of the recipe roots: each recipe's directory, keeping its models
// with --keep-models, then the root itself if that leaves it empty. What is in a root and is not
// named as a recipe is left.
func (pl *purgePlanner) recipeFiles() {
	o := pl.o
	for _, root := range o.Layout.purgeRecipeRoots() {
		des, _ := os.ReadDir(o.path(root))
		for _, de := range des {
			p := root + "/" + de.Name()
			if !proto.ValidRecipeName(de.Name()) {
				pl.add(PurgeStep{Kind: StepLeave, Name: p, Note: "not a recipe's directory"})
				continue
			}
			keep := ""
			if o.KeepModels && root == "/opt/fleet" && o.exists(ModelsDir(de.Name())) {
				keep = ModelsDir(de.Name())
			}
			pl.removeKeeping(p, keep)
		}
		pl.rmdirStep(root, "if empty")
	}
}

// removeKeeping plans the removal of p, all but keep (under p, or "") and the directories on the
// way to it.
func (pl *purgePlanner) removeKeeping(p, keep string) {
	o := pl.o
	if keep == "" {
		pl.removeStep(p, "")
		return
	}
	if p == keep {
		pl.add(PurgeStep{Kind: StepKeep, Name: p, Note: "--keep-models; its files keep the ids of accounts purge deletes"})
		return
	}
	fi, err := os.Lstat(o.path(p))
	if err != nil || !fi.IsDir() {
		// A link on the way to the models: kept, as what it points to may be them.
		pl.add(PurgeStep{Kind: StepKeep, Name: p, Note: "--keep-models: on the way to " + keep + ", not a directory"})
		return
	}
	des, _ := os.ReadDir(o.path(p))
	for _, de := range des {
		c := p + "/" + de.Name()
		switch {
		case c == keep || strings.HasPrefix(keep, c+"/"):
			pl.removeKeeping(c, keep)
		default:
			pl.removeStep(c, "")
		}
	}
}

// foreign says what of an Ollama fleetd did not install is here, so it is plain purge left it.
func (pl *purgePlanner) foreign() {
	for _, p := range foreignOllama[pl.o.Layout.OS] {
		if pl.o.exists(p) {
			pl.add(PurgeStep{Kind: StepLeave, Name: p, Note: "an Ollama fleetd did not install"})
		}
	}
}

// ownFiles plans the removal of the daemon's own files and directories that are not units: the
// state, then the binary's directory, then the directories install made on the way to them if
// they are empty, and last the policy directory, which holds the list of those directories, so a
// purge cut off before it still has the list; then those of the made directories it is in.
func (pl *purgePlanner) ownFiles(made []string) {
	l := pl.o.Layout
	dirs := slices.Clone(made)
	slices.SortFunc(dirs, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	dirs = slices.DeleteFunc(dirs, func(d string) bool { return slices.Contains(l.purgeRecipeRoots(), d) })
	pl.removeStep(l.StateDir, "the enrollment, machine key and ledger")
	pl.removeStep(l.ProgramDir, "the binary")
	for _, d := range dirs {
		if !strings.HasPrefix(l.PolicyDir, d+"/") {
			pl.rmdirStep(d, "install made it; if empty")
		}
	}
	pl.removeStep(l.PolicyDir, "the policy, and the list of directories install made")
	for _, d := range dirs {
		if strings.HasPrefix(l.PolicyDir, d+"/") {
			pl.rmdirStep(d, "install made it; if empty")
		}
	}
}

// --- Linux ---

func (pl *purgePlanner) linux(ctx context.Context) {
	o := pl.o
	l := o.Layout
	sc := o.tool("systemctl")
	if sc == "" {
		sc = "/usr/bin/systemctl"
	}
	made := o.madeDirs()
	units, links := pl.linuxRecipeUnits()

	// Stop: the update job first, so it does not start the daemon again, then the daemon, then
	// its helpers, then what recipes run.
	stop := func(name string, argv ...string) {
		pl.add(PurgeStep{Kind: StepStop, Name: name, do: func(ctx context.Context) (bool, error) {
			// Fails when the unit is not there, which is fine; what still runs is checked after.
			o.change(ctx, argv...)
			return false, nil
		}})
	}
	stop(UpdatePathUnit+" "+UpdateTimerUnit, sc, "disable", "--now", UpdatePathUnit, UpdateTimerUnit)
	stop(l.Label, sc, "disable", "--now", l.Label)
	stop(UpdateServiceUnit+" "+snapshot.Unit, sc, "stop", UpdateServiceUnit, snapshot.Unit)
	for _, u := range units {
		stop(u, sc, "disable", "--now", "--", u)
	}
	// Unit files: the daemon's, its drop-ins, the links systemd made for the recipes' units.
	pl.removeStep(l.Service, "")
	for _, u := range l.updateUnits() {
		pl.removeStep(u.path, "")
	}
	for _, d := range l.dropIns(true) {
		pl.removeStep(d.path, "")
		pl.rmdirStep(filepath.Dir(d.path), "if empty")
	}
	// The .wants and .requires directories are systemd's, and stay.
	for _, ln := range links {
		pl.removeStep(ln, "a link systemd made to a recipe's unit")
	}
	pl.add(PurgeStep{Kind: StepRun, Name: "systemctl daemon-reload", do: func(ctx context.Context) (bool, error) {
		return false, o.change(ctx, sc, "daemon-reload")
	}})
	for _, u := range append([]string{l.Label, UpdateServiceUnit, snapshot.Unit}, units...) {
		pl.add(PurgeStep{Kind: StepCheck, Name: u, Note: "no longer runs", do: func(ctx context.Context) (bool, error) {
			if o.DryRun {
				return false, nil
			}
			o.change(ctx, sc, "reset-failed", "--", u)
			if _, err := o.read(ctx, sc, "is-active", "--quiet", "--", u); err == nil {
				return false, errors.New("still running")
			}
			return false, nil
		}})
	}
	// Files.
	pl.recipeFiles()
	pl.removeStep(snapshot.Dir, "")
	pl.removeStep(l.UpdateDir, "")
	pl.removeStep(l.Sysusers, "")
	pl.foreign()
	// Accounts, before the state that holds the ledger, so a purge cut off here still has it.
	pl.linuxAccounts()
	pl.ownFiles(made)
}

// linuxRecipeUnits finds the recipes' units: the unit files under /etc/fleet/<recipe>/units/, the
// links systemd made to them in /etc/systemd/system and its .wants and .requires directories, and
// the units the ledger names. It returns the unit names and the links to remove.
func (pl *purgePlanner) linuxRecipeUnits() (units, links []string) {
	o := pl.o
	for _, r := range pl.recipes {
		dir := "/etc/fleet/" + r + "/units"
		des, _ := os.ReadDir(o.path(dir))
		for _, de := range des {
			if rr, ok := unitRecipe(de.Name()); ok && rr == r {
				units = append(units, de.Name())
			}
		}
	}
	known := map[string]bool{}
	for _, u := range units {
		known[u] = true
	}
	for _, u := range pl.ledgerUnits {
		units = append(units, u)
		known[u] = true
	}
	sys := filepath.Dir(o.Layout.Service)
	ours := func(dir, name string) {
		p := dir + "/" + name
		r, ok := unitRecipe(name)
		if !ok {
			return
		}
		fi, err := os.Lstat(o.path(p))
		if err != nil {
			return
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			pl.add(PurgeStep{Kind: StepLeave, Name: p, Note: "not a link systemd made to a recipe's unit"})
			return
		}
		to, err := os.Readlink(o.path(p))
		if err != nil || (to != "/etc/fleet/"+r+"/units/"+name && to != sys+"/"+name && to != "../"+name) {
			pl.add(PurgeStep{Kind: StepLeave, Name: p, Note: "a link to somewhere else"})
			return
		}
		// Only a unit fleetd installed, as its unit file or the ledger records, is stopped
		// through a link; a link to a unit of that name nothing recorded is left alone.
		if to != "/etc/fleet/"+r+"/units/"+name && !known[name] {
			pl.add(PurgeStep{Kind: StepLeave, Name: p, Note: "not a unit fleetd installed"})
			return
		}
		units = append(units, name)
		links = append(links, p)
		known[name] = true
	}
	// The links in the system directory first: a unit whose own link is accepted is then known
	// to its .wants links, though its unit file is gone and the ledger does not name it.
	des, _ := os.ReadDir(o.path(sys))
	for _, de := range des {
		n := de.Name()
		if !strings.HasSuffix(n, ".wants") && !strings.HasSuffix(n, ".requires") {
			ours(sys, n)
		}
	}
	for _, de := range des {
		n := de.Name()
		if strings.HasSuffix(n, ".wants") || strings.HasSuffix(n, ".requires") {
			sub, _ := os.ReadDir(o.path(sys + "/" + n))
			for _, s := range sub {
				ours(sys+"/"+n, s.Name())
			}
		}
	}
	slices.Sort(units)
	// The wants links first: they point at the unit's own link.
	slices.SortFunc(links, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	return slices.Compact(units), links
}

// passwdEntry is one line of /etc/passwd.
type passwdEntry struct {
	name       string
	uid, gid   int
	home, shel string
}

func (o *Options) readColon(p string, fields int) [][]string {
	f, err := os.Open(o.path(p))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out [][]string
	sc := bufio.NewScanner(io.LimitReader(f, 8<<20))
	for sc.Scan() {
		if fs := strings.Split(sc.Text(), ":"); len(fs) == fields {
			out = append(out, fs)
		}
	}
	return out
}

var linuxNologin = []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false"}

// homeOK reports whether home is at or under one of the recipe's directories account homes are
// made in.
func (l Layout) homeOK(recipe, home string) bool {
	roots := []string{"/opt/fleet/" + recipe}
	if l.OS == "linux" {
		roots = append(roots, "/var/lib/fleet/"+recipe)
	}
	if filepath.Clean(home) != home {
		return false
	}
	for _, r := range roots {
		if home == r || strings.HasPrefix(home, r+"/") {
			return true
		}
	}
	return false
}

// linuxAccounts plans the deletion of the accounts recipes made: fleet-<recipe>[-suffix], each a
// system account (uid below 1000) with no login, its own group of the same name and no other, and
// its home in the recipe's directory, as the recipe engine makes them. The older installs' daemon
// user goes too, when it is as they made it: a system account with no login whose home is the
// state directory.
func (pl *purgePlanner) linuxAccounts() {
	o := pl.o
	l := o.Layout
	users := o.readColon("/etc/passwd", 7)
	groups := o.readColon("/etc/group", 4)
	byName := map[string]passwdEntry{}
	var names []string
	for _, f := range users {
		uid, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		byName[f[0]] = passwdEntry{f[0], uid, gid, f[5], f[6]}
		if strings.HasPrefix(f[0], "fleet-") {
			names = append(names, f[0])
		}
	}
	names = append(names, pl.ledgerAccounts...)
	slices.Sort(names)
	names = slices.Compact(names)
	check := func(a passwdEntry) string {
		switch {
		case a.uid <= 0 || a.uid >= 1000 || a.gid <= 0:
			return "not a system account"
		case !slices.Contains(linuxNologin, a.shel):
			return "it has a login shell"
		}
		own := 0
		for _, g := range groups {
			if g[2] == strconv.Itoa(a.gid) {
				if g[0] != a.name {
					return "its group is not its own"
				}
				own++
			}
			if g[3] != "" && slices.Contains(strings.Split(g[3], ","), a.name) {
				return "it is in other groups"
			}
		}
		if own != 1 {
			return "its group is not its own"
		}
		return ""
	}
	del := func(a passwdEntry, note string) {
		pl.add(PurgeStep{Kind: StepAccount, Name: a.name, Note: note, do: func(ctx context.Context) (bool, error) {
			if !o.DryRun && !slices.ContainsFunc(o.readColon("/etc/passwd", 7), func(f []string) bool { return f[0] == a.name }) {
				return true, nil
			}
			ud, gd := o.tool("userdel"), o.tool("groupdel")
			if ud == "" {
				return false, errors.New("userdel not found")
			}
			if err := o.change(ctx, ud, a.name); err != nil {
				return false, err
			}
			// userdel removes the group of the same name itself where USERGROUPS_ENAB is set.
			if gd != "" && !o.DryRun && slices.ContainsFunc(o.readColon("/etc/group", 4), func(f []string) bool { return f[0] == a.name }) {
				if err := o.change(ctx, gd, a.name); err != nil {
					return false, err
				}
			}
			return false, nil
		}})
	}
	for _, n := range names {
		a, ok := byName[n]
		if !ok {
			continue // a ledger entry for an account that is gone
		}
		r, ok := accountRecipe(n)
		if !ok {
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "not a name a recipe could give"})
			continue
		}
		if why := check(a); why != "" {
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: why})
			continue
		}
		if !l.homeOK(r, a.home) {
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "its home " + a.home + " is not the recipe's"})
			continue
		}
		del(a, "uid "+strconv.Itoa(a.uid))
	}
	if a, ok := byName[l.OldUser]; ok && l.OldUser != "" {
		if why := check(a); why == "" && a.home == l.StateDir {
			del(a, "the daemon user of older installs")
		} else {
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + a.name, Note: "not as an older fleetd install made it"})
		}
	}
}

// --- macOS ---

func (pl *purgePlanner) darwin(ctx context.Context) {
	o := pl.o
	l := o.Layout
	made := o.madeDirs()
	// The marker is read in a dry run too, so the plan says what a purge would do.
	wet := *o
	wet.DryRun = false
	created := wet.userCreated()
	labels, plists := pl.darwinRecipeJobs()

	bootout := func(label string) {
		pl.add(PurgeStep{Kind: StepStop, Name: label, do: func(ctx context.Context) (bool, error) {
			// Fails when launchd does not have it, which is fine; what is still loaded is checked.
			o.change(ctx, launchctl, "bootout", "system/"+label)
			return false, nil
		}})
	}
	// The daemon first, so it asks the loader for nothing more, then what recipes run, then the
	// loader, unless this is the loader: it goes last of all.
	bootout(l.Label)
	for _, lb := range labels {
		bootout(lb)
	}
	if !o.PurgeSelf {
		bootout(l.LoaderLabel)
	}
	if o.ResumeAudio != nil {
		pl.add(PurgeStep{Kind: StepRun, Name: "resume the audio daemon if the daemon left it stopped", do: func(context.Context) (bool, error) {
			return false, o.resumeAudio()
		}})
	}
	checked := append([]string{l.Label}, labels...)
	if !o.PurgeSelf {
		checked = append(checked, l.LoaderLabel)
	}
	for _, lb := range checked {
		pl.add(PurgeStep{Kind: StepCheck, Name: lb, Note: "launchd no longer has it", do: func(ctx context.Context) (bool, error) {
			if o.DryRun {
				return false, nil
			}
			if _, err := o.read(ctx, launchctl, "print", "system/"+lb); err == nil {
				return false, errors.New("still loaded")
			}
			return false, nil
		}})
	}
	for _, p := range plists {
		pl.removeStep(p, "a recipe's job")
	}
	pl.removeStep(l.Service, "")
	if !o.PurgeSelf {
		pl.removeStep(l.LoaderService, "")
		pl.removeStep(l.LoaderQueue, "")
		pl.removeStep(l.LoaderCopies, "")
	}
	pl.recipeFiles()
	pl.removeStep(l.UpdateDir, "")
	pl.removeStep(l.OldUpdateDir, "")
	pl.removeStep(l.NewsysConf, "")
	pl.foreign()
	pl.darwinAccounts(ctx)
	if created {
		pl.add(PurgeStep{Kind: StepAccount, Name: l.OldUser, Note: "the daemon user an older install made", do: func(ctx context.Context) (bool, error) {
			if !o.DryRun && !o.userExists() {
				return true, nil
			}
			return false, o.removeUser(ctx)
		}})
	}
	pl.removeStep(l.LogDir, "")
	pl.ownFiles(made)
	if o.PurgeSelf {
		// The loader's own job, which is running this: its property list first, so launchd does not
		// start it again, then its copies and queue, then the job itself, which ends this run.
		pl.removeStep(l.LoaderService, "")
		pl.removeStep(l.LoaderCopies, "the binary running this purge")
		pl.removeStep(l.LoaderQueue, "")
		pl.add(PurgeStep{Kind: StepStop, Name: l.LoaderLabel, Note: "last: this ends the purge", do: func(ctx context.Context) (bool, error) {
			o.change(ctx, launchctl, "bootout", "system/"+l.LoaderLabel)
			return false, nil
		}})
	}
}

// darwinRecipeJobs finds the recipes' launchd jobs: the property lists in /Library/LaunchDaemons
// named xyz.privatehosting.fleet-<recipe>[-suffix].plist, and the units the ledger names. It
// returns their labels and the property lists to remove.
func (pl *purgePlanner) darwinRecipeJobs() (labels, plists []string) {
	o := pl.o
	des, _ := os.ReadDir(o.path(loader.JobDir))
	for _, de := range des {
		base, ok := strings.CutSuffix(de.Name(), ".plist")
		if !ok {
			continue
		}
		rest, ok := strings.CutPrefix(base, loader.Prefix)
		if !ok {
			continue
		}
		label, ok := loader.UnitLabel(rest + ".service")
		if !ok || label != base {
			continue
		}
		labels = append(labels, label)
		plists = append(plists, loader.JobDir+"/"+de.Name())
	}
	for _, u := range pl.ledgerUnits {
		if label, ok := loader.UnitLabel(u); ok {
			labels = append(labels, label)
		}
	}
	slices.Sort(labels)
	return slices.Compact(labels), plists
}

// dsclRecord reads the keys of a dscl . -read, which prints "Key: value", or "Key:" and the value
// on the next line, indented.
func dsclRecord(out []byte) map[string]string {
	m := map[string]string{}
	key := ""
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, " ") {
			if key != "" && m[key] == "" {
				m[key] = strings.TrimSpace(line)
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			key = ""
			continue
		}
		key = k
		m[k] = strings.TrimSpace(v)
	}
	return m
}

// darwinAccounts plans the deletion of the accounts recipes made: fleet-<recipe>[-suffix], each
// with an id in the range recipes take (loader.MinAccountID to MaxAccountID), its own group of
// that id, no login, and its home in the recipe's directory.
func (pl *purgePlanner) darwinAccounts(ctx context.Context) {
	o := pl.o
	l := o.Layout
	out, err := o.read(ctx, dscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		pl.add(PurgeStep{Kind: StepAccount, Name: "the accounts recipes made", do: func(context.Context) (bool, error) {
			return false, fmt.Errorf("listing them: %w", err)
		}})
		return
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.HasPrefix(f[0], "fleet-") {
			names = append(names, f[0])
		}
	}
	names = append(names, pl.ledgerAccounts...)
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		r, ok := accountRecipe(n)
		if !ok {
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "not a name a recipe could give"})
			continue
		}
		b, err := o.read(ctx, dscl, ".", "-read", "/Users/"+n, "UniqueID", "PrimaryGroupID", "NFSHomeDirectory", "UserShell")
		if err != nil {
			continue // not there: a ledger entry for an account that is gone
		}
		u := dsclRecord(b)
		uid, err1 := strconv.Atoi(u["UniqueID"])
		gid, err2 := strconv.Atoi(u["PrimaryGroupID"])
		switch {
		case err1 != nil || err2 != nil || uid < loader.MinAccountID || uid > loader.MaxAccountID || gid != uid:
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "its ids are not those recipes give"})
			continue
		case !slices.Contains([]string{"/usr/bin/false", "/bin/false", "/sbin/nologin", "/usr/sbin/nologin"}, u["UserShell"]):
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "it has a login shell"})
			continue
		case !l.homeOK(r, u["NFSHomeDirectory"]):
			pl.add(PurgeStep{Kind: StepLeave, Name: "account " + n, Note: "its home is not the recipe's"})
			continue
		}
		group := false
		if g, err := o.read(ctx, dscl, ".", "-read", "/Groups/"+n, "PrimaryGroupID"); err == nil && dsclRecord(g)["PrimaryGroupID"] == strconv.Itoa(uid) {
			group = true
		}
		pl.add(PurgeStep{Kind: StepAccount, Name: n, Note: "uid " + strconv.Itoa(uid), do: func(ctx context.Context) (bool, error) {
			if !o.DryRun {
				if _, err := o.read(ctx, dscl, ".", "-read", "/Users/"+n, "UniqueID"); err != nil {
					return true, nil
				}
			}
			if err := o.change(ctx, dscl, ".", "-delete", "/Users/"+n); err != nil {
				return false, err
			}
			if group {
				return false, o.change(ctx, dscl, ".", "-delete", "/Groups/"+n)
			}
			return false, nil
		}})
	}
}

// Ledger returns the entries install records for its own paths: the directories it makes and the
// files it writes, so a purge finds them even should the layout change. Units and accounts install
// makes are fixed by the layout, which purge knows.
func (l Layout) Ledger() []ledger.Entry {
	var es []ledger.Entry
	for _, p := range append([]string{l.ProgramDir, l.UpdateDir, l.PolicyDir, l.StateDir, l.LogDir, l.Service,
		l.NewsysConf, l.LoaderService, l.LoaderQueue, l.LoaderCopies}, l.RecipeDirs...) {
		if p != "" {
			es = append(es, ledger.Entry{Kind: ledger.KindPath, Name: p})
		}
	}
	return es
}

// recordLedger writes the install's own entries to the ledger, once the state directory is there.
func (o *Options) recordLedger() error {
	if o.DryRun {
		return nil
	}
	d := state.Dir{Path: o.path(o.Layout.StateDir)}
	return ledger.File{Path: d.LedgerPath(), Lock: d.LedgerLockPath()}.Add(o.Layout.Ledger()...)
}
