//go:build unix

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// What parents does with each directory on the way to one of install's own.
const (
	dirOK    = iota // there, root's, and passable: left exactly as it is
	dirMake         // not there: made 0755 root and recorded
	dirAdopt        // left 0700 by an earlier install: made 0755 and recorded
)

type dirStep struct {
	path   string // unprefixed
	action int
}

// trustedUID is the owner the directories on install's paths must have: root, or in a test tree
// the user running the tests.
func (o *Options) trustedUID() int {
	if o.Root == "" {
		return 0
	}
	return os.Getuid()
}

func (o *Options) trustedGID() int {
	if o.Root == "" {
		return 0
	}
	return os.Getgid()
}

// owner returns the uid and gid of a file. Tests replace it to see files another user owns.
var owner = func(fi fs.FileInfo) (int, int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

// parents makes sure every directory from / down to dir, dir included, is a directory that root
// owns, that no other user can write, and that the daemon user can pass through. A directory that
// is not there is made 0755 root:0, with the mode set explicitly so the umask (install.sh runs
// with 077) does not matter, and recorded so uninstall can take it away again. A directory that is
// there is never changed, except one an earlier install left 0700 (see adoptable); anything else
// that does not qualify stops the install before anything is made. entry is the name install puts
// in dir.
func (o *Options) parents(dir, entry string) error {
	steps, err := o.planParents(dir, entry)
	if err != nil {
		if o.DryRun {
			o.say("  note  a real install would stop: %v", err)
			return nil
		}
		return err
	}
	for _, s := range steps {
		switch s.action {
		case dirOK:
			continue
		case dirMake:
			o.say("  dir   %s 755 root", s.path)
		case dirAdopt:
			o.say("  dir   %s 755 root (was 700, left so by an earlier install)", s.path)
		}
		if o.DryRun {
			continue
		}
		full := o.path(s.path)
		if s.action == dirMake {
			// Recorded first, so a directory made by a run that stops part way is still known to
			// be install's. One that is not there cannot be above the list itself, so writing the
			// list here does not come back to it.
			if err := o.recordDir(s.path); err != nil {
				return err
			}
			if err := os.Mkdir(full, 0o755); err != nil {
				return fmt.Errorf("install: making %s: %w", s.path, err)
			}
		}
		if err := os.Chmod(full, 0o755); err != nil {
			return err
		}
		if err := o.chown(full, "root"); err != nil {
			return err
		}
		if s.action == dirAdopt {
			// Recorded once opened: it may be above the list (an /etc left 0700), and writing the
			// list goes through parents again. A run that stops in between leaves it unrecorded,
			// which only means uninstall keeps it.
			if err := o.recordDir(s.path); err != nil {
				return err
			}
		}
	}
	return nil
}

// planParents looks at every directory from / down to dir and says what parents is to do with
// each, changing nothing; it fails on the first one that does not qualify.
func (o *Options) planParents(dir, entry string) ([]dirStep, error) {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("install: %s is not an absolute path", dir)
	}
	var chain []string
	for d := dir; d != "/"; d = filepath.Dir(d) {
		chain = append(chain, d)
	}
	if o.Root == "" {
		// In a test tree the tree's own directory is not checked: it is the tests' temporary one.
		chain = append(chain, "/")
	}
	slices.Reverse(chain)

	steps := make([]dirStep, 0, len(chain))
	missing := false
	for i, d := range chain {
		if missing {
			steps = append(steps, dirStep{d, dirMake})
			continue
		}
		next := entry
		if i+1 < len(chain) {
			next = filepath.Base(chain[i+1])
		}
		action, err := o.checkParent(d, next)
		if err != nil {
			return nil, err
		}
		missing = action == dirMake
		steps = append(steps, dirStep{d, action})
	}
	return steps, nil
}

// checkAllParents runs planParents for every path install writes, so a directory that does not
// qualify stops the install before anything at all is made.
func (o *Options) checkAllParents() error {
	l := o.Layout
	paths := []string{l.PolicyDir, filepath.Dir(l.Binary), l.StateDir, l.Service}
	switch l.OS {
	case "linux":
		paths = append(paths, l.RecipeDirs...)
	case "darwin":
		paths = append(paths, o.userMarker(), l.LogDir, l.NewsysConf)
	}
	for _, p := range paths {
		if _, err := o.planParents(filepath.Dir(p), filepath.Base(p)); err != nil {
			if o.DryRun {
				o.say("  note  a real install would stop: %v", err)
				continue
			}
			return err
		}
	}
	return nil
}

// checkParent says what to do with the directory d on the way to one of install's paths; next is
// the name in d that install goes on to.
func (o *Options) checkParent(d, next string) (int, error) {
	full := o.path(d)
	fi, err := os.Lstat(full)
	if errors.Is(err, fs.ErrNotExist) {
		return dirMake, nil
	}
	if err != nil {
		return 0, fmt.Errorf("install: %s: %w", d, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		// macOS has /etc and /var as links into /private. The link, every link met while
		// following it, and every directory read from on the way must be root's and not writable
		// by others: otherwise whoever can write one of those can swap what the link leads to.
		// The target itself is checked below like any directory.
		if _, fi, err = o.resolve(d, o.passable); err != nil {
			return 0, fmt.Errorf("%w (met while following the link %s)", err, d)
		}
	}
	if !fi.IsDir() {
		return 0, fmt.Errorf("install: %s is not a directory", d)
	}
	if err := o.checkOwned(d, fi); err != nil {
		return 0, err
	}
	if m := fi.Mode().Perm(); m&0o001 == 0 {
		if o.adoptable(d, m, next) {
			return dirAdopt, nil
		}
		return 0, fmt.Errorf("install: %s is mode %o, so the daemon user cannot pass through it; make it searchable (for example chmod 755 %s) and run install again", d, m, d)
	}
	return dirOK, nil
}

// checkOwned refuses the directory d unless root owns it and no other user can write it.
func (o *Options) checkOwned(d string, fi fs.FileInfo) error {
	uid, gid := owner(fi)
	m := fi.Mode().Perm()
	if uid != o.trustedUID() {
		return fmt.Errorf("install: %s is owned by uid %d, not root; fleetd will not install under a directory another user controls", d, uid)
	}
	if m&0o002 != 0 || (m&0o020 != 0 && gid != 0 && gid != o.trustedGID()) {
		return fmt.Errorf("install: %s (mode %o, group %d) can be written by users other than root; fleetd will not install under it", d, m, gid)
	}
	return nil
}

// maxHops is how many links resolve follows before it gives up, as the kernel does.
const maxHops = 32

// resolve finds what the unprefixed path p leads to, the way the kernel does, one name at a time.
// It starts at / (in a test tree, at the tree, whose own directory is not checked). Before reading
// each name from a directory it hands that directory to visit. Every link met on the way, at any
// depth, must be root's; it is followed relative to the directory it is in or, if absolute, from /
// (in a test tree, from the tree's top, and ".." never leaves the tree). It returns the full path p
// resolves to and that file's own information. visit gets the directory's unprefixed real name.
func (o *Options) resolve(p string, visit func(name string, fi fs.FileInfo) error) (string, fs.FileInfo, error) {
	top := "/"
	if o.Root != "" {
		var err error
		if top, err = filepath.EvalSymlinks(o.Root); err != nil {
			return "", nil, err
		}
	}
	show := func(full string) string {
		if o.Root == "" {
			return full
		}
		if full == top {
			return "/"
		}
		return strings.TrimPrefix(full, top)
	}
	// at reads the information of the directory cur; nil stands for a test tree's own directory.
	at := func(cur string) (fs.FileInfo, error) {
		if o.Root != "" && cur == top {
			return nil, nil
		}
		return os.Lstat(cur)
	}
	cur := top
	curInfo, err := at(cur)
	if err != nil {
		return "", nil, err
	}
	rest := strings.Split(p, "/")
	hops := 0
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			// cur never holds a link (links are followed, not entered), so its parent is real.
			if cur == top {
				if o.Root != "" {
					return "", nil, fmt.Errorf("install: %s leads out of the install tree", p)
				}
				continue
			}
			cur = filepath.Dir(cur)
			if curInfo, err = at(cur); err != nil {
				return "", nil, err
			}
			continue
		}
		if curInfo != nil {
			if !curInfo.IsDir() {
				return "", nil, fmt.Errorf("install: %s: %s is not a directory", p, show(cur))
			}
			if err := visit(show(cur), curInfo); err != nil {
				return "", nil, err
			}
		}
		next := filepath.Join(cur, c)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", nil, fmt.Errorf("install: %s: %w", p, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur, curInfo = next, fi
			continue
		}
		if uid, _ := owner(fi); uid != o.trustedUID() {
			return "", nil, fmt.Errorf("install: %s is a link owned by uid %d, not root, on the way to %s; fleetd will not install under it", show(next), uid, p)
		}
		if hops++; hops > maxHops {
			return "", nil, fmt.Errorf("install: %s: too many links on the way (a loop?)", p)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", nil, fmt.Errorf("install: %s: %w", p, err)
		}
		if filepath.IsAbs(target) {
			cur = top
			if curInfo, err = at(cur); err != nil {
				return "", nil, err
			}
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	if curInfo == nil {
		return "", nil, fmt.Errorf("install: %s is the install tree itself", p)
	}
	return cur, curInfo, nil
}

// passable is the visit for resolve at install time: each directory read from on the way must be
// root's, not writable by others, and passable by anyone.
func (o *Options) passable(name string, fi fs.FileInfo) error {
	if err := o.checkOwned(name, fi); err != nil {
		return err
	}
	if m := fi.Mode().Perm(); m&0o001 == 0 {
		return fmt.Errorf("install: %s is mode %o, so the daemon user cannot pass through it; make it searchable (for example chmod 755 %s) and run install again", name, m, name)
	}
	return nil
}

// adoptable reports whether the root-owned directory d, which others cannot pass through, is one an
// earlier fleetd install made: those made their missing parents with the umask of install.sh, so
// 0700. Such a directory is exactly 0700 and everything under it, all the way down, is fleetd's
// own: directories on the way to install's paths (themselves not links) and install's own files
// and directories, whose contents are not looked into. It is then opened to 0755.
func (o *Options) adoptable(d string, m fs.FileMode, next string) bool {
	if m != 0o700 || next == "" {
		return false
	}
	entries, err := os.ReadDir(o.path(d))
	return err == nil && len(entries) > 0 && o.onlyOurs(d, entries)
}

// onlyOurs reports whether the entries of the directory d, and recursively of every directory in
// it that leads to one of install's paths, are all fleetd's own.
func (o *Options) onlyOurs(d string, entries []fs.DirEntry) bool {
	own := o.ownPaths()
	l := o.Layout
	ownDirs := append([]string{filepath.Dir(l.Binary), l.PolicyDir, l.StateDir, l.LogDir}, l.RecipeDirs...)
	for _, e := range entries {
		p := filepath.Join(d, e.Name())
		switch {
		case slices.Contains(own, p) || slices.Contains(ownDirs, p):
			continue // fleetd's own; what is in it is install's business, not this check's
		case !slices.ContainsFunc(own, func(q string) bool { return strings.HasPrefix(q, p+"/") }):
			return false // nothing of install's is under it
		case e.Type() != fs.ModeDir:
			return false // on install's way, but a link or a file
		}
		sub, err := os.ReadDir(o.path(p))
		if err != nil || !o.onlyOurs(p, sub) {
			return false
		}
	}
	return true
}

// ownPaths are the paths install puts its own files and directories at.
func (o *Options) ownPaths() []string {
	l := o.Layout
	var out []string
	for _, p := range append([]string{l.Binary, l.PolicyFile, l.StateDir, l.LogDir, l.Service, l.NewsysConf, l.Sysusers}, l.RecipeDirs...) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// dirMarker lists the directories install made on the way to its own, one per line, so uninstall
// removes those and no others. It lives in the root-owned policy directory.
func (o *Options) dirMarker() string { return filepath.Join(o.Layout.PolicyDir, "created-dirs") }

// recordDir adds d to the directories install made. Until the policy directory is there to hold
// the list, they are kept in memory and written by saveDirs.
func (o *Options) recordDir(d string) error {
	if !slices.Contains(o.made, d) {
		o.made = append(o.made, d)
	}
	if _, err := os.Lstat(o.path(o.Layout.PolicyDir)); err != nil {
		return nil
	}
	return o.saveDirs()
}

// saveDirs writes the directories install made, with those an earlier run recorded, to the marker.
func (o *Options) saveDirs() error {
	if o.DryRun || len(o.made) == 0 || o.saving {
		return nil
	}
	o.saving = true
	defer func() { o.saving = false }()
	// Writing the list goes through parents, which may record a directory above it; that one is
	// kept in made and written by the next pass. The second pass finds those directories done.
	for range 3 {
		old := o.madeDirs()
		all := append(slices.Clone(old), o.made...)
		slices.Sort(all)
		all = slices.Compact(all)
		if slices.Equal(all, old) {
			return nil
		}
		if err := o.write(o.dirMarker(), []byte(strings.Join(all, "\n")+"\n"), 0o644, "root"); err != nil {
			return err
		}
	}
	return fmt.Errorf("install: could not record the directories made in %s", o.dirMarker())
}

// madeDirs reads the marker, sorted. Only entries that are directories above one of install's own
// paths, or are one of the recipe directories, are taken; anything else in the file is ignored.
func (o *Options) madeDirs() []string {
	b, err := os.ReadFile(o.path(o.dirMarker()))
	if err != nil {
		return nil
	}
	ours := o.ownPaths()
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		d := strings.TrimSpace(line)
		if d == "" || d == "/" || !filepath.IsAbs(d) || filepath.Clean(d) != d {
			continue
		}
		if slices.Contains(o.Layout.RecipeDirs, d) {
			out = append(out, d)
			continue
		}
		for _, p := range ours {
			if strings.HasPrefix(p, d+"/") {
				out = append(out, d)
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// removeMadeDirs removes the directories install made, deepest first, each only if it is empty
// now: whatever else was put there since keeps it.
func (o *Options) removeMadeDirs(dirs []string) error {
	dirs = slices.Clone(dirs)
	slices.SortFunc(dirs, func(a, b string) int { return strings.Count(b, "/") - strings.Count(a, "/") })
	for _, d := range dirs {
		o.say("  rmdir %s (if empty)", d)
		if o.DryRun {
			continue
		}
		full := o.path(d)
		fi, err := os.Lstat(full)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			o.say("  keep  %s: no longer a directory", d)
			continue
		}
		err = os.Remove(full)
		switch {
		case err == nil, errors.Is(err, fs.ErrNotExist):
		case errors.Is(err, syscall.ENOTEMPTY), errors.Is(err, syscall.EEXIST):
			o.say("  keep  %s: not empty", d)
		default:
			return err
		}
	}
	return nil
}

// checkDaemonReach makes sure, just before enrollment, that the daemon user can get to and run the
// binary and get to and use its state directory, following links, so a directory it cannot pass
// through is named here rather than met as "permission denied" from enroll or the service.
func (o *Options) checkDaemonReach() error {
	l := o.Layout
	o.say("  check %s can run %s and use %s", l.User, l.Binary, l.StateDir)
	if o.DryRun {
		return nil
	}
	uid, gid, err := o.lookup(l.User)
	if err != nil {
		return fmt.Errorf("install: user %s: %w", l.User, err)
	}
	if err := o.reach(l.Binary, uid, gid, 0o1, "run"); err != nil {
		return err
	}
	if err := o.reach(l.StateDir, uid, gid, 0o7, "use"); err != nil {
		return err
	}
	if l.LogDir != "" {
		return o.reach(l.LogDir, uid, gid, 0o1, "reach")
	}
	return nil
}

// reach checks that the user uid:gid (with no other groups, as the daemon runs) can pass through
// every directory read from on the way to p, links followed by resolve exactly as install checks
// them, and has the need bits (rwx as 0-7) on what p leads to.
func (o *Options) reach(p string, uid, gid int, need fs.FileMode, verb string) error {
	user := o.Layout.User
	var blocked error
	_, fi, err := o.resolve(p, func(name string, fi fs.FileInfo) error {
		if !allows(fi, uid, gid, 0o1) {
			du, dg := owner(fi)
			blocked = fmt.Errorf("install: the daemon user %s cannot %s %s: %s (mode %o, owner %d:%d) does not let it pass through; make it searchable (for example chmod 755 %s) and run install again",
				user, verb, p, name, fi.Mode().Perm(), du, dg, name)
			return blocked
		}
		return nil
	})
	if blocked != nil {
		return blocked
	}
	if err != nil {
		return fmt.Errorf("install: the daemon user %s cannot %s %s: %w", user, verb, p, err)
	}
	if !allows(fi, uid, gid, need) {
		du, dg := owner(fi)
		return fmt.Errorf("install: the daemon user %s cannot %s %s: it is mode %o, owner %d:%d", user, verb, p, fi.Mode().Perm(), du, dg)
	}
	return nil
}

// allows reports whether the mode bits of fi give uid:gid every bit of need (rwx as 0-7), the way
// the kernel picks one class: owner, else group, else other.
func allows(fi fs.FileInfo, uid, gid int, need fs.FileMode) bool {
	u, g := owner(fi)
	m := fi.Mode().Perm()
	var have fs.FileMode
	switch {
	case u == uid:
		have = m >> 6 & 7
	case g == gid:
		have = m >> 3 & 7
	default:
		have = m & 7
	}
	return have&need == need
}
