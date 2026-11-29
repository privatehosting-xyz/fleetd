// Package recipe applies owner-signed recipes: ordered steps, each one of a fixed set of typed
// actions compiled into the daemon. The owner signs a recipe with an SSH key whose public half is
// built into the binary; Fleet only chooses which signed recipe to apply and supplies the typed
// values the recipe declares. A Fleet server that is not trustworthy can therefore make the
// daemon do only what the owner signed. See docs/recipes.md.
package recipe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// FormatVersion is the recipe format this package reads.
const FormatVersion = 1

// Limits on a recipe.
const (
	MaxSteps      = 64
	MaxValues     = 16
	MaxExecArgs   = 32
	MaxEnv        = 32
	MaxPathLen    = 512
	MaxPathDepth  = 16
	maxVersion    = 1<<31 - 1
	maxLiteralLen = 1024
)

// Action names.
const (
	ActFilePut       = "file.put"
	ActFileFetch     = "file.fetch"
	ActAccountEnsure = "account.ensure"
	ActUnitPut       = "unit.put"
	ActUnitEnable    = "unit.enable"
	ActUnitRestart   = "unit.restart"
	ActUnitRemove    = "unit.remove"
)

// Value types.
const (
	TypeIPv4InCIDR          = "ipv4-in-cidr"
	TypeHostnameUnderSuffix = "hostname-under-suffix"
	TypePort                = "port"
)

// Template formats of file.put content.
const (
	TemplateNone = "none" // literal content, never substituted
	TemplateConf = "conf" // line-based config; a value may hold only [A-Za-z0-9._-]
	TemplateJSON = "json" // a slot sits inside a JSON string; the value is JSON-escaped
)

// Recipe is a parsed, checked recipe file.
type Recipe struct {
	Format int    `json:"format"`
	Name   string `json:"name"`
	Class  string `json:"class"`
	// OS is the one operating system the recipe is for, as Go names it (GOOS, such as "linux").
	// Arch, when set, lists the processor architectures it is for (GOARCH, such as "amd64");
	// omitted, it is for any. The daemon compares both with what it was built for, never with
	// what it reports about the machine.
	OS      string      `json:"os"`
	Arch    []string    `json:"arch,omitempty"`
	Version int         `json:"version"`
	Values  []ValueDecl `json:"values"`
	Steps   []Step      `json:"steps"`
}

// ValueDecl declares one value Fleet must supply. CIDR is set for ipv4-in-cidr, Suffix for
// hostname-under-suffix, neither for port.
type ValueDecl struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	CIDR   string `json:"cidr,omitempty"`
	Suffix string `json:"suffix,omitempty"`
}

// Step is one step. Exactly the field its action takes is set.
type Step struct {
	ID      string       `json:"id"`
	Action  string       `json:"action"`
	File    *FileSpec    `json:"file,omitempty"`
	Fetch   *FetchSpec   `json:"fetch,omitempty"`
	Account *AccountSpec `json:"account,omitempty"`
	Unit    *UnitSpec    `json:"unit,omitempty"`
	Name    string       `json:"name,omitempty"` // unit.enable, unit.restart and unit.remove: the unit
}

// FileSpec is the argument of file.put.
type FileSpec struct {
	Path     string `json:"path"`
	Mode     string `json:"mode"`  // four octal digits, such as "0644"
	Owner    string `json:"owner"` // "root" or an account an earlier account.ensure step made
	Template string `json:"template"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256"` // of Content as written in the recipe, before substitution
}

// FetchSpec is the argument of file.fetch: one file downloaded over HTTPS, pinned by its size and
// SHA-256, and written to Path. With Unpack set it is also a tar archive, unpacked into a directory.
type FetchSpec struct {
	URL    string      `json:"url"`
	SHA256 string      `json:"sha256"`
	Size   int64       `json:"size"` // exact, in bytes
	Path   string      `json:"path"`
	Mode   string      `json:"mode"`
	Owner  string      `json:"owner"`
	Unpack *UnpackSpec `json:"unpack,omitempty"`
}

// UnpackSpec says how a fetched archive is unpacked: its format, the directory that receives its
// tree, and the most entries and regular-file bytes the tree may hold.
type UnpackSpec struct {
	Format     string `json:"format"`
	Dir        string `json:"dir"`
	MaxEntries int    `json:"max_entries"`
	MaxBytes   int64  `json:"max_bytes"`
}

// Archive formats of file.fetch unpack.
const (
	FormatTarGz  = "tar.gz"
	FormatTarZst = "tar.zst"
)

// Limits of file.fetch.
const (
	MaxFetchBytes    = 1 << 40 // one fetched file
	MaxFetchURLLen   = 2048
	MaxUnpackEntries = 1 << 20
	MaxUnpackBytes   = 1 << 40 // the regular-file bytes of one unpacked tree
)

// AccountSpec is the argument of account.ensure.
type AccountSpec struct {
	Name string `json:"name"`
	Home string `json:"home"`
}

// UnitSpec is the argument of unit.put. The unit file is built from these fields; nothing in it is
// substituted.
type UnitSpec struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	User        string   `json:"user"`
	Exec        []string `json:"exec"`
	Environment []EnvVar `json:"environment"`
	Restart     string   `json:"restart"`
	// Credentials is reserved for a later release and must be empty.
	Credentials []string `json:"credentials"`
	// DataDir gives the unit one writable directory, /opt/fleet/<recipe>/data, owned by User and
	// its group, mode 0700. Nothing else is writable by it.
	DataDir bool `json:"data_dir,omitempty"`
	// Network limits what the unit may reach: "" leaves it as it is, NetworkLoopback lets it reach
	// the machine itself only.
	Network string `json:"network,omitempty"`
}

// Network values of unit.put.
const (
	NetworkLoopback = "loopback"
)

// EnvVar is one Environment= entry of a unit.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

var (
	valueNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	suffixRe    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	componentRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	modeRe      = regexp.MustCompile(`^0[0-7]{3}$`)
	envNameRe   = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	labelRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// The operating systems and architectures Go names (go tool dist list). A recipe naming anything
// else is malformed rather than merely for another machine, so a typo such as "macos" is caught
// when the recipe is checked, not first on a machine.
var (
	knownOS = setOf("aix", "android", "darwin", "dragonfly", "freebsd", "illumos", "ios", "js", "linux",
		"netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows")
	knownArch = setOf("386", "amd64", "arm", "arm64", "loong64", "mips", "mips64", "mips64le", "mipsle",
		"ppc64", "ppc64le", "riscv64", "s390x", "wasm")
)

func setOf(s ...string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, v := range s {
		m[v] = true
	}
	return m
}

// ForPlatform reports whether the recipe is for a daemon built for goos and goarch.
func (r *Recipe) ForPlatform(goos, goarch string) bool {
	if r.OS != goos {
		return false
	}
	if len(r.Arch) == 0 {
		return true
	}
	for _, a := range r.Arch {
		if a == goarch {
			return true
		}
	}
	return false
}

// Roots that file.put and unit.put may write under. Fixed is how many leading path components
// must already exist; the rest may be made.
const (
	rootEtcFleet = "/etc/fleet"
	rootOpt      = "/opt/fleet"
	rootVarLib   = "/var/lib/fleet"
	// rootSystemd is where systemd itself links the units a recipe writes; the daemon never
	// writes there.
	rootSystemd = "/etc/systemd/system"
	// unitsDir is the directory below /etc/fleet/<recipe>/ that holds the recipe's unit files.
	// file.put may not write there, so a unit always carries the hardening unit.put adds.
	unitsDir = "units"
	// rootLaunchd is where a recipe's launchd jobs are written on macOS, as
	// <launchdPrefix><unit name without .service>.plist: launchd reads this directory at boot.
	// macOS keeps /etc, /var and /tmp as symbolic links into /private, which the file walk refuses,
	// so there a recipe writes under /opt/fleet/<recipe>/ and this directory only.
	rootLaunchd = "/Library/LaunchDaemons"
	// launchdPrefix starts the label, and the file name, of every launchd job a recipe writes.
	launchdPrefix = "xyz.privatehosting."
	// dataName is the directory below /opt/fleet/<recipe>/ that a unit.put with data_dir may
	// write. It is reserved whether or not a unit uses it: no step of any recipe writes at or
	// below it, so root never writes through a directory a service controls.
	dataName = "data"
)

// dataDir returns the one directory a recipe's units may be given to write.
func dataDir(recipe string) string { return rootOpt + "/" + recipe + "/" + dataName }

// Parse checks recipe bytes. It reads strict JSON: unknown, duplicate or wrong-case keys, invalid
// UTF-8 and trailing data are refused.
func Parse(data []byte) (*Recipe, error) {
	if len(data) == 0 || len(data) > proto.MaxRecipeBytes {
		return nil, errors.New("recipe: empty or too large")
	}
	var r Recipe
	if err := proto.UnmarshalStrict(data, &r); err != nil {
		return nil, fmt.Errorf("recipe: %w", err)
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return &r, nil
}

func (r *Recipe) check() error {
	switch {
	case r.Format != FormatVersion:
		return fmt.Errorf("recipe: format %d not supported", r.Format)
	case !proto.ValidRecipeName(r.Name):
		return errors.New("recipe: bad name")
	case !proto.ValidClass(r.Class):
		return errors.New("recipe: bad class")
	case !knownOS[r.OS]:
		return errors.New("recipe: missing or unknown os")
	case r.Arch != nil && (len(r.Arch) == 0 || len(r.Arch) > len(knownArch)):
		return errors.New("recipe: arch must be omitted or list at least one architecture")
	case r.Version < 1 || r.Version > maxVersion:
		return errors.New("recipe: bad version")
	case len(r.Values) > MaxValues:
		return errors.New("recipe: too many values")
	case len(r.Steps) == 0 || len(r.Steps) > MaxSteps:
		return errors.New("recipe: no steps or too many")
	}
	seenArch := map[string]bool{}
	for _, a := range r.Arch {
		if !knownArch[a] || seenArch[a] {
			return fmt.Errorf("recipe: unknown or repeated arch %q", a)
		}
		seenArch[a] = true
	}
	decl := map[string]ValueDecl{}
	for _, v := range r.Values {
		if _, dup := decl[v.Name]; dup || !valueNameRe.MatchString(v.Name) {
			return fmt.Errorf("recipe: bad or repeated value name %q", v.Name)
		}
		if err := v.check(); err != nil {
			return err
		}
		decl[v.Name] = v
	}
	ids := map[string]bool{}
	c := &stepChecker{
		os:       r.OS,
		recipe:   r.Name,
		decl:     decl,
		enabled:  map[string]bool{},
		accounts: map[string]bool{},
		units:    map[string]bool{},
		removed:  map[string]bool{},
		paths:    map[string]bool{},
	}
	for i, s := range r.Steps {
		if !proto.ValidStepID(s.ID) || ids[s.ID] {
			return fmt.Errorf("recipe: step %d: bad or repeated id", i)
		}
		ids[s.ID] = true
		if err := s.check(c); err != nil {
			return fmt.Errorf("recipe: step %s: %w", s.ID, err)
		}
	}
	if err := r.checkUnits(); err != nil {
		return err
	}
	return r.checkTargets()
}

// stepChecker is what the steps checked so far have declared.
type stepChecker struct {
	os       string
	recipe   string
	decl     map[string]ValueDecl
	accounts map[string]bool // made by an account.ensure step
	units    map[string]bool // written by a unit.put step
	removed  map[string]bool // removed by a unit.remove step
	paths    map[string]bool // written by a file.put or file.fetch step
	enabled  map[string]bool // enabled by a unit.enable step
}

// checkUnits refuses a recipe that both writes and removes one unit, in either order, and one
// whose units with data_dir run as different accounts: the data directory has one owner.
func (r *Recipe) checkUnits() error {
	put := map[string]bool{}
	dataUser := ""
	for _, s := range r.Steps {
		if s.Action != ActUnitPut {
			continue
		}
		put[s.Unit.Name] = true
		if s.Unit.DataDir {
			if dataUser != "" && dataUser != s.Unit.User {
				return errors.New("recipe: units with data_dir run as different accounts")
			}
			dataUser = s.Unit.User
		}
	}
	for _, s := range r.Steps {
		if s.Action == ActUnitRemove && put[s.Name] {
			return fmt.Errorf("recipe: unit %s is both written and removed", s.Name)
		}
	}
	return nil
}

// checkTargets refuses a recipe whose unpacked trees overlap each other or a file another step
// writes, and one that would keep more file fingerprints than the state file holds for a recipe.
func (r *Recipe) checkTargets() error {
	var files, dirs []string
	for _, s := range r.Steps {
		switch s.Action {
		case ActFilePut:
			files = append(files, s.File.Path)
		case ActUnitPut:
			p, _ := unitPath(r.OS, r.Name, s.Unit.Name)
			files = append(files, p)
		case ActFileFetch:
			files = append(files, s.Fetch.Path)
			if s.Fetch.Unpack != nil {
				dirs = append(dirs, s.Fetch.Unpack.Dir)
			}
		}
	}
	if len(files)+len(dirs) > MaxSteps {
		return errors.New("recipe: too many files")
	}
	for i, d := range dirs {
		for _, f := range files {
			if atOrUnder(f, d) || atOrUnder(d, f) {
				return fmt.Errorf("recipe: unpack directory %s overlaps %s", d, f)
			}
		}
		for _, o := range dirs[i+1:] {
			if atOrUnder(o, d) || atOrUnder(d, o) {
				return fmt.Errorf("recipe: unpack directories %s and %s overlap", d, o)
			}
		}
	}
	return nil
}

func (v ValueDecl) check() error {
	switch v.Type {
	case TypeIPv4InCIDR:
		p, err := netip.ParsePrefix(v.CIDR)
		if err != nil || !p.Addr().Is4() || p.Masked() != p || v.Suffix != "" {
			return fmt.Errorf("recipe: value %s: bad cidr", v.Name)
		}
	case TypeHostnameUnderSuffix:
		if !validHostname(v.Suffix) || v.CIDR != "" {
			return fmt.Errorf("recipe: value %s: bad suffix", v.Name)
		}
	case TypePort:
		if v.CIDR != "" || v.Suffix != "" {
			return fmt.Errorf("recipe: value %s: port takes no parameters", v.Name)
		}
	default:
		return fmt.Errorf("recipe: value %s: unknown type", v.Name)
	}
	return nil
}

func (s Step) check(c *stepChecker) error {
	recipe, decl, accounts, units, paths := c.recipe, c.decl, c.accounts, c.units, c.paths
	set := 0
	if s.File != nil {
		set++
	}
	if s.Fetch != nil {
		set++
	}
	if s.Account != nil {
		set++
	}
	if s.Unit != nil {
		set++
	}
	if s.Name != "" {
		set++
	}
	if set != 1 {
		return errors.New("must set exactly the field its action takes")
	}
	switch s.Action {
	case ActFilePut:
		if s.File == nil {
			return errors.New("file.put takes file")
		}
		if err := s.File.check(c.os, recipe, decl, accounts); err != nil {
			return err
		}
		if paths[s.File.Path] {
			return errors.New("path written twice")
		}
		paths[s.File.Path] = true
	case ActFileFetch:
		if s.Fetch == nil {
			return errors.New("file.fetch takes fetch")
		}
		if err := s.Fetch.check(c.os, recipe, accounts); err != nil {
			return err
		}
		if paths[s.Fetch.Path] {
			return errors.New("path written twice")
		}
		paths[s.Fetch.Path] = true
	case ActAccountEnsure:
		if s.Account == nil {
			return errors.New("account.ensure takes account")
		}
		if err := s.Account.check(c.os, recipe); err != nil {
			return err
		}
		accounts[s.Account.Name] = true
	case ActUnitPut:
		if s.Unit == nil {
			return errors.New("unit.put takes unit")
		}
		if err := s.Unit.check(c.os, recipe, accounts); err != nil {
			return err
		}
		units[s.Unit.Name] = true
	case ActUnitEnable, ActUnitRestart:
		if c.removed[s.Name] {
			return errors.New("names a unit an earlier unit.remove step removes")
		}
		if !units[s.Name] {
			return errors.New("names a unit no earlier unit.put step writes")
		}
		// launchd starts no job that is disabled, and unit.put leaves a new one disabled until
		// unit.enable, so nothing it writes runs at the next boot before the recipe says so.
		if s.Action == ActUnitRestart && c.os == "darwin" && !c.enabled[s.Name] {
			return errors.New("on darwin, unit.restart needs an earlier unit.enable of the unit")
		}
		if s.Action == ActUnitEnable {
			c.enabled[s.Name] = true
		}
	case ActUnitRemove:
		if !ownUnit(recipe, s.Name) {
			return errors.New("unit name must be fleet-<recipe>.service or fleet-<recipe>-<suffix>.service")
		}
		if c.removed[s.Name] {
			return errors.New("unit removed twice")
		}
		c.removed[s.Name] = true
	default:
		return errors.New("unknown action")
	}
	return nil
}

func (f *FileSpec) check(goos, recipe string, decl map[string]ValueDecl, accounts map[string]bool) error {
	if _, err := filePathRoot(goos, recipe, f.Path); err != nil {
		return err
	}
	if _, err := parseMode(f.Mode); err != nil {
		return err
	}
	if f.Owner != "root" && !accounts[f.Owner] {
		return errors.New("owner must be root or an account an earlier step ensures")
	}
	sum := sha256.Sum256([]byte(f.Content))
	if f.SHA256 != hex.EncodeToString(sum[:]) {
		return errors.New("sha256 does not match the content")
	}
	_, err := parseTemplate(f.Template, f.Content, decl)
	return err
}

func (f *FetchSpec) check(goos, recipe string, accounts map[string]bool) error {
	if err := checkFetchURL(f.URL); err != nil {
		return err
	}
	if !proto.ValidHexHash(f.SHA256) {
		return errors.New("sha256 must be 64 lower-case hex digits")
	}
	if f.Size < 1 || f.Size > MaxFetchBytes {
		return errors.New("size must be from 1 byte to 1 TiB")
	}
	if _, err := filePathRoot(goos, recipe, f.Path); err != nil {
		return err
	}
	if !under(f.Path, rootOpt+"/"+recipe) {
		return errors.New("file.fetch path must be under /opt/fleet/<recipe>/")
	}
	mode, err := parseMode(f.Mode)
	if err != nil {
		return err
	}
	if f.Owner != "root" && !accounts[f.Owner] {
		return errors.New("owner must be root or an account an earlier step ensures")
	}
	u := f.Unpack
	if u == nil {
		return nil
	}
	switch {
	case u.Format != FormatTarGz && u.Format != FormatTarZst:
		return errors.New("unpack format must be tar.gz or tar.zst")
	case f.Owner != "root" || mode&0o400 == 0:
		// The daemon has no CAP_DAC_OVERRIDE: it reads the archive again only if it owns it.
		return errors.New("an archive to unpack must be owned by root and readable by it")
	case mode&0o022 != 0:
		// The unpack refuses an archive others could have changed after it was checked.
		return errors.New("an archive to unpack must not be writable by group or others")
	case u.MaxEntries < 1 || u.MaxEntries > MaxUnpackEntries:
		return errors.New("unpack max_entries must be from 1 to 1048576")
	case u.MaxBytes < 1 || u.MaxBytes > MaxUnpackBytes:
		return errors.New("unpack max_bytes must be from 1 byte to 1 TiB")
	case checkPathSyntax(u.Dir) != nil || !under(u.Dir, rootOpt+"/"+recipe):
		return errors.New("unpack dir must be under /opt/fleet/<recipe>/")
	case atOrUnder(u.Dir, dataDir(recipe)):
		return errors.New("unpack dir is in /opt/fleet/<recipe>/data, which only the recipe's service writes")
	}
	return nil
}

// checkFetchURL requires an https URL with a host name or IPv4 address, an optional port, and no
// user info or fragment, all printable ASCII with no space, quote or backslash.
func checkFetchURL(s string) error {
	if len(s) == 0 || len(s) > MaxFetchURLLen {
		return errors.New("bad url length")
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '#' {
			return errors.New("url holds a character that is not allowed")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" ||
		!validHostname(u.Hostname()) {
		return errors.New("url must be https://host[:port]/path with no user info")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return errors.New("bad url port")
		}
	}
	if u.Host != u.Hostname() && u.Host != u.Hostname()+":"+u.Port() {
		return errors.New("bad url host")
	}
	return nil
}

func (a *AccountSpec) check(goos, recipe string) error {
	if !ownName(recipe, a.Name, maxAccountLen) {
		return errors.New("account name must be fleet-<recipe> or fleet-<recipe>-<suffix>")
	}
	if goos == "darwin" && !atOrUnder(a.Home, rootOpt+"/"+recipe) {
		return errors.New("on darwin, account home must be /opt/fleet/<recipe> or below")
	}
	if !atOrUnder(a.Home, rootOpt+"/"+recipe) && !atOrUnder(a.Home, rootVarLib+"/"+recipe) {
		return errors.New("account home must be /opt/fleet/<recipe> or /var/lib/fleet/<recipe>, or below")
	}
	return checkPathSyntax(a.Home)
}

// Longest account name (the useradd limit) and unit name before ".service".
const (
	maxAccountLen = 32
	maxUnitLen    = 64
)

// ownName reports whether n is fleet-<recipe> or fleet-<recipe>-<suffix>, at most max bytes. A
// recipe name has no hyphen, so the recipe a name belongs to is always the text between "fleet-"
// and the next hyphen: one recipe can never name another's account or unit.
func ownName(recipe, n string, max int) bool {
	base := "fleet-" + recipe
	if len(n) > max {
		return false
	}
	if n == base {
		return true
	}
	rest, ok := strings.CutPrefix(n, base+"-")
	return ok && suffixRe.MatchString(rest)
}

// ownUnit reports whether n is a unit name the recipe may write: fleet-<recipe>[-<suffix>].service.
func ownUnit(recipe, n string) bool {
	base, ok := strings.CutSuffix(n, ".service")
	return ok && ownName(recipe, base, maxUnitLen)
}

func (u *UnitSpec) check(goos, recipe string, accounts map[string]bool) error {
	switch {
	case !ownUnit(recipe, u.Name):
		return errors.New("unit name must be fleet-<recipe>.service or fleet-<recipe>-<suffix>.service")
	case !accounts[u.User]:
		return errors.New("unit user must be an account an earlier step ensures")
	case !unitText(u.Description, 256) || u.Description == "":
		return errors.New("bad unit description")
	case len(u.Exec) == 0 || len(u.Exec) > MaxExecArgs:
		return errors.New("bad exec")
	case len(u.Environment) > MaxEnv:
		return errors.New("too many environment entries")
	case len(u.Credentials) != 0:
		return errors.New("credentials are not supported yet")
	}
	switch u.Restart {
	case "no", "on-failure", "always":
	default:
		return errors.New("restart must be no, on-failure or always")
	}
	switch u.Network {
	case "", NetworkLoopback:
	default:
		return errors.New("network must be omitted, empty or loopback")
	}
	// launchd has no way to keep a job to the loopback: a recipe that asks for it is refused
	// rather than run without it.
	if goos == "darwin" && u.Network != "" {
		return errors.New("on darwin, network must be omitted or empty")
	}
	if err := checkPathSyntax(u.Exec[0]); err != nil || !under(u.Exec[0], rootOpt+"/"+recipe) {
		return errors.New("exec path must be under /opt/fleet/<recipe>/")
	}
	// A program in the data directory would be one the service wrote, not one the owner signed.
	if atOrUnder(u.Exec[0], dataDir(recipe)) {
		return errors.New("exec path is in /opt/fleet/<recipe>/data, which the recipe's service writes")
	}
	for _, a := range u.Exec[1:] {
		if !unitText(a, maxLiteralLen) {
			return errors.New("bad exec argument")
		}
	}
	seen := map[string]bool{}
	for _, e := range u.Environment {
		if !envNameRe.MatchString(e.Name) || seen[e.Name] || !unitText(e.Value, maxLiteralLen) {
			return errors.New("bad environment entry")
		}
		// dyld reads these to load other code into the program, and launchd passes them on as
		// they are: a recipe could have the signed binary run a library it did not sign.
		if goos == "darwin" && strings.HasPrefix(e.Name, "DYLD_") {
			return errors.New("on darwin, DYLD_ environment names are refused")
		}
		seen[e.Name] = true
	}
	return nil
}

// unitText reports whether s is printable ASCII, at most max bytes, not ending in a backslash.
// Control characters, and so newlines, can never reach a unit file, and no field can end its line
// with a backslash, which systemd would read as a continuation onto the next line.
func unitText(s string, max int) bool {
	if len(s) > max || strings.HasSuffix(s, `\`) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// parseMode reads four octal digits. Set-user-id, set-group-id and sticky bits, and files any
// user may write, are refused.
func parseMode(s string) (uint32, error) {
	if !modeRe.MatchString(s) {
		return 0, errors.New("mode must be four octal digits with no setuid, setgid or sticky bit")
	}
	m, _ := strconv.ParseUint(s, 8, 32)
	if m&0o002 != 0 {
		return 0, errors.New("mode must not let any user write the file")
	}
	return uint32(m), nil
}

// checkPathSyntax requires an absolute, clean path of plain components.
func checkPathSyntax(p string) error {
	if len(p) > MaxPathLen || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return errors.New("path must be absolute and clean")
	}
	comps := strings.Split(p[1:], "/")
	if len(comps) > MaxPathDepth {
		return errors.New("path too deep")
	}
	for _, c := range comps {
		if !componentRe.MatchString(c) {
			return fmt.Errorf("path component %q not allowed", c)
		}
	}
	return nil
}

// under reports whether p lies strictly below dir.
func under(p, dir string) bool { return strings.HasPrefix(p, dir+"/") && len(p) > len(dir)+1 }

// atOrUnder reports whether p is dir or lies below it.
func atOrUnder(p, dir string) bool { return p == dir || under(p, dir) }

// filePathRoot checks a file.put or file.fetch path and returns how many of its leading
// components must already exist. file.put may write under /etc/fleet/<recipe>/ and
// /opt/fleet/<recipe>/, but not at or below /etc/fleet/<recipe>/units, which holds the recipe's unit
// files: those are written by unit.put only, so the hardening it adds cannot be bypassed. Nor at or
// below /opt/fleet/<recipe>/data, which a unit with data_dir may write: root never writes through a
// directory a service controls.
//
// On darwin only /opt/fleet/<recipe>/ is allowed: /etc there is a symbolic link the walk refuses.
func filePathRoot(goos, recipe, p string) (int, error) {
	if err := checkPathSyntax(p); err != nil {
		return 0, err
	}
	if goos == "darwin" && !under(p, rootOpt+"/"+recipe) {
		return 0, errors.New("on darwin, path must be under /opt/fleet/<recipe>/")
	}
	switch {
	case atOrUnder(p, rootEtcFleet+"/"+recipe+"/"+unitsDir):
		return 0, errors.New("path is in /etc/fleet/<recipe>/units/, which only unit.put writes")
	case atOrUnder(p, dataDir(recipe)):
		return 0, errors.New("path is in /opt/fleet/<recipe>/data, which only the recipe's service writes")
	case under(p, rootEtcFleet+"/"+recipe):
		return 1, nil // /etc must exist
	case under(p, rootOpt+"/"+recipe):
		return 1, nil // /opt must exist
	}
	return 0, errors.New("path is outside /etc/fleet/<recipe>/ and /opt/fleet/<recipe>/")
}

// unitPath returns the path of a recipe's unit file and how many leading components must exist.
// On Linux the daemon writes it to /etc/fleet/<recipe>/units/ and systemd links it into
// /etc/systemd/system/ when asked to. On darwin it is the job's property list in
// /Library/LaunchDaemons, which must exist already. name must be one ownUnit accepts.
func unitPath(goos, recipe, name string) (string, int) {
	if goos == "darwin" {
		return rootLaunchd + "/" + jobLabel(name) + ".plist", 2
	}
	return rootEtcFleet + "/" + recipe + "/" + unitsDir + "/" + name, 1
}

// jobLabel is the launchd label of a unit: fleet-app.service runs as xyz.privatehosting.fleet-app.
func jobLabel(name string) string { return launchdPrefix + strings.TrimSuffix(name, ".service") }

// unitFromPath is the inverse of unitPath: the name of the recipe's unit whose file is at p.
func unitFromPath(goos, recipe, p string) (string, bool) {
	var name string
	if goos == "darwin" {
		base, ok := strings.CutPrefix(p, rootLaunchd+"/"+launchdPrefix)
		if !ok {
			return "", false
		}
		if base, ok = strings.CutSuffix(base, ".plist"); !ok {
			return "", false
		}
		name = base + ".service"
	} else {
		var ok bool
		if name, ok = strings.CutPrefix(p, rootEtcFleet+"/"+recipe+"/"+unitsDir+"/"); !ok {
			return "", false
		}
	}
	if !ownUnit(recipe, name) {
		return "", false
	}
	if q, _ := unitPath(goos, recipe, name); q != p {
		return "", false
	}
	return name, true
}

func validHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}
