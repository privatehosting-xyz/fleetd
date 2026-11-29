// Package facts gathers the read-only facts.report about this machine. It runs only fixed
// programs at fixed absolute paths, with a timeout, a clean environment and capped output, and it
// reads only the mounts and services the policy names.
package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Fixed words used in Facts.Errors.
const (
	ErrHostname = "hostname"
	ErrOS       = "os"
	ErrKernel   = "kernel"
	ErrCPU      = "cpu"
	ErrMemory   = "memory"
	ErrUptime   = "uptime"
	ErrVirt     = "virt"
	ErrGPU      = "gpu"
	ErrServices = "services"
	ErrDisk     = "disk"
)

// Request says what to report beyond the basics, from the policy.
type Request struct {
	Mounts   []string
	Services []string
}

// Runner runs one fixed program and returns its standard output. Tests replace it.
type Runner func(ctx context.Context, path string, args ...string) ([]byte, error)

// Collector gathers facts.
type Collector struct {
	Run      Runner
	ReadFile func(path string) ([]byte, error)
	Now      func() time.Time
	// Exists reports whether a file is there; it never opens or runs it.
	Exists func(path string) bool
	// Disks measures the mounts, in their order; nil means MeasureDisk each here. The root
	// daemon's sandbox hides most mounts from it, so it measures them in a helper instead.
	Disks func(ctx context.Context, mounts []string) []proto.Disk
	// modelBase is the base URL of the model server check. Only New sets it, to the fixed
	// loopback address; tests in this package point it at an httptest server. Empty skips it.
	modelBase string
}

// MeasureDisk sizes the file system mounted at mount, as seen from this process.
func MeasureDisk(mount string) proto.Disk { return (&Collector{}).disk(mount) }

// MaxFactsBytes is the most the encoded facts may take: the room an enrollment leaves for them,
// which is less than a result has (see internal/agent).
const MaxFactsBytes = proto.MaxEnrollBytes - 2048

// LateMargin is the room Collect leaves under MaxFactsBytes for what the caller adds after it:
// `privileged`, `sandbox` (at most about 40 bytes together), `development_mode` (about 25 bytes),
// the machine class (a short word from a fixed list, under 100 bytes with its key), one
// `sandbox_` error word (under 40 bytes) and, on a Mac, `audio_mitigation` (fixed words and one
// timestamp, under 250 bytes), all well under 1 KiB. 2 KiB covers them twice over.
const LateMargin = 2048

// CollectLimit is the size, encoded, over which Collect drops the model server part. It is lower
// than MaxFactsBytes by LateMargin, so facts Collect passes still fit once the caller has added
// its fields.
const CollectLimit = MaxFactsBytes - LateMargin

// MaxOutput caps what is read from any one program.
const MaxOutput = 1 << 20

// CommandTimeout bounds any one program.
const CommandTimeout = 10 * time.Second

// ErrNotFound is returned by a Runner when the program does not exist.
var ErrNotFound = errors.New("program not found")

// Exec is the real Runner.
func Exec(ctx context.Context, path string, args ...string) ([]byte, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C"}
	cmd.Dir = "/"
	cmd.Stdin = nil
	var out capped
	out.max = MaxOutput
	cmd.Stdout = &out
	cmd.Stderr = nil
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	return out.buf.Bytes(), err
}

type capped struct {
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

// New returns a Collector for this machine.
func New() *Collector {
	return &Collector{Run: Exec, ReadFile: readFileCapped, Now: time.Now, Exists: exists, modelBase: modelServerBase}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// first returns the first of paths that exists, or "".
func (c *Collector) first(paths ...string) string {
	for _, p := range paths {
		if c.Exists != nil && c.Exists(p) {
			return p
		}
	}
	return ""
}

// packageManagers are checked in order; the first found is reported.
var packageManagers = []struct{ name, path string }{
	{"apt", "/usr/bin/apt-get"},
	{"pacman", "/usr/bin/pacman"},
	{"dnf", "/usr/bin/dnf"},
	{"yum", "/usr/bin/yum"},
	{"zypper", "/usr/bin/zypper"},
	{"apk", "/sbin/apk"},
	{"brew", "/opt/homebrew/bin/brew"},
	{"brew", "/usr/local/bin/brew"},
}

// packageManager names the package manager present, or "none".
func (c *Collector) packageManager() string {
	for _, pm := range packageManagers {
		if c.first(pm.path) != "" {
			return pm.name
		}
	}
	return "none"
}

func readFileCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxOutput))
}

// Collect gathers the facts. It never fails as a whole: a part that cannot be read is named in
// Errors.
func (c *Collector) Collect(ctx context.Context, req Request) proto.Facts {
	f := proto.Facts{
		Collected: c.Now().Unix(),
		OS:        proto.OSFacts{Family: runtime.GOOS, Arch: runtime.GOARCH},
		Disks:     []proto.Disk{},
		GPUs:      []proto.GPU{},
		Services:  []proto.Service{},
	}
	var errs []string
	fail := func(word string) { errs = append(errs, word) }
	if h, err := os.Hostname(); err == nil {
		f.Hostname = clean(h, 255)
	} else {
		fail(ErrHostname)
	}
	c.collectOS(ctx, &f, fail)
	if c.Disks != nil && len(req.Mounts) > 0 {
		f.Disks = append(f.Disks, c.Disks(ctx, req.Mounts)...)
	} else {
		for _, m := range req.Mounts {
			f.Disks = append(f.Disks, c.disk(m))
		}
	}
	if len(req.Services) > 0 {
		svcs, err := c.services(ctx, req.Services)
		if err != nil {
			fail(ErrServices)
		}
		f.Services = append(f.Services, svcs...)
	}
	sort.Strings(errs)
	f.Errors = errs
	if c.modelBase != "" {
		f.ModelServer = c.modelServer(ctx)
		// The model part must never be why the facts do not fit a result or an enrollment: when
		// the whole, as returned from here, is over CollectLimit, it is replaced by a down marker.
		if b, err := json.Marshal(f); err != nil || len(b) > CollectLimit {
			f.ModelServer = &proto.ModelServer{Kind: "ollama", Reason: proto.ModelServerOversize, CheckedMS: f.ModelServer.CheckedMS}
		}
	}
	return f
}

// JSON returns the facts as JSON, for an enrollment request.
func JSON(f proto.Facts) (json.RawMessage, error) { return json.Marshal(f) }

// clean makes s safe to report: valid UTF-8, no control characters, at most max bytes.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// OSRelease is what fleetd reads from os-release.
type OSRelease struct {
	Name, ID, IDLike, Version string
}

// ParseOSRelease reads NAME, ID, ID_LIKE and VERSION_ID (or BUILD_ID) of an os-release file.
func ParseOSRelease(data []byte) OSRelease {
	vals := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `'"`)
		}
		vals[k] = v
	}
	version := vals["VERSION_ID"]
	if version == "" {
		version = vals["BUILD_ID"]
	}
	return OSRelease{
		Name: clean(vals["NAME"], 128), ID: word(vals["ID"]), IDLike: clean(vals["ID_LIKE"], 128),
		Version: clean(version, 64),
	}
}

// word returns s if it is a fixed word, else "".
func word(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if !proto.ValidWord(s) {
		return ""
	}
	return s
}

// containerKind maps a detected container name to a Virt kind.
func containerKind(detail string) string {
	if strings.HasPrefix(detail, "lxc") {
		return proto.VirtLXC
	}
	return proto.VirtOther
}

// containerNames are what systemd-detect-virt prints for containers.
var containerNames = map[string]bool{
	"lxc": true, "lxc-libvirt": true, "systemd-nspawn": true, "docker": true, "podman": true,
	"rkt": true, "wsl": true, "proot": true, "pouch": true, "openvz": true,
}

// ParseUIDMap reports whether /proc/self/uid_map shows a user namespace: anything but the one
// identity line "0 0 4294967295" of the host.
func ParseUIDMap(data []byte) (userNS bool, ok bool) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return false, false
	}
	if len(lines) == 1 {
		f := strings.Fields(lines[0])
		if len(f) == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295" {
			return false, true
		}
	}
	return true, true
}

// ParseCPUInfoHypervisor reports whether the CPU flags in /proc/cpuinfo include "hypervisor".
func ParseCPUInfoHypervisor(data []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == "flags" {
			for _, f := range strings.Fields(v) {
				if f == "hypervisor" {
					return true
				}
			}
			return false
		}
	}
	return false
}

// ParseMeminfo returns MemTotal and MemAvailable from /proc/meminfo, in bytes.
func ParseMeminfo(data []byte) (total, avail int64, err error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || n < 0 || n > 1<<50 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		}
	}
	if total == 0 {
		return 0, 0, errors.New("no MemTotal")
	}
	return total, avail, nil
}

// ParseCPUInfo returns the first model name in /proc/cpuinfo.
func ParseCPUInfo(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "model name", "Model", "Hardware":
			return clean(v, 128)
		}
	}
	return ""
}

// ParseUptime returns whole seconds from /proc/uptime.
func ParseUptime(data []byte) (int64, error) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("empty")
	}
	whole, _, _ := strings.Cut(fields[0], ".")
	n, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("bad uptime")
	}
	return n, nil
}

// ParseNvidiaSMI reads the output of
// nvidia-smi --query-gpu=name,memory.total,memory.used,driver_version --format=csv,noheader,nounits.
func ParseNvidiaSMI(data []byte) []proto.GPU {
	var out []proto.GPU
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() && len(out) < 32 {
		parts := strings.Split(sc.Text(), ",")
		if len(parts) != 4 {
			continue
		}
		g := proto.GPU{Name: clean(parts[0], 128), Driver: clean(parts[3], 64)}
		g.MemoryMB, _ = strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		g.UsedMB, _ = strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		if g.MemoryMB > 0 {
			g.UsableMB = g.MemoryMB // its own video memory, all of it usable
		}
		if g.Name != "" {
			out = append(out, g)
		}
	}
	return out
}

// ParseSystemctlShow reads the output of
// systemctl show --property=Id,LoadState,ActiveState,SubState,ActiveEnterTimestamp --timestamp=unix
// for the units in names, in that order (systemctl prints one block per unit, blank-line separated).
func ParseSystemctlShow(data []byte, names []string) []proto.Service {
	blocks := strings.Split(strings.TrimSpace(string(data)), "\n\n")
	out := make([]proto.Service, 0, len(names))
	for i, name := range names {
		s := proto.Service{Name: name, Active: "unknown"}
		if i < len(blocks) {
			vals := map[string]string{}
			for _, line := range strings.Split(blocks[i], "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					vals[k] = v
				}
			}
			if vals["LoadState"] == "not-found" {
				s.Active = "not_found"
			} else if a := vals["ActiveState"]; a != "" {
				s.Active = clean(a, 32)
				s.Sub = clean(vals["SubState"], 32)
			}
			if ts := strings.TrimPrefix(vals["ActiveEnterTimestamp"], "@"); ts != "" {
				if n, err := strconv.ParseInt(ts, 10, 64); err == nil && n > 0 {
					s.Since = n
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// ParseVMStat returns the bytes available (free + inactive + speculative) from vm_stat output.
func ParseVMStat(data []byte) (int64, error) {
	page := int64(0)
	var pages int64
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "page size of ") {
			f := strings.Fields(line[strings.Index(line, "page size of ")+len("page size of "):])
			if len(f) > 0 {
				page, _ = strconv.ParseInt(f[0], 10, 64)
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Pages free", "Pages inactive", "Pages speculative":
			n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), "."), 10, 64)
			if err == nil && n >= 0 {
				pages += n
			}
		}
	}
	if page <= 0 {
		return 0, errors.New("no page size")
	}
	return pages * page, nil
}

// VMPages are the page counts of vm_stat output; a count it did not give is -1 (unknown).
type VMPages struct {
	PageSize                                                          int64
	Free, Active, Inactive, Wired, Compressed, Purgeable, Speculative int64
}

// ParseVMStatPages reads the page size and the page counts from vm_stat output.
func ParseVMStatPages(data []byte) (VMPages, error) {
	v := VMPages{Free: -1, Active: -1, Inactive: -1, Wired: -1, Compressed: -1, Purgeable: -1, Speculative: -1}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "page size of "); i >= 0 {
			if f := strings.Fields(line[i+len("page size of "):]); len(f) > 0 {
				v.PageSize, _ = strconv.ParseInt(f[0], 10, 64)
			}
			continue
		}
		k, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(val), "."), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Pages free":
			v.Free = n
		case "Pages active":
			v.Active = n
		case "Pages inactive":
			v.Inactive = n
		case "Pages wired down":
			v.Wired = n
		case "Pages occupied by compressor":
			v.Compressed = n
		case "Pages purgeable":
			v.Purgeable = n
		case "Pages speculative":
			v.Speculative = n
		}
	}
	if v.PageSize <= 0 || v.PageSize > 1<<20 {
		return VMPages{}, errors.New("no page size")
	}
	return v, nil
}

// ParseSwapUsage reads the xsw_usage structure the vm.swapusage sysctl returns: total, available
// and used bytes, each 64 bits, little-endian. Anything shorter is refused.
func ParseSwapUsage(raw []byte) (total, used int64, err error) {
	if len(raw) < 24 {
		return 0, 0, errors.New("short swap usage")
	}
	t := binary.LittleEndian.Uint64(raw[0:8])
	u := binary.LittleEndian.Uint64(raw[16:24])
	if t > 1<<62 || u > 1<<62 {
		return 0, 0, errors.New("swap usage out of range")
	}
	return int64(t), int64(u), nil
}

// PressureWord names a kern.memorystatus_vm_pressure_level value: 1 normal, 2 warn, 4 critical.
func PressureWord(level uint32) string {
	switch level {
	case 1:
		return proto.PressureNormal
	case 2:
		return proto.PressureWarn
	case 4:
		return proto.PressureCritical
	}
	return proto.PressureUnknown
}

// MacMemoryFrom builds the Mac memory facts. pages may be the zero value when vm_stat failed;
// swapTotal, swapUsed, gpuLimitMB and pressureLevel are nil or negative when unreadable;
// appleSilicon says the GPU shares the machine's memory.
func MacMemoryFrom(pages *VMPages, total int64, swapTotal, swapUsed, gpuLimitMB int64, pressure string, appleSilicon bool) *proto.MacMemory {
	m := &proto.MacMemory{Pressure: pressure}
	if m.Pressure == "" {
		m.Pressure = proto.PressureUnknown
	}
	bytesOf := func(n int64) *int64 {
		if pages == nil || n < 0 || n > (1<<62)/pages.PageSize {
			return nil
		}
		b := n * pages.PageSize
		return &b
	}
	opt := func(n int64) *int64 {
		if n < 0 {
			return nil
		}
		return &n
	}
	var free, wired, purgeable *int64
	if pages != nil {
		ps := pages.PageSize
		m.PageSize = &ps
		m.Free, m.Active, m.Inactive = bytesOf(pages.Free), bytesOf(pages.Active), bytesOf(pages.Inactive)
		m.Wired, m.Compressed, m.Purgeable = bytesOf(pages.Wired), bytesOf(pages.Compressed), bytesOf(pages.Purgeable)
		free, wired, purgeable = m.Free, m.Wired, m.Purgeable
	}
	m.SwapTotal, m.SwapUsed = opt(swapTotal), opt(swapUsed)
	m.GPUWiredLimitMB = opt(gpuLimitMB)
	m.UsableForModels = UsableForModels(free, purgeable, wired, total, gpuLimitMB, m.Pressure, appleSilicon)
	return m
}

// UsableForModels is the conservative estimate of the memory a model could take now: free plus
// purgeable pages (vm_stat's free already leaves out speculative ones), and on Apple silicon no
// more than what the GPU wired limit leaves above the memory already wired. A limit of 0 (system
// default) is taken as two thirds of the machine's memory. At critical pressure it is 0. Nil
// (unknown) when a number it needs is missing, or the pressure is not known.
func UsableForModels(free, purgeable, wired *int64, total, gpuLimitMB int64, pressure string, appleSilicon bool) *int64 {
	if free == nil || purgeable == nil || pressure == proto.PressureUnknown {
		return nil
	}
	if pressure == proto.PressureCritical {
		z := int64(0)
		return &z
	}
	u := *free + *purgeable
	if appleSilicon {
		if wired == nil || total <= 0 {
			return nil
		}
		limit := total / 3 * 2
		if gpuLimitMB > 0 {
			limit = min(gpuLimitMB<<20, total)
		}
		u = min(u, limit-*wired)
	}
	u = max(u, 0)
	return &u
}

// ParseSystemProfilerDisplays reads system_profiler -json SPDisplaysDataType.
func ParseSystemProfilerDisplays(data []byte) []proto.GPU {
	var doc struct {
		Displays []struct {
			Model string `json:"sppci_model"`
			VRAM  string `json:"spdisplays_vram"`
		} `json:"SPDisplaysDataType"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	var out []proto.GPU
	for _, d := range doc.Displays {
		if len(out) >= 32 {
			break
		}
		g := proto.GPU{Name: clean(d.Model, 128)}
		if f := strings.Fields(d.VRAM); len(f) == 2 {
			if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				switch f[1] {
				case "MB":
					g.MemoryMB = n
				case "GB":
					g.MemoryMB = n * 1024
				}
			}
		}
		if g.Name != "" {
			out = append(out, g)
		}
	}
	return out
}

// AppleUsableMB is the GPU-usable memory of a Mac with Apple silicon, from the
// iogpu.wired_limit_mb sysctl (limitMB) and the machine's memory (totalBytes). A limit of 0 means
// macOS applies its own default, which no sysctl shows, so 0 is returned and the field left out
// rather than guessed. A limit above the machine's memory is reported as the memory.
func AppleUsableMB(limitMB uint32, totalBytes int64) int64 {
	if limitMB == 0 || totalBytes <= 0 {
		return 0
	}
	return min(int64(limitMB), totalBytes>>20)
}

// ParseLaunchctlPrint reads the state of a job from launchctl print system/<label>: the one
// "state = " line directly inside the job's own block. Nested blocks (endpoints, sockets, the
// environment) are skipped, and nothing else in the output is kept.
func ParseLaunchctlPrint(data []byte) (active string) {
	depth := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasSuffix(line, "{"):
			depth++
			continue
		case line == "}":
			depth--
			continue
		}
		if depth != 1 {
			continue
		}
		if v, ok := strings.CutPrefix(line, "state = "); ok {
			return clean(v, 32)
		}
	}
	return "unknown"
}

// linuxVirt finds out whether a Linux machine is a container or a virtual machine, without root.
// fleetd runs only under systemd, and systemd as PID 1 writes /run/systemd/container from the
// container= variable LXC and other managers give it, so that file is read first; no other
// process's memory or environment is ever read. systemd-detect-virt is run only when it says
// nothing.
func (c *Collector) linuxVirt(ctx context.Context, cpuinfo []byte) proto.VirtFacts {
	var v proto.VirtFacts
	if data, err := c.ReadFile("/run/systemd/container"); err == nil {
		if d := word(string(data)); d != "" {
			v = proto.VirtFacts{Kind: containerKind(d), Detail: d, Source: "systemd"}
		}
	}
	if v.Kind == "" {
		if path := c.first("/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt"); path != "" {
			// It exits 1 and prints "none" on bare metal.
			out, err := c.Run(ctx, path)
			var ee *exec.ExitError
			if d := word(string(out)); d != "" && (err == nil || errors.As(err, &ee)) {
				switch {
				case d == "none":
					v = proto.VirtFacts{Kind: proto.VirtNone, Source: "detect-virt"}
				case containerNames[d]:
					v = proto.VirtFacts{Kind: containerKind(d), Detail: d, Source: "detect-virt"}
				default:
					v = proto.VirtFacts{Kind: proto.VirtVM, Detail: d, Source: "detect-virt"}
				}
			}
		}
	}
	if v.Kind == "" {
		if cpuinfo != nil && ParseCPUInfoHypervisor(cpuinfo) {
			v = proto.VirtFacts{Kind: proto.VirtVM, Source: "cpuinfo"}
		} else {
			v = proto.VirtFacts{Kind: proto.VirtUnknown}
		}
	}
	if v.Kind == proto.VirtLXC || v.Kind == proto.VirtOther {
		if data, err := c.ReadFile("/proc/self/uid_map"); err == nil {
			if userNS, ok := ParseUIDMap(data); ok {
				v.Unprivileged = userNS
			}
		}
	}
	return v
}
