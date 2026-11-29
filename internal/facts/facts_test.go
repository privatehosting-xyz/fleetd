package facts

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func TestParseOSRelease(t *testing.T) {
	r := ParseOSRelease([]byte("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n# c\n"))
	if r != (OSRelease{Name: "Arch Linux", ID: "arch", Version: "rolling"}) {
		t.Fatalf("%+v", r)
	}
	r = ParseOSRelease([]byte("NAME='Debian GNU/Linux'\nID=debian\nVERSION_ID=\"12\"\n"))
	if r != (OSRelease{Name: "Debian GNU/Linux", ID: "debian", Version: "12"}) {
		t.Fatalf("%+v", r)
	}
	r = ParseOSRelease([]byte("NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n"))
	if r.ID != "ubuntu" || r.IDLike != "debian" || r.Version != "24.04" {
		t.Fatalf("%+v", r)
	}
	r = ParseOSRelease([]byte("NAME=\"evil\\u0007\x1b[31m\"\nID=\"a b;rm\"\n"))
	if strings.ContainsAny(r.Name, "\x07\x1b") || r.ID != "" {
		t.Fatalf("hostile os-release kept: %+v", r)
	}
}

func TestParseMeminfo(t *testing.T) {
	tot, av, err := ParseMeminfo([]byte("MemTotal:       32768000 kB\nMemFree:  1 kB\nMemAvailable:   16384000 kB\n"))
	if err != nil || tot != 32768000*1024 || av != 16384000*1024 {
		t.Fatalf("%d %d %v", tot, av, err)
	}
	if _, _, err := ParseMeminfo([]byte("garbage")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestParseCPUInfoAndUptime(t *testing.T) {
	if m := ParseCPUInfo([]byte("processor\t: 0\nmodel name\t: AMD Ryzen 9 7950X 16-Core Processor\n")); m != "AMD Ryzen 9 7950X 16-Core Processor" {
		t.Fatalf("%q", m)
	}
	if n, err := ParseUptime([]byte("12345.67 54321.00\n")); err != nil || n != 12345 {
		t.Fatalf("%d %v", n, err)
	}
	for _, bad := range []string{"", "-5.0 1", "x 1"} {
		if _, err := ParseUptime([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParseNvidiaSMI(t *testing.T) {
	g := ParseNvidiaSMI([]byte("NVIDIA GeForce RTX 4090, 24564, 1024, 550.54.14\nNVIDIA RTX A4000, 16376, 0, 550.54.14\nbad line\n"))
	if len(g) != 2 || g[0].Name != "NVIDIA GeForce RTX 4090" || g[0].MemoryMB != 24564 || g[1].Driver != "550.54.14" {
		t.Fatalf("%+v", g)
	}
}

// A GPU with its own memory may use all of it; one whose size could not be read reports no usable
// memory rather than a guess.
func TestNvidiaUsable(t *testing.T) {
	g := ParseNvidiaSMI([]byte("NVIDIA RTX A4000, 16376, 100, 550.54.14\nNVIDIA Unknown, [N/A], 0, 550.54.14\n"))
	if len(g) != 2 || g[0].UsableMB != 16376 || g[1].MemoryMB != 0 || g[1].UsableMB != 0 {
		t.Fatalf("%+v", g)
	}
}

func TestAppleUsableMB(t *testing.T) {
	const gib = int64(1) << 30
	for _, c := range []struct {
		limit uint32
		total int64
		want  int64
	}{
		{0, 16 * gib, 0},         // not set: macOS's own default, which no sysctl shows
		{12288, 16 * gib, 12288}, // set by the owner
		{65536, 16 * gib, 16384}, // above the machine's memory
		{12288, 0, 0},            // memory unknown
		{12288, -1, 0},           // never negative
		{1, 16 * gib, 1},         // smallest
		{1 << 31, 512 * gib, 524288},
	} {
		if got := AppleUsableMB(c.limit, c.total); got != c.want {
			t.Errorf("AppleUsableMB(%d, %d) = %d, want %d", c.limit, c.total, got, c.want)
		}
	}
}

// The class and usable memory are optional: facts without them encode exactly as before, and a
// reader that knows neither field (an older Fleet) still decodes the facts that carry them.
func TestNewFactsFieldsOptional(t *testing.T) {
	b, err := json.Marshal(proto.Facts{GPUs: []proto.GPU{{Name: "g", MemoryMB: 8}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"class"`) || strings.Contains(string(b), `"usable_mb"`) {
		t.Fatalf("empty fields written: %s", b)
	}
	b, _ = json.Marshal(proto.Facts{Class: "inference", GPUs: []proto.GPU{{Name: "g", MemoryMB: 8, UsableMB: 8}}})
	var old struct {
		Hostname string `json:"hostname"`
		GPUs     []struct {
			Name     string `json:"name"`
			MemoryMB int64  `json:"memory_mb"`
		} `json:"gpus"`
	}
	if err := json.Unmarshal(b, &old); err != nil || len(old.GPUs) != 1 || old.GPUs[0].MemoryMB != 8 {
		t.Fatalf("old reader: %v %+v", err, old)
	}
	if _, err := proto.Canonical(proto.Facts{Class: "inference"}); err != nil {
		t.Fatal(err)
	}
}

func TestParseSystemctlShow(t *testing.T) {
	out := "Id=app.service\nLoadState=loaded\nActiveState=active\nSubState=running\nActiveEnterTimestamp=@1700000000\n\n" +
		"Id=nope.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nActiveEnterTimestamp=\n"
	s := ParseSystemctlShow([]byte(out), []string{"app.service", "nope.service", "missing.service"})
	if len(s) != 3 || s[0].Active != "active" || s[0].Sub != "running" || s[0].Since != 1700000000 {
		t.Fatalf("%+v", s)
	}
	if s[1].Active != "not_found" || s[2].Active != "unknown" {
		t.Fatalf("%+v", s)
	}
}

func TestParseDarwin(t *testing.T) {
	vm := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               10.\nPages active:                            99.\nPages inactive:                           5.\nPages speculative:                        1.\n"
	if b, err := ParseVMStat([]byte(vm)); err != nil || b != 16*16384 {
		t.Fatalf("%d %v", b, err)
	}
	if _, err := ParseVMStat([]byte("nothing")); err == nil {
		t.Fatal("no page size parsed")
	}
	sp := `{"SPDisplaysDataType":[{"sppci_model":"Apple M4","sppci_cores":"10"},{"sppci_model":"Radeon","spdisplays_vram":"8 GB"}]}`
	g := ParseSystemProfilerDisplays([]byte(sp))
	if len(g) != 2 || g[0].Name != "Apple M4" || g[1].MemoryMB != 8192 {
		t.Fatalf("%+v", g)
	}
	if ParseSystemProfilerDisplays([]byte("{")) != nil {
		t.Fatal("bad json parsed")
	}
	if s := ParseLaunchctlPrint([]byte("system/com.example.job = {\n\tactive count = 1\n\tstate = running\n\tpid = 99\n}\n")); s != "running" {
		t.Fatalf("%q", s)
	}
	// A state line inside a nested block (endpoints, environment) is not the job's state.
	nested := "system/com.example.job = {\n\tenvironment = {\n\t\tstate = evil\n\t}\n\tendpoints = {\n\t\t\"x\" = {\n\t\t\tstate = active\n\t\t}\n\t}\n\tstate = not running\n}\n"
	if s := ParseLaunchctlPrint([]byte(nested)); s != "not running" {
		t.Fatalf("nested: %q", s)
	}
	if s := ParseLaunchctlPrint([]byte("state = running\n")); s != "unknown" {
		t.Fatalf("top level outside the block: %q", s)
	}
}

func TestCollectWithFakes(t *testing.T) {
	var ran []string
	c := &Collector{
		Run: func(_ context.Context, path string, args ...string) ([]byte, error) {
			ran = append(ran, path)
			if !strings.HasPrefix(path, "/") {
				t.Errorf("relative program path %q", path)
			}
			return nil, errors.New("boom")
		},
		ReadFile: func(string) ([]byte, error) { return nil, errors.New("no") },
		Now:      func() time.Time { return time.Unix(1000, 0) },
	}
	f := c.Collect(context.Background(), Request{Mounts: []string{"/", "/does/not/exist"}, Services: []string{"x.service"}})
	if f.Collected != 1000 || len(f.Disks) != 2 || f.Disks[1].Error != ErrDisk || len(f.Services) != 1 {
		t.Fatalf("%+v", f)
	}
	if f.Disks[0].Total <= 0 {
		t.Fatalf("root disk: %+v", f.Disks[0])
	}
	if len(f.Errors) == 0 {
		t.Fatal("failures not reported")
	}
	for _, e := range f.Errors {
		if !proto.ValidWord(e) {
			t.Fatalf("error %q is not a fixed word", e)
		}
	}
	if _, err := proto.Canonical(f); err != nil {
		t.Fatalf("facts do not canonicalise: %v", err)
	}
}

func TestExecCapsAndCleans(t *testing.T) {
	if _, err := Exec(context.Background(), "/no/such/program"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing program: %v", err)
	}
	out, err := Exec(context.Background(), "/usr/bin/env")
	if err != nil {
		t.Fatal(err)
	}
	env := string(out)
	if !strings.Contains(env, "LC_ALL=C") || strings.Contains(env, "HOME=") {
		t.Fatalf("environment not clean: %q", env)
	}
	c := capped{max: 4}
	c.Write([]byte("abcdef"))
	c.Write([]byte("gh"))
	if c.buf.String() != "abcd" {
		t.Fatalf("cap: %q", c.buf.String())
	}
}

func TestParseVirtInputs(t *testing.T) {
	for in, want := range map[string][2]bool{
		"         0          0 4294967295\n": {false, true},
		"         0     100000      65536\n": {true, true},
		"0 0 1000\n1000 1000 1\n":            {true, true},
		"":                                   {false, false},
	} {
		ns, ok := ParseUIDMap([]byte(in))
		if ns != want[0] || ok != want[1] {
			t.Errorf("%q: %v %v", in, ns, ok)
		}
	}
	if !ParseCPUInfoHypervisor([]byte("processor: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n")) || ParseCPUInfoHypervisor([]byte("flags : fpu vme\n")) {
		t.Fatal("hypervisor flag")
	}
}

// fakeLinux is a Collector over a fake file system and fake programs.
func fakeLinux(files map[string]string, detect string, detectErr error) (*Collector, *[]string) {
	var ran []string
	return &Collector{
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := files[p]; ok {
				return []byte(v), nil
			}
			return nil, errors.New("no")
		},
		Exists: func(p string) bool { _, ok := files[p]; return ok },
		Run: func(_ context.Context, path string, _ ...string) ([]byte, error) {
			ran = append(ran, path)
			return []byte(detect), detectErr
		},
		Now: time.Now,
	}, &ran
}

func TestLinuxVirt(t *testing.T) {
	const userNS = "0 100000 65536\n"
	for name, tc := range map[string]struct {
		files  map[string]string
		detect string
		want   proto.VirtFacts
		ranAny bool
	}{
		"unprivileged lxc via systemd": {
			files: map[string]string{"/run/systemd/container": "lxc\n", "/proc/self/uid_map": userNS, "/usr/bin/systemd-detect-virt": ""},
			want:  proto.VirtFacts{Kind: proto.VirtLXC, Detail: "lxc", Unprivileged: true, Source: "systemd"},
		},
		// /proc/1/environ is never read, even when it is readable and names the container.
		"privileged lxc via detect-virt": {
			files:  map[string]string{"/proc/1/environ": "container=docker\x00", "/proc/self/uid_map": "0 0 4294967295\n", "/usr/bin/systemd-detect-virt": ""},
			detect: "lxc\n", ranAny: true,
			want: proto.VirtFacts{Kind: proto.VirtLXC, Detail: "lxc", Source: "detect-virt"},
		},
		"docker via detect-virt": {
			files:  map[string]string{"/usr/bin/systemd-detect-virt": ""},
			detect: "docker\n", ranAny: true,
			want: proto.VirtFacts{Kind: proto.VirtOther, Detail: "docker", Source: "detect-virt"},
		},
		"kvm via detect-virt in /bin": {
			files:  map[string]string{"/bin/systemd-detect-virt": ""},
			detect: "kvm\n", ranAny: true,
			want: proto.VirtFacts{Kind: proto.VirtVM, Detail: "kvm", Source: "detect-virt"},
		},
		"bare metal": {
			files:  map[string]string{"/usr/bin/systemd-detect-virt": ""},
			detect: "none\n", ranAny: true,
			want: proto.VirtFacts{Kind: proto.VirtNone, Source: "detect-virt"},
		},
		"no tools, hypervisor flag": {
			files: map[string]string{},
			want:  proto.VirtFacts{Kind: proto.VirtVM, Source: "cpuinfo"},
		},
	} {
		c, ran := fakeLinux(tc.files, tc.detect, nil)
		cpuinfo := []byte("flags : fpu\n")
		if name == "no tools, hypervisor flag" {
			cpuinfo = []byte("flags : fpu hypervisor\n")
		}
		if got := c.linuxVirt(context.Background(), cpuinfo); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
		if (len(*ran) > 0) != tc.ranAny {
			t.Errorf("%s: ran %v", name, *ran)
		}
	}
	// Nothing to go on is "unknown", not a guess; hostile detect-virt output is not passed on.
	c, _ := fakeLinux(map[string]string{"/usr/bin/systemd-detect-virt": ""}, "\x1b[31mevil output\n", nil)
	if got := c.linuxVirt(context.Background(), nil); got.Kind != proto.VirtUnknown || got.Detail != "" {
		t.Fatalf("%+v", got)
	}
}

func TestPackageManager(t *testing.T) {
	for files, want := range map[string]string{
		"/usr/bin/apt-get": "apt", "/usr/bin/pacman": "pacman", "/opt/homebrew/bin/brew": "brew", "": "none",
	} {
		c, _ := fakeLinux(map[string]string{files: ""}, "", nil)
		if got := c.packageManager(); got != want {
			t.Errorf("%s: %q", files, got)
		}
	}
}

const vmStatFixture = `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               1000.
Pages active:                             2000.
Pages inactive:                           3000.
Pages speculative:                         100.
Pages wired down:                         4000.
Pages purgeable:                           500.
Pages occupied by compressor:              700.
`

func TestParseVMStatPages(t *testing.T) {
	v, err := ParseVMStatPages([]byte(vmStatFixture))
	if err != nil || v.PageSize != 16384 || v.Free != 1000 || v.Active != 2000 || v.Inactive != 3000 ||
		v.Wired != 4000 || v.Purgeable != 500 || v.Compressed != 700 || v.Speculative != 100 {
		t.Fatalf("%+v %v", v, err)
	}
	v, err = ParseVMStatPages([]byte("Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 5.\n"))
	if err != nil || v.Free != 5 || v.Wired != -1 || v.Compressed != -1 {
		t.Fatalf("%+v %v", v, err)
	}
	for _, bad := range []string{"", "Pages free: 1.\n", "(page size of 0 bytes)\n", "(page size of 99999999 bytes)\n"} {
		if _, err := ParseVMStatPages([]byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestParseSwapUsage(t *testing.T) {
	raw := make([]byte, 32)
	binary.LittleEndian.PutUint64(raw[0:], 8<<30)
	binary.LittleEndian.PutUint64(raw[8:], 6<<30)
	binary.LittleEndian.PutUint64(raw[16:], 2<<30)
	tot, used, err := ParseSwapUsage(raw)
	if err != nil || tot != 8<<30 || used != 2<<30 {
		t.Fatal(tot, used, err)
	}
	if _, _, err := ParseSwapUsage(raw[:23]); err == nil {
		t.Fatal("short accepted")
	}
	binary.LittleEndian.PutUint64(raw[0:], 1<<63)
	if _, _, err := ParseSwapUsage(raw); err == nil {
		t.Fatal("huge accepted")
	}
}

func TestPressureWord(t *testing.T) {
	for in, want := range map[uint32]string{1: "normal", 2: "warn", 4: "critical", 0: "unknown", 3: "unknown", 8: "unknown"} {
		if got := PressureWord(in); got != want {
			t.Fatalf("%d: %s", in, got)
		}
	}
}

func TestMacMemoryFrom(t *testing.T) {
	v, _ := ParseVMStatPages([]byte(vmStatFixture))
	const page = 16384
	total := int64(16 << 30)
	m := MacMemoryFrom(&v, total, 8<<30, 1<<30, 0, proto.PressureNormal, true)
	if *m.Free != 1000*page || *m.Wired != 4000*page || *m.Compressed != 700*page || *m.SwapUsed != 1<<30 || *m.GPUWiredLimitMB != 0 {
		t.Fatalf("%+v", m)
	}
	// free + purgeable = 1500 pages, well under the 2/3 default limit minus wired.
	if *m.UsableForModels != 1500*page {
		t.Fatalf("usable %d", *m.UsableForModels)
	}
	// A low GPU limit caps it: 100 MiB limit is below what is wired, so nothing is usable.
	m = MacMemoryFrom(&v, total, -1, -1, 50, proto.PressureWarn, true)
	if *m.UsableForModels != 0 || m.SwapTotal != nil || m.SwapUsed != nil {
		t.Fatalf("%+v", m)
	}
	// A limit leaving 1 MiB above wired.
	limitMB := int64(4000*page>>20) + 1
	m = MacMemoryFrom(&v, total, -1, -1, limitMB, proto.PressureNormal, true)
	if *m.UsableForModels != limitMB<<20-4000*page {
		t.Fatalf("usable %d", *m.UsableForModels)
	}
	// Critical pressure: zero. Unknown pressure: unknown. Intel: no cap.
	if *MacMemoryFrom(&v, total, -1, -1, 0, proto.PressureCritical, true).UsableForModels != 0 {
		t.Fatal("critical")
	}
	if MacMemoryFrom(&v, total, -1, -1, 0, "", true).UsableForModels != nil {
		t.Fatal("unknown pressure")
	}
	if u := MacMemoryFrom(&v, total, -1, -1, -1, proto.PressureNormal, false).UsableForModels; u == nil || *u != 1500*page {
		t.Fatal("intel")
	}
	// No vm_stat: everything from it unknown, never zero.
	m = MacMemoryFrom(nil, total, -1, -1, -1, proto.PressureNormal, true)
	if m.Free != nil || m.Wired != nil || m.PageSize != nil || m.UsableForModels != nil || m.Pressure != "normal" {
		t.Fatalf("%+v", m)
	}
	// Wired unknown on Apple silicon: usable unknown.
	v.Wired = -1
	if m := MacMemoryFrom(&v, total, -1, -1, 0, proto.PressureNormal, true); m.Wired != nil || m.UsableForModels != nil {
		t.Fatalf("%+v", m)
	}
}

func TestMacMemoryJSONCompatible(t *testing.T) {
	f := proto.Facts{Hostname: "h", Memory: proto.MemFacts{Total: 1}}
	b, _ := json.Marshal(f)
	if strings.Contains(string(b), "mac_memory") {
		t.Fatalf("absent value is written: %s", b)
	}
	v, _ := ParseVMStatPages([]byte(vmStatFixture))
	f.MacMemory = MacMemoryFrom(&v, 16<<30, -1, -1, -1, "", true)
	b, _ = json.Marshal(f)
	var back proto.Facts
	if err := json.Unmarshal(b, &back); err != nil || back.MacMemory == nil || back.MacMemory.Pressure != "unknown" {
		t.Fatalf("%s %v", b, err)
	}
	if strings.Contains(string(b), `"swap_used"`) {
		t.Fatalf("unknown written: %s", b)
	}
}
