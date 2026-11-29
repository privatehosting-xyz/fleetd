package recipe

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The example recipes in docs/examples are read from the repository and checked by the same
// validator the daemon uses. Nothing here reaches the network: the pinned hash and size are taken
// as written.
const examplesDir = "../../docs/examples"

func loadExample(t *testing.T, name string) (*Recipe, []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(examplesDir, name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r, data
}

// Every example the docs carry is a valid recipe.
func TestExamplesParse(t *testing.T) {
	names, err := filepath.Glob(filepath.Join(examplesDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("no example recipes found")
	}
	for _, n := range names {
		loadExample(t, filepath.Base(n))
	}
}

func exampleSteps(r *Recipe, action string) []Step {
	var out []Step
	for _, s := range r.Steps {
		if s.Action == action {
			out = append(out, s)
		}
	}
	return out
}

func envOf(u *UnitSpec) map[string]string {
	m := map[string]string{}
	for _, e := range u.Environment {
		m[e.Name] = e.Value
	}
	return m
}

func TestOllamaExample(t *testing.T) {
	r, _ := loadExample(t, "ollama.json")

	if r.Name != "ollama" || r.Class != "inference" || !r.ForPlatform("linux", "amd64") ||
		r.ForPlatform("linux", "arm64") || r.ForPlatform("darwin", "amd64") {
		t.Fatalf("recipe is not ollama for inference on linux/amd64 only: %+v", r)
	}
	// Nothing in the recipe comes from the Fleet server: it declares no values.
	if len(r.Values) != 0 {
		t.Fatalf("declares values %v; the model server takes none from Fleet", r.Values)
	}

	accounts := exampleSteps(r, ActAccountEnsure)
	if len(accounts) != 1 || accounts[0].Account.Name != "fleet-ollama" {
		t.Fatalf("want one account fleet-ollama, got %+v", accounts)
	}
	data := dataDir(r.Name)
	// Ollama writes its key pair below $HOME/.ollama when it starts, so the account's home is the
	// data directory, the one place the service may write.
	if accounts[0].Account.Home != data {
		t.Fatalf("account home %s, want %s", accounts[0].Account.Home, data)
	}

	fetches := exampleSteps(r, ActFileFetch)
	if len(fetches) != 1 || fetches[0].Fetch.Unpack == nil {
		t.Fatalf("want one file.fetch with unpack, got %+v", fetches)
	}
	f := fetches[0].Fetch
	const release = "https://github.com/ollama/ollama/releases/download/"
	tag, rest, ok := strings.Cut(strings.TrimPrefix(f.URL, release), "/")
	if !strings.HasPrefix(f.URL, release) || !ok || rest != "ollama-linux-amd64.tar.zst" ||
		!strings.HasPrefix(tag, "v") {
		t.Fatalf("url %s is not the official linux-amd64 release archive", f.URL)
	}
	// The archive's path does not name the version, so an upgrade replaces the archive in place:
	// no step kind deletes a file, and a path per version would leave every old archive behind.
	if f.Path != "/opt/fleet/ollama/dl/ollama-linux-amd64.tar.zst" {
		t.Errorf("archive path %s, want the fixed path", f.Path)
	}
	if f.Unpack.Format != FormatTarZst || f.Owner != "root" {
		t.Errorf("unpack %+v owner %s", f.Unpack, f.Owner)
	}
	// The step must finish inside its own deadline rather than at the hard cap.
	if d := NewEngine(Config{}).stepTimeout(fetches[0]); d >= fetchMaxStep {
		t.Errorf("fetch deadline %v reaches the cap", d)
	}

	units := exampleSteps(r, ActUnitPut)
	if len(units) != 1 {
		t.Fatalf("want one unit, got %d", len(units))
	}
	u := units[0].Unit
	if u.Name != "fleet-ollama.service" || u.User != "fleet-ollama" || u.Restart != "on-failure" {
		t.Errorf("unit %+v", u)
	}
	if want := []string{f.Unpack.Dir + "/bin/ollama", "serve"}; !slices.Equal(u.Exec, want) {
		t.Errorf("exec %v, want %v", u.Exec, want)
	}
	if !u.DataDir || u.Network != NetworkLoopback {
		t.Errorf("unit must have data_dir and network loopback: %+v", u)
	}
	// The environment is exactly these entries, in this order: any other variable, such as
	// OLLAMA_ORIGINS or LD_PRELOAD, changes what the server does and must be looked at first.
	wantEnv := []EnvVar{
		{Name: "OLLAMA_HOST", Value: "127.0.0.1:11434"},
		{Name: "OLLAMA_MODELS", Value: data + "/models"},
		{Name: "HOME", Value: data},
	}
	if !slices.Equal(u.Environment, wantEnv) {
		t.Errorf("environment %v, want exactly %v", u.Environment, wantEnv)
	}
	env := envOf(u)
	// Ollama must bind the loopback address itself: IPAddressDeny is skipped where cgroup BPF is
	// missing.
	host, err := netip.ParseAddrPort(env["OLLAMA_HOST"])
	if err != nil || host.Addr() != netip.MustParseAddr("127.0.0.1") || host.Port() != 11434 {
		t.Errorf("OLLAMA_HOST %q, want 127.0.0.1:11434", env["OLLAMA_HOST"])
	}
	if !under(env["OLLAMA_MODELS"], data) {
		t.Errorf("OLLAMA_MODELS %q is not below %s", env["OLLAMA_MODELS"], data)
	}
	if env["HOME"] != data {
		t.Errorf("HOME %q, want %s", env["HOME"], data)
	}
	for _, s := range []string{"enable", "restart"} {
		i := slices.IndexFunc(r.Steps, func(st Step) bool { return st.ID == s })
		if i < 0 || r.Steps[i].Name != u.Name {
			t.Errorf("step %s does not name %s", s, u.Name)
		}
	}

	unit := string(renderUnit(r.Name, u))
	for _, want := range []string{
		"User=fleet-ollama\n",
		`ExecStart="/opt/fleet/ollama/app/bin/ollama" "serve"` + "\n",
		`Environment="OLLAMA_HOST=127.0.0.1:11434"` + "\n",
		"Restart=on-failure\n",
		"ReadWritePaths=/opt/fleet/ollama/data\n",
		"IPAddressDeny=any\nIPAddressAllow=localhost\n",
		"ProtectSystem=strict\n",
		"NoNewPrivileges=yes\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	// A GPU service needs the device nodes and to generate code at run time.
	for _, banned := range []string{"PrivateDevices", "DevicePolicy", "DeviceAllow", "MemoryDenyWriteExecute"} {
		if strings.Contains(unit, banned) {
			t.Errorf("unit has %s:\n%s", banned, unit)
		}
	}
}

// The removal recipe is the same recipe at a later version: the daemon refuses a lower version
// of a recipe it has tried (rollback), and only the same recipe may remove its own unit.
func TestOllamaRemoveExample(t *testing.T) {
	inst, _ := loadExample(t, "ollama.json")
	rm, _ := loadExample(t, "ollama-remove.json")
	if rm.Name != inst.Name || rm.Class != inst.Class || rm.OS != inst.OS || !slices.Equal(rm.Arch, inst.Arch) {
		t.Fatalf("removal %+v is not for the install recipe's name and platform", rm)
	}
	if rm.Version <= inst.Version {
		t.Fatalf("removal version %d is not above the install version %d", rm.Version, inst.Version)
	}
	if len(rm.Values) != 0 {
		t.Fatalf("removal declares values %v", rm.Values)
	}
	var put, removed []string
	for _, s := range exampleSteps(inst, ActUnitPut) {
		put = append(put, s.Unit.Name)
	}
	for _, s := range rm.Steps {
		if s.Action != ActUnitRemove {
			t.Fatalf("removal step %s is %s, want only unit.remove", s.ID, s.Action)
		}
		removed = append(removed, s.Name)
	}
	slices.Sort(put)
	slices.Sort(removed)
	if !slices.Equal(put, removed) {
		t.Fatalf("removal takes out %v, install puts %v", removed, put)
	}
}
