package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
)

func TestMain(m *testing.M) { testguard.Main(m) }

const good = `{"version":1,"fleet":{"url":"https://fleet.example.com","identity":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"},"report":{"mounts":["/","/srv"],"services":["app.service","com.example.job"]}}`

func TestParse(t *testing.T) {
	p, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if p.Fleet.URL != "https://fleet.example.com" || len(p.Report.Mounts) != 2 {
		t.Fatalf("%+v", p)
	}
	for name, edit := range map[string][2]string{
		"unknown field":   {`"version":1`, `"version":1,"extra":1`},
		"class claim":     {`"version":1`, `"version":1,"class":"worker"`},
		"http":            {"https://fleet", "http://fleet"},
		"version":         {`"version":1`, `"version":2`},
		"bad fingerprint": {"SHA256:47", "MD5:47"},
		"relative mount":  {`"/srv"`, `"srv"`},
		"dotted mount":    {`"/srv"`, `"/srv/../etc"`},
		"option service":  {`"app.service"`, `"--all"`},
		"spaced service":  {`"app.service"`, `"a b"`},
		"trailing":        {`]}}`, `]}}{}`},
	} {
		in := strings.Replace(good, edit[0], edit[1], 1)
		if in == good {
			t.Fatalf("%s: edit did not apply", name)
		}
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "policy.json")
	os.WriteFile(p, []byte(good), 0o644)
	if _, err := Load(p, Options{SkipOwnerCheck: true}); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		// A file owned by an ordinary user is refused: that user could widen the policy.
		if _, err := Load(p, Options{}); err == nil || !strings.Contains(err.Error(), "owned by root") {
			t.Fatalf("user-owned policy: %v", err)
		}
	}
	big := filepath.Join(dir, "big.json")
	os.WriteFile(big, make([]byte, MaxBytes+1), 0o644)
	if _, err := Load(big, Options{SkipOwnerCheck: true}); err == nil {
		t.Fatal("oversized policy accepted")
	}
}

func TestRootOnly(t *testing.T) {
	fi, err := os.Stat("/")
	if err != nil {
		t.Fatal(err)
	}
	if err := rootOnly(fi, "/"); err != nil {
		t.Fatalf("/: %v", err)
	}
	tmp, _ := os.Stat(t.TempDir())
	if os.Geteuid() != 0 {
		if err := rootOnly(tmp, "tmp"); err == nil {
			t.Fatal("user-owned directory passed")
		}
	}
}
