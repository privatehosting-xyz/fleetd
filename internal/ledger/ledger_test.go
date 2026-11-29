package ledger

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddAndRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ledger.json")
	if _, err := Read(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing ledger: %v", err)
	}
	f := File{Path: p, Lock: p + ".lock"}
	if err := f.Add(Entry{KindAccount, "fleet-ollama"}, Entry{KindPath, "/opt/fleet/ollama"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Add(Entry{KindAccount, "fleet-ollama"}, Entry{KindUnit, "fleet-ollama.service"}); err != nil {
		t.Fatal(err)
	}
	got, err := Read(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{KindAccount, "fleet-ollama"}, {KindPath, "/opt/fleet/ollama"}, {KindUnit, "fleet-ollama.service"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestBadEntriesRefused(t *testing.T) {
	d := t.TempDir()
	f := File{Path: filepath.Join(d, "ledger.json"), Lock: filepath.Join(d, "ledger.lock")}
	for _, e := range []Entry{
		{KindPath, "relative"},
		{KindPath, "/opt/fleet/../etc"},
		{KindPath, "/"},
		{KindAccount, "a/b"},
		{KindUnit, "x\ny"},
		{"file", "/opt/fleet"},
		{KindAccount, ""},
		{KindAccount, strings.Repeat("a", 600)},
	} {
		if err := f.Add(e); err == nil {
			t.Errorf("%q accepted", e.String())
		}
	}
	if _, err := os.Stat(f.Path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ledger written: %v", err)
	}
}

func TestReadDropsBadEntriesAndRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ledger.json")
	body := `{"version":1,"entries":[{"kind":"path","name":"/opt/fleet/x"},{"kind":"path","name":"../../etc"},{"kind":"path","name":"/opt/fleet/x"}]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Read(p)
	if err != nil || len(got) != 1 || got[0].Name != "/opt/fleet/x" {
		t.Fatalf("got %v %v", got, err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err == nil {
		t.Fatal("link followed")
	}
	if err := os.WriteFile(p, []byte(`{"version":2,"entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil {
		t.Fatal("version 2 read")
	}
	// A ledger that does not read is never written over.
	if err := os.WriteFile(p, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (File{Path: p, Lock: p + ".lock"}).Add(Entry{KindPath, "/opt/fleet/y"}); err == nil {
		t.Fatal("unreadable ledger written over")
	}
}
