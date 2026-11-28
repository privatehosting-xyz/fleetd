package snapshot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/testguard"
	"github.com/privatehosting-xyz/fleetd/proto"
)

func TestMain(m *testing.M) { testguard.Main(m) }

func tree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/systemd/system", "run/fleetd"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:$6$secret:0:0:root:/root:/bin/bash\n# c\n\nbad:x:1\n"+
		"fleet-web:!:998:997::/var/lib/fleet/web:/usr/sbin/nologin\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/group"), []byte("root:x:0:\nfleet-web:$hash:997:\n"), 0o644)
	unit := filepath.Join(root, "etc/systemd/system")
	os.Symlink("/etc/fleet/web/units/fleet-web.service", filepath.Join(unit, "fleet-web.service"))
	os.WriteFile(filepath.Join(unit, "fleet-own.service"), nil, 0o644)
	os.WriteFile(filepath.Join(unit, "sshd.service"), nil, 0o644)
	return root
}

// The snapshot carries no password field and no unit but fleet-* ones.
func TestTake(t *testing.T) {
	root := tree(t)
	s, err := Take(root, "fleetd.service", []string{"/", "/srv"}, func(m string) proto.Disk { return proto.Disk{Mount: m, Total: 1} })
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range append(s.Passwd, s.Group...) {
		if l[1] != "x" {
			t.Fatalf("password field kept: %v", l)
		}
	}
	if len(s.Passwd) != 2 || s.Passwd[1][0] != "fleet-web" || len(s.Group) != 2 {
		t.Fatalf("%v %v", s.Passwd, s.Group)
	}
	if len(s.Units) != 2 || s.Units["fleet-web.service"] != "/etc/fleet/web/units/fleet-web.service" || s.Units["fleet-own.service"] != "" {
		t.Fatalf("units %v", s.Units)
	}
	if len(s.Disks) != 2 || s.Disks[1].Mount != "/srv" {
		t.Fatalf("disks %v", s.Disks)
	}
	if l, ok := s.Linked("fleet-web.service", "/etc/fleet/web/units/fleet-web.service"); !l || !ok {
		t.Fatal("link not seen")
	}
	if l, ok := s.Linked("fleet-own.service", "/etc/fleet/own/units/fleet-own.service"); l || !ok {
		t.Fatal("a file taken for a link")
	}
	if _, ok := s.Linked("fleet-none.service", "/x"); ok {
		t.Fatal("a missing unit seen")
	}
	// No unit directory is no unit; no account file is an error.
	os.RemoveAll(filepath.Join(root, "etc/systemd"))
	if s, err := Take(root, "fleetd.service", nil, nil); err != nil || len(s.Units) != 0 {
		t.Fatalf("%v %v", s, err)
	}
	os.Remove(filepath.Join(root, "etc/group"))
	if _, err := Take(root, "fleetd.service", nil, nil); err == nil {
		t.Fatal("taken without /etc/group")
	}
}

func TestWriteRead(t *testing.T) {
	root := tree(t)
	dir := filepath.Join(root, "run/fleetd")
	s, err := Take(root, "fleetd.service", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, s); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, File))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	got, err := Read(dir)
	if err != nil || len(got.Passwd) != 2 || got.Units["fleet-web.service"] == "" {
		t.Fatalf("%+v %v", got, err)
	}
	// A temporary file left by a killed helper is replaced, and none is left after.
	os.WriteFile(filepath.Join(dir, "."+File+".tmp"), []byte("junk"), 0o600)
	if err := Write(dir, s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "."+File+".tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file left: %v", err)
	}
	// A half written or unknown file is refused.
	for _, b := range []string{`{"passwd":[`, `{"passwd":[],"group":[],"units":{},"disks":[],"x":1}`} {
		os.WriteFile(filepath.Join(dir, File), []byte(b), 0o600)
		if _, err := Read(dir); err == nil {
			t.Fatalf("read %s", b)
		}
	}
	// A link in place of the file is not followed.
	os.Remove(filepath.Join(dir, File))
	os.WriteFile(filepath.Join(root, "other"), []byte(`{"passwd":[],"group":[],"units":{},"disks":[]}`), 0o600)
	os.Symlink(filepath.Join(root, "other"), filepath.Join(dir, File))
	if _, err := Read(dir); err == nil {
		t.Fatal("followed a link")
	}
	// A directory others may write, or a link to one, is refused.
	os.Chmod(dir, 0o777)
	if err := Write(dir, s); err == nil {
		t.Fatal("wrote to a directory others may write")
	}
	os.Chmod(dir, 0o700)
	link := filepath.Join(root, "run/link")
	os.Symlink(dir, link)
	if err := Write(link, s); err == nil {
		t.Fatal("wrote through a link")
	}
}

func TestRefresh(t *testing.T) {
	root := tree(t)
	dir := filepath.Join(root, "run/fleetd")
	var argvs []string
	code, write := 0, true
	run := func(_ context.Context, argv []string) (int, error) {
		argvs = append(argvs, strings.Join(argv, " "))
		if write {
			s, _ := Take(root, "fleetd.service", nil, nil)
			if err := Write(dir, s); err != nil {
				t.Fatal(err)
			}
		}
		return code, nil
	}
	s, err := Refresh(context.Background(), run, "/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/lib/fleetd/fleetd", dir)
	if err != nil || len(s.Passwd) != 2 {
		t.Fatalf("%v %v", s, err)
	}
	// The helper's command line is fixed and ends with the bare subcommand.
	a := argvs[0]
	if !strings.HasPrefix(a, "/usr/bin/systemd-run --quiet --collect --no-ask-password --service-type=oneshot --unit="+Unit+" ") ||
		!strings.HasSuffix(a, " --property=TimeoutStartSec=35s --property=TimeoutStopSec=5s -- /usr/lib/fleetd/fleetd snapshot") || !strings.Contains(a, "--property=CapabilityBoundingSet=CAP_BLOCK_SUSPEND ") {
		t.Fatalf("argv %s", a)
	}
	if len(argvs) != 1 {
		t.Fatalf("a helper that did well was stopped: %v", argvs)
	}
	stopped := func() bool {
		n := len(argvs)
		return n >= 3 && argvs[n-2] == "/usr/bin/systemctl stop -- "+Unit && argvs[n-1] == "/usr/bin/systemctl reset-failed -- "+Unit
	}
	// A helper that wrote nothing is not taken for one that did: the old file is gone first.
	write = false
	if _, err := Refresh(context.Background(), run, "/usr/bin/systemd-run", "/usr/bin/systemctl", "/x", dir); err == nil {
		t.Fatal("an old snapshot was read")
	}
	// A helper that failed is an error, whatever it wrote.
	write, code = true, 1
	if _, err := Refresh(context.Background(), run, "/usr/bin/systemd-run", "/usr/bin/systemctl", "/x", dir); err == nil {
		t.Fatal("a failed helper was taken")
	}
	// A failed helper's unit is stopped and its failed state cleared.
	if !stopped() {
		t.Fatalf("a failed helper left its unit: %v", argvs)
	}
	// So is one whose systemd-run did not finish: killed when ctx ended, the unit may run on. The
	// stop runs with a context of its own.
	argvs = nil
	ctx, cancel := context.WithCancel(context.Background())
	run = func(c context.Context, argv []string) (int, error) {
		argvs = append(argvs, strings.Join(argv, " "))
		if strings.Contains(argvs[len(argvs)-1], "systemd-run") {
			cancel()
			return 0, c.Err()
		}
		if c.Err() != nil {
			t.Errorf("stopped with an ended context: %v", argv)
		}
		return 5, nil // the unit is gone already: systemctl fails, which is fine
	}
	if _, err := Refresh(ctx, run, "/usr/bin/systemd-run", "/usr/bin/systemctl", "/x", dir); err == nil || !stopped() {
		t.Fatalf("a helper that did not finish: %v %v", err, argvs)
	}
	// The helper's unit has a time limit, as a oneshot has none of its own, and is killed hard
	// soon after it.
	if all := strings.Join(Sandbox, "\n"); !strings.Contains(all, "\nTimeoutStartSec=35s\n") || !strings.HasSuffix(all, "\nTimeoutStopSec=5s") {
		t.Fatalf("no time limit: %v", Sandbox)
	}
}

func TestCheckHelper(t *testing.T) {
	ok := "Name:\tfleetd\nCapInh:\t0000000000000000\nCapPrm:\t0000001000000000\nCapEff:\t0000001000000000\nCapBnd:\t0000001000000000\nNoNewPrivs:\t1\n"
	if err := CheckHelper([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	// The helper's sandbox names the marker and nothing else.
	if all := strings.Join(Sandbox, "\n"); strings.Count(all, "CAP_") != 1 || !strings.Contains(all, "CapabilityBoundingSet="+MarkerCap+"\n") {
		t.Fatalf("helper capabilities: %v", Sandbox)
	}
	for name, st := range map[string]string{
		// No capability at all: the daemon, holding CAP_CHOWN, could reach it.
		"none": strings.ReplaceAll(ok, "0000001000000000", "0000000000000000"),
		// CAP_CHOWN alone: a subset of the daemon's.
		"chown": strings.ReplaceAll(ok, "0000001000000000", "0000000000000001"),
		// More than the marker: a drop-in added to it.
		"more":      strings.ReplaceAll(ok, "0000001000000000", "0000001000000001"),
		"all":       strings.ReplaceAll(ok, "0000001000000000", "000001ffffffffff"),
		"eff only":  strings.Replace(ok, "CapPrm:\t0000001000000000", "CapPrm:\t0000001000000001", 1),
		"no nnp":    strings.Replace(ok, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"no fields": "Name:\tfleetd\n",
		"empty":     "",
	} {
		if CheckHelper([]byte(st)) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
