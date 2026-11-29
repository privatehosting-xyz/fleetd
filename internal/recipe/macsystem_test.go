package recipe

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
)

// fakeDS is the local directory and launchd as dscl and launchctl show them.
type fakeDS struct {
	users, groups map[string]map[string][]string
	calls         [][]string
	failAt        int // the call that fails, from 1; 0 for none
	print         map[string]int
	printOut      string
	disabled      string
}

func newFakeDS() *fakeDS {
	return &fakeDS{
		users: map[string]map[string][]string{
			"root":     {"UniqueID": {"0"}, "PrimaryGroupID": {"0"}, "NFSHomeDirectory": {"/var/root"}, "UserShell": {"/bin/sh"}},
			"_www":     {"UniqueID": {"70"}, "PrimaryGroupID": {"70"}},
			"_taken":   {"UniqueID": {"499"}, "PrimaryGroupID": {"499"}},
			"somebody": {"UniqueID": {"501"}, "PrimaryGroupID": {"20"}},
		},
		groups: map[string]map[string][]string{
			"wheel": {"PrimaryGroupID": {"0"}, "GroupMembership": {"root"}},
			"staff": {"PrimaryGroupID": {"20"}, "GroupMembership": {"root", "somebody"}},
			"other": {"PrimaryGroupID": {"498"}},
		},
		print: map[string]int{},
	}
}

func plistOf(recs map[string]map[string][]string) string {
	var names []string
	for n := range recs {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<array>\n")
	for _, n := range names {
		b.WriteString("\t<dict>\n\t\t<key>dsAttrTypeStandard:RecordName</key>\n\t\t<array>\n\t\t\t<string>" + n + "</string>\n\t\t</array>\n")
		var keys []string
		for k := range recs[n] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString("\t\t<key>dsAttrTypeStandard:" + k + "</key>\n\t\t<array>\n")
			for _, v := range recs[n][k] {
				b.WriteString("\t\t\t<string>" + xmlEscape(v) + "</string>\n")
			}
			b.WriteString("\t\t</array>\n")
		}
		b.WriteString("\t</dict>\n")
	}
	b.WriteString("</array>\n</plist>\n")
	return b.String()
}

func (f *fakeDS) run(_ context.Context, argv []string) ([]byte, int, error) {
	f.calls = append(f.calls, argv)
	if f.failAt == len(f.calls) {
		return nil, 0, errors.New("killed")
	}
	switch {
	case argv[0] == dsclPath && len(argv) > 4 && argv[3] == "-readall":
		if argv[4] == "/Users" {
			return []byte(plistOf(f.users)), 0, nil
		}
		return []byte(plistOf(f.groups)), 0, nil
	case argv[0] == dsclPath && argv[1] == "." && argv[2] == "-create":
		kind, name, _ := strings.Cut(strings.TrimPrefix(argv[3], "/"), "/")
		recs := f.users
		if kind == "Groups" {
			recs = f.groups
		}
		if recs[name] == nil {
			recs[name] = map[string][]string{}
		}
		if len(argv) == 6 {
			recs[name][argv[4]] = []string{argv[5]}
		}
		return nil, 0, nil
	case argv[0] == launchctlPath && argv[1] == "print":
		code, ok := f.print[argv[2]]
		if !ok {
			code = launchctlNoService
		}
		return []byte(f.printOut), code, nil
	case argv[0] == launchctlPath && argv[1] == "print-disabled":
		return []byte(f.disabled), 0, nil
	case argv[0] == launchctlPath:
		return nil, 0, nil
	}
	return nil, 1, nil
}

func TestParseDscl(t *testing.T) {
	recs, err := parseDscl([]byte(plistOf(newFakeDS().users)))
	if err != nil || len(recs) != 4 || recs[1].name() != "_www" || recs[1]["UniqueID"][0] != "70" {
		t.Fatalf("%v %v", recs, err)
	}
	if recs, err := parseDscl([]byte("<plist version=\"1.0\"><array></array></plist>")); err != nil || len(recs) != 0 {
		t.Fatalf("empty %v %v", recs, err)
	}
	ok := "<plist><array><dict><key>RecordName</key><array><string>a</string></array></dict></array></plist>"
	if _, err := parseDscl([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"empty":          "",
		"no plist":       "<array></array>",
		"dict top":       "<plist><dict></dict></plist>",
		"text":           "<plist><array>x<dict></dict></array></plist>",
		"string value":   "<plist><array><dict><key>RecordName</key><string>a</string></dict></array></plist>",
		"nested":         "<plist><array><dict><key>K</key><array><array></array></array></dict></array></plist>",
		"duplicate":      "<plist><array><dict><key>K</key><array></array><key>dsAttrTypeStandard:K</key><array></array></dict></array></plist>",
		"trailing":       ok + "<plist/>",
		"trailing text":  ok + "x",
		"unclosed":       "<plist><array><dict>",
		"entity":         "<plist><array><dict><key>K</key><array><string>&bad;</string></array></dict></array></plist>",
		"element in key": "<plist><array><dict><key><b/></key><array></array></dict></array></plist>",
	} {
		if _, err := parseDscl([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestMacLookup(t *testing.T) {
	ds := newFakeDS()
	s := newMacSystem(ds.run, &fakeLoader{})
	if _, _, err := s.LookupAccount("root"); !errors.Is(err, errNoSnapshot) {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.LookupAccount("root")
	if err != nil || !ok || a.UID != 0 || a.Group != "wheel" || fmt.Sprint(a.Groups) != "[staff wheel]" || a.Home != "/var/root" {
		t.Fatalf("%+v %v %v", a, ok, err)
	}
	if _, ok, err := s.LookupAccount("nobody-here"); ok || err != nil {
		t.Fatal(ok, err)
	}
	// A record CreateAccount has not finished is not an account.
	ds.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"450"}}
	ds.users["bad"] = map[string][]string{"UniqueID": {"01"}, "PrimaryGroupID": {"1"}}
	s.Refresh(context.Background())
	if _, ok, err := s.LookupAccount("fleet-web"); ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, _, err := s.LookupAccount("bad"); err == nil {
		t.Fatal("bad id read")
	}
	// A failed refresh leaves nothing to look up.
	ds.failAt = len(ds.calls) + 1
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("refresh")
	}
	if _, _, err := s.LookupAccount("root"); !errors.Is(err, errNoSnapshot) {
		t.Fatal(err)
	}
}

func TestMacCreateAccount(t *testing.T) {
	ds := newFakeDS()
	s := newMacSystem(ds.run, &fakeLoader{})
	ctx := context.Background()
	s.Refresh(ctx)
	ds.calls = nil
	if err := s.CreateAccount(ctx, "fleet-web", "/opt/fleet/web"); err != nil {
		t.Fatal(err)
	}
	// 499 is a user's and 498 a group's, so the id is 497; the UniqueID comes last.
	var creates []string
	for _, c := range ds.calls {
		if c[0] == dsclPath && c[2] == "-create" {
			creates = append(creates, strings.Join(c[3:], " "))
		}
	}
	want := []string{
		"/Users/fleet-web", "/Users/fleet-web PrimaryGroupID 497", "/Users/fleet-web RealName fleet-web",
		"/Users/fleet-web UserShell /usr/bin/false", "/Users/fleet-web NFSHomeDirectory /opt/fleet/web",
		"/Users/fleet-web Password *", "/Users/fleet-web IsHidden 1",
		"/Groups/fleet-web", "/Groups/fleet-web PrimaryGroupID 497", "/Groups/fleet-web RealName fleet-web",
		"/Groups/fleet-web Password *", "/Users/fleet-web UniqueID 497",
	}
	if fmt.Sprint(creates) != fmt.Sprint(want) {
		t.Fatalf("got\n%q\nwant\n%q", creates, want)
	}
	a, ok, err := s.LookupAccount("fleet-web")
	if err != nil || !ok || a.UID != 497 || a.GID != 497 || a.Group != "fleet-web" || !s.NologinShell(a.Shell) || a.Home != "/opt/fleet/web" {
		t.Fatalf("%+v %v %v", a, ok, err)
	}
	if s.NologinShell("/bin/sh") || s.NologinShell("/bin/zsh") {
		t.Fatal("shell")
	}
	// An id anything else also has is refused, as a user's id or as a group's.
	for name, add := range map[string]func(){
		"user id":       func() { ds.users["_new"] = map[string][]string{"UniqueID": {"497"}, "PrimaryGroupID": {"1"}} },
		"user group id": func() { ds.users["_new"] = map[string][]string{"UniqueID": {"300"}, "PrimaryGroupID": {"497"}} },
		"group id":      func() { ds.groups["_new"] = map[string][]string{"PrimaryGroupID": {"497"}} },
	} {
		add()
		s.Refresh(ctx)
		if _, _, err := s.LookupAccount("fleet-web"); !errors.Is(err, errAccountMismatch) {
			t.Errorf("%s shared: %v", name, err)
		}
		delete(ds.users, "_new")
		delete(ds.groups, "_new")
	}
	s.Refresh(ctx)
	if _, ok, err := s.LookupAccount("fleet-web"); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

// A crash after any dscl call is finished by the next CreateAccount, with the same id.
func TestMacCreateAccountResumes(t *testing.T) {
	for n := 1; n <= 12; n++ {
		ds := newFakeDS()
		s := newMacSystem(ds.run, &fakeLoader{})
		ctx := context.Background()
		s.Refresh(ctx)
		ds.failAt = len(ds.calls) + n
		if err := s.CreateAccount(ctx, "fleet-web", "/opt/fleet/web"); err == nil {
			t.Fatalf("call %d: no failure", n)
		}
		ds.failAt = 0
		if err := s.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.LookupAccount("fleet-web"); ok {
			t.Fatalf("call %d: account seen before its UniqueID", n)
		}
		if err := s.CreateAccount(ctx, "fleet-web", "/opt/fleet/web"); err != nil {
			t.Fatalf("call %d: resume: %v", n, err)
		}
		a, ok, err := s.LookupAccount("fleet-web")
		if err != nil || !ok || a.UID != 497 || a.GID != 497 || a.Group != "fleet-web" {
			t.Fatalf("call %d: %+v %v %v", n, a, ok, err)
		}
	}
}

func TestMacCreateAccountRefuses(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*fakeDS){
		// A group of that name with no user beside it is someone else's.
		"group only": func(d *fakeDS) { d.groups["fleet-web"] = map[string][]string{"PrimaryGroupID": {"497"}} },
		// A partial user whose id is outside the range, or someone else's.
		"low id":    func(d *fakeDS) { d.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"20"}} },
		"taken id":  func(d *fakeDS) { d.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"498"}} },
		"bad id":    func(d *fakeDS) { d.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"x"}} },
		"two ids":   func(d *fakeDS) { d.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"450", "451"}} },
		"whole bad": func(d *fakeDS) { d.users["fleet-web"] = map[string][]string{"UniqueID": {"x"}} },
		"group differs": func(d *fakeDS) {
			d.users["fleet-web"] = map[string][]string{"PrimaryGroupID": {"450"}}
			d.groups["fleet-web"] = map[string][]string{"PrimaryGroupID": {"451"}}
		},
		"full": func(d *fakeDS) {
			for id := macMinID; id <= macMaxID; id++ {
				d.groups[fmt.Sprintf("g%d", id)] = map[string][]string{"PrimaryGroupID": {fmt.Sprint(id)}}
			}
		},
	} {
		ds := newFakeDS()
		change(ds)
		s := newMacSystem(ds.run, &fakeLoader{})
		s.Refresh(ctx)
		n := len(ds.calls)
		if err := s.CreateAccount(ctx, "fleet-web", "/opt/fleet/web"); err == nil {
			t.Errorf("%s: made", name)
		}
		if len(ds.calls) != n {
			t.Errorf("%s: ran %v", name, ds.calls[n:])
		}
	}
}

func TestMacJobs(t *testing.T) {
	ds := newFakeDS()
	s := newMacSystem(ds.run, &fakeLoader{})
	ctx := context.Background()
	if loaded, running, err := s.JobState(ctx, macLabel); loaded || running || err != nil {
		t.Fatal(loaded, running, err)
	}
	ds.print["system/"+macLabel] = 0
	ds.printOut = "system/" + macLabel + " = {\n\tactive count = 1\n\tstate = running\n\tendpoints = {\n\t\tstate = waiting\n\t}\n}\n"
	if loaded, running, err := s.JobState(ctx, macLabel); !loaded || !running || err != nil {
		t.Fatal(loaded, running, err)
	}
	ds.printOut = "system/" + macLabel + " = {\n\tstate = not running\n}\n"
	if loaded, running, err := s.JobState(ctx, macLabel); !loaded || running || err != nil {
		t.Fatal(loaded, running, err)
	}
	ds.print["system/"+macLabel] = 5
	if _, _, err := s.JobState(ctx, macLabel); err == nil {
		t.Fatal("exit 5")
	}
	// Loading and unloading go through the loader, by unit name; disable and enable stay here.
	fl := &fakeLoader{}
	s.loader = fl
	ds.calls = nil
	s.DisableJob(ctx, macLabel)
	s.EnableJob(ctx, macLabel)
	if err := s.BootstrapJob(ctx, macLabel); err != nil {
		t.Fatal(err)
	}
	if err := s.BootoutJob(ctx, macLabel+"-api"); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ds.calls) != "[[/bin/launchctl disable system/"+macLabel+"] [/bin/launchctl enable system/"+macLabel+"]]" {
		t.Fatal(ds.calls)
	}
	if fmt.Sprint(fl.calls) != "[load fleet-web.service unload fleet-web-api.service]" {
		t.Fatal(fl.calls)
	}
	// The loader's error is the step's.
	fl.err = loader.ErrMissing
	if err := s.BootstrapJob(ctx, macLabel); !errors.Is(err, loader.ErrMissing) {
		t.Fatal(err)
	}
}

// fakeLoader stands for loader.Client: it records each request.
type fakeLoader struct {
	calls []string
	err   error
}

func (f *fakeLoader) Do(_ context.Context, op, unit string) error {
	f.calls = append(f.calls, op, unit)
	return f.err
}

func TestParseDisabled(t *testing.T) {
	out := []byte("disabled services = {\n\t\"com.apple.ftpd\" => disabled\n\t\"" + macLabel + "\" => disabled\n\t\"" + macLabel + "-api\" => enabled\n\t\"xyz.privatehosting.old\" => true\n}\n")
	for label, want := range map[string]bool{
		macLabel: true, macLabel + "-api": false, "xyz.privatehosting.old": true, "xyz.privatehosting.fleet": false,
	} {
		if got := parseDisabled(out, label); got != want {
			t.Errorf("%s: %v", label, got)
		}
	}
}

func TestMacSystemdRefused(t *testing.T) {
	s := newMacSystem(newFakeDS().run, &fakeLoader{})
	if err := s.RestartUnit(context.Background(), "x.service"); !errors.Is(err, errSystem) {
		t.Fatal(err)
	}
	s.euid = func() int { return 501 }
	if s.Privileged() {
		t.Fatal("privileged")
	}
}
