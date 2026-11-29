//go:build linux || darwin

package loader

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// TestParseUpdate: an update names no unit and nothing else; anything more is a bad request.
func TestParseUpdate(t *testing.T) {
	for _, c := range []struct {
		req  string
		word string
	}{
		{`{"op":"update"}`, ""},
		{`{"op":"update","unit":""}`, ""},
		{`{"op":"update","unit":"fleet-web.service"}`, RefuseRequest},
		{`{"op":"update","unit":"xyz.privatehosting.fleetd"}`, RefuseRequest},
		{`{"op":"update","path":"/tmp/x"}`, RefuseRequest},
		{`{"op":"update","unit":"","command":"sh"}`, RefuseRequest},
		{`{"op":"update"} {"op":"load"}`, RefuseRequest},
		{`{"op":"Update"}`, RefuseRequest},
		{`{"op":"update","unit":null}`, ""},
	} {
		r, label, word := parseRequest([]byte(c.req))
		if word != c.word || label != "" || (word == "" && r.Op != OpUpdate) {
			t.Errorf("%s: %q %q %+v", c.req, word, label, r)
		}
	}
}

// TestServeUpdate: an update runs the updater once and answers with what it returned; without an
// updater it is refused. Nothing is loaded either way.
func TestServeUpdate(t *testing.T) {
	r := newRig(t)
	if resp := r.ask(t, OpUpdate, ""); resp.Refused != RefuseNoUpdater {
		t.Fatalf("%+v", resp)
	}
	runs := 0
	var fail error
	r.srv.Update = func(context.Context) error { runs++; return fail }
	if resp := r.ask(t, OpUpdate, ""); !resp.OK || runs != 1 {
		t.Fatalf("%+v, %d runs", resp, runs)
	}
	fail = errors.New("updater: the exchange directory: is a link\x00")
	if resp := r.ask(t, OpUpdate, ""); resp.OK || !strings.Contains(resp.Error, "exchange") || strings.ContainsRune(resp.Error, 0) {
		t.Fatalf("%+v", resp)
	}
	if resp := r.ask(t, OpUpdate, "fleet-web.service"); resp.Refused != RefuseRequest || runs != 2 {
		t.Fatalf("%+v, %d runs", resp, runs)
	}
	if len(r.fake.calls) != 0 {
		t.Fatalf("ran %v", r.fake.calls)
	}
}

// TestServeChecks: each start checks the pending update first, with or without a request, and a
// check that fails keeps no request from being answered.
func TestServeChecks(t *testing.T) {
	r := newRig(t)
	var order []string
	r.srv.Check = func(context.Context) error { order = append(order, "check"); return errors.New("busy") }
	r.srv.Update = func(context.Context) error { order = append(order, "update"); return nil }
	if err := r.srv.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if resp := r.ask(t, OpUpdate, ""); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	if !slices.Equal(order, []string{"check", "check", "update"}) {
		t.Fatalf("order %v", order)
	}
}

// TestUpdateConfig: the loader's updater walks every path without following a link, trusts root,
// keeps its own copy at Binary with its mode, and restarts the daemon with launchctl kickstart.
func TestUpdateConfig(t *testing.T) {
	var ran [][]string
	code := 0
	cfg := UpdateConfig(func(_ context.Context, argv []string) ([]byte, int, error) {
		ran = append(ran, argv)
		return []byte("boom\n"), code, nil
	})
	want := updater.Paths{Programs: ProgramDir, Update: UpdateDir, Exchange: Exchange, DevelopmentFile: DevelopmentFile, Self: CopyDir}
	if cfg.Paths != want || cfg.UID != 0 || !cfg.SelfCopy || cfg.SelfMode != BinaryMode || !cfg.SelfSignedOnly || !cfg.NoFollow || cfg.DaemonFailed != nil {
		t.Fatalf("%+v", cfg)
	}
	if filepath.Join(CopyDir, updater.Program) != Binary {
		t.Fatal("the self copy is not the loader's binary")
	}
	if err := cfg.Restart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ran[0], []string{launchctlPath, "kickstart", "-k", "system/" + DaemonLabel}) {
		t.Fatalf("ran %v", ran)
	}
	code = 3
	if err := cfg.Restart(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("restart: %v", err)
	}
	// What the daemon must not be able to write: the pending marker and state, and the copy the
	// loader runs, are in a directory its profile denies; the exchange is not.
	denied := func(p string) bool {
		return slices.ContainsFunc(seatbelt.Denied, func(d string) bool { return strings.HasPrefix(p, d+"/") })
	}
	if !denied(UpdateDir) || !denied(CopyDir) || denied(Exchange) || denied(ProgramDir) {
		t.Fatal("the update directories are not where they must be")
	}
	for _, p := range []string{ProgramDir, UpdateDir, Exchange, DevelopmentFile, CopyDir} {
		if strings.HasPrefix(p, "/var/") || strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/tmp/") {
			t.Errorf("%s goes through a link on macOS", p)
		}
	}
}

// updateRig is the loader with a real updater in temporary directories, as UpdateConfig sets it up
// but for the paths and the owner.
type updateRig struct {
	*rig
	paths    updater.Paths
	restarts int
}

func newUpdateRig(t *testing.T) *updateRig {
	t.Helper()
	r := newRig(t)
	base, err := filepath.EvalSymlinks(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	u := &updateRig{rig: r}
	u.paths = updater.Paths{
		Programs: filepath.Join(base, "programs"), Update: filepath.Join(base, "update"),
		Exchange: filepath.Join(base, "exchange"), Self: filepath.Join(base, "self"),
		DevelopmentFile: filepath.Join(base, "development-mode"),
	}
	for _, d := range []string{u.paths.Update, u.paths.Exchange, u.paths.Self} {
		os.Mkdir(d, 0o700)
		os.Chmod(d, 0o700)
	}
	os.Mkdir(u.paths.Programs, 0o755)
	os.Chmod(u.paths.Programs, 0o755)
	cfg := UpdateConfig(r.fake.run)
	cfg.Paths, cfg.UID = u.paths, os.Getuid()
	cfg.Restart = func(context.Context) error { u.restarts++; return nil }
	up, err := updater.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Install(context.Background(), []byte("build A\n")); err != nil {
		t.Fatal(err)
	}
	r.srv.Update, r.srv.Check = up.Run, up.Check
	return u
}

func (u *updateRig) request(t *testing.T, b []byte) {
	t.Helper()
	m := updater.Manifest{Platform: runtime.GOOS + "/" + runtime.GOARCH, SHA256: updater.SHA256(b), Size: int64(len(b)), Sequence: 2,
		Commit: strings.Repeat("ab", 20), Expiry: time.Now().Add(time.Hour).Format(time.RFC3339)}
	j, _ := json.Marshal(updater.Request{Manifest: m})
	os.WriteFile(filepath.Join(u.paths.Exchange, updater.StagingFile), b, 0o600)
	os.WriteFile(filepath.Join(u.paths.Exchange, updater.RequestFile), j, 0o600)
}

// TestServeUpdateRefuses: through the loader, a request the updater refuses (here unsigned, as
// the development mode file is not root's) is consumed and reported, and nothing changes; an
// exchange directory the daemon made a link is not followed.
func TestServeUpdateRefuses(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("as root the development mode file is trusted")
	}
	u := newUpdateRig(t)
	os.WriteFile(u.paths.DevelopmentFile, nil, 0o600)
	u.request(t, []byte("build B\n"))
	if resp := u.ask(t, OpUpdate, ""); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	res, err := updater.ReadResult(u.paths.Exchange)
	if err != nil || res.Outcome != updater.OutcomeRefused || res.Reason != string(updater.Unsigned) {
		t.Fatalf("result %+v %v", res, err)
	}
	if _, err := os.Lstat(filepath.Join(u.paths.Exchange, updater.RequestFile)); err == nil || u.restarts != 0 {
		t.Fatal("the request is left, or the daemon was restarted")
	}
	// The exchange directory swapped for a link to another directory of root's.
	other := filepath.Join(u.dir, "other")
	os.Mkdir(other, 0o700)
	os.Chmod(other, 0o700)
	os.WriteFile(filepath.Join(other, updater.RequestFile), []byte("{}"), 0o600)
	os.Rename(u.paths.Exchange, u.paths.Exchange+".old")
	os.Symlink(other, u.paths.Exchange)
	if resp := u.ask(t, OpUpdate, ""); resp.OK || !strings.Contains(resp.Error, "exchange") {
		t.Fatalf("%+v", resp)
	}
	if _, err := os.Lstat(filepath.Join(other, updater.RequestFile)); err != nil {
		t.Fatal("followed the link")
	}
}
