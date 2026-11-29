package recipe

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/ledger"
	"github.com/privatehosting-xyz/fleetd/proto"
)

// TestLedgerRecordsBeforeEachStep checks that the account and the unit are in the ledger before
// the step that makes them runs, and that the recipe's own directories are recorded.
func TestLedgerRecordsBeforeEachStep(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	var got []string
	e.cfg.Ledger = func(entries ...ledger.Entry) error {
		for _, en := range entries {
			if !en.Valid() {
				t.Errorf("invalid entry %v", en)
			}
			got = append(got, en.String())
		}
		r.events = append(r.events, "ledger "+entries[len(entries)-1].String())
		return nil
	}
	if _, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues)); rerr != nil {
		t.Fatalf("apply: %+v", rerr)
	}
	for _, want := range []string{"path /opt/fleet/web", "path /etc/fleet/web", "account fleet-web", "unit fleet-web.service"} {
		if !slices.Contains(got, want) {
			t.Errorf("ledger lacks %q: %v", want, got)
		}
	}
	acct := indexOf(r.events, "ledger account fleet-web")
	made := slices.IndexFunc(r.events, func(s string) bool { return strings.HasPrefix(s, "useradd") || strings.HasPrefix(s, "create") })
	if acct < 0 || (made >= 0 && made < acct) {
		t.Fatalf("account recorded after it was made: %v", r.events)
	}
}

// TestLedgerFailureStopsTheApply checks that a step whose entries cannot be recorded is not run.
func TestLedgerFailureStopsTheApply(t *testing.T) {
	r := newRig(t)
	e := r.engine(nil)
	e.cfg.Ledger = func(...ledger.Entry) error { return errors.New("disk full") }
	res, rerr := r.apply(e, r.args(encode(t, webRecipe(1)), goodValues))
	if rerr == nil || rerr.Code != proto.ErrCodeFailed || rerr.Message != proto.RecipeStateError {
		t.Fatalf("apply: %+v", rerr)
	}
	if res != nil && len(res.Steps) != 0 {
		t.Fatalf("steps ran: %s", statuses(res))
	}
	if _, ok, _ := r.sys.LookupAccount("fleet-web"); ok {
		t.Fatal("account made")
	}
}
