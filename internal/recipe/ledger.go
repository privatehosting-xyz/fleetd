package recipe

import "github.com/privatehosting-xyz/fleetd/internal/ledger"

// ledgerEntries is what step s of recipe name, for goos, makes: the recipe's own directories,
// whatever the step, and the account or unit it makes. fleetd purge reads them back as hints.
func ledgerEntries(goos, name string, s Step) []ledger.Entry {
	out := []ledger.Entry{{Kind: ledger.KindPath, Name: rootOpt + "/" + name}}
	if goos != "darwin" {
		out = append(out, ledger.Entry{Kind: ledger.KindPath, Name: rootEtcFleet + "/" + name})
	}
	switch {
	case s.Action == ActAccountEnsure && s.Account != nil:
		out = append(out, ledger.Entry{Kind: ledger.KindAccount, Name: s.Account.Name})
	case s.Action == ActUnitPut && s.Unit != nil:
		out = append(out, ledger.Entry{Kind: ledger.KindUnit, Name: s.Unit.Name})
	}
	return out
}
