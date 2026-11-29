package proto

import "errors"

// ActionDaemonPurge asks the daemon to take fleetd, and all it installed, off its machine: what
// `fleetd purge --yes` does on the machine itself (see docs/purge.md). It is not undone; after it
// the machine is gone from Fleet until fleetd is installed and enrolled again.
//
// The daemon answers before it starts, as the purge stops the daemon: a result that succeeded
// says only that the purge was started, in a job of its own outside the daemon. What it removed
// is in that job's log on the machine; Fleet sees the purge done when the machine does not come
// back.
const ActionDaemonPurge = "daemon.purge"

// DaemonPurgeArgs are the args of a daemon.purge@1 command.
type DaemonPurgeArgs struct {
	// Confirm is the machine's name, as it enrolled, echoed back: a purge sent to the wrong
	// machine is refused.
	Confirm string `json:"confirm"`
	// KeepModels keeps each recipe's model files (purge --keep-models).
	KeepModels bool `json:"keep_models"`
}

// Check reports whether the args are well formed and Confirm is name.
func (a DaemonPurgeArgs) Check(name string) error {
	if !ValidName(a.Confirm) || a.Confirm != name {
		return errors.New("daemon purge: confirm is not this machine's name")
	}
	return nil
}

// DaemonPurgeResult is the data of a daemon.purge@1 result that succeeded.
type DaemonPurgeResult struct {
	Started    bool `json:"started"` // always true
	KeepModels bool `json:"keep_models"`
}

// Messages of a daemon.purge result that did not succeed. Each is a fixed word. PurgeBadArgs
// goes with ErrCodeBadArgs, PurgeBusy and PurgeRunning with ErrCodeBusy. A refused purge changed
// nothing.
//
// PurgeRunning is also the message, with ErrCodeBusy, of a recipe.apply, model action or
// daemon.update refused because a purge has started.
const (
	PurgeBadArgs = "bad_args" // the args are malformed, or confirm is not this machine's name
	PurgeBusy    = "busy"     // an update, a recipe apply or a model action is running; send it again once done
	PurgeRunning = "purging"  // a purge has started
)
