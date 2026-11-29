package agent

import (
	"context"
	"encoding/json"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// Purge starts a purge of the machine for daemon.purge (see docs/purge.md).
type Purge struct {
	// Name is the machine's name as it enrolled; a daemon.purge must echo it back.
	Name string
	// Available reports whether the daemon runs from an install a purge job can be started for.
	Available func() bool
	// Start starts the purge in a job of its own, outside the daemon, and returns once it has
	// started; the purge then stops the daemon. It is called once at a time; again only after
	// it failed.
	Start func(keepModels bool) error
}

func (p *Purge) advertise() bool {
	return p != nil && p.Start != nil && proto.ValidName(p.Name) && p.Available != nil && p.Available()
}

// acceptPurge checks a daemon.purge and starts it. It is refused, and not remembered, while an
// update, a recipe apply or a model action runs, so it may be sent again once they are done;
// once it is accepted nothing more that changes the machine begins. The result is sent before
// the purge job starts, as the job stops the daemon; a job that does not start is reported to
// the log, and the daemon then takes commands again.
func (s *session) acceptPurge(ctx context.Context, cmd proto.Command) error {
	var args proto.DaemonPurgeArgs
	if err := proto.UnmarshalStrict(cmd.Args, &args); err != nil || args.Check(s.a.cfg.Purge.Name) != nil {
		return s.reply(ctx, cmd.ID, nil, &proto.ResultError{Code: proto.ErrCodeBadArgs, Message: proto.PurgeBadArgs})
	}
	a := s.a
	a.gate.Lock()
	var rerr *proto.ResultError
	switch {
	case a.purging:
		rerr = errPurging
	case a.applying > 0 || a.modelling > 0 || a.cfg.Updates.Active():
		rerr = &proto.ResultError{Code: proto.ErrCodeBusy, Message: proto.PurgeBusy}
	default:
		a.purging = true
	}
	a.gate.Unlock()
	if rerr != nil {
		return s.reply(ctx, cmd.ID, nil, rerr)
	}
	s.mu.Lock()
	s.remember(cmd.ID, nil)
	s.mu.Unlock()
	data, _ := json.Marshal(proto.DaemonPurgeResult{Started: true, KeepModels: args.KeepModels})
	if err := s.reply(ctx, cmd.ID, data, nil); err != nil {
		a.cfg.Logger.Warn("sending result", "id", cmd.ID, "err", err)
	}
	a.cfg.Logger.Warn("daemon.purge accepted: starting the purge of this machine", "id", cmd.ID, "keep_models", args.KeepModels)
	if err := a.cfg.Purge.Start(args.KeepModels); err != nil {
		// Nothing was removed; the daemon takes commands again, and Fleet sees it stay.
		a.cfg.Logger.Error("starting the purge", "err", err)
		a.gate.Lock()
		a.purging = false
		a.gate.Unlock()
	}
	return nil
}
