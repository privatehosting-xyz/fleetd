//go:build unix

package install

import (
	"context"

	"github.com/privatehosting-xyz/fleetd/internal/updater"
)

// installBuild makes src the current build through the updater: copied into ProgramDir/builds,
// checked, then current pointed at it. The updater keeps the update job's own copy on Linux; on
// macOS writeLoaderBinary writes the loader's.
func (o *Options) installBuild(ctx context.Context, src []byte) error {
	l := o.Layout
	o.say("  build %s/%s/%s -> %s", l.ProgramDir, updater.BuildsDir, updater.SHA256(src), l.Binary)
	if o.DryRun {
		return nil
	}
	u, err := updater.New(updater.Config{
		Paths: updater.Paths{
			Programs:        o.path(l.ProgramDir),
			Update:          o.path(l.UpdateDir),
			DevelopmentFile: o.path(l.DevelopmentFile),
		},
		UID:      o.trustedUID(),
		SelfCopy: l.OS == "linux",
	})
	if err != nil {
		return err
	}
	_, err = u.Install(ctx, src)
	return err
}

// makeExchange makes the directory the daemon and the update job share, in the state directory:
// the update job on Linux, the loader on macOS.
func (o *Options) makeExchange() error {
	if o.Layout.OS != "linux" && o.Layout.OS != "darwin" {
		return nil
	}
	return o.mkdirPrivate(o.Layout.StateDir, o.Layout.Exchange())
}
