package main

import (
	"context"
	"log/slog"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
)

func serveLoader(ctx context.Context, log *slog.Logger, purge func(context.Context, bool) error) error {
	s := loader.NewServer(log)
	s.Purge = purge
	return s.Serve(ctx)
}

func loaderInstalled() bool { return loader.NewClient().Present() }

// loaderUpdate asks the loader to run the update job on the daemon's request.
func loaderUpdate(ctx context.Context) error {
	return loader.NewClient().Do(ctx, loader.OpUpdate, "")
}

// loaderStartPurge leaves a purge for the loader and returns: the purge boots the daemon out.
func loaderStartPurge(keepModels bool) error {
	op := loader.OpPurge
	if keepModels {
		op = loader.OpPurgeKeepModels
	}
	return loader.NewClient().Post(op, "")
}
