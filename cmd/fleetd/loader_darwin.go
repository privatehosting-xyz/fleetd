package main

import (
	"context"
	"log/slog"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
)

func serveLoader(ctx context.Context, log *slog.Logger) error {
	return loader.NewServer(log).Serve(ctx)
}

func loaderInstalled() bool { return loader.NewClient().Present() }

// loaderUpdate asks the loader to run the update job on the daemon's request.
func loaderUpdate(ctx context.Context) error {
	return loader.NewClient().Do(ctx, loader.OpUpdate, "")
}
