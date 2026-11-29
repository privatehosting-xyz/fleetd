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
