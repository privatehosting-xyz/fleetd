//go:build !darwin

package main

import (
	"context"
	"errors"
	"log/slog"
)

func serveLoader(context.Context, *slog.Logger, func(context.Context, bool) error) error {
	return errors.New("macOS only")
}

func loaderInstalled() bool { return false }

func loaderUpdate(context.Context) error { return errors.New("macOS only") }

func loaderStartPurge(bool) error { return errors.New("macOS only") }
