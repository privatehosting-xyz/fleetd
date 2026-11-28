//go:build !linux

package main

// noDump does nothing where there is no snapshot helper.
func noDump() error { return nil }
