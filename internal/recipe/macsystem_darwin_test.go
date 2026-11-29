package recipe

import (
	"context"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/loader"
)

// TestMacSystemReal reads the real local directory and launchd, which needs no root: root is uid 0,
// and a job that does not exist is not loaded.
func TestMacSystemReal(t *testing.T) {
	s := newMacSystem(execRunner, loader.NewClient())
	ctx := context.Background()
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.LookupAccount("root")
	if err != nil || !ok || a.UID != 0 || a.GID != 0 || a.Group != "wheel" {
		t.Fatalf("%+v %v %v", a, ok, err)
	}
	if loaded, _, err := s.JobState(ctx, launchdPrefix+"fleet-no-such-job"); loaded || err != nil {
		t.Fatal(loaded, err)
	}
	if _, err := s.JobDisabled(ctx, launchdPrefix+"fleet-no-such-job"); err != nil {
		t.Fatal(err)
	}
}
