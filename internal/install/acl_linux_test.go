//go:build linux

package install

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/privatehosting-xyz/fleetd/internal/state"
	"golang.org/x/sys/unix"
)

// aclValue is a POSIX ACL in the kernel's xattr form granting uid rwx: version 2, then entries
// of tag, permissions and id.
func aclValue(uid uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{{0x01, 7, 0xffffffff}, {0x02, 7, uid}, {0x04, 0, 0xffffffff}, {0x10, 7, 0xffffffff}, {0x20, 0, 0xffffffff}} {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

func setACL(t *testing.T, p, name string) {
	t.Helper()
	if err := unix.Setxattr(p, name, aclValue(54321), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("no ACLs on this file system")
		}
		t.Fatal(err)
	}
}

func hasACL(p string) bool {
	for _, n := range aclNames {
		if _, err := unix.Getxattr(p, n, make([]byte, 256)); err == nil {
			return true
		}
	}
	return false
}

// TestUpgradeStripsACLs: an ACL the old user set on the state directory or a file in it, letting
// another user in, does not outlive the move to root; nor does a default ACL that new files
// would take.
func TestUpgradeStripsACLs(t *testing.T) {
	_, o, _, _ := oldInstall(t, Linux)
	dir := filepath.Join(o.Root, Linux.StateDir)
	setACL(t, dir, "system.posix_acl_access")
	setACL(t, dir, "system.posix_acl_default")
	// A root file kept as it is (not copied) has its ACL removed too.
	recipe := filepath.Join(dir, state.RecipeFile)
	os.WriteFile(recipe, []byte("{}"), 0o600)
	unix.Removexattr(recipe, "system.posix_acl_access")
	unix.Removexattr(recipe, "system.posix_acl_default")
	setACL(t, recipe, "system.posix_acl_access")
	os.Chmod(recipe, 0o600)
	setACL(t, filepath.Join(dir, state.KeyFile), "system.posix_acl_access")
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, recipe, filepath.Join(dir, state.KeyFile), filepath.Join(dir, state.StateFile)} {
		if hasACL(p) {
			t.Errorf("%s keeps an ACL", p)
		}
	}
}

// TestFreshStateDirHasNoACL: a new state directory does not keep the default ACL of its parent.
func TestFreshStateDirHasNoACL(t *testing.T) {
	_, o, _ := setup(t, Linux)
	parent := filepath.Join(o.Root, filepath.Dir(Linux.StateDir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	setACL(t, parent, "system.posix_acl_default")
	if err := Install(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if hasACL(filepath.Join(o.Root, Linux.StateDir)) {
		t.Fatal("the state directory took its parent's ACL")
	}
}
