package recipe

import (
	"crypto/ed25519"
	_ "embed"
	"fmt"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/sshsig"
)

// Namespace is the ssh-keygen -Y namespace of a recipe signature.
const Namespace = "fleet-recipe"

//go:embed owner_keys.pub
var ownerKeysFile string

// EmbeddedOwnerKeys returns the owner keys built into this binary. A malformed line is an error,
// and the caller then trusts no key.
func EmbeddedOwnerKeys() ([]ed25519.PublicKey, error) { return ParseOwnerKeys(ownerKeysFile) }

// ParseOwnerKeys reads an owner key file: ssh-ed25519 lines, comments and blank lines.
func ParseOwnerKeys(s string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for i, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := sshsig.ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("owner keys line %d: %w", i+1, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}
