// Package policy reads the root-owned policy file that says which server a machine belongs to and
// what the daemon may report. The daemon only reads it; changing it takes root on the machine.
package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/privatehosting-xyz/fleetd/proto"
)

// MaxBytes caps the policy file.
const MaxBytes = 64 << 10

// Limits on the lists in the file.
const (
	MaxMounts   = 32
	MaxServices = 64
)

// Policy is the parsed policy file.
type Policy struct {
	Version int    `json:"version"`
	Fleet   Fleet  `json:"fleet"`
	Report  Report `json:"report"`
}

// Fleet names the server.
type Fleet struct {
	URL      string `json:"url"`
	Identity string `json:"identity"` // fingerprint of the server identity key
}

// Report lists what facts.report may describe beyond the basics.
type Report struct {
	Mounts   []string `json:"mounts"`
	Services []string `json:"services"`
}

// Options change how Load checks the file. The zero value is what the daemon uses.
type Options struct {
	// SkipOwnerCheck turns off the root-ownership check, for tests only.
	SkipOwnerCheck bool
}

// Load reads and checks the policy at path.
func Load(path string, o Options) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !o.SkipOwnerCheck {
		if err := checkOwner(f, path); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("policy %s: over %d bytes", path, MaxBytes)
	}
	return Parse(data)
}

// Parse checks policy bytes.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := proto.UnmarshalStrict(data, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Check reports whether p is acceptable.
func (p *Policy) Check() error {
	if p.Version != 1 {
		return fmt.Errorf("policy: version %d not supported", p.Version)
	}
	if err := proto.CheckServerURL(p.Fleet.URL); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if !strings.HasPrefix(p.Fleet.Identity, "SHA256:") || len(p.Fleet.Identity) != len("SHA256:")+43 {
		return errors.New("policy: bad identity fingerprint")
	}
	if len(p.Report.Mounts) > MaxMounts || len(p.Report.Services) > MaxServices {
		return errors.New("policy: too many mounts or services")
	}
	for _, m := range p.Report.Mounts {
		if !filepath.IsAbs(m) || filepath.Clean(m) != m || len(m) > 256 {
			return fmt.Errorf("policy: bad mount %q", m)
		}
	}
	for _, s := range p.Report.Services {
		if !ValidService(s) {
			return fmt.Errorf("policy: bad service %q", s)
		}
	}
	return nil
}

// ValidService reports whether s is a usable systemd unit or launchd label: letters, digits and
// ".-_@", not starting with "-".
func ValidService(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(".-_@", r):
		default:
			return false
		}
	}
	return true
}
