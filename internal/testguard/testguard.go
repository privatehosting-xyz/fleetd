// Package testguard keeps tests off the network beyond loopback. Every test package that could
// open a connection runs its tests through Main (from TestMain). Main guards the default HTTP
// transport and the default resolver; dialers that bypass those defaults use Control. Each blocked
// attempt is refused before anything is sent and fails the run once the tests finish.
//
// Only test files import this package.
package testguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var (
	mu      sync.Mutex
	blocked []string
	once    sync.Once
)

// ErrBlocked is returned for every refused attempt.
var ErrBlocked = errors.New("testguard: tests must not reach the network beyond loopback")

// Main installs the guards, runs the tests and exits. It exits 1 when any attempt was blocked.
func Main(m *testing.M) {
	Install()
	code := m.Run()
	if left := Take(""); len(left) > 0 {
		fmt.Fprintf(os.Stderr, "testguard: FAIL: %d attempt(s) to reach the network beyond loopback:\n", len(left))
		for _, b := range left {
			fmt.Fprintf(os.Stderr, "  %s\n", b)
		}
		code = 1
	}
	os.Exit(code)
}

// Install puts the guards in place. Calling it again does nothing.
func Install() {
	once.Do(func() {
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.Proxy = nil
		base.DialContext = (&net.Dialer{Timeout: 30 * time.Second, Control: Control}).DialContext
		http.DefaultTransport = base
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(_ context.Context, network, address string) (net.Conn, error) {
				return nil, block("dns lookup via " + network + " " + address)
			},
		}
	})
}

// Control is a net.Dialer Control function that refuses non-loopback addresses.
func Control(network, address string, _ syscall.RawConn) error {
	if Allowed(network, address) {
		return nil
	}
	return block("dial " + network + " " + address)
}

// Allowed reports whether a dial of address stays on this machine.
func Allowed(network, address string) bool {
	if strings.HasPrefix(network, "unix") {
		return true
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Take returns the blocked attempts whose description contains substr and forgets them.
func Take(substr string) []string {
	mu.Lock()
	defer mu.Unlock()
	var out, keep []string
	for _, b := range blocked {
		if strings.Contains(b, substr) {
			out = append(out, b)
		} else {
			keep = append(keep, b)
		}
	}
	blocked = keep
	return out
}

func block(what string) error {
	mu.Lock()
	blocked = append(blocked, what)
	mu.Unlock()
	fmt.Fprintf(os.Stderr, "testguard: BLOCKED %s\n", what)
	return fmt.Errorf("%w: %s", ErrBlocked, what)
}
