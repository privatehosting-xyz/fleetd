package cmdrun

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                          "plain",
		"trailing\n\n \t":                "trailing",
		"two\nlines":                     "two | lines",
		"esc\x1b[31mred":                 "esc?[31mred",
		"nul\x00cr\rtab\t":               "nul?cr?tab",
		"del\x7f":                        "del?",
		"c1\u0085":                       "c1?",
		"ls\u2028ps\u2029":               "ls?ps?",
		"bad\xff\xfeutf8":                "bad??utf8",
		"fake\nlevel=ERROR msg=injected": "fake | level=ERROR msg=injected",
		"caf\u00e9":                      "caf\u00e9",
	} {
		if got := Clean([]byte(in), 100); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	// A cut falls between characters and is marked.
	got := Clean([]byte("ab\u00e9\u00e9"), 4)
	if got != "ab\u00e9"+truncated || !utf8.ValidString(got) {
		t.Fatalf("%q", got)
	}
	if got := Clean([]byte("a\nb"), 3); got != "a"+truncated {
		t.Fatalf("%q", got)
	}
}

func TestLimited(t *testing.T) {
	l := &Limited{Max: 8}
	for _, p := range []string{"12345", "67890", "abc"} {
		if n, err := l.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("write %q: %d %v", p, n, err)
		}
	}
	if got := l.String(); got != "12345678"+truncated {
		t.Fatalf("%q", got)
	}
	// A cut inside a character keeps no part of it.
	l = &Limited{Max: 3}
	l.Write([]byte("a\u00e9\u00e9"))
	if got := l.String(); !utf8.ValidString(got) || !strings.HasSuffix(got, truncated) || strings.Contains(got, "\ufffd") {
		t.Fatalf("%q", got)
	}
}

func TestRun(t *testing.T) {
	ctx := context.Background()
	env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	out, code, err := Run(ctx, []string{"/bin/sh", "-c", "echo out; echo err >&2"}, env, "/")
	if string(out) != "out\n" || code != 0 || err != nil {
		t.Fatalf("%q %d %v", out, code, err)
	}
	// A failure keeps its standard error, bounded, on one line.
	_, code, err = Run(ctx, []string{"/bin/sh", "-c", "printf 'first\\nsecond\\033\\n' >&2; head -c 100000 /dev/zero | tr '\\0' x >&2; exit 3"}, env, "/")
	var ee *ExitError
	if code != 3 || !errors.As(err, &ee) || ee.Code != 3 || ee.Name != "sh" {
		t.Fatalf("%d %v", code, err)
	}
	if s := Stderr(err); !strings.HasPrefix(s, "first | second?") || !strings.HasSuffix(s, truncated) || len(s) > MaxStderr+len(truncated) ||
		strings.ContainsAny(s, "\n\x1b") {
		t.Fatalf("stderr %d %q", len(s), s[:min(len(s), 80)])
	}
	if !strings.HasPrefix(err.Error(), "sh exited 3: first | second?") {
		t.Fatalf("%.80s", err.Error())
	}
	// The environment is exactly env.
	out, _, _ = Run(ctx, []string{"/usr/bin/env"}, env, "/")
	if strings.TrimSpace(string(out)) != strings.Join(env, "\n") {
		t.Fatalf("env %q", out)
	}
	// A program that is not there is no exit status.
	if _, code, err := Run(ctx, []string{"/no/such/program"}, env, "/"); code != -1 || err == nil || errors.As(err, &ee) {
		t.Fatalf("%d %v", code, err)
	}
	// Nor is a kill.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, code, err := Run(cctx, []string{"/bin/sleep", "5"}, env, "/"); code != -1 || err == nil {
		t.Fatalf("%d %v", code, err)
	}
	if Stderr(errors.New("x")) != "" {
		t.Fatal("stderr of a plain error")
	}
}
