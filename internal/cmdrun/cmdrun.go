// Package cmdrun runs a system tool with a fixed argument list and environment, and keeps a short,
// safe copy of what it wrote to standard error for the local log. The text never goes on the
// wire: errors sent to the fleet server are fixed words.
package cmdrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf8"
)

// MaxStderr is how much of a command's standard error is kept.
const MaxStderr = 4096

// truncated ends kept text that was cut short.
const truncated = "...(truncated)"

// ExitError is a command that ran and exited with a status other than 0.
type ExitError struct {
	Name   string // the program's base name and first argument, such as "launchctl bootstrap"
	Code   int
	Stderr string // from Clean
}

func (e *ExitError) Error() string {
	s := e.Name + " exited " + fmt.Sprint(e.Code)
	if e.Stderr != "" {
		s += ": " + e.Stderr
	}
	return s
}

// Stderr returns the standard error kept with err, or "".
func Stderr(err error) string {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Stderr
	}
	return ""
}

// Run runs argv in dir with exactly env. A command that exits other than 0 returns its exit
// status and an *ExitError; one that could not run, or was killed, returns -1 and the error.
func Run(ctx context.Context, argv, env []string, dir string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	var out bytes.Buffer
	errw := &Limited{Max: MaxStderr}
	cmd.Stdout = &out
	cmd.Stderr = errw
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.Exited() {
		return out.Bytes(), ee.ExitCode(), &ExitError{Name: name(argv), Code: ee.ExitCode(), Stderr: errw.String()}
	}
	if err != nil {
		if s := errw.String(); s != "" {
			err = fmt.Errorf("%s: %w: %s", name(argv), err, s)
		}
		return nil, -1, err
	}
	return out.Bytes(), 0, nil
}

func name(argv []string) string {
	n := argv[0]
	if i := strings.LastIndexByte(n, '/'); i >= 0 {
		n = n[i+1:]
	}
	if len(argv) > 1 && !strings.HasPrefix(argv[1], "-") && len(argv[1]) <= 32 {
		n += " " + Clean([]byte(argv[1]), 32)
	}
	return n
}

// Limited keeps the first Max bytes written to it and drops the rest, never failing a write, so
// a command that writes a lot is neither blocked nor kept in memory.
type Limited struct {
	Max  int
	buf  []byte
	over bool
}

func (l *Limited) Write(p []byte) (int, error) {
	n := len(p)
	if room := l.Max - len(l.buf); n > room {
		l.over = true
		p = p[:max(room, 0)]
	}
	l.buf = append(l.buf, p...)
	return n, nil
}

// String is the kept text through Clean, marked when some was dropped.
func (l *Limited) String() string {
	s := Clean(l.buf, l.Max)
	if l.over && !strings.HasSuffix(s, truncated) {
		s += truncated
	}
	return s
}

// Clean makes b safe for one log field of at most max bytes: trailing white space goes, a line
// break becomes " | ", every other control character and every byte that is not UTF-8 becomes
// "?", and a cut falls between characters, never inside one.
func Clean(b []byte, max int) string {
	b = bytes.TrimRight(b, " \t\r\n")
	var s strings.Builder
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		var add string
		switch {
		case r == '\n':
			add = " | "
		case r == utf8.RuneError && n <= 1, r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0,
			r == '\u2028', r == '\u2029':
			add = "?"
		default:
			add = string(b[:n])
		}
		if s.Len()+len(add) > max {
			return s.String() + truncated
		}
		s.WriteString(add)
		b = b[n:]
	}
	return s.String()
}
