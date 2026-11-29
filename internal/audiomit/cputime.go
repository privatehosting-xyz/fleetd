package audiomit

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// parsePSTime reads the CPU time ps(1) prints for -o time: "M:SS.cc" on macOS, where the
// minutes have no limit, and also "H:MM:SS", "D-H:MM:SS" and a fraction on any of them.
func parsePSTime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	bad := errors.New("audiomit: unexpected CPU time from ps")
	if s == "" || len(s) > 32 {
		return 0, bad
	}
	var days int64
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.ParseInt(d, 10, 64)
		if err != nil || n < 0 {
			return 0, bad
		}
		days, s = n, rest
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, bad
	}
	secPart := parts[len(parts)-1]
	whole, frac, _ := strings.Cut(secPart, ".")
	sec, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || sec < 0 || sec > 59 || len(frac) > 6 {
		return 0, bad
	}
	var micros int64
	if frac != "" {
		f, err := strconv.ParseInt(frac, 10, 64)
		if err != nil || f < 0 {
			return 0, bad
		}
		for i := len(frac); i < 6; i++ {
			f *= 10
		}
		micros = f
	}
	var hours, mins int64
	m, err := strconv.ParseInt(parts[len(parts)-2], 10, 64)
	if err != nil || m < 0 || m > 1<<31 {
		return 0, bad
	}
	mins = m
	if len(parts) == 3 {
		h, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || h < 0 || h > 1<<20 || mins > 59 {
			return 0, bad
		}
		hours = h
	}
	total := ((days*24+hours)*60+mins)*60 + sec
	return time.Duration(total)*time.Second + time.Duration(micros)*time.Microsecond, nil
}
