package install

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
)

// Range for the macOS daemon user's id: below 500, so it is hidden and treated as a system user.
const macIDLow, macIDHigh = 400, 499

// createMacUser makes a hidden system user and group with the same free id.
func (o *Options) createMacUser(ctx context.Context) error {
	id := macIDLow
	if !o.DryRun {
		users, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-list", "/Users", "UniqueID"}})
		if err != nil {
			return err
		}
		groups, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-list", "/Groups", "PrimaryGroupID"}})
		if err != nil {
			return err
		}
		id, err = FreeMacID(users, groups)
		if err != nil {
			return err
		}
	}
	n := strconv.Itoa(id)
	u, g := "/Users/"+o.Layout.User, "/Groups/"+o.Layout.User
	steps := [][]string{
		{dscl, ".", "-create", g},
		{dscl, ".", "-create", g, "PrimaryGroupID", n},
		{dscl, ".", "-create", g, "RealName", "fleetd"},
		{dscl, ".", "-create", g, "Password", "*"},
		{dscl, ".", "-create", u},
		{dscl, ".", "-create", u, "UniqueID", n},
		{dscl, ".", "-create", u, "PrimaryGroupID", n},
		{dscl, ".", "-create", u, "RealName", "fleetd"},
		{dscl, ".", "-create", u, "UserShell", "/usr/bin/false"},
		{dscl, ".", "-create", u, "NFSHomeDirectory", "/var/empty"},
		{dscl, ".", "-create", u, "Password", "*"},
		{dscl, ".", "-create", u, "IsHidden", "1"},
	}
	for _, argv := range steps {
		if _, err := o.run(ctx, Cmd{Argv: argv}); err != nil {
			return err
		}
	}
	return nil
}

// FreeMacID returns the lowest id in 400-499 used by neither a user nor a group, given the output
// of "dscl . -list /Users UniqueID" and "dscl . -list /Groups PrimaryGroupID".
func FreeMacID(users, groups []byte) (int, error) {
	used := map[int]bool{}
	for _, out := range [][]byte{users, groups} {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 2 {
				continue
			}
			if n, err := strconv.Atoi(f[len(f)-1]); err == nil {
				used[n] = true
			}
		}
	}
	for id := macIDLow; id <= macIDHigh; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, errors.New("install: no free user id in 400-499")
}
