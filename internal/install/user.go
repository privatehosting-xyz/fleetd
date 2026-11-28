package install

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// checkUser makes sure a macOS daemon user that is already there is one fleetd can run as: not uid
// or gid 0, no login shell, and a member of no group but its own. Anything else is refused rather
// than changed, since that user may belong to something else. (On Linux the daemon runs as root.)
func (o *Options) checkUser(ctx context.Context) error {
	name := o.Layout.User
	refuse := func(why string) error {
		return fmt.Errorf("install: the user %s already exists and %s; fleetd needs a system user with no login shell and no other groups, so remove or fix that user first", name, why)
	}
	uid, gid, err := o.lookup(name)
	if err != nil {
		return fmt.Errorf("install: user %s: %w", name, err)
	}
	if uid == 0 || gid == 0 {
		return refuse("has uid or gid 0")
	}
	shell, groups, err := o.macAccount(ctx, name)
	if err != nil {
		return refuse("could not be checked (" + err.Error() + ")")
	}
	if b := path.Base(shell); b != "nologin" && b != "false" {
		return refuse(fmt.Sprintf("has the login shell %q", shell))
	}
	if len(groups) > 0 {
		return refuse("is a member of " + strings.Join(groups, ", "))
	}
	return nil
}

// macAccount asks Directory Services for the user's shell and for the groups that name it as a
// member.
func (o *Options) macAccount(ctx context.Context, name string) (shell string, groups []string, err error) {
	out, err := o.run(ctx, Cmd{Argv: []string{dscl, ".", "-read", "/Users/" + name, "UserShell"}})
	if err != nil {
		return "", nil, err
	}
	shell = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "UserShell:"))
	out, err = o.run(ctx, Cmd{Argv: []string{dscl, ".", "-search", "/Groups", "GroupMembership", name}})
	if err != nil {
		return "", nil, err
	}
	groups = ParseDsclSearch(out)
	return shell, groups, nil
}

// ParseDsclSearch returns the record names in the output of "dscl . -search": each match starts
// with an unindented line holding the record name.
func ParseDsclSearch(out []byte) []string {
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == ')' {
			continue
		}
		if f := strings.Fields(line); len(f) > 0 {
			names = append(names, strconv.Quote(f[0]))
		}
	}
	return names
}
