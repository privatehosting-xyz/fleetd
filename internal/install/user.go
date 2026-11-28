package install

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
)

// checkUser makes sure a daemon user that is already there is one fleetd can run as: not uid or
// gid 0, no login shell, and a member of no group but its own. Anything else is refused rather
// than changed, since that user may belong to something else.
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
	var shell string
	var groups []string
	switch o.Layout.OS {
	case "linux":
		shell, groups, err = o.linuxAccount(name)
	case "darwin":
		shell, groups, err = o.macAccount(ctx, name)
	}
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

// linuxAccount reads the user's shell from /etc/passwd and the groups that list it as a member
// from /etc/group. A user that is not in /etc/passwd is not a local system user and is refused.
func (o *Options) linuxAccount(name string) (shell string, groups []string, err error) {
	passwd, err := os.ReadFile(o.path("/etc/passwd"))
	if err != nil {
		return "", nil, err
	}
	found, primary := false, ""
	for _, f := range colonLines(passwd) {
		if len(f) >= 7 && f[0] == name {
			shell, primary, found = f[6], f[3], true
			break
		}
	}
	if !found {
		return "", nil, errors.New("not in /etc/passwd")
	}
	group, err := os.ReadFile(o.path("/etc/group"))
	if err != nil {
		return "", nil, err
	}
	for _, f := range colonLines(group) {
		if len(f) < 4 {
			continue
		}
		if f[2] == primary && f[0] != name {
			groups = append(groups, f[0]+" (as its primary group)")
		}
		for _, m := range strings.Split(f[3], ",") {
			if strings.TrimSpace(m) == name {
				groups = append(groups, f[0])
			}
		}
	}
	return shell, groups, nil
}

func colonLines(data []byte) [][]string {
	var out [][]string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Split(line, ":"))
	}
	return out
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
