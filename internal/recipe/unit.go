package recipe

import "strings"

// renderUnit builds the unit file for u. Every field was checked to be printable ASCII, so no
// field can add a line. The hardening lines come after the recipe's own and are always present.
func renderUnit(recipe string, u *UnitSpec) []byte {
	var b strings.Builder
	b.WriteString("# Written by fleetd from recipe " + recipe + ". Changes here are overwritten.\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=" + specifierEscape(u.Description) + "\n")
	b.WriteString("\n[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("User=" + u.User + "\n")
	b.WriteString("Group=" + u.User + "\n")
	b.WriteString("ExecStart=")
	for i, a := range u.Exec {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(quote(a, true))
	}
	b.WriteString("\n")
	for _, e := range u.Environment {
		b.WriteString("Environment=" + quote(e.Name+"="+e.Value, false) + "\n")
	}
	b.WriteString("Restart=" + u.Restart + "\n")
	// The data directory is the one path the unit may write; ProtectSystem=strict below keeps
	// everything else read-only.
	if u.DataDir {
		b.WriteString("ReadWritePaths=" + dataDir(recipe) + "\n")
	}
	// The kernel drops the unit's IP packets to and from any address but 127.0.0.0/8 and ::1;
	// AF_UNIX sockets are not limited. systemd skips these lines where cgroup BPF is missing, so
	// the service must bind to 127.0.0.1 too. PrivateNetwork is not used, so that other programs
	// on the machine can still reach the service on 127.0.0.1.
	if u.Network == NetworkLoopback {
		b.WriteString("IPAddressDeny=any\nIPAddressAllow=localhost\n")
	}
	b.WriteString(hardening)
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return []byte(b.String())
}

// hardening is added to every unit a recipe writes. It holds no device or memory rule
// (PrivateDevices, DevicePolicy, DeviceAllow, MemoryDenyWriteExecute): a recipe's service may need
// the machine's device nodes and to generate code at run time, as a GPU program does.
const hardening = `NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
AmbientCapabilities=
`

// specifierEscape doubles "%", so systemd expands no specifier.
func specifierEscape(s string) string { return strings.ReplaceAll(s, "%", "%%") }

// quote quotes one word for ExecStart= or Environment=: inside double quotes, "\" and "\"" are
// escaped and "%" is doubled so no specifier expands. In ExecStart= (exec true) "$" is doubled too,
// so no variable expands; Environment= does not expand variables.
func quote(s string, exec bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '"':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '%':
			b.WriteString("%%")
		case '$':
			if exec {
				b.WriteString("$$")
			} else {
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
