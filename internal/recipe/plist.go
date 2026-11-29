package recipe

import (
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
)

// renderPlist builds the launchd job of u on macOS, the counterpart of renderUnit. It holds a fixed
// set of keys and nothing else; a recipe sets none of them directly:
//
//   - Label: xyz.privatehosting.<unit name without .service>
//   - UserName and GroupName: the unit's account, never root (unit.put refuses root)
//   - ProgramArguments: sandbox-exec with seatbelt.ServiceProfile, then the unit's exec
//   - EnvironmentVariables: the unit's environment entries only
//   - RunAtLoad: true, so the job runs when it is loaded at boot; unit.put leaves a new job
//     disabled, and launchd loads no disabled job, until unit.enable
//   - KeepAlive: false for restart "no", {SuccessfulExit: false} for "on-failure", true for
//     "always"
//   - WorkingDirectory "/" and Umask 077
//
// There are no log paths: launchd, as root, would open them in a directory the service may own.
// Every field was checked to be printable ASCII and is escaped for XML here.
func renderPlist(recipe string, u *UnitSpec) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString("<!-- Written by fleetd from recipe " + recipe + ". Changes here are overwritten. -->\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	key := func(k string) { b.WriteString("\t<key>" + k + "</key>\n") }
	str := func(indent, v string) { b.WriteString(indent + "<string>" + xmlEscape(v) + "</string>\n") }
	key("Label")
	str("\t", jobLabel(u.Name))
	key("UserName")
	str("\t", u.User)
	key("GroupName")
	str("\t", u.User)
	key("ProgramArguments")
	b.WriteString("\t<array>\n")
	for _, a := range append([]string{seatbelt.SandboxExec, "-p", seatbelt.ServiceProfile}, u.Exec...) {
		str("\t\t", a)
	}
	b.WriteString("\t</array>\n")
	key("EnvironmentVariables")
	b.WriteString("\t<dict>\n")
	for _, e := range u.Environment {
		b.WriteString("\t\t<key>" + xmlEscape(e.Name) + "</key>\n")
		str("\t\t", e.Value)
	}
	b.WriteString("\t</dict>\n")
	key("RunAtLoad")
	b.WriteString("\t<true/>\n")
	key("KeepAlive")
	switch u.Restart {
	case "always":
		b.WriteString("\t<true/>\n")
	case "on-failure":
		b.WriteString("\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	default:
		b.WriteString("\t<false/>\n")
	}
	key("WorkingDirectory")
	str("\t", "/")
	key("Umask")
	b.WriteString("\t<integer>63</integer>\n")
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String())
}

// xmlEscape escapes the five characters XML gives meaning to.
func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}
