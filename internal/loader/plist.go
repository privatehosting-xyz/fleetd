package loader

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/privatehosting-xyz/fleetd/internal/seatbelt"
)

// plistDoctype is the one document type declaration a property list may have.
const plistDoctype = `DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"`

// job is a recipe's launchd job as Check reads it: the keys the recipe package writes, and no
// others.
type job struct {
	label, user, group string
	args               []string
	env                [][2]string
	runAtLoad          bool
	keepAlive          string // "true", "false" or "on-failure" ({SuccessfulExit: false})
	workDir            string
	umask              int
}

var errPlist = errors.New(RefuseParse)

// Check reads b, the property list of the job label, and returns it written again from what was
// read, or the word it is refused with. It allows only what the recipe package writes:
//
//   - Label, which must be label
//   - UserName and GroupName, the same name, fleet-<recipe> or fleet-<recipe>-<suffix> (AccountOK)
//   - ProgramArguments, strings, starting with sandbox-exec, -p and seatbelt.ServiceProfile exactly,
//     then the program, under /opt/fleet/<recipe>/ and not in its data directory (ProgramOK)
//   - EnvironmentVariables, strings, each name once and allowed by EnvOK (no DYLD_ name)
//   - RunAtLoad, true; KeepAlive, true, false or {SuccessfulExit: false}
//   - WorkingDirectory "/" and Umask 63
//
// Every string must be printable ASCII; a key may not come twice; the document may hold the XML
// declaration, the property list document type and comments besides, and nothing else.
func Check(b []byte, label string) ([]byte, string) {
	if len(b) > maxPlist {
		return nil, RefuseSize
	}
	j, err := parse(b)
	if err != nil {
		return nil, err.Error()
	}
	switch {
	case j.label != label:
		return nil, RefuseLabel
	case !AccountOK(recipeOf(label), j.user) || j.group != j.user:
		return nil, RefuseUser
	case len(j.args) < 4 || j.args[0] != seatbelt.SandboxExec || j.args[1] != "-p":
		return nil, RefuseProgram
	case j.args[2] != seatbelt.ServiceProfile:
		return nil, RefuseProfile
	case !ProgramOK(recipeOf(label), j.args[3]):
		return nil, RefuseProgram
	case !j.runAtLoad || j.workDir != "/" || j.umask != 0o77:
		return nil, RefuseKey
	}
	for _, e := range j.env {
		if !EnvOK(e[0]) {
			return nil, RefuseEnv
		}
	}
	return render(j), ""
}

// parse reads the property list of a job. Its errors are Refuse words.
func parse(b []byte) (*job, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	// next returns the next start or end element, skipping white space and comments, and the XML
	// declaration and document type before the first element.
	started := false
	next := func() (xml.Token, error) {
		for {
			t, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch v := t.(type) {
			case xml.StartElement:
				started = true
				if v.Name.Space != "" {
					return nil, errPlist
				}
				return v.Copy(), nil
			case xml.EndElement:
				return v, nil
			case xml.CharData:
				if len(bytes.Trim(v, " \t\r\n")) != 0 {
					return nil, errPlist
				}
			case xml.Comment:
			case xml.ProcInst:
				if started || v.Target != "xml" {
					return nil, errPlist
				}
			case xml.Directive:
				if started || string(v) != plistDoctype {
					return nil, errPlist
				}
			default:
				return nil, errPlist
			}
		}
	}
	start := func(name string) (xml.StartElement, error) {
		t, err := next()
		if err != nil {
			return xml.StartElement{}, errPlist
		}
		s, ok := t.(xml.StartElement)
		if !ok || (name != "" && s.Name.Local != name) || s.Name.Space != "" {
			return xml.StartElement{}, errPlist
		}
		if len(s.Attr) != 0 && !(s.Name.Local == "plist" && len(s.Attr) == 1 && s.Attr[0].Name.Local == "version" &&
			s.Attr[0].Name.Space == "" && s.Attr[0].Value == "1.0") {
			return xml.StartElement{}, errPlist
		}
		return s, nil
	}
	end := func(name string) error {
		t, err := next()
		if e, ok := t.(xml.EndElement); err != nil || !ok || e.Name.Local != name {
			return errPlist
		}
		return nil
	}
	// text reads the text of an element just started, up to its end: printable ASCII only.
	text := func(name string) (string, error) {
		var s []byte
		for {
			t, err := d.Token()
			if err != nil {
				return "", errPlist
			}
			switch v := t.(type) {
			case xml.CharData:
				s = append(s, v...)
			case xml.EndElement:
				if v.Name.Local != name {
					return "", errPlist
				}
				for _, c := range s {
					if c < 0x20 || c > 0x7e {
						return "", errPlist
					}
				}
				return string(s), nil
			default:
				return "", errPlist
			}
		}
	}
	str := func() (string, error) {
		if _, err := start("string"); err != nil {
			return "", err
		}
		return text("string")
	}
	boolean := func() (bool, error) {
		s, err := start("")
		if err != nil || (s.Name.Local != "true" && s.Name.Local != "false") {
			return false, errPlist
		}
		return s.Name.Local == "true", end(s.Name.Local)
	}
	// dict reads the keys of a dictionary just started, each once, calling value for each.
	dict := func(value func(key string) error) error {
		seen := map[string]bool{}
		for {
			t, err := next()
			if err != nil {
				return errPlist
			}
			if e, ok := t.(xml.EndElement); ok && e.Name.Local == "dict" {
				return nil
			}
			if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "key" || len(s.Attr) != 0 {
				return errPlist
			}
			k, err := text("key")
			if err != nil {
				return err
			}
			if seen[k] {
				return errPlist
			}
			seen[k] = true
			if err := value(k); err != nil {
				return err
			}
		}
	}

	if _, err := start("plist"); err != nil {
		return nil, err
	}
	if _, err := start("dict"); err != nil {
		return nil, err
	}
	j := &job{}
	var have = map[string]bool{}
	err := dict(func(k string) error {
		have[k] = true
		var err error
		switch k {
		case "Label":
			j.label, err = str()
		case "UserName":
			j.user, err = str()
		case "GroupName":
			j.group, err = str()
		case "WorkingDirectory":
			j.workDir, err = str()
		case "RunAtLoad":
			j.runAtLoad, err = boolean()
		case "Umask":
			if _, err = start("integer"); err != nil {
				return err
			}
			var s string
			if s, err = text("integer"); err != nil {
				return err
			}
			n, perr := strconv.Atoi(s)
			if perr != nil || strconv.Itoa(n) != s || n < 0 || n > 0o777 {
				return errPlist
			}
			j.umask = n
		case "ProgramArguments":
			if _, err = start("array"); err != nil {
				return err
			}
			for {
				t, err := next()
				if err != nil {
					return errPlist
				}
				if e, ok := t.(xml.EndElement); ok && e.Name.Local == "array" {
					break
				}
				if s, ok := t.(xml.StartElement); !ok || s.Name.Local != "string" || len(s.Attr) != 0 {
					return errPlist
				}
				a, err := text("string")
				if err != nil {
					return err
				}
				j.args = append(j.args, a)
			}
		case "EnvironmentVariables":
			if _, err = start("dict"); err != nil {
				return err
			}
			err = dict(func(name string) error {
				v, err := str()
				if name == "" || strings.ContainsAny(name, "=") {
					return errPlist
				}
				j.env = append(j.env, [2]string{name, v})
				return err
			})
		case "KeepAlive":
			s, err := start("")
			if err != nil {
				return err
			}
			switch s.Name.Local {
			case "true", "false":
				j.keepAlive = s.Name.Local
				return end(s.Name.Local)
			case "dict":
				n := 0
				if err := dict(func(k string) error {
					n++
					if k != "SuccessfulExit" {
						return errors.New(RefuseKey)
					}
					v, err := boolean()
					if err == nil && v {
						return errors.New(RefuseKey)
					}
					return err
				}); err != nil {
					return err
				}
				if n != 1 {
					return errors.New(RefuseKey)
				}
				j.keepAlive = "on-failure"
				return nil
			}
			return errPlist
		default:
			return errors.New(RefuseKey)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"Label", "UserName", "GroupName", "ProgramArguments", "RunAtLoad", "KeepAlive",
		"WorkingDirectory", "Umask"} {
		if !have[k] {
			return nil, errors.New(RefuseKey)
		}
	}
	if err := end("plist"); err != nil {
		return nil, err
	}
	if _, err := next(); err != io.EOF {
		return nil, errPlist
	}
	return j, nil
}

// render writes j as the recipe package does, less its comment.
func render(j *job) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<!" + plistDoctype + ">\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	key := func(k string) { b.WriteString("\t<key>" + k + "</key>\n") }
	str := func(indent, v string) { b.WriteString(indent + "<string>" + escape(v) + "</string>\n") }
	key("Label")
	str("\t", j.label)
	key("UserName")
	str("\t", j.user)
	key("GroupName")
	str("\t", j.group)
	key("ProgramArguments")
	b.WriteString("\t<array>\n")
	for _, a := range j.args {
		str("\t\t", a)
	}
	b.WriteString("\t</array>\n")
	key("EnvironmentVariables")
	b.WriteString("\t<dict>\n")
	for _, e := range j.env {
		b.WriteString("\t\t<key>" + escape(e[0]) + "</key>\n")
		str("\t\t", e[1])
	}
	b.WriteString("\t</dict>\n")
	key("RunAtLoad")
	b.WriteString("\t<true/>\n")
	key("KeepAlive")
	switch j.keepAlive {
	case "true":
		b.WriteString("\t<true/>\n")
	case "on-failure":
		b.WriteString("\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n")
	default:
		b.WriteString("\t<false/>\n")
	}
	key("WorkingDirectory")
	str("\t", j.workDir)
	key("Umask")
	b.WriteString("\t<integer>" + strconv.Itoa(j.umask) + "</integer>\n")
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String())
}

// escape escapes the five characters XML gives meaning to.
func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}
