package recipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// maxValueLen caps any supplied value.
const maxValueLen = 253

// CheckValues checks that vals holds exactly the values r declares, each matching its type and
// grammar.
func (r *Recipe) CheckValues(vals map[string]string) error {
	if len(vals) != len(r.Values) {
		return errors.New("values: wrong number of values")
	}
	for _, d := range r.Values {
		v, ok := vals[d.Name]
		if !ok {
			return fmt.Errorf("values: %s missing", d.Name)
		}
		if err := d.Match(v); err != nil {
			return fmt.Errorf("values: %s: %w", d.Name, err)
		}
	}
	return nil
}

// Match reports whether v is a value of d's type and grammar. Only the canonical spelling of a
// value is accepted, so one value has one spelling.
func (d ValueDecl) Match(v string) error {
	if v == "" || len(v) > maxValueLen {
		return errors.New("empty or too long")
	}
	switch d.Type {
	case TypeIPv4InCIDR:
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() || a.String() != v {
			return errors.New("not an IPv4 address")
		}
		p := netip.MustParsePrefix(d.CIDR)
		if !p.Contains(a) {
			return errors.New("outside the allowed range")
		}
	case TypeHostnameUnderSuffix:
		if !validHostname(v) || !strings.HasSuffix(v, "."+d.Suffix) {
			return errors.New("not a host name under the allowed suffix")
		}
	case TypePort:
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != v {
			return errors.New("not a port")
		}
	default:
		return errors.New("unknown type")
	}
	return nil
}

// A template is literal text and slots. A slot is {{name}} with a declared value name; in a
// template whose format is not "none", every "{{" must open a slot.
type template struct {
	format string
	parts  []tpart
}

type tpart struct {
	lit  string
	slot string // value name, when this part is a slot
}

func parseTemplate(format, content string, decl map[string]ValueDecl) (*template, error) {
	t := &template{format: format}
	switch format {
	case TemplateNone:
		t.parts = []tpart{{lit: content}}
		return t, nil
	case TemplateConf, TemplateJSON:
	default:
		return nil, errors.New("template must be none, conf or json")
	}
	rest := content
	for {
		i := strings.Index(rest, "{{")
		if i < 0 {
			break
		}
		t.parts = append(t.parts, tpart{lit: rest[:i]})
		rest = rest[i+2:]
		j := strings.Index(rest, "}}")
		if j < 0 {
			return nil, errors.New("template: unclosed slot")
		}
		name := rest[:j]
		if _, ok := decl[name]; !ok {
			return nil, fmt.Errorf("template: slot %q names no declared value", name)
		}
		t.parts = append(t.parts, tpart{slot: name})
		rest = rest[j+2:]
	}
	t.parts = append(t.parts, tpart{lit: rest})
	if format == TemplateJSON && !jsonSlotsInStrings(t.parts) {
		return nil, errors.New("template: a json slot must sit inside a JSON string")
	}
	return t, nil
}

// jsonSlotsInStrings reports whether every slot lies inside a JSON string literal of the text
// around it, and not straight after a backslash, so the escaped value can only ever be string
// content. It follows strings and their escapes through the literal text; it does not otherwise
// check the JSON.
func jsonSlotsInStrings(parts []tpart) bool {
	inString, escaped := false, false
	for _, p := range parts {
		if p.slot != "" {
			if !inString || escaped {
				return false
			}
			continue
		}
		for i := 0; i < len(p.lit); i++ {
			c := p.lit[i]
			switch {
			case escaped:
				escaped = false
			case inString && c == '\\':
				escaped = true
			case c == '"':
				inString = !inString
			}
		}
	}
	return true
}

// render fills the slots, escaping each value for the template's format.
func (t *template) render(vals map[string]string) ([]byte, error) {
	var b bytes.Buffer
	for _, p := range t.parts {
		if p.slot == "" {
			b.WriteString(p.lit)
			continue
		}
		v, ok := vals[p.slot]
		if !ok {
			return nil, errors.New("template: value missing")
		}
		e, err := escape(t.format, v)
		if err != nil {
			return nil, err
		}
		b.WriteString(e)
	}
	return b.Bytes(), nil
}

// escape makes v safe for a slot of format. For conf, nothing that could end a line, start a
// comment, quote, or expand is allowed: v must be [A-Za-z0-9._-] only. For json, v is escaped as
// the inside of a JSON string.
func escape(format, v string) (string, error) {
	switch format {
	case TemplateConf:
		for i := 0; i < len(v); i++ {
			c := v[i]
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
			if !ok {
				return "", errors.New("template: value not allowed in a conf slot")
			}
		}
		return v, nil
	case TemplateJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(true) // also escapes <, > and &, harmless inside a string
		if err := enc.Encode(v); err != nil {
			return "", err
		}
		s := strings.TrimSuffix(buf.String(), "\n")
		return s[1 : len(s)-1], nil
	}
	return "", errors.New("template: no slots in this format")
}
