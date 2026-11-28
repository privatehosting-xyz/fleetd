package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// checkText refuses JSON text that encoding/json would silently repair: invalid UTF-8, and \u
// escapes of lone UTF-16 surrogates. Both are decoded as U+FFFD, so two different inputs would
// otherwise decode, and canonicalise, the same.
func checkText(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return errors.New("truncated escape")
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(raw, i+2)
			if !ok {
				return errors.New("bad \\u escape")
			}
			i += 5
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return errors.New("lone surrogate escape")
			case r >= 0xD800 && r <= 0xDBFF:
				if i+2 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return errors.New("lone surrogate escape")
				}
				lo, ok := hex4(raw, i+3)
				if !ok || lo < 0xDC00 || lo > 0xDFFF {
					return errors.New("lone surrogate escape")
				}
				i += 6
			}
		}
	}
	return nil
}

func hex4(b []byte, at int) (rune, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[at : at+4] {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return r, true
}

// strictUnmarshal decodes data into v. Besides what encoding/json checks, it refuses unknown
// fields, keys that match a field only when case is ignored, duplicate keys at any depth, invalid
// UTF-8 and lone surrogates, and trailing data.
func strictUnmarshal(data []byte, v any) error {
	if err := checkText(data); err != nil {
		return err
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("decode: need a non-nil pointer")
	}
	if err := checkKeys(data, rv.Type().Elem(), 0); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

var rawMessageType = reflect.TypeFor[json.RawMessage]()

// checkKeys walks raw against t: every object key must be unique and must name a field of t
// exactly as its json tag spells it. Values that t leaves raw (json.RawMessage, any) are checked
// only for duplicate keys; whoever reads them decodes them strictly in turn.
func checkKeys(raw []byte, t reflect.Type, depth int) error {
	if depth > maxCanonicalDepth {
		return errors.New("nested too deeply")
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	if t == rawMessageType || t.Kind() == reflect.Interface {
		return noDuplicateKeys(raw)
	}
	switch t.Kind() {
	case reflect.Struct:
		if raw[0] != '{' {
			return nil // encoding/json reports the type mismatch
		}
		members, err := objectMembers(raw)
		if err != nil {
			return err
		}
		fields := jsonFields(t)
		for _, m := range members {
			ft, ok := fields[m.key]
			if !ok {
				return fmt.Errorf("unknown field %q", m.key)
			}
			if err := checkKeys(m.val, ft, depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if raw[0] != '{' {
			return nil
		}
		members, err := objectMembers(raw)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := checkKeys(m.val, t.Elem(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if raw[0] != '[' || t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var elems []json.RawMessage
		if err := json.Unmarshal(raw, &elems); err != nil {
			return nil
		}
		for _, e := range elems {
			if err := checkKeys(e, t.Elem(), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

type member struct {
	key string
	val []byte
}

// objectMembers splits one JSON object into its members, refusing duplicate keys.
func objectMembers(raw []byte) ([]member, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var out []member
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := kt.(string)
		if seen[key] {
			return nil, fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		out = append(out, member{key, val})
	}
	return out, nil
}

// noDuplicateKeys walks any JSON value and refuses an object with a repeated key.
func noDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next string token in this object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].key = true
				}
				continue
			}
			k, _ := tok.(string)
			if top.keys[k] {
				return fmt.Errorf("duplicate key %q", k)
			}
			top.keys[k] = true
			top.key = false
			continue
		}
		switch d, _ := tok.(json.Delim); d {
		case '{':
			if len(stack) >= maxCanonicalDepth {
				return errors.New("nested too deeply")
			}
			stack = append(stack, &frame{object: true, keys: map[string]bool{}, key: true})
			continue
		case '[':
			if len(stack) >= maxCanonicalDepth {
				return errors.New("nested too deeply")
			}
			stack = append(stack, &frame{})
			continue
		case ']':
			stack = stack[:len(stack)-1]
		}
		// A value has ended: the enclosing object expects a key next.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
}

// jsonFields maps each json key of struct t, spelled exactly, to its field type. It follows
// encoding/json for tags, "-" and embedded structs.
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				for k, v := range jsonFields(ft) {
					if _, ok := out[k]; !ok {
						out[k] = v
					}
				}
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
