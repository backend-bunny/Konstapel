package parameters

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The value model of the contract. A decoded JSON value is one of:
//
//	map[string]any  object
//	[]any           array
//	string          string
//	int64           integer
//	bool            boolean
//
// There is no null and no floating-point number. Schema documents and
// parameter documents use the same model.

// DecodeParameters strictly decodes one policy's raw parameter document. The
// document must be one JSON object. It refuses, with the path of the problem:
// more than MaxParameterBytes; invalid UTF-8 and lone UTF-16 surrogates; a
// repeated member name; null; a number that is not a signed 64-bit integer;
// and more than MaxDepth, MaxProperties, MaxItems or MaxStringBytes. It does
// not check a schema: Schema.Validate does. A caller decides itself what an
// absent parameter document means.
func DecodeParameters(raw []byte) (map[string]any, error) {
	v, err := decode(raw, SourceParameters, MaxParameterBytes, MaxDepth)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, single(SourceParameters, "", "the parameters must be a JSON object, not %s", article(kind(v)))
	}
	return m, nil
}

func article(k string) string {
	if strings.IndexByte("aeiou", k[0]) >= 0 {
		return "an " + k
	}
	return "a " + k
}

type decoder struct {
	dec      *json.Decoder
	src      Source
	maxDepth int
}

func decode(raw []byte, src Source, maxBytes, maxDepth int) (any, error) {
	if len(raw) > maxBytes {
		return nil, single(src, "", "the document is %d bytes, more than the limit of %d", len(raw), maxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, single(src, "", "the document is not valid UTF-8")
	}
	if err := checkSurrogates(raw, src); err != nil {
		return nil, err
	}
	d := &decoder{dec: json.NewDecoder(bytes.NewReader(raw)), src: src, maxDepth: maxDepth}
	d.dec.UseNumber()
	v, err := d.value("", 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, single(src, "", "unexpected data after the JSON value")
	}
	return v, nil
}

func (d *decoder) syntax(path string, err error) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return single(d.src, path, "invalid JSON at byte %d: %v", se.Offset, se)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return single(d.src, path, "invalid JSON: unexpected end of the document")
	}
	return single(d.src, path, "invalid JSON: %v", err)
}

// value decodes the next value; depth is the nesting of its parent.
func (d *decoder) value(path string, depth int) (any, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return nil, d.syntax(path, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth+1 > d.maxDepth {
			return nil, single(d.src, path, "nesting depth %d is more than the limit of %d", depth+1, d.maxDepth)
		}
		if t == '{' {
			return d.object(path, depth+1)
		}
		return d.array(path, depth+1)
	case string:
		if len(t) > MaxStringBytes {
			return nil, single(d.src, path, "the string is %d bytes, more than the limit of %d", len(t), MaxStringBytes)
		}
		return t, nil
	case json.Number:
		return d.integer(path, string(t))
	case bool:
		return t, nil
	case nil:
		if d.src == SourceParameters {
			return nil, single(d.src, path, "null is not allowed; omit an optional property instead")
		}
		return nil, single(d.src, path, "null is not allowed")
	}
	return nil, single(d.src, path, "invalid JSON")
}

func (d *decoder) integer(path, n string) (any, error) {
	if strings.ContainsAny(n, ".eE") {
		return nil, single(d.src, path, "number %s is not an integer; %s supports only integers", n, ContractV1)
	}
	i, err := strconv.ParseInt(n, 10, 64)
	if err != nil {
		return nil, single(d.src, path, "integer %s is outside the signed 64-bit range", n)
	}
	return i, nil
}

func (d *decoder) object(path string, depth int) (any, error) {
	m := map[string]any{}
	for d.dec.More() {
		tok, err := d.dec.Token()
		if err != nil {
			return nil, d.syntax(path, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, single(d.src, path, "invalid JSON: expected a member name")
		}
		if len(key) > MaxStringBytes {
			return nil, single(d.src, path, "a member name is %d bytes, more than the limit of %d", len(key), MaxStringBytes)
		}
		if _, dup := m[key]; dup {
			return nil, single(d.src, path, "duplicate member %s", quote(key))
		}
		if len(m) == MaxProperties {
			return nil, single(d.src, path, "the object has more than %d members", MaxProperties)
		}
		v, err := d.value(pointer(path, key), depth)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	if _, err := d.dec.Token(); err != nil {
		return nil, d.syntax(path, err)
	}
	return m, nil
}

func (d *decoder) array(path string, depth int) (any, error) {
	a := []any{}
	for d.dec.More() {
		if len(a) == MaxItems {
			return nil, single(d.src, path, "the array has more than %d items", MaxItems)
		}
		v, err := d.value(pointer(path, strconv.Itoa(len(a))), depth)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
	if _, err := d.dec.Token(); err != nil {
		return nil, d.syntax(path, err)
	}
	return a, nil
}

// checkSurrogates refuses an escaped UTF-16 surrogate that is not part of a
// valid pair. encoding/json silently replaces it with U+FFFD, so two
// different documents would decode to the same value.
func checkSurrogates(raw []byte, src Source) error {
	in := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !in {
			if c == '"' {
				in = true
			}
			continue
		}
		switch c {
		case '"':
			in = false
		case '\\':
			if i+1 < len(raw) && raw[i+1] == 'u' {
				r, ok := hex4(raw, i+2)
				if !ok {
					i++ // the JSON decoder reports the bad escape
					continue
				}
				switch {
				case r >= 0xD800 && r <= 0xDBFF:
					if lo, ok := hex4(raw, i+8); ok && i+7 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' && lo >= 0xDC00 && lo <= 0xDFFF {
						i += 11
						continue
					}
					return single(src, "", "invalid JSON at byte %d: escaped UTF-16 surrogate \\u%04X has no pair", i, r)
				case r >= 0xDC00 && r <= 0xDFFF:
					return single(src, "", "invalid JSON at byte %d: escaped UTF-16 surrogate \\u%04X has no pair", i, r)
				}
				i += 5
				continue
			}
			i++
		}
	}
	return nil
}

func hex4(raw []byte, at int) (rune, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(raw[at:at+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	return rune(v), true
}
