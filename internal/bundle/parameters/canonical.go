package parameters

import (
	"bytes"
	"slices"
	"strconv"
)

// Canonical returns the canonical JSON encoding of a value of the value model
// (see DecodeParameters). It is the encoding of ContractV1 for effective
// parameters, and it is stable: the same value always gives the same bytes.
//
//   - No whitespace.
//   - Object members in ascending order of the UTF-8 bytes of their names
//     (that is, Unicode code point order). This is not the UTF-16 order of
//     RFC 8785.
//   - Array items in their order. Duplicates stay.
//   - Integers in decimal, exactly, with "-" for a negative value and no
//     leading zeros, plus sign, fraction or exponent.
//   - Strings in UTF-8. Only '"', '\\' and the control characters U+0000 to
//     U+001F are escaped: \b, \t, \n, \f and \r in short form, the others as
//     \u00xx with lowercase hexadecimal digits. Nothing else is escaped.
//   - true and false.
//
// It refuses a value outside the value model, and a string or member name
// that is not valid UTF-8. That error gives the path and the byte offset of
// the first invalid sequence, not the string.
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeCanonical(&b, v, ""); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeCanonical(b *bytes.Buffer, v any, path string) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeString(b, k, path, true); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, x[k], pointer(path, k)); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e, pointer(path, strconv.Itoa(i))); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case string:
		return writeString(b, x, path, false)
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case bool:
		b.WriteString(strconv.FormatBool(x))
	default:
		return single(SourceParameters, path, "cannot encode %s: %s has no such value", article(kind(v)), ContractV1)
	}
	return nil
}

const hexDigits = "0123456789abcdef"

// writeString writes s as a canonical JSON string. name is true for a
// member name; path is then the path of the object.
func writeString(b *bytes.Buffer, s, path string, name bool) error {
	if at := invalidUTF8(s); at >= 0 {
		if name {
			return single(SourceParameters, path, "cannot encode a member name of the object: the name is not valid UTF-8 at byte offset %d (the name is not shown)", at)
		}
		return single(SourceParameters, path, "cannot encode the string: it is not valid UTF-8 at byte offset %d (the value is not shown)", at)
	}
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0xF])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return nil
}
