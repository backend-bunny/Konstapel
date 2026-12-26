package parameters

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Source names what an Error is about.
type Source string

const (
	// SourceSchema is a parameter schema document.
	SourceSchema Source = "parameter schema"
	// SourceParameters is a parameter document or value.
	SourceParameters Source = "parameters"
)

// Issue is one problem at one location. Path is a JSON Pointer (RFC 6901)
// into the schema document or into the parameter value; "" is the root.
type Issue struct {
	Path    string
	Message string
}

// Error reports every problem found, up to MaxIssues, in a deterministic
// order. Omitted is true when the check stopped at MaxIssues.
type Error struct {
	Source  Source
	Issues  []Issue
	Omitted bool
}

func (e *Error) Error() string {
	var b strings.Builder
	for i, is := range e.Issues {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(string(e.Source))
		b.WriteByte(' ')
		b.WriteString(DisplayPath(is.Path))
		b.WriteString(": ")
		b.WriteString(is.Message)
	}
	if e.Omitted {
		fmt.Fprintf(&b, "\n%s: more than %d problems; fix these and check again", e.Source, MaxIssues)
	}
	return b.String()
}

// DisplayPath writes a JSON Pointer for a message: the root is "(root)".
func DisplayPath(p string) string {
	if p == "" {
		return "(root)"
	}
	return p
}

// issues collects problems up to MaxIssues. full reports that the limit is
// reached, so that a traversal can stop.
type issues struct {
	source  Source
	list    []Issue
	omitted bool
}

func (s *issues) add(path, format string, a ...any) {
	if len(s.list) >= MaxIssues {
		s.omitted = true
		return
	}
	s.list = append(s.list, Issue{Path: path, Message: fmt.Sprintf(format, a...)})
}

func (s *issues) full() bool { return len(s.list) >= MaxIssues }

func (s *issues) err() error {
	if len(s.list) == 0 {
		return nil
	}
	return &Error{Source: s.source, Issues: s.list, Omitted: s.omitted}
}

// single is an Error with one issue.
func single(src Source, path, format string, a ...any) error {
	return &Error{Source: src, Issues: []Issue{{Path: path, Message: fmt.Sprintf(format, a...)}}}
}

// pointer appends one reference token to a JSON Pointer.
func pointer(base, token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	return base + "/" + token
}

// invalidUTF8 returns the byte offset of the first invalid UTF-8 sequence
// of s, or -1 when s is valid UTF-8. A message about invalid UTF-8 gives
// this offset and the path, never the string: the value can be a secret,
// and its bytes are not text.
func invalidUTF8(s string) int {
	for i, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				return i
			}
		}
	}
	return -1
}

// maxQuoted bounds the bytes of a value that a message repeats.
const maxQuoted = 64

// quote writes a string for a message, shortened at a rune boundary.
func quote(s string) string {
	if len(s) <= maxQuoted {
		return fmt.Sprintf("%q", s)
	}
	cut := maxQuoted
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%q...", s[:cut])
}

// show writes a value of the value model for a message.
func show(v any) string {
	switch x := v.(type) {
	case string:
		return quote(x)
	case int64:
		return fmt.Sprint(x)
	case bool:
		return fmt.Sprint(x)
	case map[string]any:
		return "an object"
	case []any:
		return "an array"
	}
	return fmt.Sprintf("an unsupported %T", v)
}

// kind names the JSON type of a value of the value model.
func kind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case int64:
		return "integer"
	case bool:
		return "boolean"
	case nil:
		return "null"
	}
	return fmt.Sprintf("unsupported Go type %T", v)
}
