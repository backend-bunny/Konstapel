package parameters

import (
	"strings"
	"testing"
)

// TestInvalidUTF8Diagnostics: an error about a string or a member name
// that is not valid UTF-8 gives the parameter path and the byte offset of
// the first invalid sequence. It does not contain the value: not its
// valid part, not the bytes after the invalid sequence, and not the
// invalid bytes in an escaped form.
//
// The decoder of a parameter document refuses invalid UTF-8, but a Go
// caller can give such a value to Literal, RenderPolicy, Canonical or
// Validate directly, and a JSON decoder of a caller can replace or keep
// invalid sequences. The diagnostic does not depend on the caller.
func TestInvalidUTF8Diagnostics(t *testing.T) {
	const secret, tail = "s3cr3t-token-", "-after"
	for _, tc := range []struct {
		name   string
		v      map[string]any
		path   string
		offset string
		member bool
	}{
		{"invalid byte", map[string]any{"settings": map[string]any{"token": secret + "\xff" + tail}}, "/settings/token", "13", false},
		{"truncated sequence at the end", map[string]any{"settings": map[string]any{"token": secret + "\xc3"}}, "/settings/token", "13", false},
		{"after a valid U+FFFD", map[string]any{"list": []any{"ok", "�" + secret + "\xed\xa0\x80" + tail}}, "/list/1", "16", false},
		{"member name", map[string]any{"settings": map[string]any{secret + "\xff" + tail: true}}, "/settings", "13", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			subject, verb := "the string: it is", "the value"
			if tc.member {
				subject, verb = "a member name of the object: the name is", "the name"
			}
			want := func(action string) string {
				return "parameters " + tc.path + ": cannot " + action + " " + subject + " not valid UTF-8 at byte offset " + tc.offset + " (" + verb + " is not shown)"
			}
			check := func(what string, err error, want string) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: no error", what)
				}
				msg := err.Error()
				if want != "" && msg != want {
					t.Errorf("%s: error %q, want %q", what, msg, want)
				}
				for _, part := range []string{secret, tail, "s3cr3t", "after", `\xff`, `\xc3`, `\xed`, "\xff", "�"} {
					if strings.Contains(msg, part) {
						t.Errorf("%s: the error %q contains %q of the value", what, msg, part)
					}
				}
			}
			_, err := Literal(tc.v)
			check("Literal", err, want("render"))
			check("CheckExpression", CheckExpression(tc.v), want("render"))
			policy := policyDoc(t, renderSource)
			err = RenderPolicy(policy, tc.v)
			check("RenderPolicy", err, "")
			if !strings.Contains(err.Error(), tc.path) || !strings.Contains(err.Error(), "byte offset "+tc.offset) {
				t.Errorf("RenderPolicy: %q does not give the path and the offset", err)
			}
			_, err = Canonical(tc.v)
			check("Canonical", err, want("encode"))
		})
	}

	// Validate checks a string value against its schema.
	s := structuredLabels(t)
	err := s.Validate(map[string]any{"labels": []any{map[string]any{"key": secret + "\xff" + tail}}})
	if err == nil || !strings.Contains(err.Error(), "parameters /labels/0/key: the string is not valid UTF-8 at byte offset 13 (the value is not shown)") {
		t.Fatalf("Validate: %v", err)
	}
	if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "after") || strings.Contains(err.Error(), `\xff`) {
		t.Errorf("Validate: the error %q contains the value", err)
	}
}

func TestInvalidUTF8Offset(t *testing.T) {
	for s, want := range map[string]int{
		"":                 -1,
		"abc":              -1,
		"�":                -1,
		"\xff":             0,
		"a\xffb":           1,
		"é\xc3":            2,
		"\xed\xa0\x80":     0,
		"ok\U0001F600\x80": 6,
	} {
		if got := invalidUTF8(s); got != want {
			t.Errorf("invalidUTF8(%q) = %d, want %d", s, got, want)
		}
	}
}
