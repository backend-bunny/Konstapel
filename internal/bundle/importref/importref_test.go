package importref

import (
	"errors"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pass@example.com/a/c.json?sig=s#f": "https://example.com/a/c.json",
		"https://token@example.com:8443/c.json":          "https://example.com:8443/c.json",
		"https://example.com/c.json":                     "https://example.com/c.json",
		"//user:pass@example.com/c.json":                 "//example.com/c.json",
		"../catalog.json?x=1#y":                          "../catalog.json",
		"#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97":          "#5f0d6b8e-3c1a-4c55-9a3e-0a1b2c3d4e97",
		"https:user:pass@example.com":                    "https:[redacted]",
		"https://user:pa ss@exa%zz/c.json":               "[unparsable reference]",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckURLHidesSecrets(t *testing.T) {
	for _, ref := range []string{
		"https://user:secret@example.com/c.json",
		"https://secret@example.com/c.json",
		"http://user:secret@example.com/c.json",
	} {
		_, err := CheckURL(ref)
		if !errors.Is(err, ErrURLCredential) {
			t.Errorf("%s: %v is not ErrURLCredential", ref, err)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error shows user information: %v", ref, err)
		}
	}
	for _, ref := range []string{"http://example.com/c.json?sig=secret", "https://exa%zz/secret"} {
		_, err := CheckURL(ref)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

// TestCheckURLRefusesQueries: a query, also an empty one, gives
// ErrURLQuery. The error does not show the query. Konstapel does not
// remove the query.
func TestCheckURLRefusesQueries(t *testing.T) {
	for _, ref := range []string{
		"https://example.com/c.json?sig=secret",
		"https://example.com/c.json?token=secret&x=1",
		"https://example.com/c.json?",
		"https://example.com/c.json?secret",
		"https://example.com/?secret",
		"https://example.com?secret",
		"https://example.com/c.json??secret",
	} {
		u, err := CheckURL(ref)
		if !errors.Is(err, ErrURLQuery) || u != nil {
			t.Errorf("%s: %v, %v is not ErrURLQuery", ref, u, err)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error shows the query: %v", ref, err)
		}
	}
	// A percent-encoded "?" is a part of the path, not a query.
	if _, err := CheckURL("https://example.com/c%3Fx.json"); err != nil {
		t.Errorf("an encoded question mark in the path: %v", err)
	}
	for _, ref := range []string{"https://user:secret@example.com/c.json?sig=secret"} {
		_, err := CheckURL(ref)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", ref, err)
		}
	}
}
