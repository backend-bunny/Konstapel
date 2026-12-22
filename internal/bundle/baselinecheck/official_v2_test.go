package baselinecheck_test

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// officialBaseline is the named baseline of every official format v2
// bundle (enable-independent-bundle-authoring task 6.1).
const officialBaseline = "nist-800-53-rev5-moderate"

// TestOfficialDefinitionsAreFormatV2 builds every bundles/<name>/definition.json
// that the release workflow can release, as it does, and checks that it is
// format v2 content with the NIST Moderate named baseline: the runtime
// content validation (with the registered baseline verifier) accepts it,
// the baseline maps every check, every OSCAL document of the repository
// file content/X is at content/oscal/X, and the content requires the first
// controller release that reads format v2. Released definitions
// (bundles/<name>/released) stay format v1.
func TestOfficialDefinitionsAreFormatV2(t *testing.T) {
	defs, err := filepath.Glob("../../../bundles/*/definition.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 4 {
		t.Fatalf("found %d official definitions, want 4: %v", len(defs), defs)
	}
	for _, p := range defs {
		t.Run(filepath.Base(filepath.Dir(p)), func(t *testing.T) {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			def, err := bundle.LoadDefinition(raw)
			if err != nil {
				t.Fatal(err)
			}
			def.Source.Revision = strings.Repeat("e", 40)
			a, err := bundle.Build(def, os.DirFS("../../.."), time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatal(err)
			}
			d, payload, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			if d.Format != bundle.FormatV2 {
				t.Fatalf("format %s, want %s", d.Format, bundle.FormatV2)
			}
			if d.Compatibility.Konstapel != "0.7.0" {
				t.Errorf("compatibility.konstapel %s: format v2 content needs 0.7.0, the first release that reads it", d.Compatibility.Konstapel)
			}
			if err := bundle.CheckManifestFormat(a.Manifest, d); err != nil {
				t.Fatal(err)
			}
			if err := bundle.ValidateContent(d, payload); err != nil {
				t.Fatal(err)
			}
			verified, err := baselinecheck.Verify(d, payload)
			if err != nil {
				t.Fatal(err)
			}
			if len(verified) != 1 || verified[0].Name != officialBaseline {
				t.Fatalf("baselines %+v, want only %s", verified, officialBaseline)
			}
			var policies []string
			for _, pol := range d.Policies {
				policies = append(policies, pol.Name)
			}
			slices.Sort(policies)
			if !slices.Equal(verified[0].Policies, policies) {
				t.Errorf("baseline %s maps %v, want every policy %v", officialBaseline, verified[0].Policies, policies)
			}
			for _, inc := range def.Include {
				switch inc.Role {
				case bundle.RoleComponentDefinition, bundle.RoleCatalog, bundle.RoleProfile:
					if want := "content/oscal/" + strings.TrimPrefix(inc.From, "content/"); inc.To != want {
						t.Errorf("OSCAL document %s is at %s, want %s", inc.From, inc.To, want)
					}
				}
			}
		})
	}
}

// TestOfficialDefinitionHandBreaks breaks each official format v2 definition
// in the ways only the baseline verifier can see, and the runtime content
// validation refuses every one: a check that no baseline mapping names, a
// component definition dropped from the baseline, a mapping to a control
// outside the baseline, and a statement that the resolved catalog lacks.
// The checks before the baselines are covered per bundle
// (internal/bundle/hardening_test.go, internal/hostisolation,
// internal/imagesources).
func TestOfficialDefinitionHandBreaks(t *testing.T) {
	defs, err := filepath.Glob("../../../bundles/*/definition.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range defs {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		build := func(t *testing.T, mutate func(*bundle.Definition)) (*bundle.Descriptor, fstest.MapFS) {
			t.Helper()
			def, err := bundle.LoadDefinition(raw)
			if err != nil {
				t.Fatal(err)
			}
			def.Source.Revision = strings.Repeat("e", 40)
			if mutate != nil {
				mutate(&def)
			}
			a, err := bundle.Build(def, os.DirFS("../../.."), time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
			if err != nil {
				return nil, nil // a definition the build refuses is refused
			}
			d, payload, err := bundle.Unpack(a.Layer)
			if err != nil {
				t.Fatal(err)
			}
			return d, payload
		}
		editMapping := func(t *testing.T, d *bundle.Descriptor, payload fstest.MapFS, edit func(string) string) {
			t.Helper()
			for _, m := range d.Baselines[0].Mappings {
				before := string(payload[m].Data)
				after := edit(before)
				if after != before {
					payload[m] = &fstest.MapFile{Data: []byte(after)}
					return
				}
			}
			t.Fatal("the edit changed no mapping")
		}
		t.Run(filepath.Base(filepath.Dir(p)), func(t *testing.T) {
			if d, payload := build(t, nil); d == nil || bundle.ValidateContent(d, payload) != nil {
				t.Fatal("the unbroken definition is refused")
			}
			cases := map[string]func(t *testing.T) error{
				"unmapped check": func(t *testing.T) error {
					d, payload := build(t, func(def *bundle.Definition) {
						def.Policies[0].Checks[0].RuleID += "-unmapped"
					})
					if d == nil {
						return errRefused
					}
					return bundle.ValidateContent(d, payload)
				},
				"mapping dropped from the baseline": func(t *testing.T) error {
					d, payload := build(t, func(def *bundle.Definition) {
						def.Baselines[0].Mappings = def.Baselines[0].Mappings[1:]
					})
					if d == nil {
						return errRefused
					}
					return bundle.ValidateContent(d, payload)
				},
				"control outside the baseline": func(t *testing.T) error {
					d, payload := build(t, nil)
					editMapping(t, d, payload, func(s string) string {
						return replaceFirst(s, controlID, `"control-id": "sc-24"`)
					})
					return bundle.ValidateContent(d, payload)
				},
				"statement not in the catalog": func(t *testing.T) error {
					d, payload := build(t, nil)
					editMapping(t, d, payload, func(s string) string {
						return replaceFirst(s, statementID, `"statement-id": "${1}.zz"`)
					})
					return bundle.ValidateContent(d, payload)
				},
			}
			for name, run := range cases {
				t.Run(name, func(t *testing.T) {
					if err := run(t); err == nil {
						t.Fatal("the broken definition was accepted")
					}
				})
			}
		})
	}
}

var (
	errRefused  = errors.New("refused by the build")
	controlID   = regexp.MustCompile(`"control-id": "[a-z]{2}-[0-9]+"`)
	statementID = regexp.MustCompile(`"statement-id": "([^"]+)"`)
)

// replaceFirst replaces the first match of re in s with repl (which may
// name submatches).
func replaceFirst(s string, re *regexp.Regexp, repl string) string {
	loc := re.FindStringSubmatchIndex(s)
	if loc == nil {
		return s
	}
	return s[:loc[0]] + string(re.ExpandString(nil, repl, s, loc)) + s[loc[1]:]
}
