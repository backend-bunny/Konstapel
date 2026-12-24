package targeting

import (
	"errors"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// The Kyverno CEL expression limit (owner decision 2026-12-24): the
// resolver (and so the binding, the profile status, profile generation and
// the preview), EffectiveParameters and Render refuse the same parameters
// with the same parameters.ExpressionTooLargeError text: the policy, the
// reserved variable, the rendered size and the limit, never a value.

// stringsSchema accepts up to 256 strings of up to 4096 bytes.
const stringsSchema = `{"type":"object","additionalProperties":false,"properties":{"v":{"type":"array","maxItems":256,"items":{"type":"string"}}}}`

// valueMarker is a parameter value that no error may contain.
const valueMarker = "CANARY-5f0b2c91-param-value"

// tooLargeParams are valid parameters (54007 bytes of canonical JSON)
// whose expression has tooLargeSize characters: 200 strings of the marker
// and 120 "é" (each "é" is é).
func tooLargeParams() string {
	items := make([]string, 200)
	for i := range items {
		items[i] = `"` + valueMarker + strings.Repeat("é", 120) + `"`
	}
	return `{"v":[` + strings.Join(items, ",") + `]}`
}

const tooLargeSize = 11 + 200*(2+len(valueMarker)+6*120) + 2*199 + 3

// sizedParams are valid parameters whose expression has exactly size
// characters: m strings of 600 "é" (3602 characters each) and one ASCII
// string that fills the rest. `{"v": dyn([` and `])}` are 14 characters.
func sizedParams(t *testing.T, size int) string {
	t.Helper()
	m := (size - 16 - 100) / 3604
	pad := size - 16 - 3604*m
	if pad < 0 || pad > 4096 {
		t.Fatalf("no parameters of %d characters", size)
	}
	items := make([]string, 0, m+1)
	for range m {
		items = append(items, `"`+strings.Repeat("é", 600)+`"`)
	}
	items = append(items, `"`+strings.Repeat("x", pad)+`"`)
	return `{"v":[` + strings.Join(items, ",") + `]}`
}

func tooLargeText(size int) string {
	return (&parameters.ExpressionTooLargeError{Policy: "require-labels", Size: size, Limit: parameters.MaxExpressionSize}).Error()
}

func stringsSource(t *testing.T) PolicySource {
	t.Helper()
	src := paramsSource(t)
	src.ParameterSchema = []byte(stringsSchema)
	return src
}

func TestExpressionLimitIsOneError(t *testing.T) {
	b := genericBundle(t, []byte(stringsSchema))
	for _, tc := range []struct {
		name, params string
		size         int
	}{
		{"limit-1", sizedParams(t, parameters.MaxExpressionSize-1), parameters.MaxExpressionSize - 1},
		{"limit", sizedParams(t, parameters.MaxExpressionSize), parameters.MaxExpressionSize},
		{"limit+1", sizedParams(t, parameters.MaxExpressionSize+1), parameters.MaxExpressionSize + 1},
		{"escapes", tooLargeParams(), tooLargeSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			canonical := effectiveParameters(t, []byte(stringsSchema), tc.params)
			if len(canonical) > parameters.MaxParameterBytes {
				t.Fatalf("%d bytes of canonical JSON", len(canonical))
			}
			p := baselineProfile("custom", labelsPolicy(tc.params), v1alpha1.ProfilePolicy{Name: "p2"})
			br := resolveOne(b, p, nil)
			_, effErr := EffectiveParameters(b.Policies[0], labelsPolicy(tc.params))
			c := paramsContribution(t, "")
			c.Parameters = canonical
			obj, renderErr := Render(c, stringsSource(t))

			if tc.size <= parameters.MaxExpressionSize {
				if len(br.Errors) != 0 || len(br.Contributions) != 2 || effErr != nil || renderErr != nil {
					t.Fatalf("refused: %+v %v %v", br.Errors, effErr, renderErr)
				}
				if got := variableExpression(t, obj.Object, parameters.ParamsVariable); len(got) != tc.size {
					t.Fatalf("expression of %d characters, want %d", len(got), tc.size)
				}
				return
			}
			want := tooLargeText(tc.size)
			if got := contributedPolicies(br); len(got) != 1 || got[0] != "p2" {
				t.Fatalf("contributions %v: only the policy with too large parameters is rejected", got)
			}
			if len(br.Errors) != 1 || br.Errors[0].Reason != ReasonInvalidConfiguration || br.Errors[0].Policy != "require-labels" ||
				br.Errors[0].Message != want {
				t.Fatalf("resolver %+v\nwant %s", br.Errors, want)
			}
			for name, err := range map[string]error{"EffectiveParameters": effErr, "Render": renderErr} {
				var e *parameters.ExpressionTooLargeError
				if !errors.As(err, &e) || err.Error() != want || e.Size != tc.size || e.Limit != parameters.MaxExpressionSize {
					t.Fatalf("%s: %v\nwant %s", name, err, want)
				}
			}
			for _, msg := range []string{br.Errors[0].Message, effErr.Error(), renderErr.Error()} {
				if strings.Contains(msg, valueMarker[:8]) || strings.Contains(msg, "dyn(") || strings.Contains(msg, "é") {
					t.Fatalf("the error shows a value: %s", msg)
				}
			}
		})
	}
}
