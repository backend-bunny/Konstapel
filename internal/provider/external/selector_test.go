package external_test

import (
	"slices"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/external/externaltest"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

func request(contract string, mode v1alpha1.EnforcementMode, kinds ...string) targeting.SelectionRequest {
	req := targeting.SelectionRequest{Provider: contract, Mode: mode}
	for i, k := range kinds {
		req.Checks = append(req.Checks, targeting.SelectedCheck{Name: "c" + string(rune('a'+i)), Kind: k})
	}
	return req
}

type verdictWant struct {
	reasons    []targeting.Reason // binding-level first, then per check
	delivery   bool
	registered bool
}

func reasons(v targeting.SelectionVerdict) []targeting.Reason {
	var out []targeting.Reason
	for _, e := range v.Errors {
		out = append(out, e.Reason)
	}
	return out
}

// The binding resolver's selection over the catalog (6.3, owner decision
// 2026-11-28): built-in contracts select exactly as the installed
// registry; a registered contract is judged from the registrations this
// catalog was built from, so disabling, removing or re-enabling a
// registration changes the verdict at the next resolution, and nothing
// earlier is reused.
func TestCatalogTargetingSelector(t *testing.T) {
	reg := ready(externaltest.Registration("reporting"))
	off := ready(externaltest.Registration("reporting", disabled))
	for _, c := range []struct {
		name string
		cat  *external.Catalog
		req  targeting.SelectionRequest
		want verdictWant
	}{
		{"built-in", catalog(t, reg), request(kyverno.Contract, v1alpha1.ModeDeny, kyverno.CheckKind), verdictWant{delivery: true}},
		{"built-in, another version", catalog(t, reg), request("konstapel-kyverno/v2", v1alpha1.ModeAudit, kyverno.CheckKind),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonContentUnavailable}, delivery: true}},
		{"registered and ready", catalog(t, reg), request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName), verdictWant{registered: true}},
		{"registered, disabled", catalog(t, off), request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonContentUnavailable}, registered: true}},
		{"registered, removed", catalog(t), request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonContentUnavailable}, registered: true}},
		{"registered, unready", catalog(t, externaltest.Registration("reporting")), request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonContentUnavailable}, registered: true}},
		{"registered in Deny", catalog(t, reg), request(contract, v1alpha1.ModeDeny, externaltest.CheckKindName),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonInvalidConfiguration}, registered: true}},
		{"registered with parameters", catalog(t, reg), func() targeting.SelectionRequest {
			r := request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName)
			r.Checks[0].Parameters = &apiextensionsv1.JSON{Raw: []byte(`{"max":1}`)}
			return r
		}(), verdictWant{reasons: []targeting.Reason{targeting.ReasonInvalidConfiguration}, registered: true}},
		{"registered with a built-in kind", catalog(t, reg), request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName, kyverno.CheckKind),
			verdictWant{reasons: []targeting.Reason{targeting.ReasonInvalidConfiguration}, registered: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := c.cat.TargetingSelector()(c.req)
			if got := reasons(v); !slices.Equal(got, c.want.reasons) || v.Delivery != c.want.delivery || v.Registered != c.want.registered {
				t.Fatalf("verdict %+v, want %+v", v, c.want)
			}
			for _, e := range v.Errors {
				if e.Message == "" {
					t.Errorf("an error without a message: %+v", e)
				}
			}
		})
	}

	// Without registered providers enabled, the registrations are ignored.
	c, err := external.NewCatalog(external.CatalogOptions{BuiltIn: installed.Registry(), Registrations: []v1alpha1.AssessmentProvider{*reg}, Now: catalogNow})
	if err != nil {
		t.Fatal(err)
	}
	v := c.TargetingSelector()(request(contract, v1alpha1.ModeAudit, externaltest.CheckKindName))
	if got := reasons(v); !slices.Equal(got, []targeting.Reason{targeting.ReasonContentUnavailable}) {
		t.Fatalf("disabled extension: %+v", v)
	}
}
