package content

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

// --- removed typed parameters ----------------------------------------------

const typedName = "restrict-image-registries"

// annotatedPolicyYAML is the vendored privileged-containers policy, named
// typedName, with one more annotation.
func annotatedPolicyYAML(t *testing.T, annotation string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "content/upstream/kyverno/disallow-privileged-containers/disallow-privileged-containers.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), "name: disallow-privileged-containers", "name: "+typedName, 1)
	out := strings.Replace(s, "  annotations:\n", "  annotations:\n    "+annotation+"\n", 1)
	if out == s {
		t.Fatal("the vendored policy has no annotations block to extend")
	}
	return out
}

func typedBundle(t *testing.T, version, policyYAML string) *bundle.Archive {
	t.Helper()
	p := bundle.Policy{Name: typedName, Path: "content/policies/" + typedName + ".yaml", Checks: []bundle.Check{{RuleID: typedName, CheckID: typedName}}}
	return build(t, crafted{version: version, policies: []bundle.Policy{p},
		files: map[string]string{p.Path: policyYAML}, roles: map[string]string{p.Path: bundle.RolePolicy}})
}

// The typed RegistryAuthorities parameters were never released and are
// removed (task 6.1 of enable-independent-bundle-authoring). Format v1
// content whose policy still declares them, or sets the annotation that
// records rendered parameters, is malformed: its parameters could never be
// rendered, so the content is never served.
func TestTypedParametersAreRefused(t *testing.T) {
	t.Parallel()
	for label, archive := range map[string]*bundle.Archive{
		"typed declaration": typedBundle(t, "0.4.0", annotatedPolicyYAML(t, `compliance.erenius.io/parameter-types: '{"allowedRegistries":"RegistryAuthorities"}'`)),
		"owned annotation":  typedBundle(t, "0.4.1", annotatedPolicyYAML(t, `compliance.erenius.io/parameters: '{}'`)),
	} {
		w := newCraftedWorld(t, nil, archive)
		_, err := w.oci.Content(context.Background(), refOf(archive))
		wantClass(t, err, targeting.ContentErrorMalformed)
		if err == nil {
			t.Errorf("%s: content served", label)
		}
	}
	plain := typedBundle(t, "0.4.2", annotatedPolicyYAML(t, `example.com/note: plain`))
	w := newCraftedWorld(t, nil, plain)
	c, err := w.oci.Content(context.Background(), refOf(plain))
	if err != nil {
		t.Fatalf("content without a typed declaration: %v", err)
	}
	for _, p := range c.Bundle.Policies {
		if p.GenericParameters {
			t.Errorf("%s accepts parameters without a contract: %+v", p.Name, p)
		}
	}
}
