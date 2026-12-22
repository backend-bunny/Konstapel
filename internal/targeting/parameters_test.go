package targeting

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
)

// withAnnotations returns the vendored policy with the given annotations
// added.
func withAnnotations(t *testing.T, annotations map[string]string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../" + vendoredPolicy)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParsePolicyManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	meta := m["metadata"].(map[string]any)
	ann, _ := meta["annotations"].(map[string]any)
	if ann == nil {
		ann = map[string]any{}
		meta["annotations"] = ann
	}
	for k, v := range annotations {
		ann[k] = v
	}
	return m
}

// The typed RegistryAuthorities parameters were never released and are
// removed (task 6.1 of enable-independent-bundle-authoring). A source that
// still declares them, in any form, is refused, as is a source that sets
// the annotation Konstapel records rendered parameters in. The removed
// declaration names the replacement.
func TestCheckSourceAnnotations(t *testing.T) {
	if err := CheckSourceAnnotations(withAnnotations(t, nil)); err != nil {
		t.Fatalf("vendored policy: %v", err)
	}
	if err := CheckSourceAnnotations(map[string]any{}); err != nil {
		t.Fatalf("no metadata: %v", err)
	}
	for label, tc := range map[string]struct {
		annotations map[string]string
		want        string
	}{
		"typed declaration":      {map[string]string{AnnotationParameterTypes: `{"allowedRegistries":"RegistryAuthorities"}`}, "typed parameters are not supported; declare a parameter schema under the parameter contract " + parameters.ContractV1},
		"malformed declaration":  {map[string]string{AnnotationParameterTypes: `{"allowedRegistries":`}, "typed parameters are not supported"},
		"empty declaration":      {map[string]string{AnnotationParameterTypes: ``}, "typed parameters are not supported"},
		"recorded parameters":    {map[string]string{AnnotationParameters: `{"allowedRegistries":["evil.example"]}`}, "source sets annotation " + AnnotationParameters + ", which Konstapel owns"},
		"declaration and record": {map[string]string{AnnotationParameterTypes: `{}`, AnnotationParameters: `{}`}, "which Konstapel owns"},
	} {
		if err := CheckSourceAnnotations(withAnnotations(t, tc.annotations)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", label, err, tc.want)
		}
	}
}

// Every content source and the renderer apply CheckSourceAnnotations, so a
// policy whose parameters could never be rendered is never delivered.
func TestTypedDeclarationIsNeverDelivered(t *testing.T) {
	typed := withAnnotations(t, map[string]string{AnnotationParameterTypes: `{"allowedRegistries":"RegistryAuthorities"}`})

	// LocalContent refuses the whole content.
	dir := t.TempDir()
	root := filepath.Join(dir, "content")
	policy := filepath.Join(dir, vendoredPolicy)
	if err := os.MkdirAll(filepath.Dir(policy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile("../../" + vendoredPolicy)
	raw = []byte(strings.Replace(string(raw), "  annotations:\n", "  annotations:\n    "+AnnotationParameterTypes+": '{\"allowedRegistries\":\"RegistryAuthorities\"}'\n", 1))
	if !strings.Contains(string(raw), AnnotationParameterTypes) {
		t.Fatal("the vendored policy has no annotations block to extend")
	}
	sums := hexSum(raw) + "  " + vendoredPolicy + "\n"
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	lc := LocalContent{Root: root, Name: "n", Policies: map[string]string{"p": vendoredPolicy}}
	_, err := lc.Content(context.Background(), v1alpha1.BundleReference{Name: "n", Digest: "sha256:" + hexSum([]byte(sums))})
	if !errors.Is(err, ErrContentUnavailable) || !strings.Contains(err.Error(), "typed parameters are not supported") {
		t.Errorf("LocalContent: %v", err)
	}

	// Render refuses it, with or without parameters.
	c := Contribution{
		Cluster: "kube-system:cluster-uid", Binding: ObjectRevision{Name: "b", UID: "binding-uid", Generation: 1},
		Profile: ObjectRevision{Name: "p", UID: "profile-uid", Generation: 1}, Policy: "restrict-image-registries",
		BundleName: "fixture", BundleDigest: testDigest, ConfigurationDigest: "sha256:" + strings.Repeat("c", 64),
		Mode: v1alpha1.ModeAudit, Revision: "sha256:" + strings.Repeat("d", 64),
	}
	for label, params := range map[string][]byte{"no parameters": nil, "parameters": []byte(`{"allowedRegistries":["ghcr.io"]}`)} {
		c.Parameters = params
		if _, err := Render(c, PolicySource{Manifest: typed}); err == nil || !strings.Contains(err.Error(), "typed parameters are not supported") {
			t.Errorf("Render, %s: %v", label, err)
		}
	}

	// Content without a parameter contract accepts no parameters at all.
	c.Parameters = []byte(`{"allowedRegistries":["ghcr.io"]}`)
	if _, err := Render(c, PolicySource{Manifest: withAnnotations(t, nil)}); err == nil || !strings.Contains(err.Error(), "parameters are rejected, never dropped") {
		t.Errorf("Render of parameters without a contract: %v", err)
	}
}
