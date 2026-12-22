package targeting

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// This file is the content seam. Delivery needs, for a pinned bundle
// reference, the bundle's policy metadata and each policy's source manifest.
// LocalContent serves the repository's vendored content/ tree.
// add-policy-bundle-distribution supplies the verified OCI implementation
// behind the same interface; it owns transport, trust and caching, and
// targeting keeps rendering, names and revisions.

// ErrContentUnavailable means no verified content matches the pinned
// reference. The resolver reports it as ReasonContentUnavailable.
var ErrContentUnavailable = errors.New("content unavailable")

// ContentSource returns verified content for a pinned bundle reference.
type ContentSource interface {
	Content(ctx context.Context, ref v1alpha1.BundleReference) (*Content, error)
}

// Content is verified, immutable bundle content.
type Content struct {
	Bundle   Bundle
	Policies map[string]PolicySource
}

// PolicySource is one logical policy's source manifest.
type PolicySource struct {
	// Manifest is the unmodified source policy document.
	Manifest map[string]any
	// SourceDigest is the sha256 of the source file bytes.
	SourceDigest string
	// ParametersValidated is true when the content source declares a
	// parameter contract for the policy: ParameterSchema then holds its
	// schema, and nil means the policy accepts no parameters. Sources that
	// declare no contract (LocalContent) leave it false; parameters for their
	// policies are governed by BundlePolicy.GenericParameters alone, which
	// is false there, so they are rejected.
	ParametersValidated bool
	// ParameterSchema is the policy's verified JSON Schema for profile
	// parameters, when ParametersValidated is true and the policy declares one.
	ParameterSchema []byte
	// ParameterContract is the generic parameter contract that the content
	// declares for the policy (parameters.ContractV1, the parameterContract
	// of a format v2 descriptor), or empty for content without it. Under
	// the contract, Render renders the effective parameters as
	// variables.params (parameters.RenderPolicy) and never typed
	// parameters; ParameterSchema is then a schema of the contract, and nil
	// means the policy accepts no parameters. OCIContent sets it for
	// format v2 content; LocalContent never does.
	ParameterContract string
	// Resources are the resources a reporting-only check definition expects
	// evidence for, from verified content: the host derives a run's
	// expected inventory from them. Empty for engine policies.
	Resources []schema.GroupVersionResource
}

// ContentErrorClass is a bounded, credential-free classification of why a
// content source could not serve a pinned reference.
type ContentErrorClass string

// Content error classes. Every class means ErrContentUnavailable.
const (
	// ContentErrorUnresolved: the reference could not be resolved for a
	// reason not covered by another class (an invalid request, for example).
	ContentErrorUnresolved ContentErrorClass = "Unresolved"
	// ContentErrorConfig: no usable source configuration for the bundle name.
	ContentErrorConfig ContentErrorClass = "Config"
	// ContentErrorContentUnavailable: the content is not cached and could
	// not be retrieved.
	ContentErrorContentUnavailable ContentErrorClass = "ContentUnavailable"
	// ContentErrorProofUnavailable: the verification evidence is not
	// retained and could not be retrieved.
	ContentErrorProofUnavailable ContentErrorClass = "ProofUnavailable"
	// ContentErrorUntrusted: the content does not satisfy current trust.
	ContentErrorUntrusted ContentErrorClass = "Untrusted"
	// ContentErrorIncompatible: the content does not match the running
	// controller or the installed provider.
	ContentErrorIncompatible ContentErrorClass = "Incompatible"
	// ContentErrorStale: the configuration changed during resolution; retry.
	ContentErrorStale ContentErrorClass = "Stale"
	// ContentErrorCapacity: pinned content leaves no room in the cache.
	ContentErrorCapacity ContentErrorClass = "Capacity"
	// ContentErrorDigestMismatch: what resolved is not exactly the pinned
	// name and digest. Content is never substituted.
	ContentErrorDigestMismatch ContentErrorClass = "DigestMismatch"
	// ContentErrorMalformed: verified content cannot be read as policies.
	ContentErrorMalformed ContentErrorClass = "Malformed"
)

// ContentError is an ErrContentUnavailable with a detailed class, so status
// can explain the failure while every caller that tests
// errors.Is(err, ErrContentUnavailable) keeps working. Detail is bounded and
// never contains credentials. Err, when set, is the classification sentinel
// of the producing package (not the raw cause), for errors.Is.
type ContentError struct {
	Class  ContentErrorClass
	Detail string
	Err    error
}

func (e *ContentError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("%v: %s", ErrContentUnavailable, e.Class)
	}
	return fmt.Sprintf("%v: %s: %s", ErrContentUnavailable, e.Class, e.Detail)
}

// Is makes every ContentError an ErrContentUnavailable.
func (e *ContentError) Is(target error) bool { return target == ErrContentUnavailable }

// Unwrap returns the classification sentinel, if any.
func (e *ContentError) Unwrap() error { return e.Err }

// ContentErrorClassOf returns the class of a content error, or "" when err
// carries none (for example a LocalContent error).
func ContentErrorClassOf(err error) ContentErrorClass {
	var ce *ContentError
	if errors.As(err, &ce) {
		return ce.Class
	}
	return ""
}

// ScopeFunc reports whether a resource is namespaced. known is false when
// the resource is not recognised; unknown resources are never targeted.
type ScopeFunc func(group, resource string) (namespaced, known bool)

// StandardWorkloadScopes recognises the built-in namespaced workload resources.
// The controller can supply a discovery-backed ScopeFunc instead.
func StandardWorkloadScopes(group, resource string) (namespaced, known bool) {
	switch group + "/" + resource {
	case "/pods", "/pods/ephemeralcontainers", "/replicationcontrollers",
		"apps/deployments", "apps/daemonsets", "apps/statefulsets", "apps/replicasets",
		"batch/jobs", "batch/cronjobs":
		return true, true
	}
	return false, false
}

// LocalContent serves one bundle from a directory verified by its SHA256SUMS.
// The bundle digest is the sha256 of the SHA256SUMS file. Every listed file
// is checked on each call, so the digest covers all of them.
type LocalContent struct {
	// Root contains SHA256SUMS; paths in it are relative to Root's parent,
	// matching the repository's content/SHA256SUMS layout.
	Root string
	Name string
	// Policies maps logical policy names to manifest paths listed in SHA256SUMS.
	Policies map[string]string
	Scope    ScopeFunc
	// Baselines, when set, returns the named baselines of the tree whose
	// SHA256SUMS hashes to digest, each with the logical policies that it
	// maps. Content calls it after every listed file is verified. The
	// caller supplies the verified reader (internal/bundle/vendored through
	// content.Vendored); targeting never reads a mapping itself. Nil means
	// that the tree declares no named baselines.
	Baselines func(digest string) ([]BundleBaseline, error)
}

// Content implements ContentSource.
func (l LocalContent) Content(_ context.Context, ref v1alpha1.BundleReference) (*Content, error) {
	sums, err := os.ReadFile(filepath.Join(l.Root, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrContentUnavailable, err)
	}
	digest := "sha256:" + hexSum(sums)
	if ref.Name != l.Name || ref.Digest != digest {
		return nil, fmt.Errorf("%w: %s@%s is not served here (have %s@%s)", ErrContentUnavailable, ref.Name, ref.Digest, l.Name, digest)
	}
	base := filepath.Dir(l.Root)
	listed := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		sum, path, ok := strings.Cut(sc.Text(), "  ")
		if !ok {
			return nil, fmt.Errorf("%w: malformed SHA256SUMS line %q", ErrContentUnavailable, sc.Text())
		}
		b, err := os.ReadFile(filepath.Join(base, path))
		if err != nil || hexSum(b) != sum {
			return nil, fmt.Errorf("%w: %s does not match SHA256SUMS", ErrContentUnavailable, path)
		}
		listed[path] = sum
	}
	scope := l.Scope
	if scope == nil {
		scope = StandardWorkloadScopes
	}
	c := &Content{Bundle: Bundle{Name: l.Name, Digest: digest}, Policies: map[string]PolicySource{}}
	for name, path := range l.Policies {
		sum, ok := listed[path]
		if !ok {
			return nil, fmt.Errorf("%w: policy %s at %s is not covered by SHA256SUMS", ErrContentUnavailable, name, path)
		}
		raw, _ := os.ReadFile(filepath.Join(base, path))
		m, err := ParsePolicyManifest(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: policy %s: %v", ErrContentUnavailable, name, err)
		}
		s, err := PolicyScopeOf(m, scope)
		if err != nil {
			return nil, fmt.Errorf("%w: policy %s: %v", ErrContentUnavailable, name, err)
		}
		if err := CheckSourceAnnotations(m); err != nil {
			return nil, fmt.Errorf("%w: policy %s: %v", ErrContentUnavailable, name, err)
		}
		c.Bundle.Policies = append(c.Bundle.Policies, BundlePolicy{Name: name, Scope: s})
		c.Policies[name] = PolicySource{Manifest: m, SourceDigest: "sha256:" + sum}
	}
	if l.Baselines != nil {
		bls, err := l.Baselines(digest)
		if err != nil {
			return nil, fmt.Errorf("%w: named baselines: %v", ErrContentUnavailable, err)
		}
		c.Bundle.Baselines = cloneBaselines(bls)
	}
	return c, nil
}

// ParsePolicyManifest decodes a policy source file into the document that
// PolicyScopeOf classifies and Render renders. Every content source uses it,
// so the same bytes always produce the same manifest.
func ParsePolicyManifest(raw []byte) (map[string]any, error) {
	var m map[string]any
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// PolicyScopeOf classifies a source policy: Namespaced only if it is a
// policies.kyverno.io/v1 ValidatingPolicy whose every matched resource is a
// known namespaced resource. Otherwise the policy cannot be namespace-targeted.
func PolicyScopeOf(m map[string]any, scope ScopeFunc) (PolicyScope, error) {
	if m["apiVersion"] != "policies.kyverno.io/v1" || m["kind"] != "ValidatingPolicy" {
		return "", fmt.Errorf("unsupported policy type %v/%v", m["apiVersion"], m["kind"])
	}
	mc, _ := nested(m, "spec", "matchConstraints").(map[string]any)
	rules, _ := mc["resourceRules"].([]any)
	if len(rules) == 0 {
		return ScopeCluster, nil
	}
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		groups, _ := rule["apiGroups"].([]any)
		resources, _ := rule["resources"].([]any)
		if len(groups) == 0 || len(resources) == 0 {
			return ScopeCluster, nil
		}
		for _, g := range groups {
			for _, res := range resources {
				gs, _ := g.(string)
				rs, _ := res.(string)
				if namespaced, known := scope(gs, rs); !namespaced || !known {
					return ScopeCluster, nil
				}
			}
		}
	}
	return ScopeNamespaced, nil
}

func nested(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
