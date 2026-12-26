package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// SourcesVersion is the only supported version of the source configuration.
const SourcesVersion = 1

// SourcesConfigKey is the ConfigMap data key that holds the document. The
// ConfigMap lives in the controller's namespace and is writable only by
// platform administrators; it holds no secret material.
const SourcesConfigKey = "sources.yaml"

const maxSources = 256

// maxTokenRealms bounds BundleSource.TokenRealms.
const maxTokenRealms = 4

// Reference kinds for custom CA and trust-root objects.
const (
	KindConfigMap = "ConfigMap"
	KindSecret    = "Secret"
)

// Default data keys when a reference omits one.
const (
	DefaultCredentialKey = ".dockerconfigjson"
	DefaultCAKey         = "ca.crt"
	DefaultTrustRootKey  = "trusted_root.json"
	DefaultPublicKey     = "cosign.pub"
)

// ObjectRef names an object in the controller's namespace. It deliberately has
// no namespace field: a source can only reference objects the controller owns,
// never an application namespace.
type ObjectRef struct {
	// Kind is ConfigMap or Secret. It is required for CA, trust-root and
	// public-key references; a credential reference is always a Secret.
	Kind string `json:"kind,omitempty"`
	Name string `json:"name"`
	// Key is the data key; a default applies when empty.
	Key string `json:"key,omitempty"`
}

// Publisher is the central rule deciding who may publish this bundle. The
// bundle and application teams cannot supply or alter it. Exactly one signing
// method is configured; the same rule authorizes the signature and provenance.
type Publisher struct {
	// Type is "keyless" or "public-key".
	Type string `json:"type"`

	// Keyless: the exact OIDC issuer and signing identity, and an optional
	// reference to a Sigstore trusted root (default: the documented public-good
	// root pinned in the controller configuration).
	Issuer    string     `json:"issuer,omitempty"`
	Identity  string     `json:"identity,omitempty"`
	TrustRoot *ObjectRef `json:"trustRoot,omitempty"`

	// Public key: a referenced public key and its expected fingerprint.
	PublicKey      *ObjectRef `json:"publicKey,omitempty"`
	KeyFingerprint string     `json:"keyFingerprint,omitempty"`

	// Provenance constrains the attested origin for either method.
	Provenance ProvenanceRule `json:"provenance"`
}

// ProvenanceRule fixes the source repository and builder the SLSA provenance
// must name. Both are exact: no wildcards or patterns. Provenance is required
// for every publisher. The builder also selects the build record the
// provenance must carry (docs/policy-bundles.md, "Bundle provenance v1"): a
// GitHub Actions workflow builder (GitHubWorkflowBuilder) requires the
// workflow record, whose repository, path and ref must be the builder's; any
// other builder requires the builder record (its own revision) and refuses a
// workflow record.
type ProvenanceRule struct {
	SourceRepository string `json:"sourceRepository"`
	Builder          string `json:"builder"`
}

// GitHubActionsIssuer is the OIDC issuer of GitHub Actions tokens. A keyless
// rule with this issuer is a GitHub publisher. Its builder is either a GitHub
// Actions workflow builder, whose provenance carries the workflow record, or
// ProjectBuilder, whose provenance carries the builder record and whose
// identity must then be the exact identity of a GitHub Actions workflow
// (Publisher.Validate).
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// ProjectBuilder is runDetails.builder.id in the provenance that
// "konstapel bundle build" writes (buildrecord.Builder is this value). It
// identifies the build implementation, the build command itself: not a
// person, a pipeline, a publisher, a trusted signer or the official release
// workflow. Every author who uses the command writes the same value. Trust
// comes from the signer that the publisher rule names (its exact issuer and
// identity, or its key), never from this identifier. It is not a GitHub
// Actions workflow builder, so its provenance carries the builder record.
const ProjectBuilder = "https://github.com/backend-bunny/Konstapel/blob/main/docs/policy-bundles.md#build-a-bundle"

// GitHubWorkflow is a GitHub Actions workflow named by a builder ID.
type GitHubWorkflow struct {
	// Repository is https://github.com/<owner>/<repo>.
	Repository string
	// Path is .github/workflows/<file>.
	Path string
	// Ref is the fully qualified ref the workflow ran from.
	Ref string
}

var (
	githubWorkflowBuilder = regexp.MustCompile(`^(https://github\.com/[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)/(\.github/workflows/[A-Za-z0-9._-]+\.ya?ml)@(refs/[\x21-\x7e]+)$`)
)

// GitHubWorkflowBuilder reports whether a provenance builder ID names a
// GitHub Actions workflow on github.com, in the form of the workflow's keyless
// certificate identity: https://github.com/<owner>/<repo>/.github/workflows/
// <file>@<ref>. Only such a builder requires (and allows) the workflow record.
func GitHubWorkflowBuilder(id string) (GitHubWorkflow, bool) {
	m := githubWorkflowBuilder.FindStringSubmatch(id)
	if m == nil || strings.Contains(m[1], "/../") || strings.HasSuffix(m[1], "/..") || strings.HasSuffix(m[1], "/.") {
		return GitHubWorkflow{}, false
	}
	return GitHubWorkflow{Repository: m[1], Path: m[2], Ref: m[3]}, true
}

// BundleSource maps one bundle name to one exact OCI repository and its trust.
type BundleSource struct {
	// Name is the logical bundle name, as in ComplianceProfile.spec.bundle.name.
	Name string `json:"name"`
	// Repository is host[:port]/path with no scheme, tag or digest. A mirror
	// replaces this value; the pinned digest and publisher rule do not change.
	Repository string `json:"repository"`
	// CredentialSecret references a dockerconfigjson Secret in the controller
	// namespace. Omit it for an anonymous repository.
	CredentialSecret *ObjectRef `json:"credentialSecret,omitempty"`
	// CA references additional trusted roots for the registry's TLS. TLS
	// verification is never disabled.
	CA *ObjectRef `json:"ca,omitempty"`
	// TokenRealms lists the https origins (https://host[:port], no path) of
	// bearer token services on another origin than the registry that may
	// receive this source's credential, such as https://auth.docker.io for
	// Docker Hub. Each is an exact origin: no wildcards, IP addresses or
	// localhost. A token realm on the registry's own origin needs no entry;
	// any other realm never receives the credential.
	TokenRealms []string  `json:"tokenRealms,omitempty"`
	Publisher   Publisher `json:"publisher"`
}

// Sources is the versioned central configuration document.
type Sources struct {
	Version int            `json:"version"`
	Sources []BundleSource `json:"sources"`
}

var (
	// sourceNamePattern is the ComplianceProfile.spec.bundle.name pattern, so
	// every name a profile can carry can be configured (or reported missing).
	sourceNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	objectNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	dataKeyPattern    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
	repoPathPattern   = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	hostPattern       = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?)(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*(:[0-9]{1,5})?$`)
	fingerprintPat    = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

// ValidateRepository checks a repository reference: host[:port]/path only. A
// tag or digest embedded here would let a source select content on its own,
// bypassing the profile's pinned digest, so both are rejected.
func ValidateRepository(repo string) error {
	switch {
	case repo == "" || len(repo) > 255:
		return fmt.Errorf("repository %q must be 1-255 characters", repo)
	case strings.Contains(repo, "://"):
		return fmt.Errorf("repository %q must not include a scheme; TLS is always used", repo)
	case strings.Contains(repo, "@"):
		return fmt.Errorf("repository %q must not embed a digest; the profile pins it", repo)
	case strings.ContainsAny(repo, " \t\n?#\\"):
		return fmt.Errorf("repository %q contains illegal characters", repo)
	}
	host, path, ok := strings.Cut(repo, "/")
	if !ok {
		return fmt.Errorf("repository %q must be host[:port]/path", repo)
	}
	if isDockerHubAlias(host) {
		return fmt.Errorf("repository %q uses Docker Hub alias %q, which is not supported: "+
			"write the repository as registry-1.docker.io/<namespace>/<name> (Docker Hub's registry host; "+
			"list its token realm https://auth.docker.io in tokenRealms) and give the credential Secret "+
			"(dockerconfigjson) an `auths` entry for registry-1.docker.io, not Docker's usual "+
			"https://index.docker.io/v1/ key; identities and credential lookups are never rewritten", repo, host)
	}
	if strings.Contains(path, ":") {
		return fmt.Errorf("repository %q must not embed a tag; the profile pins the digest", repo)
	}
	if !hostPattern.MatchString(host) {
		return fmt.Errorf("repository %q has an invalid registry host %q", repo, host)
	}
	if !repoPathPattern.MatchString(path) {
		return fmt.Errorf("repository %q has an invalid path %q (lowercase OCI name components only)", repo, path)
	}
	return nil
}

// dockerHubAliases are hosts that name Docker Hub but are not its registry API
// host (registry-1.docker.io). They are rejected so that a registry identity and
// its credential lookup stay unambiguous; nothing is rewritten.
var dockerHubAliases = map[string]bool{
	"docker.io":               true,
	"index.docker.io":         true,
	"registry.hub.docker.com": true,
	"registry.docker.io":      true,
	"hub.docker.com":          true,
}

func isDockerHubAlias(host string) bool {
	h, _, _ := strings.Cut(strings.ToLower(host), ":")
	return dockerHubAliases[strings.TrimSuffix(h, ".")]
}

func validateRef(what string, r *ObjectRef, kinds ...string) error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(what+": "+format, a...)) }
	if !objectNamePattern.MatchString(r.Name) {
		fail("name %q must be a DNS-1123 object name", r.Name)
	}
	if r.Key != "" && !dataKeyPattern.MatchString(r.Key) {
		fail("key %q is not a valid data key", r.Key)
	}
	allowed := false
	for _, k := range kinds {
		allowed = allowed || r.Kind == k
	}
	if !allowed {
		fail("kind %q must be one of %s", r.Kind, strings.Join(kinds, ", "))
	}
	return errors.Join(errs...)
}

func noWildcards(what, v string) error {
	if strings.ContainsAny(v, "*?[]{}()|^$\\") || strings.TrimSpace(v) != v || v == "" {
		return fmt.Errorf("%s %q must be an exact value: no wildcards, patterns or surrounding space", what, v)
	}
	return nil
}

func httpsURL(what, v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s %q must be a plain https URL", what, v)
	}
	return nil
}

// ParseTokenRealm checks one BundleSource.TokenRealms entry and returns its
// canonical origin ("https://host" or "https://host:port", with the default
// port omitted). The entry must be exactly an https origin: lowercase, no
// userinfo, path (not even "/"), query or fragment, a DNS host name rather
// than an IP address or localhost, and a port in 1-65535 if one is given.
func ParseTokenRealm(v string) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("token realm %q %s", v, why)
	}
	rest, ok := strings.CutPrefix(v, "https://")
	if !ok {
		return bad("must be an https origin (https://host[:port])")
	}
	if rest == "" || strings.ContainsAny(rest, "/?#@\\%*[] \t\r\n") {
		return bad("must be an https origin (https://host[:port]) without userinfo, path, query, fragment or wildcards")
	}
	if !hostPattern.MatchString(rest) {
		return bad("must name a lowercase DNS host")
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host != rest || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return bad("must be an https origin (https://host[:port])")
	}
	host, port := u.Hostname(), u.Port()
	// hostPattern admits no IPv6 literal; a numeric last label is an IPv4
	// address (or a form of one that resolvers accept).
	labels := strings.Split(host, ".")
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return bad("must name a DNS host, not an IP address")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return bad("must not be localhost")
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.HasPrefix(port, "0") {
			return bad("has an invalid port")
		}
		if n == 443 {
			return "https://" + host, nil
		}
	}
	return "https://" + rest, nil
}

// Validate checks one publisher rule.
func (p Publisher) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	switch p.Type {
	case SignerKeyless:
		if err := httpsURL("publisher.issuer", p.Issuer); err != nil {
			errs = append(errs, err)
		}
		if err := noWildcards("publisher.issuer", p.Issuer); err != nil {
			errs = append(errs, err)
		}
		if err := noWildcards("publisher.identity", p.Identity); err != nil {
			errs = append(errs, err)
		}
		// A GitHub publisher signs in a GitHub Actions workflow. Its rule
		// names that workflow as the builder, and the provenance carries the
		// workflow record of exactly that workflow. Or the rule names
		// ProjectBuilder: an author signs the provenance that "konstapel
		// bundle build" wrote (builder record) in the author's own workflow.
		// Then only the identity pins the workflow, so it must be the exact
		// keyless identity of one GitHub Actions workflow. No other builder
		// is accepted with this issuer, and no identity is implied.
		if p.Issuer == GitHubActionsIssuer {
			_, workflowBuilder := GitHubWorkflowBuilder(p.Provenance.Builder)
			switch {
			case workflowBuilder:
			case p.Provenance.Builder == ProjectBuilder:
				if _, ok := GitHubWorkflowBuilder(p.Identity); !ok {
					fail("publisher.identity %q: a keyless rule with issuer %s and the project builder needs the exact identity of a GitHub Actions workflow (https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>)", p.Identity, GitHubActionsIssuer)
				}
			default:
				fail("publisher.provenance.builder %q: a keyless rule with issuer %s needs a GitHub Actions workflow builder (https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>) or the project builder %s", p.Provenance.Builder, GitHubActionsIssuer, ProjectBuilder)
			}
		}
		if p.PublicKey != nil || p.KeyFingerprint != "" {
			fail("a keyless publisher must not set publicKey or keyFingerprint")
		}
		if p.TrustRoot != nil {
			if err := validateRef("publisher.trustRoot", p.TrustRoot, KindConfigMap, KindSecret); err != nil {
				errs = append(errs, err)
			}
		}
	case SignerPublicKey:
		if p.PublicKey == nil {
			fail("a public-key publisher needs publisher.publicKey")
		} else if err := validateRef("publisher.publicKey", p.PublicKey, KindConfigMap, KindSecret); err != nil {
			errs = append(errs, err)
		}
		if !fingerprintPat.MatchString(p.KeyFingerprint) {
			fail("publisher.keyFingerprint %q must be a lowercase SHA-256 hex fingerprint", p.KeyFingerprint)
		}
		if p.Issuer != "" || p.Identity != "" || p.TrustRoot != nil {
			fail("a public-key publisher must not set issuer, identity or trustRoot")
		}
	default:
		fail("publisher.type %q must be %q or %q", p.Type, SignerKeyless, SignerPublicKey)
	}
	if err := httpsURL("publisher.provenance.sourceRepository", p.Provenance.SourceRepository); err != nil {
		errs = append(errs, err)
	}
	if err := noWildcards("publisher.provenance.builder", p.Provenance.Builder); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Validate checks a single source entry.
func (s BundleSource) Validate() error {
	var errs []error
	fail := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf("source %q: "+format, append([]any{s.Name}, a...)...))
	}
	if !sourceNamePattern.MatchString(s.Name) || len(s.Name) > 253 {
		fail("name must match the profile bundle name pattern")
	}
	if err := ValidateRepository(s.Repository); err != nil {
		fail("%v", err)
	}
	if s.CredentialSecret != nil {
		c := *s.CredentialSecret
		if c.Kind != "" && c.Kind != KindSecret {
			fail("credentialSecret must be a Secret, not a %s", c.Kind)
		}
		c.Kind = KindSecret
		if err := validateRef("credentialSecret", &c, KindSecret); err != nil {
			fail("%v", err)
		}
	}
	if s.CA != nil {
		if err := validateRef("ca", s.CA, KindConfigMap, KindSecret); err != nil {
			fail("%v", err)
		}
	}
	if len(s.TokenRealms) > maxTokenRealms {
		fail("more than %d tokenRealms", maxTokenRealms)
	}
	host, _, _ := strings.Cut(s.Repository, "/")
	seen := map[string]bool{}
	for _, r := range s.TokenRealms {
		o, err := ParseTokenRealm(r)
		switch {
		case err != nil:
			fail("%v", err)
		case seen[o]:
			fail("token realm %q is listed more than once", r)
		case o == "https://"+strings.TrimSuffix(host, ":443"):
			fail("token realm %q is the registry's own origin, which needs no entry", r)
		}
		seen[o] = true
	}
	if err := s.Publisher.Validate(); err != nil {
		fail("%v", err)
	}
	return errors.Join(errs...)
}

// Validate checks the whole document: a supported version, valid entries, and
// no duplicate names. A repository may serve more than one name only if each
// has its own entry; duplicate names are never merged.
func (c Sources) Validate() error {
	var errs []error
	if c.Version != SourcesVersion {
		errs = append(errs, fmt.Errorf("version %d is unsupported: want %d", c.Version, SourcesVersion))
	}
	if len(c.Sources) > maxSources {
		errs = append(errs, fmt.Errorf("more than %d sources", maxSources))
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if seen[s.Name] {
			errs = append(errs, fmt.Errorf("duplicate source name %q", s.Name))
		}
		seen[s.Name] = true
		if err := s.Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ErrUnconfigured reports a bundle name with no configured source. Resolution
// of such a bundle is unavailable; there is no default registry.
var ErrUnconfigured = errors.New("no source is configured for the bundle")

// Select returns the source for a profile's bundle name. There is no prefix
// matching and no fallback: an unknown name is unresolved.
func (c Sources) Select(name string) (BundleSource, error) {
	for _, s := range c.Sources {
		if s.Name == name {
			return s, nil
		}
	}
	return BundleSource{}, fmt.Errorf("%w: %q", ErrUnconfigured, name)
}

// CheckPayload requires the fetched bundle's own name to be the name the
// profile asked for, so a source cannot answer with a different bundle.
func (s BundleSource) CheckPayload(d *Descriptor) error {
	if d.Name != s.Name {
		return fmt.Errorf("source %q returned a bundle named %q: the payload name must equal the requested name", s.Name, d.Name)
	}
	return nil
}

// CheckPublisher requires the verified provenance to name exactly the source
// repository and builder the rule allows.
func (s BundleSource) CheckPublisher(p Provenance) error {
	r := s.Publisher.Provenance
	if p.Repository != r.SourceRepository || p.Builder != r.Builder {
		return fmt.Errorf("source %q: provenance names repository %q and builder %q, but the publisher rule allows %q and %q",
			s.Name, p.Repository, p.Builder, r.SourceRepository, r.Builder)
	}
	return nil
}

// ParseSources decodes a sources document strictly (unknown fields, repeated
// keys and trailing documents are rejected) and validates it. Credentials,
// private keys and inline key material do not belong here and are rejected.
func ParseSources(raw []byte) (Sources, error) {
	var c Sources
	for _, marker := range [][]byte{[]byte("-----BEGIN"), []byte(`"auths"`), []byte("auths:")} {
		if bytes.Contains(raw, marker) {
			return c, errors.New("sources: key material and credentials belong in referenced Secrets, not in this ConfigMap")
		}
	}
	if err := yaml.UnmarshalStrict(raw, &c); err != nil {
		return Sources{}, fmt.Errorf("sources: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Sources{}, err
	}
	sort.Slice(c.Sources, func(i, j int) bool { return c.Sources[i].Name < c.Sources[j].Name })
	return c, nil
}

// ParseConfigMapData extracts and parses the document from a ConfigMap's data.
// Any other key is rejected, so an unexpected entry is never silently ignored.
func ParseConfigMapData(data map[string]string) (Sources, error) {
	raw, ok := data[SourcesConfigKey]
	if !ok {
		return Sources{}, fmt.Errorf("sources ConfigMap has no %q key", SourcesConfigKey)
	}
	for k := range data {
		if k != SourcesConfigKey {
			return Sources{}, fmt.Errorf("sources ConfigMap has unexpected key %q", k)
		}
	}
	return ParseSources([]byte(raw))
}
