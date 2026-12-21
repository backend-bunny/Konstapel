// Package bundle defines Konstapel's policy bundle payload contract: the
// versioned bundle.json descriptor, its file inventory, and the OCI manifest
// shape that carries it. OCI supplies distribution and OSCAL supplies the
// compliance document formats; the payload layout is a Konstapel contract.
//
// The enclosing OCI digest authenticates bundle.json, so the descriptor never
// carries a checksum of itself.
package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	// FormatV1 is the descriptor format that Build writes. Runtime readers
	// accept it (RuntimeFormats).
	FormatV1 = "konstapel.policy.bundle/v1"
	// FormatV2 is the descriptor format with named baselines and the
	// generic parameter contract (enable-independent-bundle-authoring,
	// docs/policy-bundles.md "Format versions"). ParseDescriptorV2 is its
	// strict parser. Runtime readers accept it (RuntimeFormats) because
	// profiles select its baselines (task 3.2). No release reads or writes
	// it.
	FormatV2 = "konstapel.policy.bundle/v2"
	// DescriptorPath is the fixed location of the descriptor in the archive.
	DescriptorPath = "bundle.json"
	// ArtifactType is the OCI artifact type of a format v1 bundle manifest.
	ArtifactType = "application/vnd.konstapel.policy.bundle.v1+json"
	// ArtifactTypeV2 is the manifest artifact type of a format v2 bundle,
	// so that a reader of v1 refuses it by artifact type before it reads
	// the descriptor. The standalone "konstapel bundle build" writes it
	// (task 5.2).
	ArtifactTypeV2 = "application/vnd.konstapel.policy.bundle.v2+json"
	// LayerMediaType is the single deterministic filesystem layer.
	LayerMediaType = "application/vnd.oci.image.layer.v1.tar+gzip"
	// EmptyConfigMediaType and EmptyConfigDigest identify the OCI empty config.
	EmptyConfigMediaType = "application/vnd.oci.empty.v1+json"
	EmptyConfigDigest    = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	manifestMediaType    = "application/vnd.oci.image.manifest.v1+json"
)

// Roles classify payload files. Every inventoried file has exactly one.
const (
	RoleComponentDefinition = "component-definition"
	RoleUpstream            = "upstream"
	RolePolicy              = "policy"
	RoleSchema              = "schema"
	RoleProvenance          = "provenance"
	RoleChecksums           = "checksums"
	RoleTest                = "test"
	RoleLicense             = "license"
)

// Roles that only format v2 inventories. A baseline names its source
// profile, its build-resolved catalog and the resolution record that
// relates them; other source catalogs and profiles of the closure keep their
// own roles.
const (
	// RoleCatalog is a source OSCAL catalog (authored or locked import).
	RoleCatalog = "catalog"
	// RoleProfile is a source OSCAL profile (authored or locked import).
	RoleProfile = "profile"
	// RoleResolvedCatalog is the catalog the build resolved for a baseline.
	RoleResolvedCatalog = "resolved-catalog"
	// RoleResolution is a baseline's resolution record
	// (ResolutionFormatV1): resolver identity and source-to-resolved
	// identities.
	RoleResolution = "resolution"
)

var roles = map[string]bool{
	RoleComponentDefinition: true, RoleUpstream: true, RolePolicy: true, RoleSchema: true,
	RoleProvenance: true, RoleChecksums: true, RoleTest: true, RoleLicense: true,
}

// rolesV2 are the roles of a format v2 inventory: those of v1 and the
// baseline roles.
var rolesV2 = map[string]bool{
	RoleComponentDefinition: true, RoleUpstream: true, RolePolicy: true, RoleSchema: true,
	RoleProvenance: true, RoleChecksums: true, RoleTest: true, RoleLicense: true,
	RoleCatalog: true, RoleProfile: true, RoleResolvedCatalog: true, RoleResolution: true,
}

// oscalRolesV2 are the inventory roles of OSCAL documents in format v2.
// Every file with one of them is listed in oscal with its OSCAL version.
var oscalRolesV2 = map[string]bool{
	RoleComponentDefinition: true, RoleCatalog: true, RoleProfile: true, RoleResolvedCatalog: true,
}

// Source identifies the immutable origin of the bundle contents.
type Source struct {
	Repository string `json:"repository"`
	Revision   string `json:"revision"`
}

// Check is a logical check provided by a policy. IDs follow the C2P
// Rule_Id/Check_Id convention and are never renamed by the bundle.
type Check struct {
	RuleID  string `json:"ruleID"`
	CheckID string `json:"checkID"`
}

// Policy is a logical policy in the bundle inventory. Path names the policy
// source file; it is recorded rather than inferred from its filename.
type Policy struct {
	Name   string  `json:"name"`
	Path   string  `json:"path"`
	Checks []Check `json:"checks"`
	// ParameterSchema is the path of the policy's parameter schema, if any.
	ParameterSchema string `json:"parameterSchema,omitempty"`
}

// Scope bounds where the bundle's policies apply.
type Scope struct {
	Workloads []string `json:"workloads"`
	OS        []string `json:"os"`
}

// Compatibility states the platform contract the content requires.
type Compatibility struct {
	// Provider is the policy provider contract, e.g. "kyverno/v1".
	Provider string `json:"provider"`
	// Konstapel is a minimum Konstapel release (SemVer).
	Konstapel string `json:"konstapel"`
}

// OSCALDocument is a declared OSCAL entry point and its OSCAL version.
type OSCALDocument struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

// File is one inventoried payload file.
type File struct {
	Path   string `json:"path"`
	Role   string `json:"role"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Baseline is a named baseline of a format v2 descriptor: one OSCAL
// profile, the catalog the build resolved from it, the record of that
// resolution and the component definitions whose mappings apply to it. A
// ComplianceProfile selects exactly one baseline by name. All paths are
// inventoried; the profile's imports belong to the inventoried closure.
type Baseline struct {
	Name string `json:"name"`
	// Profile is the source OSCAL profile (role profile).
	Profile string `json:"profile"`
	// Catalog is the build-resolved catalog (role resolved-catalog).
	Catalog string `json:"catalog"`
	// Resolution is the resolution record (role resolution).
	Resolution string `json:"resolution"`
	// Mappings are the component definitions whose control mappings apply
	// to this baseline (role component-definition).
	Mappings []string `json:"mappings"`
}

// Descriptor is the decoded bundle.json. ParameterContract and Baselines
// exist only in format v2; they are omitted when empty, so a v1 descriptor
// encodes exactly as before they existed.
type Descriptor struct {
	Format        string          `json:"format"`
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	Source        Source          `json:"source"`
	Policies      []Policy        `json:"policies"`
	Scope         Scope           `json:"scope"`
	Compatibility Compatibility   `json:"compatibility"`
	OSCAL         []OSCALDocument `json:"oscal"`
	Files         []File          `json:"files"`
	// ParameterContract names the contract (ParameterContractV1) that the
	// policies' parameter schemas, defaults and effective values follow.
	// Format v2 requires it exactly when a policy declares a schema.
	ParameterContract string `json:"parameterContract,omitempty"`
	// Baselines are the named baselines (format v2 only, at least one).
	Baselines []Baseline `json:"baselines,omitempty"`
}

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	semverPattern = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	revisionPat   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	oscalVerPat   = regexp.MustCompile(`^1\.\d+\.\d+$`)
	providerPat   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*/v[0-9]+$`)
	workloadPat   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	// recognizedOS are the scope.os names a descriptor may carry. Only linux
	// is supported: compatibility checking (internal/bundle/content) reports
	// content that names windows, alone or with linux, as Incompatible so it
	// is never adopted. Any other name is an invalid descriptor.
	recognizedOS   = map[string]bool{"linux": true, "windows": true}
	reservedPrefix = []string{"content/", "tests/", "licenses/"}
)

// RuntimeFormats are the descriptor formats that ParseDescriptor accepts:
// the formats whose meaning the runtime implements. Format v2 is read with
// its baselines: ComplianceProfile.spec.baseline selects one of them
// (enable-independent-bundle-authoring task 3.2), and content validation
// verifies them (SetBaselineVerifier).
var RuntimeFormats = []string{FormatV1, FormatV2}

// artifactTypes maps each runtime descriptor format to the artifact type
// of its manifest.
var artifactTypes = map[string]string{FormatV1: ArtifactType, FormatV2: ArtifactTypeV2}

// ErrUnsupportedFormat is returned (wrapped) for a descriptor whose format
// the caller does not read. The error names the format found and the
// formats read.
var ErrUnsupportedFormat = errors.New("unsupported format")

// DescriptorFormat returns the format member of a descriptor without
// decoding the rest, so that a reader can refuse an unsupported format by
// name before it reports fields that it does not know. Duplicate keys and
// a missing or non-string format are errors.
func DescriptorFormat(data []byte) (string, error) {
	if err := noDuplicateJSONKeys(data); err != nil {
		return "", fmt.Errorf("decode %s: %w", DescriptorPath, err)
	}
	var head struct {
		Format *json.RawMessage `json:"format"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return "", fmt.Errorf("decode %s: %w", DescriptorPath, err)
	}
	if head.Format == nil {
		return "", fmt.Errorf("decode %s: the format member is missing", DescriptorPath)
	}
	var f string
	if err := json.Unmarshal(*head.Format, &f); err != nil {
		return "", fmt.Errorf("decode %s: the format member must be a string", DescriptorPath)
	}
	return f, nil
}

// ParseDescriptor strictly decodes bundle.json in a runtime format
// (RuntimeFormats): unknown fields, trailing data and other formats are
// rejected (ErrUnsupportedFormat), then the descriptor is validated.
func ParseDescriptor(data []byte) (*Descriptor, error) {
	return parseDescriptor(data, RuntimeFormats)
}

// ParseDescriptorV2 strictly decodes and validates a format v2
// descriptor, for authoring tools and tests that read only format v2. Any
// other format, v1 included, is refused by name (ErrUnsupportedFormat).
func ParseDescriptorV2(data []byte) (*Descriptor, error) {
	return parseDescriptor(data, []string{FormatV2})
}

func parseDescriptor(data []byte, formats []string) (*Descriptor, error) {
	format, err := DescriptorFormat(data)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(formats, format) {
		return nil, fmt.Errorf("%s: %w %q: this reader reads %s", DescriptorPath, ErrUnsupportedFormat, format, quoteList(formats))
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d Descriptor
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("decode %s: %w", DescriptorPath, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode %s: unexpected data after the descriptor", DescriptorPath)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// quoteList renders formats for an error: "a", or "a" and "b".
func quoteList(formats []string) string {
	q := make([]string, len(formats))
	for i, f := range formats {
		q[i] = strconv.Quote(f)
	}
	if len(q) == 1 {
		return q[0]
	}
	return strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
}

// ValidPayloadPath reports whether p is a clean relative archive path in a
// known payload location (content/, tests/, licenses/, LICENSE or NOTICE).
// bundle.json is the descriptor, not a payload path, and is rejected here.
// Consumers that materialize an archive outside this package use it so the
// payload location rules exist once.
func ValidPayloadPath(p string) error { return validPayloadPath(p) }

// validPayloadPath reports whether p is a clean relative archive path in a
// known payload location.
func validPayloadPath(p string) error {
	if p == "" || path.IsAbs(p) || path.Clean(p) != p || strings.Contains(p, `\`) || p == DescriptorPath {
		return fmt.Errorf("path %q must be a clean relative payload path", p)
	}
	for _, pre := range reservedPrefix {
		if strings.HasPrefix(p, pre) {
			return nil
		}
	}
	if p == "LICENSE" || p == "NOTICE" {
		return nil
	}
	return fmt.Errorf("path %q is outside content/, tests/, licenses/, LICENSE and NOTICE", p)
}

// Validate checks the descriptor without reading any payload bytes.
func (d *Descriptor) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	v2 := d.Format == FormatV2
	if d.Format != FormatV1 && !v2 {
		fail("unsupported format %q: want %q or %q", d.Format, FormatV1, FormatV2)
	}
	knownRoles := roles
	if v2 {
		knownRoles = rolesV2
	}
	if !namePattern.MatchString(d.Name) {
		fail("name %q must be a DNS label", d.Name)
	}
	if !semverPattern.MatchString(d.Version) {
		fail("version %q must be SemVer", d.Version)
	}
	if !strings.HasPrefix(d.Source.Repository, "https://") {
		fail("source.repository %q must be an https URL", d.Source.Repository)
	}
	if !revisionPat.MatchString(d.Source.Revision) {
		fail("source.revision %q must be a full 40-character commit", d.Source.Revision)
	}
	validateCompatibility(d.Compatibility, fail)
	validateScope(d.Scope, fail)

	// File inventory: unique clean paths, a known role, a real digest.
	byPath := map[string]File{}
	for i, f := range d.Files {
		if err := validPayloadPath(f.Path); err != nil {
			fail("files[%d]: %v", i, err)
			continue
		}
		if _, dup := byPath[f.Path]; dup {
			fail("files[%d]: duplicate path %q", i, f.Path)
			continue
		}
		byPath[f.Path] = f
		if !knownRoles[f.Role] {
			fail("files[%d] %q: unknown role %q in format %s", i, f.Path, f.Role, d.Format)
		}
		if !sha256Pattern.MatchString(f.SHA256) {
			fail("files[%d] %q: sha256 must be 64 lowercase hex characters", i, f.Path)
		}
		if f.Size < 0 {
			fail("files[%d] %q: negative size", i, f.Path)
		}
	}
	needRole := func(p, role, what string) {
		f, ok := byPath[p]
		switch {
		case !ok:
			fail("%s %q is not in the file inventory", what, p)
		case f.Role != role:
			fail("%s %q has role %q, want %q", what, p, f.Role, role)
		}
	}

	if len(d.Policies) == 0 {
		fail("policies must not be empty")
	}
	policyNames, ruleIDs, checkIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, p := range d.Policies {
		if !namePattern.MatchString(p.Name) {
			fail("policies[%d]: name %q must be a DNS label", i, p.Name)
		}
		if policyNames[p.Name] {
			fail("policies[%d]: duplicate policy name %q", i, p.Name)
		}
		policyNames[p.Name] = true
		needRole(p.Path, RolePolicy, fmt.Sprintf("policies[%d].path", i))
		if p.ParameterSchema != "" {
			needRole(p.ParameterSchema, RoleSchema, fmt.Sprintf("policies[%d].parameterSchema", i))
		}
		if len(p.Checks) == 0 {
			fail("policies[%d] %q: checks must not be empty", i, p.Name)
		}
		for j, c := range p.Checks {
			if c.RuleID == "" || c.CheckID == "" {
				fail("policies[%d].checks[%d]: ruleID and checkID are required", i, j)
				continue
			}
			if ruleIDs[c.RuleID] {
				fail("policies[%d].checks[%d]: duplicate ruleID %q", i, j, c.RuleID)
			}
			if checkIDs[c.CheckID] {
				fail("policies[%d].checks[%d]: duplicate checkID %q", i, j, c.CheckID)
			}
			ruleIDs[c.RuleID], checkIDs[c.CheckID] = true, true
		}
	}

	if v2 {
		d.validateV2(byPath, needRole, fail)
	} else {
		if d.ParameterContract != "" {
			fail("parameterContract exists only in format %s", FormatV2)
		}
		if d.Baselines != nil {
			fail("baselines exist only in format %s", FormatV2)
		}
	}

	if len(d.OSCAL) == 0 {
		fail("oscal must declare at least one entry point")
	}
	oscalPaths := map[string]bool{}
	hasCD := false
	for i, o := range d.OSCAL {
		if oscalPaths[o.Path] {
			fail("oscal[%d]: duplicate path %q", i, o.Path)
		}
		oscalPaths[o.Path] = true
		if !oscalVerPat.MatchString(o.Version) {
			fail("oscal[%d]: version %q must be an OSCAL 1.x.y version", i, o.Version)
		}
		f, ok := byPath[o.Path]
		if !ok {
			fail("oscal[%d]: %q is not in the file inventory", i, o.Path)
		} else if f.Role == RoleComponentDefinition {
			hasCD = true
		}
	}
	if !hasCD && len(d.OSCAL) > 0 {
		fail("oscal must declare a %s entry point", RoleComponentDefinition)
	}
	for _, role := range []string{RoleProvenance, RoleChecksums} {
		n := 0
		for _, f := range d.Files {
			if f.Role == role {
				n++
			}
		}
		if n != 1 {
			fail("file inventory must contain exactly one %s file, found %d", role, n)
		}
	}
	if f, ok := byPath["LICENSE"]; !ok || f.Role != RoleLicense {
		fail("file inventory must include LICENSE with role %s", RoleLicense)
	}
	return errors.Join(errs...)
}

// validateCompatibility checks the compatibility claim of a descriptor or
// a source definition.
func validateCompatibility(c Compatibility, fail func(string, ...any)) {
	if !providerPat.MatchString(c.Provider) {
		fail("compatibility.provider %q must look like name/vN", c.Provider)
	}
	if !semverPattern.MatchString(c.Konstapel) {
		fail("compatibility.konstapel %q must be SemVer", c.Konstapel)
	}
}

// validateScope checks the scope of a descriptor or a source definition.
func validateScope(sc Scope, fail func(string, ...any)) {
	if len(sc.Workloads) == 0 {
		fail("scope.workloads must not be empty")
	}
	for _, w := range sc.Workloads {
		if !workloadPat.MatchString(w) {
			fail("scope.workloads entry %q must be a Kubernetes kind", w)
		}
	}
	// scope.os is a non-empty list of distinct recognized names; only
	// ["linux"] is compatible (see recognizedOS).
	if len(sc.OS) == 0 {
		fail("scope.os must not be empty")
	}
	seenOS := map[string]bool{}
	for _, o := range sc.OS {
		switch {
		case !recognizedOS[o]:
			fail("scope.os entry %q is not a recognized operating system; only linux workloads are supported", o)
		case seenOS[o]:
			fail("scope.os repeats %q", o)
		}
		seenOS[o] = true
	}
}

// validateParameterContract checks the parameterContract of a format v2
// descriptor or a source definition: required exactly when a policy
// declares a parameter schema (schemas), and a contract this build reads.
func validateParameterContract(contract string, schemas bool, fail func(string, ...any)) {
	switch {
	case contract == "" && schemas:
		fail("parameterContract is required when a policy declares a parameterSchema; use %q", ParameterContractV1)
	case contract != "" && !schemas:
		fail("parameterContract %q is declared but no policy declares a parameterSchema", contract)
	case contract != "" && !slices.Contains(ParameterContracts, contract):
		fail("unsupported parameterContract %q: this reader reads %s", contract, quoteList(ParameterContracts))
	}
}

// validateV2 checks what only format v2 declares: the parameter contract,
// one check per engine policy, and the named baselines and their OSCAL
// closure. needRole and fail are Validate's.
func (d *Descriptor) validateV2(byPath map[string]File, needRole func(p, role, what string), fail func(string, ...any)) {
	schemas := false
	for i, p := range d.Policies {
		schemas = schemas || p.ParameterSchema != ""
		// Each independently assessed check is its own single-validation
		// policy, so that the engine reports it independently (#362).
		if d.Compatibility.Provider == EngineContract && len(p.Checks) > 1 {
			fail("policies[%d] %q: under %s a policy has exactly one check; write one policy for each check", i, p.Name, EngineContract)
		}
	}
	validateParameterContract(d.ParameterContract, schemas, fail)

	if len(d.Baselines) == 0 {
		fail("baselines must declare at least one named baseline")
	}
	declared := map[string]bool{}
	for _, o := range d.OSCAL {
		declared[o.Path] = true
	}
	used := map[string]bool{}
	names := map[string]bool{}
	ref := func(p, role, what string) {
		needRole(p, role, what)
		if !declared[p] && role != RoleResolution {
			fail("%s %q is not declared in oscal", what, p)
		}
		used[p] = true
	}
	for i, b := range d.Baselines {
		at := fmt.Sprintf("baselines[%d]", i)
		if !namePattern.MatchString(b.Name) {
			fail("%s: name %q must be a DNS label", at, b.Name)
		}
		if names[b.Name] {
			fail("%s: duplicate baseline name %q", at, b.Name)
		}
		names[b.Name] = true
		ref(b.Profile, RoleProfile, at+".profile")
		ref(b.Catalog, RoleResolvedCatalog, at+".catalog")
		ref(b.Resolution, RoleResolution, at+".resolution")
		if len(b.Mappings) == 0 {
			fail("%s %q: mappings must name at least one component definition", at, b.Name)
		}
		seen := map[string]bool{}
		for j, m := range b.Mappings {
			if seen[m] {
				fail("%s.mappings[%d]: duplicate path %q", at, j, m)
			}
			seen[m] = true
			ref(m, RoleComponentDefinition, fmt.Sprintf("%s.mappings[%d]", at, j))
		}
	}
	// The OSCAL list is complete, and nothing that only a baseline gives a
	// meaning to is left without one.
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f := byPath[p]
		if oscalRolesV2[f.Role] && !declared[p] {
			fail("%s %q (role %s) is not declared in oscal", "OSCAL document", p, f.Role)
		}
		switch f.Role {
		case RoleComponentDefinition, RoleResolvedCatalog, RoleResolution:
			if !used[p] {
				fail("%q (role %s) is not used by a baseline", p, f.Role)
			}
		}
	}
	for i, o := range d.OSCAL {
		if f, ok := byPath[o.Path]; ok && !oscalRolesV2[f.Role] {
			fail("oscal[%d] %q has role %q; an OSCAL document has role component-definition, catalog, profile or resolved-catalog", i, o.Path, f.Role)
		}
	}
}

// VerifyPayload checks an unpacked archive against the descriptor: every
// regular file except bundle.json is inventoried with the recorded size and
// digest, and nothing else is present.
func (d *Descriptor) VerifyPayload(fsys fs.FS) error {
	var errs []error
	want := map[string]File{}
	for _, f := range d.Files {
		want[f.Path] = f
	}
	seen := map[string]bool{}
	err := fs.WalkDir(fsys, ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		if !e.Type().IsRegular() {
			errs = append(errs, fmt.Errorf("%s: not a regular file", p))
			return nil
		}
		if p == DescriptorPath {
			return nil
		}
		f, ok := want[p]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: present in the payload but not inventoried", p))
			return nil
		}
		seen[p] = true
		fh, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer fh.Close()
		h := sha256.New()
		n, err := io.Copy(h, fh)
		if err != nil {
			return err
		}
		if n != f.Size {
			errs = append(errs, fmt.Errorf("%s: size %d does not match inventory %d", p, n, f.Size))
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
			errs = append(errs, fmt.Errorf("%s: sha256 %s does not match inventory %s", p, got, f.SHA256))
		}
		return nil
	})
	if err != nil {
		errs = append(errs, err)
	}
	var missing []string
	for p := range want {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		errs = append(errs, fmt.Errorf("%s: inventoried but missing from the payload", p))
	}
	return errors.Join(errs...)
}

// Descriptor and manifest shapes for ValidateManifest.
type ociDescriptor struct {
	MediaType    string `json:"mediaType"`
	Digest       string `json:"digest"`
	Size         int64  `json:"size"`
	ArtifactType string `json:"artifactType,omitempty"`
}

type ociManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	ArtifactType  string            `json:"artifactType"`
	Config        ociDescriptor     `json:"config"`
	Layers        []ociDescriptor   `json:"layers"`
	Subject       *ociDescriptor    `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
	// Manifests is only present on an index; its presence is rejected.
	Manifests json.RawMessage `json:"manifests,omitempty"`
}

// ValidateManifest enforces the bundle's OCI layout: an image manifest with a
// bundle artifact type (ArtifactType or ArtifactTypeV2), the OCI empty
// config, and exactly one tar+gzip layer. Indexes and any other layer layout
// are rejected. It returns the layer descriptor so callers can fetch and
// verify the content. A reader that also reads the descriptor checks that
// the artifact type is that of the descriptor format (CheckManifestFormat).
func ValidateManifest(raw []byte) (digest string, size int64, err error) {
	var m ociManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", 0, fmt.Errorf("decode manifest: %w", err)
	}
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if m.Manifests != nil {
		fail("image indexes are not supported")
	}
	if m.SchemaVersion != 2 {
		fail("schemaVersion %d: want 2", m.SchemaVersion)
	}
	if m.MediaType != manifestMediaType {
		fail("mediaType %q: want %q", m.MediaType, manifestMediaType)
	}
	if m.ArtifactType != ArtifactType && m.ArtifactType != ArtifactTypeV2 {
		fail("artifactType %q: want %q or %q", m.ArtifactType, ArtifactType, ArtifactTypeV2)
	}
	if m.Config.MediaType != EmptyConfigMediaType || m.Config.Digest != EmptyConfigDigest || m.Config.Size != 2 {
		fail("config must be the OCI empty descriptor")
	}
	if len(m.Layers) != 1 {
		fail("want exactly one layer, found %d", len(m.Layers))
	} else {
		l := m.Layers[0]
		if l.MediaType != LayerMediaType {
			fail("layer mediaType %q: want %q", l.MediaType, LayerMediaType)
		}
		if !strings.HasPrefix(l.Digest, "sha256:") || !sha256Pattern.MatchString(strings.TrimPrefix(l.Digest, "sha256:")) {
			fail("layer digest %q must be sha256", l.Digest)
		}
		if l.Size <= 0 {
			fail("layer size must be positive")
		}
		digest, size = l.Digest, l.Size
	}
	if err := errors.Join(errs...); err != nil {
		return "", 0, err
	}
	return digest, size, nil
}

// ArtifactTypeOf returns the manifest artifact type of a descriptor
// format.
func ArtifactTypeOf(format string) (string, error) {
	t, ok := artifactTypes[format]
	if !ok {
		return "", fmt.Errorf("%w %q: no manifest artifact type", ErrUnsupportedFormat, format)
	}
	return t, nil
}

// CheckManifestFormat reports an error unless the artifact type of the
// manifest is the artifact type of the descriptor's format: a v1 manifest
// never carries a v2 descriptor, and the reverse. A reader of v1 refuses a
// v2 bundle by its artifact type, so the two must never disagree.
func CheckManifestFormat(manifest []byte, d *Descriptor) error {
	var m struct {
		ArtifactType string `json:"artifactType"`
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return fmt.Errorf("decode manifest: %w", err)
	}
	want, ok := artifactTypes[d.Format]
	if !ok {
		return fmt.Errorf("%s: %w %q: this reader reads %s", DescriptorPath, ErrUnsupportedFormat, d.Format, quoteList(RuntimeFormats))
	}
	if m.ArtifactType != want {
		return fmt.Errorf("manifest artifactType %q does not match descriptor format %q (want %q)", m.ArtifactType, d.Format, want)
	}
	return nil
}
