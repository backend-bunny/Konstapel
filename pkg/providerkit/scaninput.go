package providerkit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf16"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

// ScanInputVersion is the version of the host-defined scan input this kit
// reads and writes (design Decision 4F).
const ScanInputVersion = 1

// Scan input limits (design 4B): the bounds of a frozen scan's limits.
const (
	// MaxScanAttempts bounds limits.maxAttempts.
	MaxScanAttempts = 5
	// MaxScanTimeoutSeconds bounds limits.timeoutSeconds (24h).
	MaxScanTimeoutSeconds = 24 * 60 * 60
)

// ScanInput is scan input version 1, the host-defined JSON object whose
// RFC 8785 (JCS) serialization is StartRequest.input and whose digest is
// ScanKey.input_digest. Every member is required and no other member
// exists: the input carries no provider parameter, image, command,
// credential, cloud account or region.
type ScanInput struct {
	// Version is ScanInputVersion.
	Version uint32
	// Provider is the frozen contract.
	Provider ScanContract
	// Content are the sorted unique manifest digests of the frozen content
	// bundles contributing the scan checks.
	Content []string
	// Checks are the sorted unique names of the frozen scan checks.
	Checks []string
	// Cluster is the frozen cluster ID.
	Cluster string
	// Subjects are the frozen scan subjects sorted by UID. Every frozen
	// namespace is a namespace subject (resource NamespaceResource), whose
	// checks are the namespace-level checks expected for it and may be
	// empty; every other subject expects at least one check.
	Subjects []ScanSubject
	// Limits are the frozen limits.
	Limits ScanLimits
}

// ScanContract is the input's provider member: the frozen contract.
type ScanContract struct {
	Name    string
	Version uint32
}

// ScanSubject is one frozen scan subject, as an InventorySubject.
type ScanSubject struct {
	UID          string
	NamespaceUID string
	Resource     string
	Name         string
	Revision     string
	Checks       []string
}

// ScanLimits are the frozen scan limits the provider applies: the attempt
// bound of the operation and its total time budget, including retries.
type ScanLimits struct {
	MaxAttempts    uint32
	TimeoutSeconds uint64
}

// Marshal returns the input's canonical bytes, the RFC 8785 serialization
// of its members, after checking the input as ParseScanInput does (without
// a subject bound).
func (in *ScanInput) Marshal() ([]byte, error) {
	if err := in.check(0); err != nil {
		return nil, err
	}
	b := in.canonical()
	// Reading the bytes back proves they encode exactly this input: a
	// string that is not UTF-8 would not survive the round trip.
	back, err := ParseScanInput(b, uint32(max(len(in.Subjects), 1)))
	if err != nil {
		return nil, err
	}
	if !back.equal(in) {
		return nil, invalidRequest("scan input has a member that is not valid UTF-8")
	}
	return b, nil
}

func (in *ScanInput) equal(o *ScanInput) bool {
	return in.Version == o.Version && in.Provider == o.Provider && slices.Equal(in.Content, o.Content) && slices.Equal(in.Checks, o.Checks) &&
		in.Cluster == o.Cluster && in.Limits == o.Limits && slices.EqualFunc(in.Subjects, o.Subjects, func(a, b ScanSubject) bool {
		return a.UID == b.UID && a.NamespaceUID == b.NamespaceUID && a.Resource == b.Resource && a.Name == b.Name && a.Revision == b.Revision &&
			slices.Equal(a.Checks, b.Checks)
	})
}

// Scope is the scope a Start for the input must carry: the cluster and the
// namespace subjects, by name.
func (in *ScanInput) Scope() *providerv1.Scope {
	s := &providerv1.Scope{Cluster: in.Cluster}
	for _, sub := range in.Subjects {
		if sub.Resource == NamespaceResource {
			s.Namespaces = append(s.Namespaces, &providerv1.Namespace{Name: sub.Name, Uid: sub.UID})
		}
	}
	slices.SortFunc(s.Namespaces, func(a, b *providerv1.Namespace) int { return compareUTF16(a.GetName(), b.GetName()) })
	return s
}

// SubjectsDigest is "sha256:" and the lowercase hex SHA-256 of the RFC
// 8785 serialization of the input's subjects member: the digest of the
// frozen namespace and workload identities alone, without the contract,
// content, checks or limits the input digest also covers.
func (in *ScanInput) SubjectsDigest() string {
	var b bytes.Buffer
	writeJCS(&b, in.subjects())
	return Digest(b.Bytes())
}

// Inventory is the input's expected subject-check pairs as a collection
// inventory without supplements: every subject expecting at least one
// check. A namespace subject without namespace-level checks is scope only.
func (in *ScanInput) Inventory() *providerv1.Inventory {
	inv := &providerv1.Inventory{Supplements: providerv1.Supplements_SUPPLEMENTS_NONE}
	for _, s := range in.Subjects {
		if len(s.Checks) == 0 {
			continue
		}
		inv.Subjects = append(inv.Subjects, &providerv1.InventorySubject{Uid: s.UID, NamespaceUid: s.NamespaceUID, Resource: s.Resource,
			Name: s.Name, Revision: s.Revision, Checks: slices.Clone(s.Checks)})
	}
	return inv
}

// wire is the input's JSON shape. Pointers tell a missing member from a
// zero one.
type wireScanInput struct {
	Version  *uint32 `json:"version"`
	Provider *struct {
		Name    *string `json:"name"`
		Version *uint32 `json:"version"`
	} `json:"provider"`
	Content  *[]string `json:"content"`
	Checks   *[]string `json:"checks"`
	Cluster  *string   `json:"cluster"`
	Subjects *[]struct {
		UID          *string   `json:"uid"`
		NamespaceUID *string   `json:"namespaceUID"`
		Resource     *string   `json:"resource"`
		Name         *string   `json:"name"`
		Revision     *string   `json:"revision"`
		Checks       *[]string `json:"checks"`
	} `json:"subjects"`
	Limits *struct {
		MaxAttempts    *uint32 `json:"maxAttempts"`
		TimeoutSeconds *uint64 `json:"timeoutSeconds"`
	} `json:"limits"`
}

// ParseScanInput decodes and checks StartRequest.input as scan input
// version 1: exactly its canonical RFC 8785 bytes (no whitespace, sorted
// members, no repeated member), version 1, every member present and no
// other, sorted unique content digests, checks and subjects, at most
// maxSubjects subjects (zero: DefaultMaxSubjects), a namespace subject for
// the namespace of every subject, each subject's checks a sorted unique
// subset of the input's checks, at least one expected subject-check pair,
// and limits within their bounds. More subjects than the bound is
// ERROR_REASON_LIMIT_EXCEEDED; any other violation is
// ERROR_REASON_INVALID_REQUEST.
func ParseScanInput(data []byte, maxSubjects uint32) (*ScanInput, error) {
	if !jsonObject(data) {
		return nil, invalidRequest("scan input must be one JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wireScanInput
	if err := dec.Decode(&w); err != nil {
		return nil, invalidRequest("scan input is not version %d: %s", ScanInputVersion, bound(err.Error(), 256))
	}
	missing := func(member string) error { return invalidRequest("scan input has no %s", member) }
	switch {
	case w.Version == nil:
		return nil, missing("version")
	case *w.Version != ScanInputVersion:
		return nil, invalidRequest("scan input version %d is not %d", *w.Version, ScanInputVersion)
	case w.Provider == nil || w.Provider.Name == nil || w.Provider.Version == nil:
		return nil, missing("provider name and version")
	case w.Content == nil:
		return nil, missing("content")
	case w.Checks == nil:
		return nil, missing("checks")
	case w.Cluster == nil:
		return nil, missing("cluster")
	case w.Subjects == nil:
		return nil, missing("subjects")
	case w.Limits == nil || w.Limits.MaxAttempts == nil || w.Limits.TimeoutSeconds == nil:
		return nil, missing("limits maxAttempts and timeoutSeconds")
	}
	in := &ScanInput{Version: *w.Version, Provider: ScanContract{Name: *w.Provider.Name, Version: *w.Provider.Version},
		Content: *w.Content, Checks: *w.Checks, Cluster: *w.Cluster,
		Limits: ScanLimits{MaxAttempts: *w.Limits.MaxAttempts, TimeoutSeconds: *w.Limits.TimeoutSeconds}}
	for i, s := range *w.Subjects {
		if s.UID == nil || s.NamespaceUID == nil || s.Resource == nil || s.Name == nil || s.Revision == nil || s.Checks == nil {
			return nil, invalidRequest("scan input subject %d must have uid, namespaceUID, resource, name, revision and checks", i)
		}
		in.Subjects = append(in.Subjects, ScanSubject{UID: *s.UID, NamespaceUID: *s.NamespaceUID, Resource: *s.Resource,
			Name: *s.Name, Revision: *s.Revision, Checks: *s.Checks})
	}
	if maxSubjects == 0 {
		maxSubjects = DefaultMaxSubjects
	}
	if err := in.check(maxSubjects); err != nil {
		return nil, err
	}
	// The digest binds bytes, so only the one serialization of the input
	// is accepted: two encodings of one input would be two keys.
	if !bytes.Equal(in.canonical(), data) {
		return nil, invalidRequest("scan input is not its canonical RFC 8785 serialization")
	}
	return in, nil
}

// check checks the members' content. maxSubjects zero is unbounded.
func (in *ScanInput) check(maxSubjects uint32) error {
	text := func(s string) bool { return s != "" && len(s) <= MaxTextBytes }
	switch {
	case in.Version != ScanInputVersion:
		return invalidRequest("scan input version %d is not %d", in.Version, ScanInputVersion)
	case !validName(in.Provider.Name) || in.Provider.Version < 1:
		return invalidRequest("scan input provider must be a contract name and a version of at least 1")
	case !text(in.Cluster):
		return invalidRequest("scan input cluster must be set and at most %d bytes", MaxTextBytes)
	case in.Limits.MaxAttempts < 1 || in.Limits.MaxAttempts > MaxScanAttempts:
		return invalidRequest("scan input limits.maxAttempts %d must be between 1 and %d", in.Limits.MaxAttempts, MaxScanAttempts)
	case in.Limits.TimeoutSeconds < 1 || in.Limits.TimeoutSeconds > MaxScanTimeoutSeconds:
		return invalidRequest("scan input limits.timeoutSeconds %d must be between 1 and %d", in.Limits.TimeoutSeconds, MaxScanTimeoutSeconds)
	case maxSubjects > 0 && uint64(len(in.Subjects)) > uint64(maxSubjects):
		return Errorf(providerv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED, "scan input has %d subjects, more than %d", len(in.Subjects), maxSubjects)
	}
	if err := sortedUnique("content", in.Content, 1, func(s string) bool { return digestPattern.MatchString(s) }); err != nil {
		return err
	}
	if err := sortedUnique("checks", in.Checks, 1, text); err != nil {
		return err
	}
	namespaces := map[string]bool{}
	for _, s := range in.Subjects {
		if s.Resource == NamespaceResource {
			namespaces[s.UID] = true
		}
	}
	pairs := 0
	for i, s := range in.Subjects {
		where := fmt.Sprintf("scan input subject %d", i)
		min := 1
		if s.Resource == NamespaceResource {
			min = 0
		}
		switch {
		case !text(s.UID):
			return invalidRequest("%s must have a uid of at most %d bytes", where, MaxTextBytes)
		case i > 0 && compareUTF16(in.Subjects[i-1].UID, s.UID) >= 0:
			return invalidRequest("%s is not sorted by uid or repeats one", where)
		case !resourcePattern.MatchString(s.Resource):
			return invalidRequest("%s resource %q must be group/version/resource", where, bound(s.Resource, 80))
		case s.Name == "" || len(s.Name) > MaxNameBytes:
			return invalidRequest("%s must have a name of at most %d bytes", where, MaxNameBytes)
		case !text(s.Revision):
			return invalidRequest("%s must have a revision of at most %d bytes", where, MaxTextBytes)
		case s.Resource == NamespaceResource && (s.UID != s.NamespaceUID || !validName(s.Name)):
			return invalidRequest("%s is a namespace subject other than its own namespace", where)
		case !namespaces[s.NamespaceUID]:
			return invalidRequest("%s is not in a namespace subject of the input", where)
		case len(s.Checks) > MaxSubjectChecks:
			return invalidRequest("%s expects more than %d checks", where, MaxSubjectChecks)
		}
		if err := sortedUnique(where+" checks", s.Checks, min, func(c string) bool { _, ok := slices.BinarySearchFunc(in.Checks, c, compareUTF16); return ok }); err != nil {
			return err
		}
		pairs += len(s.Checks)
	}
	if pairs == 0 {
		return invalidRequest("scan input expects no subject-check pair: an empty scope is never scanned")
	}
	return nil
}

func sortedUnique(what string, items []string, min int, valid func(string) bool) error {
	if len(items) < min {
		return invalidRequest("scan input %s must have at least %d entries", what, min)
	}
	for i, s := range items {
		if !valid(s) {
			return invalidRequest("scan input %s entry %d is invalid", what, i)
		}
		if i > 0 && compareUTF16(items[i-1], s) >= 0 {
			return invalidRequest("scan input %s must be sorted and unique", what)
		}
	}
	return nil
}

// CheckScanStart checks a Start request against its parsed input: the
// input names the contract the provider serves, and the request's scope is
// exactly the input's cluster and namespace subjects. Any violation is
// ERROR_REASON_INVALID_REQUEST.
func CheckScanStart(req *providerv1.StartRequest, in *ScanInput, served *providerv1.ProviderContract) error {
	if in.Provider.Name != served.GetName() || in.Provider.Version != served.GetVersion() {
		return invalidRequest("scan input is for contract %s/v%d, this serves %s/v%d", in.Provider.Name, in.Provider.Version, served.GetName(), served.GetVersion())
	}
	want := in.Scope()
	got := map[string]string{}
	for _, n := range req.GetScope().GetNamespaces() {
		got[n.GetUid()] = n.GetName()
	}
	if req.GetScope().GetCluster() != want.GetCluster() || len(got) != len(want.GetNamespaces()) || len(req.GetScope().GetNamespaces()) != len(got) {
		return invalidRequest("start scope differs from the scan input's cluster and namespace subjects")
	}
	for _, n := range want.GetNamespaces() {
		if name, ok := got[n.GetUid()]; !ok || name != n.GetName() {
			return invalidRequest("start scope differs from the scan input's cluster and namespace subjects")
		}
	}
	return nil
}

// canonical serializes the input per RFC 8785: members sorted by UTF-16
// code units, no whitespace, JCS string escaping and integer numbers.
func (in *ScanInput) canonical() []byte {
	v := map[string]any{
		"version":  uint64(in.Version),
		"provider": map[string]any{"name": in.Provider.Name, "version": uint64(in.Provider.Version)},
		"content":  jcsStrings(in.Content),
		"checks":   jcsStrings(in.Checks),
		"cluster":  in.Cluster,
		"subjects": in.subjects(),
		"limits":   map[string]any{"maxAttempts": uint64(in.Limits.MaxAttempts), "timeoutSeconds": in.Limits.TimeoutSeconds},
	}
	var b bytes.Buffer
	writeJCS(&b, v)
	return b.Bytes()
}

// subjects is the subjects member as writeJCS serializes it.
func (in *ScanInput) subjects() []any {
	out := make([]any, 0, len(in.Subjects))
	for _, s := range in.Subjects {
		out = append(out, map[string]any{"uid": s.UID, "namespaceUID": s.NamespaceUID, "resource": s.Resource,
			"name": s.Name, "revision": s.Revision, "checks": jcsStrings(s.Checks)})
	}
	return out
}

func jcsStrings(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

func writeJCS(b *bytes.Buffer, v any) {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			writeJCS(b, v[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCS(b, e)
		}
		b.WriteByte(']')
	case string:
		writeJCSString(b, v)
	case uint64:
		b.WriteString(strconv.FormatUint(v, 10))
	default:
		panic(fmt.Sprintf("providerkit: no canonical form for %T", v))
	}
}

// writeJCSString writes s as RFC 8785 serializes a string: only the
// quotation mark, the reverse solidus and control characters are escaped,
// with the short forms where JSON has them.
func writeJCSString(b *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&0xf])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// compareUTF16 orders strings by their UTF-16 code units, the order RFC
// 8785 sorts members by and scan input version 1 sorts its lists by.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}
