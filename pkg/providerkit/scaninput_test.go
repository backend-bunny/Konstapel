package providerkit

import (
	"bytes"
	"strings"
	"testing"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
)

const (
	nsA = "6f1c7a52-0000-4000-8000-00000000000a"
	nsB = "6f1c7a52-0000-4000-8000-00000000000b"
	wlA = "7a000000-0000-4000-8000-0000000000a1"
)

// testScanInput is a workload-only scan: two frozen namespaces whose
// namespace subjects expect no namespace-level check, and one workload.
func testScanInput() *ScanInput {
	return &ScanInput{
		Version:  1,
		Provider: ScanContract{Name: "example-reporting", Version: 1},
		Content:  []string{Digest([]byte("bundle"))},
		Checks:   []string{"owner-label"},
		Cluster:  "cluster-1",
		Subjects: []ScanSubject{
			{UID: nsA, NamespaceUID: nsA, Resource: NamespaceResource, Name: "team-a", Revision: "r1", Checks: []string{}},
			{UID: nsB, NamespaceUID: nsB, Resource: NamespaceResource, Name: "team-b", Revision: "r1", Checks: []string{}},
			{UID: wlA, NamespaceUID: nsA, Resource: "apps/v1/deployments", Name: "web", Revision: "sha256:spec", Checks: []string{"owner-label"}},
		},
		Limits: ScanLimits{MaxAttempts: 3, TimeoutSeconds: 7200},
	}
}

// goldenScanInput is testScanInput's RFC 8785 serialization, written out
// by hand: members sorted, no whitespace.
var goldenScanInput = `{"checks":["owner-label"],"cluster":"cluster-1","content":["` + Digest([]byte("bundle")) + `"],` +
	`"limits":{"maxAttempts":3,"timeoutSeconds":7200},"provider":{"name":"example-reporting","version":1},"subjects":[` +
	`{"checks":[],"name":"team-a","namespaceUID":"` + nsA + `","resource":"/v1/namespaces","revision":"r1","uid":"` + nsA + `"},` +
	`{"checks":[],"name":"team-b","namespaceUID":"` + nsB + `","resource":"/v1/namespaces","revision":"r1","uid":"` + nsB + `"},` +
	`{"checks":["owner-label"],"name":"web","namespaceUID":"` + nsA + `","resource":"apps/v1/deployments","revision":"sha256:spec","uid":"` + wlA + `"}],` +
	`"version":1}`

func TestScanInputCanonicalBytes(t *testing.T) {
	in := testScanInput()
	got, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != goldenScanInput {
		t.Fatalf("canonical bytes\n got %s\nwant %s", got, goldenScanInput)
	}
	again, _ := testScanInput().Marshal()
	if !bytes.Equal(got, again) {
		t.Fatal("equal inputs serialize differently")
	}
	back, err := ParseScanInput(got, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !back.equal(in) {
		t.Fatalf("round trip changed the input: %+v", back)
	}
	if s := back.Scope(); s.GetCluster() != "cluster-1" || len(s.GetNamespaces()) != 2 || s.GetNamespaces()[0].GetName() != "team-a" {
		t.Fatalf("scope %v", s)
	}
	if inv := back.Inventory(); len(inv.GetSubjects()) != 1 || inv.GetSubjects()[0].GetUid() != wlA {
		t.Fatalf("inventory %v: namespace subjects without checks are scope only", inv)
	}
	if err := CheckInventory(back.Inventory(), back.Scope(), DefaultMaxSubjects); err != nil {
		t.Fatalf("the input's inventory is not a valid collection inventory: %v", err)
	}
}

// RFC 8785 escapes only the quotation mark, the reverse solidus and
// control characters; encoding/json would also escape <, > and & and
// U+2028, which would give another digest.
func TestScanInputJCSStrings(t *testing.T) {
	var b bytes.Buffer
	writeJCSString(&b, "a\"\\\b\f\n\r\t\x01\x1f</>& é😀")
	if want := `"a\"\\\b\f\n\r\t\u0001\u001f</>&` + " é😀" + `"`; b.String() != want {
		t.Fatalf("got %s want %s", b.String(), want)
	}
	// UTF-16 order puts U+FFFD (one unit, 0xFFFD) after U+1F600 (surrogates 0xD83D...), unlike code-point order.
	if compareUTF16("�", "😀") <= 0 {
		t.Fatal("UTF-16 order is not used")
	}
	in := testScanInput()
	in.Cluster = "bad\xff"
	if _, err := in.Marshal(); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
		t.Fatalf("invalid UTF-8 marshalled: %v", err)
	}
}

func TestScanInputDigestCoversEveryMember(t *testing.T) {
	base, err := testScanInput().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ScanInput){
		"provider version":  func(in *ScanInput) { in.Provider.Version = 2 },
		"content":           func(in *ScanInput) { in.Content = []string{Digest([]byte("other"))} },
		"checks":            func(in *ScanInput) { in.Checks = []string{"owner-label", "team-label"} },
		"cluster":           func(in *ScanInput) { in.Cluster = "cluster-2" },
		"workload revision": func(in *ScanInput) { in.Subjects[2].Revision = "sha256:other" },
		"namespace":         func(in *ScanInput) { in.Subjects[1].Name = "team-c" },
		"subject checks":    func(in *ScanInput) { in.Subjects[0].Checks = []string{"owner-label"} },
		"max attempts":      func(in *ScanInput) { in.Limits.MaxAttempts = 2 },
		"timeout":           func(in *ScanInput) { in.Limits.TimeoutSeconds = 60 },
	} {
		in := testScanInput()
		mutate(in)
		got, err := in.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if Digest(got) == Digest(base) {
			t.Fatalf("%s does not change the digest", name)
		}
	}
}

func TestParseScanInputRejects(t *testing.T) {
	good, err := testScanInput().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	g := string(good)
	invalid := map[string]string{
		"unknown member":          strings.TrimSuffix(g, `"version":1}`) + `"version":1,"zimage":"evil:latest"}`,
		"unknown subject member":  strings.Replace(g, `"checks":[],"name":"team-a"`, `"checks":[],"command":"sh","name":"team-a"`, 1),
		"unknown limits member":   strings.Replace(g, `"maxAttempts":3`, `"maxAttempts":3,"region":"eu-north-1"`, 1),
		"other version":           strings.TrimSuffix(g, `"version":1}`) + `"version":2}`,
		"missing member":          strings.Replace(g, `"cluster":"cluster-1",`, ``, 1),
		"missing subject checks":  strings.Replace(g, `{"checks":[],"name":"team-a"`, `{"name":"team-a"`, 1),
		"null checks":             strings.Replace(g, `{"checks":[],"name":"team-a"`, `{"checks":null,"name":"team-a"`, 1),
		"whitespace":              strings.Replace(g, `"cluster":"cluster-1"`, `"cluster": "cluster-1"`, 1),
		"member order":            strings.Replace(g, `"maxAttempts":3,"timeoutSeconds":7200`, `"timeoutSeconds":7200,"maxAttempts":3`, 1),
		"repeated member":         strings.Replace(g, `"cluster":"cluster-1"`, `"cluster":"cluster-1","cluster":"cluster-1"`, 1),
		"case-folded member":      strings.Replace(g, `"cluster":"cluster-1"`, `"Cluster":"cluster-1"`, 1),
		"escaped solidus":         strings.Replace(g, `"apps/v1/deployments"`, `"apps\/v1\/deployments"`, 1),
		"trailing data":           g + `{}`,
		"workload without checks": strings.Replace(g, `{"checks":["owner-label"],"name":"web"`, `{"checks":[],"name":"web"`, 1),
		"unknown subject check":   strings.Replace(g, `{"checks":["owner-label"],"name":"web"`, `{"checks":["other"],"name":"web"`, 1),
		"float attempts":          strings.Replace(g, `"maxAttempts":3`, `"maxAttempts":3.0`, 1),
		"not an object":           `[]`,
	}
	for name, data := range invalid {
		if _, err := ParseScanInput([]byte(data), 0); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
			t.Errorf("%s: got %v, want INVALID_REQUEST", name, err)
		}
	}
	for name, mutate := range map[string]func(*ScanInput){
		"no pair":                   func(in *ScanInput) { in.Subjects = in.Subjects[:2] },
		"unsorted subjects":         func(in *ScanInput) { in.Subjects[0], in.Subjects[1] = in.Subjects[1], in.Subjects[0] },
		"workload outside":          func(in *ScanInput) { in.Subjects[2].NamespaceUID = "elsewhere" },
		"namespace not its own":     func(in *ScanInput) { in.Subjects[0].NamespaceUID = nsB },
		"no content":                func(in *ScanInput) { in.Content = []string{} },
		"bad content digest":        func(in *ScanInput) { in.Content = []string{"sha256:nope"} },
		"unsorted checks":           func(in *ScanInput) { in.Checks = []string{"z", "owner-label"} },
		"repeated check":            func(in *ScanInput) { in.Checks = []string{"owner-label", "owner-label"} },
		"zero attempts":             func(in *ScanInput) { in.Limits.MaxAttempts = 0 },
		"six attempts":              func(in *ScanInput) { in.Limits.MaxAttempts = 6 },
		"zero timeout":              func(in *ScanInput) { in.Limits.TimeoutSeconds = 0 },
		"timeout over 24h":          func(in *ScanInput) { in.Limits.TimeoutSeconds = MaxScanTimeoutSeconds + 1 },
		"bad contract":              func(in *ScanInput) { in.Provider.Name = "Example" },
		"no cluster":                func(in *ScanInput) { in.Cluster = "" },
		"bad resource":              func(in *ScanInput) { in.Subjects[2].Resource = "deployments" },
		"no revision":               func(in *ScanInput) { in.Subjects[2].Revision = "" },
		"repeated subject check":    func(in *ScanInput) { in.Subjects[2].Checks = []string{"owner-label", "owner-label"} },
		"other version (in memory)": func(in *ScanInput) { in.Version = 2 },
	} {
		in := testScanInput()
		mutate(in)
		if _, err := in.Marshal(); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
			t.Errorf("%s: got %v, want INVALID_REQUEST", name, err)
		}
	}
	if _, err := ParseScanInput(good, 2); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED {
		t.Fatalf("three subjects within a bound of two: %v", err)
	}
}

func TestCheckScanStart(t *testing.T) {
	in := testScanInput()
	served := &providerv1.ProviderContract{Name: "example-reporting", Version: 1}
	req := &providerv1.StartRequest{Scope: in.Scope()}
	if err := CheckScanStart(req, in, served); err != nil {
		t.Fatal(err)
	}
	for name, scope := range map[string]*providerv1.Scope{
		"extra namespace":   {Cluster: "cluster-1", Namespaces: []*providerv1.Namespace{{Name: "team-a", Uid: nsA}, {Name: "team-b", Uid: nsB}, {Name: "team-c", Uid: "c"}}},
		"missing namespace": {Cluster: "cluster-1", Namespaces: []*providerv1.Namespace{{Name: "team-a", Uid: nsA}}},
		"renamed namespace": {Cluster: "cluster-1", Namespaces: []*providerv1.Namespace{{Name: "team-a", Uid: nsA}, {Name: "team-x", Uid: nsB}}},
		"repeated uid":      {Cluster: "cluster-1", Namespaces: []*providerv1.Namespace{{Name: "team-a", Uid: nsA}, {Name: "team-a", Uid: nsA}}},
		"other cluster":     {Cluster: "cluster-2", Namespaces: in.Scope().GetNamespaces()},
	} {
		if err := CheckScanStart(&providerv1.StartRequest{Scope: scope}, in, served); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
			t.Errorf("%s: got %v, want INVALID_REQUEST", name, err)
		}
	}
	for _, other := range []*providerv1.ProviderContract{{Name: "other", Version: 1}, {Name: "example-reporting", Version: 2}} {
		if err := CheckScanStart(req, in, other); ReasonOf(err) != providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST {
			t.Errorf("input for another contract than %v: %v", other, err)
		}
	}
}
