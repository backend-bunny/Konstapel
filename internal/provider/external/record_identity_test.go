package external

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// Provider records of versions 1 and 2 refuse an incomplete or malformed
// registration identity (add-trivy-vulnerability-assessment task 3.6.1,
// design Decision 5). Before, ReadRecord checked only the version and
// unknown members, so a record without a capture and with an empty or
// made-up registration was read as a registered provider's package.

// identityMembers are the registration members a record must hold, each
// with the text its refusal names.
var identityMembers = map[string]string{
	"registration":     "registration name",
	"uid":              "uid",
	"revision":         "revision",
	"provider":         "provider name",
	"contractVersion":  "contract, evaluator and payload versions",
	"releaseDigest":    "release digest",
	"protocol":         "protocol",
	"protocolRevision": "protocol revision",
	"evaluatorVersion": "contract, evaluator and payload versions",
	"payloadVersion":   "contract, evaluator and payload versions",
}

// identityRecords are the record shapes the readers must hold to the
// rule, each as JSON: a version 1 record with a capture, one without
// (uncaptured), and a version 2 (combined) record.
func identityRecords(t *testing.T) map[string][]byte {
	t.Helper()
	captured := Record{Version: RecordVersion, Registration: cFrozen(), Inventory: cInventory(cSubject("w1", "a", "owner"))}
	uncaptured := captured
	uncaptured.Uncaptured = &Uncaptured{Reason: string(StopMalformed)}
	combined, _ := twoNamespaces(t, cResult(cItem{"s1", [][2]string{{"w1", "owner"}}}), cResult(cItem{"c1", [][2]string{{"w2", "owner"}}}))
	out := map[string][]byte{}
	for name, r := range map[string]any{"version 1": captured, "version 1 without a capture": uncaptured, "version 2": combined} {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = raw
	}
	return out
}

// readAnyRecord reads raw with the reader of its version.
func readAnyRecord(raw []byte) error {
	v, err := RecordVersionOf(raw)
	if err != nil {
		return err
	}
	if v == RecordVersionCombined {
		_, err = ReadCombinedRecord(raw)
		return err
	}
	_, err = ReadRecord(raw)
	return err
}

func editRegistration(t *testing.T, raw []byte, f func(reg map[string]any, rec map[string]any)) []byte {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	reg, _ := rec["registration"].(map[string]any)
	f(reg, rec)
	out, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The writer's shape is read: Identity of a frozen registration.
func TestRecordReadersReadACompleteRegistration(t *testing.T) {
	if err := cFrozen().CheckRecorded(); err != nil {
		t.Fatalf("the writer's identity: %v", err)
	}
	for name, raw := range identityRecords(t) {
		if err := readAnyRecord(raw); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every missing or empty member, and every malformed one, is refused by
// name, by the version 1 reader with or without a capture and by the
// version 2 reader alike.
func TestRecordReadersRefuseAnIncompleteRegistration(t *testing.T) {
	type mutation struct {
		edit func(reg, rec map[string]any)
		want string
	}
	cases := map[string]mutation{
		"no registration object":       {func(_, rec map[string]any) { delete(rec, "registration") }, "names no registration"},
		"a null registration object":   {func(_, rec map[string]any) { rec["registration"] = nil }, "names no registration"},
		"an empty registration object": {func(_, rec map[string]any) { rec["registration"] = map[string]any{} }, "names no registration"},
		"an uppercase name":            {func(reg, _ map[string]any) { reg["registration"] = "Reporting" }, "registration name"},
		"a name of 254 bytes":          {func(reg, _ map[string]any) { reg["registration"] = strings.Repeat("a", 254) }, "registration name"},
		"a uid of 129 bytes":           {func(reg, _ map[string]any) { reg["uid"] = strings.Repeat("u", 129) }, "uid"},
		"a negative revision":          {func(reg, _ map[string]any) { reg["revision"] = -1 }, "revision"},
		"an uppercase provider":        {func(reg, _ map[string]any) { reg["provider"] = "Example-Reporting" }, "provider name"},
		"a provider with a slash":      {func(reg, _ map[string]any) { reg["provider"] = "example/v1" }, "provider name"},
		"a provider of 64 bytes":       {func(reg, _ map[string]any) { reg["provider"] = strings.Repeat("p", 64) }, "provider name"},
		"the built-in name":            {func(reg, _ map[string]any) { reg["provider"] = "konstapel" }, "reserved for built-in providers"},
		"a built-in provider":          {func(reg, _ map[string]any) { reg["provider"] = "konstapel-kyverno" }, "reserved for built-in providers"},
		"a negative contract":          {func(reg, _ map[string]any) { reg["contractVersion"] = -1 }, "contract, evaluator and payload versions"},
		"a negative evaluator":         {func(reg, _ map[string]any) { reg["evaluatorVersion"] = -1 }, "contract, evaluator and payload versions"},
		"a negative payload":           {func(reg, _ map[string]any) { reg["payloadVersion"] = -1 }, "contract, evaluator and payload versions"},
		"an uppercase digest": {func(reg, _ map[string]any) { reg["releaseDigest"] = "sha256:" + strings.Repeat("A", 64) },
			"release digest"},
		"a short digest":           {func(reg, _ map[string]any) { reg["releaseDigest"] = "sha256:" + strings.Repeat("1", 63) }, "release digest"},
		"another digest algorithm": {func(reg, _ map[string]any) { reg["releaseDigest"] = "sha512:" + strings.Repeat("1", 128) }, "release digest"},
		"a tag, not a digest":      {func(reg, _ map[string]any) { reg["releaseDigest"] = "latest" }, "release digest"},
		"an unknown protocol":      {func(reg, _ map[string]any) { reg["protocol"] = "konstapel.provider.v2" }, "protocol"},
		"a malformed protocol":     {func(reg, _ map[string]any) { reg["protocol"] = "grpc" }, "protocol"},
		"a negative protocol revision": {func(reg, _ map[string]any) { reg["protocolRevision"] = -1 },
			"protocol revision"},
		"capabilities": {func(reg, _ map[string]any) { reg["capabilities"] = []any{"Collect"} }, "capabilities or endpoint configuration"},
		"a source endpoint": {func(reg, _ map[string]any) {
			reg["endpoint"] = map[string]any{"namespace": "p", "service": "s", "port": 443, "serverName": "s.p.svc", "trustConfigMap": "ca", "trustKey": "ca.crt"}
		}, "capabilities or endpoint configuration"},
		"an evaluator endpoint": {func(reg, _ map[string]any) {
			reg["evaluatorEndpoint"] = map[string]any{"namespace": "p", "service": "e", "port": 443, "serverName": "e.p.svc", "trustConfigMap": "ca", "trustKey": "ca.crt"}
		}, "capabilities or endpoint configuration"},
	}
	for member, names := range identityMembers {
		if _, dup := cases["no "+member+" member"]; dup {
			t.Fatalf("case %q is named twice", member)
		}
		if _, dup := cases["an empty "+member]; dup {
			t.Fatalf("case %q is named twice", member)
		}
		cases["no "+member+" member"] = mutation{func(reg, _ map[string]any) { delete(reg, member) }, names}
		cases["an empty "+member] = mutation{func(reg, _ map[string]any) {
			switch reg[member].(type) {
			case string:
				reg[member] = ""
			default:
				reg[member] = 0
			}
		}, names}
	}
	for shape, raw := range identityRecords(t) {
		for name, c := range cases {
			t.Run(shape+"/"+name, func(t *testing.T) {
				err := readAnyRecord(editRegistration(t, raw, c.edit))
				if !errors.Is(err, ErrIncompleteRegistration) || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("got %v, want %v naming %q", err, ErrIncompleteRegistration, c.want)
				}
			})
		}
	}
}

// Identities at the bounds the AssessmentProvider API admits are complete:
// the checks refuse only what no registration can be.
func TestRecordedIdentityAtTheAPIBounds(t *testing.T) {
	for name, f := range map[string]func(*Frozen){
		"a dotted name of 253 bytes": func(f *Frozen) { f.Registration = strings.Repeat("a.", 126) + "a" },
		"a single-character name":    func(f *Frozen) { f.Registration = "r" },
		"a UUID":                     func(f *Frozen) { f.UID = "0b6e7c1a-5f0e-4d0c-9c1e-2f4b7a9d3e11" },
		"a uid of 128 bytes":         func(f *Frozen) { f.UID = strings.Repeat("u", 128) },
		"a late revision":            func(f *Frozen) { f.Revision = 1 << 40 },
		"a provider of 63 bytes":     func(f *Frozen) { f.Provider = strings.Repeat("p", 63) },
		"a provider named like one":  func(f *Frozen) { f.Provider = "konstapelx" },
		"later versions":             func(f *Frozen) { f.ContractVersion, f.EvaluatorVersion, f.PayloadVersion = 7, 3, 9 },
		"protocol revision 1":        func(f *Frozen) { f.ProtocolRevision = 1 },
		"a later protocol revision":  func(f *Frozen) { f.ProtocolRevision = 3 },
		"no capabilities member":     func(f *Frozen) { f.Capabilities = nil },
	} {
		x := cFrozen()
		f(&x)
		if err := x.CheckRecorded(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if cFrozen().Protocol != v1alpha1.ProviderProtocolV1 {
		t.Fatal("the test identity's protocol is not the API's")
	}
}
