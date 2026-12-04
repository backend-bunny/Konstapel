package publication_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/publication"
)

func scanAt(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func validScan(mutate ...func(*publication.ScanDisposition)) publication.ScanDisposition {
	s := publication.ScanDisposition{Version: publication.ScanDispositionVersion, Disposition: publication.ScanStarted, Authorization: "Authorized",
		Reason: publication.ScanReasonResultNotRetrieved, ReservedAt: scanAt("2026-12-04T10:00:00Z"), Deadline: scanAt("2026-12-04T12:00:00Z"),
		OperationID: "scan-0123abcd"}
	for _, m := range mutate {
		m(&s)
	}
	return s
}

// Each disposition the owner named (requested, started, completed, not
// performed) validates with its reason, and with the reservation and
// operation only where they can exist. A namespace package never carries
// the provider's operation identity.
func TestScanDispositionValidation(t *testing.T) {
	ok := map[string]publication.ScanDisposition{
		"started": validScan(),
		"completed": validScan(func(s *publication.ScanDisposition) {
			s.Disposition, s.Reason = publication.ScanCompleted, "ResultAssessed"
		}),
		"requested": validScan(func(s *publication.ScanDisposition) {
			s.Disposition, s.Reason, s.OperationID = publication.ScanRequested, "ScanTimedOut", ""
		}),
		"refused": validScan(func(s *publication.ScanDisposition) {
			s.Disposition, s.Reason, s.OperationID = publication.ScanNotPerformed, "StartFailed", ""
		}),
		"gate off":   {Version: publication.ScanDispositionVersion, Disposition: publication.ScanNotPerformed, Authorization: "Authorized", Reason: "DispatchUnavailable"},
		"not authz":  {Version: publication.ScanDispositionVersion, Disposition: publication.ScanNotPerformed, Authorization: "NotAuthorized", Reason: "TriggerNotAuthorized"},
		"refusal":    {Version: publication.ScanDispositionVersion, Disposition: publication.ScanNotPerformed, Authorization: "Refused", Reason: "ScanNotAvailable"},
		"no op yet":  validScan(func(s *publication.ScanDisposition) { s.OperationID = "" }),
		"later code": validScan(func(s *publication.ScanDisposition) { s.Reason = "SomeLaterReason" }),
	}
	for name, s := range ok {
		if err := s.Validate(publication.ScopeBinding); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := s.ForScope(publication.ScopeNamespace).Validate(publication.ScopeNamespace); err != nil {
			t.Errorf("%s in a namespace package: %v", name, err)
		}
	}
	if s := validScan().ForScope(publication.ScopeNamespace); s.OperationID != "" {
		t.Fatal("a namespace package keeps the operation identity")
	}
	for name, c := range map[string]struct {
		s    publication.ScanDisposition
		kind publication.ScopeKind
		want string
	}{
		"unknown version":       {validScan(func(s *publication.ScanDisposition) { s.Version = "konstapel.io/scan-disposition/v2" }), publication.ScopeBinding, "unsupported version"},
		"no version":            {validScan(func(s *publication.ScanDisposition) { s.Version = "" }), publication.ScopeBinding, "unsupported version"},
		"unknown disposition":   {validScan(func(s *publication.ScanDisposition) { s.Disposition = "Succeeded" }), publication.ScopeBinding, "unknown disposition"},
		"unknown authorization": {validScan(func(s *publication.ScanDisposition) { s.Authorization = "Maybe" }), publication.ScopeBinding, "unknown authorization"},
		"free text reason":      {validScan(func(s *publication.ScanDisposition) { s.Reason = "the scan of team-a failed" }), publication.ScopeBinding, "stable reason code"},
		"no reason":             {validScan(func(s *publication.ScanDisposition) { s.Reason = "" }), publication.ScopeBinding, "stable reason code"},
		"not authorized but started": {validScan(func(s *publication.ScanDisposition) { s.Authorization = "NotAuthorized" }), publication.ScopeBinding,
			"not authorized is NotPerformed"},
		"refused with a reservation": {validScan(func(s *publication.ScanDisposition) {
			s.Authorization, s.Disposition, s.OperationID = "Refused", publication.ScanNotPerformed, ""
		}), publication.ScopeBinding, "not authorized is NotPerformed"},
		"started without reservation": {validScan(func(s *publication.ScanDisposition) { s.ReservedAt, s.Deadline = nil, nil }), publication.ScopeBinding,
			"reserved before its Start"},
		"half a reservation": {validScan(func(s *publication.ScanDisposition) { s.Deadline = nil }), publication.ScopeBinding, "together"},
		"deadline first": {validScan(func(s *publication.ScanDisposition) { s.Deadline = scanAt("2026-12-04T09:00:00Z") }), publication.ScopeBinding,
			"before deadline"},
		"operation of a requested scan": {validScan(func(s *publication.ScanDisposition) { s.Disposition = publication.ScanRequested }), publication.ScopeBinding,
			"only a Started or Completed"},
		"operation in a namespace package": {validScan(), publication.ScopeNamespace, "namespace package carries no operation"},
		"unrecordable operation":           {validScan(func(s *publication.ScanDisposition) { s.OperationID = "a b" }), publication.ScopeBinding, "recordable"},
	} {
		err := c.s.Validate(c.kind)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The disposition is read from summary.json strictly; the summary's other
// members are not interpreted, and a summary without one has none.
func TestParseScanDisposition(t *testing.T) {
	if s, err := publication.ParseScanDisposition([]byte(`{"scope":"Binding","export":"Assessment"}`), publication.ScopeBinding); s != nil || err != nil {
		t.Fatalf("a summary without a disposition: %+v %v", s, err)
	}
	good := `{"version":"konstapel.io/scan-disposition/v1","disposition":"NotPerformed","authorization":"Authorized","reason":"DispatchUnavailable"}`
	s, err := publication.ParseScanDisposition([]byte(`{"export":"Assessment","scan":`+good+`}`), publication.ScopeNamespace)
	if err != nil || s == nil || s.Reason != "DispatchUnavailable" {
		t.Fatalf("%+v %v", s, err)
	}
	for name, raw := range map[string]string{
		"unknown member":  `{"scan":{"version":"konstapel.io/scan-disposition/v1","disposition":"NotPerformed","authorization":"Authorized","reason":"X","message":"hi"}}`,
		"null":            `{"scan":null}`,
		"not an object":   `{"scan":"Started"}`,
		"summary not obj": `[]`,
		"unknown version": `{"scan":{"version":"konstapel.io/scan-disposition/v9","disposition":"NotPerformed","authorization":"Authorized","reason":"X"}}`,
	} {
		if s, err := publication.ParseScanDisposition([]byte(raw), publication.ScopeBinding); err == nil {
			t.Errorf("%s: read %+v", name, s)
		}
	}
}

// New readers and old packages: no package written before the scan
// disposition (the retained fixtures) has one, and each reads as none.
func TestScanDispositionAbsentFromEarlierPackages(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("..", "..", "testdata", "publication", "*"))
	if err != nil {
		t.Fatal(err)
	}
	dirs = append(dirs, filepath.Join("..", "..", "testdata", "providers", "replay", "package"))
	n := 0
	for _, dir := range dirs {
		if _, err := os.Stat(filepath.Join(dir, publication.DescriptorFile)); err != nil {
			continue
		}
		d, err := publication.LoadDescriptor(dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if _, err := os.Stat(filepath.Join(dir, publication.SummaryFile)); err != nil {
			continue // descriptor-only fixtures
		}
		n++
		if s, err := publication.ReadScanDisposition(dir, d); s != nil || err != nil {
			t.Fatalf("%s: %+v %v", dir, s, err)
		}
	}
	if n == 0 {
		t.Fatal("no retained package was read")
	}
}
