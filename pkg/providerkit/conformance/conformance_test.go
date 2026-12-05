package conformance_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
	"github.com/backend-bunny/Konstapel/pkg/providerkit/conformance"
)

// A minimal kit provider, independent of the reference example: its
// source labels namespaces, its collection attributes each inventory
// namespace's labels to the namespace's checks, and its evaluator reports
// whether each scope namespace has evidence.

const (
	name  = "conformance-fixture"
	check = "has-labels"
	kind  = "conformance.example.test/v1/HasLabels"
)

var source = map[string]map[string]string{
	"alpha": {"owner": "a"},
	"beta":  {},
	"gamma": {"owner": "c"},
}

type fixture struct {
	mu     sync.Mutex
	staged map[string][2][]byte // id -> ref (protojson), data
	refs   map[string]*providerv1.ResultReference
}

func (f *fixture) Collect(_ context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	observed := timestamppb.New(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	out := &providerv1.CollectionResult{}
	for _, s := range req.GetInventory().GetSubjects() {
		labels, ok := source[s.GetName()]
		if !ok {
			out.Limitations = append(out.Limitations, &providerv1.SubjectLimitation{Subject: s.GetUid(), Message: "not in the source"})
			continue
		}
		d, err := structpb.NewStruct(map[string]any{"name": s.GetName(), "labels": len(labels)})
		if err != nil {
			return nil, err
		}
		e := &providerv1.Evidence{Id: "ns/" + s.GetName(), Observed: observed, Details: d}
		for _, c := range s.GetChecks() {
			e.Attributions = append(e.Attributions, &providerv1.Attribution{Subject: s.GetUid(), Check: c})
		}
		out.Evidence = append(out.Evidence, e)
	}
	data, err := protojson.Marshal(out)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	ref := &providerv1.ResultReference{ResultId: "r-" + hex.EncodeToString(id), Provider: &providerv1.ProviderContract{Name: name, Version: 1},
		PayloadVersion: 1, SizeBytes: uint64(len(data)), Sha256: providerkit.Digest(data), ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refs[ref.GetResultId()] = ref
	f.staged[ref.GetResultId()] = [2][]byte{nil, data}
	return ref, nil
}

func (f *fixture) Result(_ context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.staged[id]
	if !ok {
		return nil, nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result %s is unknown", id)
	}
	return f.refs[id], s[1], nil
}

func (f *fixture) Release(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.staged, id)
	return nil
}

type evaluator struct{}

func (evaluator) Evaluate(_ context.Context, start *providerv1.EvaluateStart, data []byte) (*providerkit.Evaluation, error) {
	res, err := providerkit.ParseCollectionResult(data, nil)
	if err != nil {
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "payload: %v", err)
	}
	evidenced := map[string]*providerv1.Evidence{}
	for _, e := range res.GetEvidence() {
		for _, a := range e.GetAttributions() {
			evidenced[a.GetSubject()+"/"+a.GetCheck()] = e
		}
	}
	var obs []*providerv1.Observation
	for _, c := range start.GetChecks() {
		for _, ns := range start.GetScope().GetNamespaces() {
			o := &providerv1.Observation{Subject: ns.GetName(), Check: c.GetName(), State: providerv1.EvidenceState_EVIDENCE_STATE_MISSING}
			if e, ok := evidenced[ns.GetUid()+"/"+c.GetName()]; ok {
				o.State, o.Evaluated = providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE, e.GetObserved()
				o.Raw, o.Outcome = "labeled", providerv1.Outcome_OUTCOME_PASS
				if e.GetDetails().GetFields()["labels"].GetNumberValue() == 0 {
					o.Raw, o.Outcome = "unlabeled", providerv1.Outcome_OUTCOME_FAIL
				}
			}
			obs = append(obs, o)
		}
	}
	return &providerkit.Evaluation{Observations: obs}, nil
}

func description() *providerv1.DescribeResponse {
	return &providerv1.DescribeResponse{
		Provider:         &providerv1.ProviderContract{Name: name, Version: 1},
		ProtocolVersions: []uint32{providerkit.ProtocolVersion},
		EvaluatorVersion: 1,
		Payload:          &providerv1.PayloadCompatibility{Write: 1, Read: []uint32{1}},
		Capabilities:     []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_EVALUATE},
		Checks:           []*providerv1.CheckKind{{Kind: kind}},
		// Small chunks, so every transfer spans several.
		Limits:         &providerv1.Limits{MaxResultBytes: 1 << 16, MaxChunkBytes: 64, MaxObservations: 100},
		Implementation: "conformance fixture",
	}
}

func uid(ns string) string {
	return "00000000-0000-4000-8000-" + hex.EncodeToString([]byte(ns + "      "))[:12]
}

func namespaceSubject(ns string) *providerv1.InventorySubject {
	return &providerv1.InventorySubject{Uid: uid(ns), NamespaceUid: uid(ns), Resource: providerkit.NamespaceResource,
		Name: ns, Revision: "r1", Checks: []string{check}}
}

func reporting() conformance.Reporting {
	scope := &providerv1.Scope{Cluster: "fixture"}
	inv := &providerv1.Inventory{Supplements: providerv1.Supplements_SUPPLEMENTS_NONE}
	// alpha and beta have evidence; delta is missing from the source;
	// gamma is in the source but outside the inventory.
	for _, ns := range []string{"alpha", "beta", "delta"} {
		scope.Namespaces = append(scope.Namespaces, &providerv1.Namespace{Name: ns, Uid: uid(ns)})
		inv.Subjects = append(inv.Subjects, namespaceSubject(ns))
	}
	return conformance.Reporting{
		Expect: providerkit.Compatibility{Provider: name, ContractVersion: 1, PayloadVersion: 1, EvaluatorVersion: 1,
			Capabilities: []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_EVALUATE}},
		Target: conformance.Kit(description(), func() providerkit.Handlers {
			f := &fixture{staged: map[string][2][]byte{}, refs: map[string]*providerv1.ResultReference{}}
			return providerkit.Handlers{Collector: f, Results: f, Evaluator: evaluator{}}
		}),
		Scope:     scope,
		Inventory: inv,
		Outside:   []*providerv1.InventorySubject{namespaceSubject("gamma")},
		Checks:    []*providerv1.CheckDefinition{{Kind: kind, Name: check, Definition: []byte(`{}`)}},
		At:        time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		Timeout:   10 * time.Second,
	}
}

func TestFixtureConforms(t *testing.T) {
	conformance.Run(t, reporting())
}

func TestSuiteCatchesEveryMutation(t *testing.T) {
	conformance.RunMutations(t, reporting())
}

// TestEveryKindHasAMutation keeps the catalogue honest: each rule the
// reporting suite checks, other than setup, is broken by at least one
// mutation, and every Kind is a reporting or a scan Kind.
func TestEveryKindHasAMutation(t *testing.T) {
	covered := map[conformance.Kind]bool{}
	for _, k := range conformance.Mutations() {
		covered[k] = true
	}
	for _, k := range conformance.AllKinds {
		if !slices.Contains(conformance.ReportingKinds, k) && !slices.Contains(conformance.ScanKinds, k) {
			t.Errorf("%s is checked by neither suite", k)
		}
	}
	for _, k := range conformance.ReportingKinds {
		if k != conformance.KindSetup && !covered[k] {
			t.Errorf("no mutation breaks %s", k)
		}
	}
}

// TestVacuousCasesAreRefused checks that a case which would pass without
// exercising its checks is a setup violation.
func TestVacuousCasesAreRefused(t *testing.T) {
	for what, mutate := range map[string]func(*conformance.Reporting){
		"no outside subject":     func(r *conformance.Reporting) { r.Outside = nil },
		"no evaluation time":     func(r *conformance.Reporting) { r.At = time.Time{} },
		"outside name in scope":  func(r *conformance.Reporting) { r.Outside[0].Name = "alpha" },
		"no evaluate capability": func(r *conformance.Reporting) { r.Expect.Capabilities = r.Expect.Capabilities[:1] },
		"no evidence": func(r *conformance.Reporting) {
			r.Scope.Namespaces = r.Scope.Namespaces[2:]
			r.Inventory.Subjects = r.Inventory.Subjects[2:]
		},
	} {
		t.Run(what, func(t *testing.T) {
			r := reporting()
			mutate(&r)
			errs := conformance.Check(t.Context(), r)
			if !slices.ContainsFunc(errs, func(err error) bool { return conformance.KindOf(err) == conformance.KindSetup }) {
				t.Errorf("want a setup violation, got %v", errs)
			}
		})
	}
}
