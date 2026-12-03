// Package provider is a tiny synthetic reporting provider built only on the
// public Konstapel provider kit. It collects existing "evidence" (object
// labels) from a source for the subjects of the host's frozen inventory:
// namespaces and workloads, stages each result as a CollectionResult until the host
// acknowledges it, and evaluates one check kind, RequiredLabel, over a
// frozen payload.
//
// The quickstart runs it as one process over a fixed in-memory source. The
// reference chart (chart/, see docs/integration/external-provider-chart.md)
// runs the same code as two deployments with separate identities, each its
// own registered endpoint: a source worker that reads Namespaces and the
// inventory's workloads from the Kubernetes API and only collects, and a credential-free evaluator that
// only evaluates (Roles).
//
// Its staging follows the protocol's cleanup contract: a staged result is
// served unchanged until the host acknowledges it, which releases it, or
// until its handoff window (Handoff, the reference's expires_at) ends,
// after which it is dropped: reading it is RESULT_EXPIRED, or NOT_FOUND
// once dropped, and the host reads either as lost evidence. The host
// acknowledges only durably captured results, so a result whose capture
// the host discarded is left to expire. Expired results are dropped
// whenever the staging is used, so unacknowledged results never outlive
// their window by more than the next call.
//
// It is a demonstration of the protocol, not a supported provider: staging
// lives in memory, so a restart loses unacknowledged results (the host
// reads them as lost evidence). A real provider persists staged results
// until acknowledgement or the end of the handoff window.
package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// Identity and versions of the example provider. Each version is its own
// compatibility dimension.
const (
	Name             = "example-reporting"
	ContractVersion  = 1
	PayloadVersion   = 1
	EvaluatorVersion = 1
	// CheckKind is the only check kind the provider evaluates. Its
	// definition is {"label": "<name>"}: the namespace or workload must
	// carry that label.
	CheckKind = "reporting.example.test/v1/RequiredLabel"
	// Handoff is how long a staged result waits for acknowledgement.
	Handoff = 10 * time.Minute
	// QuickstartImplementation is the implementation the quickstart's
	// combined process reports. A deployed provider reports its release
	// digest instead, the one its registration expects.
	QuickstartImplementation = "example-reporting quickstart (unversioned local build)"
)

// Object is one object of a source: its uid and labels.
type Object struct {
	UID    string
	Labels map[string]string
}

// Namespace is one namespace of a source.
type Namespace = Object

// ObjectSource is where Collect reads: the quickstart's Synthetic map or
// the Kubernetes API (Kubernetes). Namespace and Workload report
// found=false for an object the source does not have; any other failure is
// an error, never an absent object. Workload reports ErrForbidden for a
// resource the source may not read. String names the source in
// limitations.
type ObjectSource interface {
	Namespace(ctx context.Context, name string) (ns Namespace, found bool, err error)
	Workload(ctx context.Context, resource, namespace, name string) (obj Object, found bool, err error)
	String() string
}

// Synthetic is a fixed in-memory source of namespaces. It holds no
// workloads.
type Synthetic map[string]Namespace

// Namespace looks name up in the map.
func (s Synthetic) Namespace(_ context.Context, name string) (Namespace, bool, error) {
	ns, ok := s[name]
	return ns, ok, nil
}

// Workload finds nothing: the synthetic source holds namespaces only.
func (Synthetic) Workload(context.Context, string, string, string) (Object, bool, error) {
	return Object{}, false, nil
}

func (Synthetic) String() string { return "the synthetic source" }

// Source is the synthetic evidence source the quickstart reads: two
// namespaces, one labeled with an owner and one without.
func Source() Synthetic {
	return Synthetic{
		"team-a": {UID: "6f1c7a52-0000-4000-8000-00000000000a", Labels: map[string]string{"owner": "alice"}},
		"team-b": {UID: "6f1c7a52-0000-4000-8000-00000000000b", Labels: map[string]string{}},
	}
}

// Description is the Describe response of the quickstart's combined
// process.
func Description() *providerv1.DescribeResponse {
	return Describe(RoleCombined, QuickstartImplementation)
}

// Describe is the Describe response of a process serving role, reporting
// implementation. The worker and the evaluator describe the same provider,
// contract, versions, limits and release; only their capabilities differ.
func Describe(role Role, implementation string) *providerv1.DescribeResponse {
	capabilities := []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_EVALUATE}
	switch role {
	case RoleWorker:
		capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT}
	case RoleEvaluator:
		capabilities = []providerv1.Capability{providerv1.Capability_CAPABILITY_EVALUATE}
	}
	return &providerv1.DescribeResponse{
		Provider:         &providerv1.ProviderContract{Name: Name, Version: ContractVersion},
		ProtocolVersions: []uint32{providerkit.ProtocolVersion},
		EvaluatorVersion: EvaluatorVersion,
		Payload:          &providerv1.PayloadCompatibility{Write: PayloadVersion, Read: []uint32{PayloadVersion}},
		Capabilities:     capabilities,
		Checks:           []*providerv1.CheckKind{{Kind: CheckKind}},
		// Stricter than the kit defaults, so even this small payload
		// travels in several chunks. The host applies the stricter of its
		// own bounds and these.
		Limits:         &providerv1.Limits{MaxResultBytes: 1 << 20, MaxChunkBytes: 256, MaxObservations: 1000},
		Implementation: implementation,
	}
}

// details is version 1 of the provider's evidence details: one object's
// name and labels and, for a workload, its resource and namespace. It is
// the only part of a staged CollectionResult in the provider's own format.
type details struct {
	Resource  string            `json:"resource,omitempty"`
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels"`
}

type staged struct {
	ref  *providerv1.ResultReference
	data []byte
}

// Provider implements the kit's Collector and Results over a source, and,
// in the quickstart's combined process, Evaluator.
type Provider struct {
	source ObjectSource
	now    func() time.Time

	mu     sync.Mutex
	staged map[string]staged
}

// New returns a provider reading source.
func New(source ObjectSource) *Provider {
	return &Provider{source: source, now: time.Now, staged: map[string]staged{}}
}

// Handlers are the combined process's kit handlers: collection and
// evaluation in one process.
func (p *Provider) Handlers() providerkit.Handlers {
	return providerkit.Handlers{Collector: p, Results: p, Evaluator: Evaluator{}}
}

// Collect reads the source for every subject of the frozen inventory. A
// namespace or workload whose name, namespace and UID all match its subject
// is one evidence item, attributed to that subject and every check the
// inventory expects for it. Every other subject is a limitation, never an
// empty pass: an object the source lacks or knows under another UID, a
// workload outside the scope's namespaces and a workload resource the
// source may not read. A source that cannot be read otherwise fails the
// collection: nothing is staged.
func (p *Provider) Collect(ctx context.Context, req *providerv1.CollectRequest) (*providerv1.ResultReference, error) {
	data, err := p.CollectResult(ctx, req.GetScope(), req.GetInventory())
	if err != nil {
		return nil, err
	}
	now := p.now().UTC().Truncate(time.Second)
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	ref := &providerv1.ResultReference{
		ResultId:       "result-" + hex.EncodeToString(id),
		Provider:       &providerv1.ProviderContract{Name: Name, Version: ContractVersion},
		PayloadVersion: PayloadVersion,
		SizeBytes:      uint64(len(data)),
		Sha256:         providerkit.Digest(data),
		ExpiresAt:      timestamppb.New(now.Add(Handoff)),
	}
	p.mu.Lock()
	p.expire()
	p.staged[ref.GetResultId()] = staged{ref: ref, data: data}
	p.mu.Unlock()
	return ref, nil
}

// CollectResult reads the source for every subject of inv within scope
// and returns the CollectionResult's staged bytes, as Collect describes.
// The scan Job (RunScanJob) reads the same way.
func (p *Provider) CollectResult(ctx context.Context, scope *providerv1.Scope, inv *providerv1.Inventory) ([]byte, error) {
	now := p.now().UTC().Truncate(time.Second)
	out := &providerv1.CollectionResult{}
	limit := func(subject, message string) {
		out.Limitations = append(out.Limitations, &providerv1.SubjectLimitation{Subject: subject, Message: message})
	}
	names := map[string]string{}
	for _, ns := range scope.GetNamespaces() {
		names[ns.GetUid()] = ns.GetName()
	}
	for _, s := range inv.GetSubjects() {
		if s.GetResource() != providerkit.NamespaceResource {
			e, msg, err := p.workload(ctx, s, names[s.GetNamespaceUid()], now)
			switch {
			case err != nil:
				return nil, err
			case e == nil:
				limit(s.GetUid(), msg)
			default:
				out.Evidence = append(out.Evidence, e)
			}
			continue
		}
		src, ok, err := p.source.Namespace(ctx, s.GetName())
		switch {
		case err != nil:
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "read namespace %s: %v", s.GetName(), err)
		case !ok:
			limit(s.GetUid(), "namespace "+s.GetName()+" is not in "+p.source.String())
			continue
		case src.UID != s.GetUid():
			limit(s.GetUid(), "namespace "+s.GetName()+" has another uid in "+p.source.String())
			continue
		}
		e, err := namespaceEvidence(s, src, now)
		if err != nil {
			return nil, err
		}
		out.Evidence = append(out.Evidence, e)
	}
	return protojson.Marshal(out)
}

// expire drops every staged result whose handoff window ended. The caller
// holds p.mu.
func (p *Provider) expire() {
	now := p.now()
	for id, s := range p.staged {
		if !now.Before(s.ref.GetExpiresAt().AsTime()) {
			delete(p.staged, id)
		}
	}
}

// workload reads one workload subject in namespace, the name of its scope
// namespace. It returns the subject's evidence item, or the limitation
// message when there is none; an error fails the collection.
func (p *Provider) workload(ctx context.Context, s *providerv1.InventorySubject, namespace string, now time.Time) (*providerv1.Evidence, string, error) {
	what := s.GetResource() + " " + s.GetName()
	if namespace == "" {
		return nil, what + " is not in a scope namespace", nil
	}
	what = s.GetResource() + " " + namespace + "/" + s.GetName()
	if _, _, _, err := ParseResource(s.GetResource()); err != nil {
		return nil, what + " is not assessed: " + err.Error(), nil
	}
	obj, ok, err := p.source.Workload(ctx, s.GetResource(), namespace, s.GetName())
	switch {
	case errors.Is(err, ErrForbidden):
		return nil, what + " is not assessed: " + p.source.String() + " does not grant reading " + s.GetResource(), nil
	case err != nil:
		return nil, "", providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "read %s: %v", what, err)
	case !ok:
		return nil, what + " is not in " + p.source.String(), nil
	case obj.UID != s.GetUid():
		return nil, what + " has another uid in " + p.source.String(), nil
	}
	e, err := evidence("workload/"+s.GetUid(), details{Resource: s.GetResource(), Namespace: namespace, Name: s.GetName(), Labels: obj.Labels}, s, now)
	return e, "", err
}

// namespaceEvidence is one namespace's evidence item.
func namespaceEvidence(s *providerv1.InventorySubject, ns Namespace, observed time.Time) (*providerv1.Evidence, error) {
	return evidence("namespace/"+s.GetName(), details{Name: s.GetName(), Labels: ns.Labels}, s, observed)
}

// evidence is one object's evidence item, attributed to subject s and each
// of its checks.
func evidence(id string, det details, s *providerv1.InventorySubject, observed time.Time) (*providerv1.Evidence, error) {
	raw, err := json.Marshal(det)
	if err != nil {
		return nil, err
	}
	d := &structpb.Struct{}
	if err := protojson.Unmarshal(raw, d); err != nil {
		return nil, err
	}
	e := &providerv1.Evidence{Id: id, Observed: timestamppb.New(observed), Details: d}
	for _, c := range s.GetChecks() {
		e.Attributions = append(e.Attributions, &providerv1.Attribution{Subject: s.GetUid(), Check: c})
	}
	return e, nil
}

// Result returns a staged result's reference and bytes.
func (p *Provider) Result(_ context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.staged[id]
	if !ok {
		return nil, nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result %s is unknown", id)
	}
	if !p.now().Before(s.ref.GetExpiresAt().AsTime()) {
		p.expire()
		return nil, nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED, "result %s expired unacknowledged", id)
	}
	return s.ref, s.data, nil
}

// Release drops a staged result the host acknowledged.
func (p *Provider) Release(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.staged, id)
	return nil
}

// Staged reports how many results wait for acknowledgement within their
// handoff window.
func (p *Provider) Staged() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.expire()
	return len(p.staged)
}

// Evaluator is the provider's evaluation: a pure function of the start
// message and the payload. It holds no source, so the evaluator process
// has nothing to read but its input.
type Evaluator struct{}

// Evaluate evaluates every RequiredLabel check, reading only the start and
// the payload: the CollectionResult the host captured. A check requires
// the label its definition names: its "label" member (the quickstart's
// literal definition), otherwise its metadata.name (a bundle's check
// definition, which carries no other data). A definition that declares
// spec.resources expects workload evidence only; one that does not
// expects every scope namespace, as the quickstart's does. A workload's
// observation subject is the inventory UID its evidence is attributed to,
// the key the host assesses observations by; a namespace's is its name.
// The payload cannot name a workload it has no evidence for; the host's
// frozen inventory is the denominator of workload observations.
func (Evaluator) Evaluate(_ context.Context, start *providerv1.EvaluateStart, data []byte) (*providerkit.Evaluation, error) {
	res, err := providerkit.ParseCollectionResult(data, nil)
	if err != nil {
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "payload is not a CollectionResult: %v", err)
	}
	type found struct {
		labels   map[string]string
		observed time.Time
	}
	// byPair is each (namespace uid, check) the payload attributes evidence
	// to.
	byPair := map[[2]string]found{}
	// workloads are the payload's workload attributions, in payload order.
	type workload struct{ key, uid, check string }
	var workloads []workload
	for _, e := range res.GetEvidence() {
		raw, err := protojson.Marshal(e.GetDetails())
		var d details
		if err == nil {
			err = json.Unmarshal(raw, &d)
		}
		if err != nil {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "evidence %s details are not version %d: %v", e.GetId(), PayloadVersion, err)
		}
		for _, a := range e.GetAttributions() {
			byPair[[2]string{a.GetSubject(), a.GetCheck()}] = found{labels: d.Labels, observed: e.GetObserved().AsTime()}
			if d.Resource != "" {
				workloads = append(workloads, workload{key: a.GetSubject(), uid: a.GetSubject(), check: a.GetCheck()})
			}
		}
	}
	at := start.GetEvaluationTime().AsTime()
	var obs []*providerv1.Observation
	for _, check := range start.GetChecks() {
		var def struct {
			Label    string `json:"label"`
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Resources []json.RawMessage `json:"resources"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(check.GetDefinition(), &def); err != nil {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "check %s definition is not a JSON object", check.GetName())
		}
		if def.Label == "" {
			def.Label = def.Metadata.Name
		}
		if def.Label == "" {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "check %s definition needs a label", check.GetName())
		}
		subjects := []workload{}
		if len(def.Spec.Resources) == 0 {
			for _, ns := range start.GetScope().GetNamespaces() {
				subjects = append(subjects, workload{key: ns.GetName(), uid: ns.GetUid(), check: check.GetName()})
			}
		}
		for _, w := range workloads {
			if w.check == check.GetName() {
				subjects = append(subjects, w)
			}
		}
		for _, sub := range subjects {
			o := &providerv1.Observation{Subject: sub.key, Check: check.GetName()}
			got, ok := byPair[[2]string{sub.uid, check.GetName()}]
			switch {
			case !ok:
				o.State = providerv1.EvidenceState_EVIDENCE_STATE_MISSING
			case got.observed.After(at):
				o.State = providerv1.EvidenceState_EVIDENCE_STATE_REJECTED
			default:
				o.State = providerv1.EvidenceState_EVIDENCE_STATE_ATTRIBUTABLE
				o.Evaluated = timestamppb.New(got.observed)
				if _, has := got.labels[def.Label]; has {
					o.Raw, o.Outcome = "present", providerv1.Outcome_OUTCOME_PASS
				} else {
					o.Raw, o.Outcome = "absent", providerv1.Outcome_OUTCOME_FAIL
				}
			}
			obs = append(obs, o)
		}
	}
	return &providerkit.Evaluation{Observations: obs}, nil
}
