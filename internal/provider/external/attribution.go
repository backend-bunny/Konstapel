package external

import (
	"fmt"
	"slices"
	"time"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// MaxDiagnostics bounds the diagnostics of one collection. Further
// withheld items are counted in Attribution.DiagnosticsOmitted.
const MaxDiagnostics = 64

// DiagnosticReason is why the host withheld an item of a result.
type DiagnosticReason string

const (
	// DiagnosticOutOfScope: an attribution or limitation names a subject
	// that is neither an inventory subject nor an accepted supplement.
	DiagnosticOutOfScope DiagnosticReason = "OutOfScope"
	// DiagnosticUnexpectedCheck: an attribution or limitation names a check
	// that is not expected for its subject (for a supplement, its parent).
	DiagnosticUnexpectedCheck DiagnosticReason = "UnexpectedCheck"
	// DiagnosticSupplementNotAllowed: a supplement of an inventory that
	// allows none.
	DiagnosticSupplementNotAllowed DiagnosticReason = "SupplementNotAllowed"
	// DiagnosticOrphanSupplement: a supplement whose parent is not an
	// inventory workload subject.
	DiagnosticOrphanSupplement DiagnosticReason = "OrphanSupplement"
	// DiagnosticSupplementCollision: a supplement whose id is an inventory
	// subject's UID.
	DiagnosticSupplementCollision DiagnosticReason = "SupplementCollision"
	// DiagnosticOutsideScanScope: an attribution or limitation names an
	// expectation of the run's inventory that the scan was not authorized
	// for, or a supplement's parent is no subject of the scan (a scan
	// narrower than its run, AttributeWithin).
	DiagnosticOutsideScanScope DiagnosticReason = "OutsideScanScope"
	// DiagnosticInsideScanScope: the existing evidence of a combined run
	// names an expectation of the scan's partition, which the scan's
	// result alone assesses (AttributeSource, design Decision 2 of
	// add-narrow-scan-combined-evidence).
	DiagnosticInsideScanScope DiagnosticReason = "InsideScanScope"
	// DiagnosticCrossesSourcePartition: an evidence item of either source
	// of a combined run names expectations of both partitions. Protocol
	// revision 2 defines no split of an item, so it is withheld whole
	// (AttributeSource).
	DiagnosticCrossesSourcePartition DiagnosticReason = "CrossesSourcePartition"
)

// Diagnostic is one withheld item. Item locates it in the result, for
// example "evidence[3]"; the message says why. Neither repeats a
// provider-supplied identifier or detail, because diagnostics reach
// operator status.
type Diagnostic struct {
	Reason  DiagnosticReason `json:"reason"`
	Item    string           `json:"item"`
	Message string           `json:"message"`
}

// Evidence is an accepted evidence item: every attribution names an
// inventory subject or accepted supplement and a check expected for it.
// Its details stay in the payload, uninterpreted.
type Evidence struct {
	ID           string        `json:"id"`
	Attributions []Expectation `json:"attributions"`
	Observed     time.Time     `json:"observed"`
}

// Supplement is an accepted supplement of an inventory workload.
type Supplement struct {
	ID     string `json:"id"`
	Parent string `json:"parent"`
	Kind   string `json:"kind"`
	Name   string `json:"name,omitempty"`
}

// Missing is an expectation without accepted evidence, with the provider's
// limitation for it when it gave one. Missing evidence is never a pass.
type Missing struct {
	Expectation
	Limitation string `json:"limitation,omitempty"`
}

// Attribution is a result attributed against its frozen inventory (design
// Decision 9).
type Attribution struct {
	// Evidence are the accepted items, in result order.
	Evidence []Evidence `json:"evidence"`
	// Supplements are the accepted supplements, in result order.
	Supplements []Supplement `json:"supplements,omitempty"`
	// Missing are the inventory's expectations without accepted evidence
	// attributed to the inventory subject itself, sorted. Evidence
	// attributed only to a supplement never removes one.
	Missing []Missing `json:"missing"`
	// SupplementalMissing are the accepted supplements' expectations
	// (their parent's checks) without accepted evidence, sorted.
	SupplementalMissing []Missing `json:"supplementalMissing,omitempty"`
	// Withheld counts the evidence items that were not accepted.
	Withheld int `json:"withheld"`
	// Diagnostics are the first MaxDiagnostics withheld items;
	// DiagnosticsOmitted counts the rest.
	Diagnostics        []Diagnostic `json:"diagnostics,omitempty"`
	DiagnosticsOmitted int          `json:"diagnosticsOmitted,omitempty"`
}

func (a *Attribution) diagnose(reason DiagnosticReason, item, format string, args ...any) {
	if len(a.Diagnostics) >= MaxDiagnostics {
		a.DiagnosticsOmitted++
		return
	}
	a.Diagnostics = append(a.Diagnostics, Diagnostic{Reason: reason, Item: item, Message: fmt.Sprintf(format, args...)})
}

// Attribute validates a structurally checked result
// (providerkit.ParseCollectionResult) against the frozen inventory it was
// collected for:
//
//   - a supplement is accepted only when the inventory allows supplements,
//     its parent is an inventory workload subject, and its id is no
//     inventory UID;
//   - an evidence item is accepted only when every one of its attributions
//     names an inventory subject or an accepted supplement and a check
//     expected for it (for a supplement, for its parent). An item with any
//     other attribution is withheld whole, because its details may carry
//     the other subject's data;
//   - a limitation is kept only for a known subject and expected check;
//   - every inventory expectation without an accepted item attributed to
//     that subject itself is missing.
//
// Withheld items and limitations are diagnostics, never evidence.
func Attribute(inv Inventory, res *providerv1.CollectionResult) Attribution {
	a, _ := attribute(inv, nil, partitionRule{}, res)
	return a
}

// AttributeWithin attributes the result of a scan authorized for part of
// inv only (add-narrow-scan-combined-evidence task 2.1): within is the
// scan's partition of inv (ScanPartition), its subjects with the checks
// the scan was authorized for. Attribute's rules apply against inv, and
// in addition an evidence item is accepted only when every attribution
// names an expectation of within (for a supplement, of its parent), a
// supplement only when its parent is a subject of within, and a
// limitation is kept only for a subject of within and, when it names one,
// a check of within. Everything else is withheld or ignored with an
// OutsideScanScope diagnostic. inv stays the denominator: each of its
// expectations without an accepted item is missing, so an expectation
// outside the scan's scope is always missing.
func AttributeWithin(inv, within Inventory, res *providerv1.CollectionResult) Attribution {
	a, _ := attribute(inv, &within, scanScope, res)
	return a
}

// AttributeSource attributes the result of one source of a combined run
// (add-narrow-scan-combined-evidence design Decision 2): within is the
// source's partition of inv, the scan's (ScanPartition) or the existing
// evidence's (Partitions). It accepts exactly what AttributeWithin
// accepts, and names what it withholds for the source: an item that
// names expectations of both partitions is withheld whole as
// CrossesSourcePartition, since protocol revision 2 defines no split of
// an item; anything else of the other partition is OutsideScanScope in
// the scan's result and InsideScanScope in the existing evidence.
func AttributeSource(inv, within Inventory, kind SourceKind, res *providerv1.CollectionResult) Attribution {
	rule := scanScope
	if kind == SourceExisting {
		rule = existingScope
	}
	rule.crossing = true
	a, _ := attribute(inv, &within, rule, res)
	return a
}

// partitionRule names what attribution within a partition withholds.
type partitionRule struct {
	outside DiagnosticReason
	// evidence, supplement and limitation are the messages of an
	// evidence item, a supplement and a limitation of the other
	// partition.
	evidence, supplement, limitation string
	// crossing withholds an item that names expectations of both
	// partitions as CrossesSourcePartition.
	crossing bool
}

var (
	// scanScope is the scan's: everything outside its authorized scope.
	scanScope = partitionRule{outside: DiagnosticOutsideScanScope,
		evidence:   "withheld: attribution %d names an expectation outside the scan's authorized scope",
		supplement: "withheld: its parent is outside the scan's authorized scope",
		limitation: "ignored: it names a subject or check outside the scan's authorized scope"}
	// existingScope is the existing evidence's: everything the run's scan
	// assesses.
	existingScope = partitionRule{outside: DiagnosticInsideScanScope,
		evidence:   "withheld: attribution %d names an expectation the run's scan assesses, so only the scan's result counts for it",
		supplement: "withheld: its parent's expectations are assessed by the run's scan only",
		limitation: "ignored: it names a subject or check the run's scan assesses"}
)

// crossesPartitions is the message of an item withheld whole because it
// names expectations of both sources.
const crossesPartitions = "withheld whole: it names expectations of both sources (the scan's and the existing evidence's) and cannot be split"

// attribute is Attribute, or AttributeWithin or AttributeSource when
// within is set (rule names what lies outside it); kept reports which of
// res's limitations it kept.
func attribute(inv Inventory, within *Inventory, rule partitionRule, res *providerv1.CollectionResult) (Attribution, []bool) {
	a := Attribution{Evidence: []Evidence{}, Missing: []Missing{}}
	expected := map[string]map[string]bool{}
	workload := map[string]bool{}
	for _, s := range inv.Subjects {
		checks := map[string]bool{}
		for _, c := range s.Checks {
			checks[c] = true
		}
		expected[s.UID] = checks
		workload[s.UID] = s.Resource != providerkit.NamespaceResource
	}
	// authorized is within's checks by subject, nil when every
	// expectation of inv may be attributed.
	var authorized map[string]map[string]bool
	if within != nil {
		authorized = map[string]map[string]bool{}
		for _, s := range within.Subjects {
			checks := map[string]bool{}
			for _, c := range s.Checks {
				checks[c] = true
			}
			authorized[s.UID] = checks
		}
	}
	parent := map[string]string{}
	for i, s := range res.GetSupplements() {
		item := fmt.Sprintf("supplements[%d]", i)
		switch {
		case !inv.Supplements:
			a.diagnose(DiagnosticSupplementNotAllowed, item, "withheld: the inventory allows no supplements")
		case expected[s.GetId()] != nil:
			a.diagnose(DiagnosticSupplementCollision, item, "withheld: its id is an inventory subject's uid")
		case !workload[s.GetParent()]:
			a.diagnose(DiagnosticOrphanSupplement, item, "withheld: its parent is not a workload subject of the inventory")
		case authorized != nil && authorized[s.GetParent()] == nil:
			a.diagnose(rule.outside, item, "%s", rule.supplement)
		default:
			parent[s.GetId()] = s.GetParent()
			a.Supplements = append(a.Supplements, Supplement{ID: s.GetId(), Parent: s.GetParent(), Kind: s.GetKind(), Name: s.GetName()})
		}
	}
	// owner is the inventory subject a known subject stands for: itself,
	// or a supplement's parent.
	owner := func(subject string) string {
		if p, ok := parent[subject]; ok {
			return p
		}
		return subject
	}
	// checksOf is the expected checks of a known subject, nil otherwise.
	checksOf := func(subject string) map[string]bool {
		if c, ok := expected[subject]; ok {
			return c
		}
		if p, ok := parent[subject]; ok {
			return expected[p]
		}
		return nil
	}
	// inScan reports whether the scan was authorized for check of a known
	// subject, or for the subject at all when check is empty.
	inScan := func(subject, check string) bool {
		if authorized == nil {
			return true
		}
		checks, ok := authorized[owner(subject)]
		return ok && (check == "" || checks[check])
	}
	covered := map[Expectation]bool{}
	for i, e := range res.GetEvidence() {
		item := fmt.Sprintf("evidence[%d]", i)
		// crosses reports whether the item also names an expectation of
		// the run inside within: it has observations in both partitions.
		crosses := func() bool {
			return slices.ContainsFunc(e.GetAttributions(), func(at *providerv1.Attribution) bool {
				checks := checksOf(at.GetSubject())
				return checks != nil && checks[at.GetCheck()] && inScan(at.GetSubject(), at.GetCheck())
			})
		}
		ok := true
		for j, at := range e.GetAttributions() {
			checks := checksOf(at.GetSubject())
			switch {
			case checks == nil:
				a.diagnose(DiagnosticOutOfScope, item, "withheld: attribution %d names a subject outside the inventory", j)
			case !checks[at.GetCheck()]:
				a.diagnose(DiagnosticUnexpectedCheck, item, "withheld: attribution %d names a check not expected for its subject", j)
			case !inScan(at.GetSubject(), at.GetCheck()) && rule.crossing && crosses():
				a.diagnose(DiagnosticCrossesSourcePartition, item, "%s", crossesPartitions)
			case !inScan(at.GetSubject(), at.GetCheck()):
				a.diagnose(rule.outside, item, rule.evidence, j)
			default:
				continue
			}
			ok = false
			break
		}
		if !ok {
			a.Withheld++
			continue
		}
		ev := Evidence{ID: e.GetId(), Observed: e.GetObserved().AsTime().UTC()}
		for _, at := range e.GetAttributions() {
			x := Expectation{Subject: at.GetSubject(), Check: at.GetCheck()}
			ev.Attributions = append(ev.Attributions, x)
			covered[x] = true
		}
		a.Evidence = append(a.Evidence, ev)
	}
	limited := map[Expectation]string{}
	kept := make([]bool, len(res.GetLimitations()))
	for i, l := range res.GetLimitations() {
		checks := checksOf(l.GetSubject())
		switch {
		case checks == nil:
			a.diagnose(DiagnosticOutOfScope, fmt.Sprintf("limitations[%d]", i), "ignored: it names a subject outside the inventory")
			continue
		case l.GetCheck() != "" && !checks[l.GetCheck()]:
			a.diagnose(DiagnosticUnexpectedCheck, fmt.Sprintf("limitations[%d]", i), "ignored: it names a check not expected for its subject")
			continue
		case !inScan(l.GetSubject(), l.GetCheck()):
			a.diagnose(rule.outside, fmt.Sprintf("limitations[%d]", i), "%s", rule.limitation)
			continue
		}
		kept[i] = true
		key := Expectation{Subject: l.GetSubject(), Check: l.GetCheck()}
		if _, seen := limited[key]; !seen {
			limited[key] = bound(l.GetMessage(), 256)
		}
	}
	missing := func(x Expectation) Missing {
		m := Missing{Expectation: x, Limitation: limited[x]}
		if m.Limitation == "" {
			m.Limitation = limited[Expectation{Subject: x.Subject}]
		}
		return m
	}
	for _, s := range inv.Subjects {
		for _, c := range s.Checks {
			if x := (Expectation{Subject: s.UID, Check: c}); !covered[x] {
				a.Missing = append(a.Missing, missing(x))
			}
		}
	}
	for _, s := range a.Supplements {
		for c := range expected[s.Parent] {
			if x := (Expectation{Subject: s.ID, Check: c}); !covered[x] {
				a.SupplementalMissing = append(a.SupplementalMissing, missing(x))
			}
		}
	}
	sortExpectations(a.Missing)
	sortExpectations(a.SupplementalMissing)
	return a, kept
}
