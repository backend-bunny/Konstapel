package attachments

// Attachment lifecycle states (add-supporting-evidence-attachments 4.1-4.2).
//
// A record has four independent axes, and no combined verdict:
//   - temporal: the declared validity at an instant, validFrom <= T <
//     validUntil, from the immutable spec only. Upload, commitment, copy
//     and re-upload times never move it;
//   - content: whether the committed bytes are available (controller
//     status), and never available at or after the source expiry;
//   - association: each association's resolution against its binding's
//     identity, catalog and selected baseline (controller status);
//   - withdrawal: the record was deleted. A withdrawn record never enters
//     new coverage, while its retained source and cleanup ownership stay
//     until the recorded expiry.

import (
	"time"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// Temporal classifies the declared validity at asOf and returns the next
// declared boundary after it (zero once expired). The window is half-open:
// validFrom is the first valid instant, validUntil the first expired one.
func Temporal(v v1alpha1.AttachmentValidity, asOf time.Time) (v1alpha1.TemporalState, time.Time) {
	switch {
	case asOf.Before(v.ValidFrom.Time):
		return v1alpha1.TemporalNotYetValid, v.ValidFrom.UTC()
	case asOf.Before(v.ValidUntil.Time):
		return v1alpha1.TemporalCurrent, v.ValidUntil.UTC()
	}
	return v1alpha1.TemporalExpired, time.Time{}
}

// Withdrawn reports whether a record is withdrawn: deleted, or recorded as
// withdrawn by the controller.
func Withdrawn(a *v1alpha1.EvidenceAttachment) bool {
	return !a.DeletionTimestamp.IsZero() || a.Status.Withdrawal != nil
}

// Observation is one record's documentary context for one binding at an
// instant. It records states only; it never states that a control is met.
type Observation struct {
	Name, UID string
	// SpecDigest identifies the immutable registration.
	SpecDigest string
	// Association is the record's association with the binding, and its
	// last resolution (Pending until the controller resolved it).
	Association       v1alpha1.AttachmentAssociation
	AssociationStatus v1alpha1.AttachmentAssociationStatus
	Temporal          v1alpha1.TemporalState
	Content           v1alpha1.ContentState
	ContentReason     string
}

// Observe returns the record's context for the binding with this exact UID
// at asOf, or false when the record does not name that binding. Temporal
// state is computed at asOf from the declared validity, so it is exact at
// the boundaries whatever the controller last wrote; content is the
// controller's last observation, but never Available at or after the
// recorded source expiry.
func Observe(a *v1alpha1.EvidenceAttachment, bindingUID string, asOf time.Time) (Observation, bool) {
	for i, as := range a.Spec.Associations {
		if as.Binding.UID != bindingUID {
			continue
		}
		o := Observation{Name: a.Name, UID: string(a.UID), SpecDigest: SpecDigest(a.Spec), Association: as,
			AssociationStatus: v1alpha1.AttachmentAssociationStatus{Binding: as.Binding, State: v1alpha1.AssociationPending, Reason: v1alpha1.ReasonAssociationPending},
			Content:           v1alpha1.ContentPending, ContentReason: v1alpha1.ReasonAwaitingUpload}
		if i < len(a.Status.Associations) && a.Status.Associations[i].Binding == as.Binding {
			o.AssociationStatus = a.Status.Associations[i]
		}
		// Consistency check: the controller writes Valid only together with
		// the catalog digest it validated against, which is the one the
		// association names. A Valid resolution without that digest, or with
		// another one, is incomplete or stale status and is reported
		// Pending (owner decision 2026-12-24). This is not protection
		// against status tampering: whoever can write status can change
		// both fields. It is necessary but not sufficient for a run, which
		// also checks the association against its own frozen baseline
		// (ForRun).
		if s := o.AssociationStatus; s.State == v1alpha1.AssociationValid && s.ObservedCatalogDigest != as.CatalogDigest {
			o.AssociationStatus = v1alpha1.AttachmentAssociationStatus{Binding: as.Binding, State: v1alpha1.AssociationPending,
				Reason: v1alpha1.ReasonAssociationPending, Message: "the resolution does not record the catalog identity the association names"}
		}
		o.Temporal, _ = Temporal(a.Spec.Validity, asOf)
		if c := a.Status.Content; c != nil {
			o.Content, o.ContentReason = c.State, c.Reason
		}
		if st := a.Status.Storage; st != nil && st.Commitment != nil && !asOf.Before(st.Commitment.ExpiresAt.Time) {
			o.Content, o.ContentReason = v1alpha1.ContentUnavailable, v1alpha1.ReasonSourceExpired
		}
		return o, true
	}
	return Observation{}, false
}

// Coded reasons of an association that a run freezes Pending although its
// record's resolution is Valid. Both are unresolved applicability for that
// run, not an invalid attachment: the record's own resolution is unchanged.
const (
	// ReasonRunBaselineUnavailable: the run could not read the baseline it
	// froze, so it cannot tell whether the association applies to it
	// (owner decision 2026-12-25: fail closed). The run keeps this
	// decision; a later run includes the document once its baseline is
	// readable.
	ReasonRunBaselineUnavailable = "RunBaselineUnavailable"
	// ReasonNotInRunBaseline: the catalog digest, a control or a statement
	// of the association is not in the baseline the run froze.
	ReasonNotInRunBaseline = "NotInRunBaseline"
)

// ForRun returns the observation as a run assesses it against the baseline
// it froze: the catalog identity, controls and statements of the content
// its profile selected at start (nil when the run could not read it). A
// Valid resolution was made against the binding's resolution when the
// controller last reconciled, which can be other content than the run
// froze, for example while the binding re-resolves a profile edit. It
// applies to the run only when the association also applies to the run's
// baseline (Baseline.Check); otherwise it is reported Pending with a coded
// reason (ReasonNotInRunBaseline, or ReasonRunBaselineUnavailable when run
// is nil), so the run counts it as no valid association and copies no
// document. Pending and Mismatched resolutions are reported as recorded.
// Only the association axis changes.
func (o Observation) ForRun(run *Baseline) Observation {
	if o.AssociationStatus.State != v1alpha1.AssociationValid {
		return o
	}
	reason, msg := ReasonRunBaselineUnavailable, "the baseline the run assesses could not be read, so whether the association applies to it is unresolved"
	if run != nil {
		m := run.Check(o.Association)
		if m == nil {
			return o
		}
		reason, msg = ReasonNotInRunBaseline, "the association does not apply to the baseline the run assesses: "+m.Message
	}
	o.AssociationStatus = v1alpha1.AttachmentAssociationStatus{Binding: o.Association.Binding, State: v1alpha1.AssociationPending,
		Reason: reason, Message: msg}
	return o
}

// ForBinding selects the records for new coverage of the binding with this
// exact UID at asOf. Withdrawn records are never selected. Every other
// record that names the binding is, whatever its states, so a report can
// explain an expired, future, unavailable, pending or mismatched document
// rather than silently omit it.
func ForBinding(records []v1alpha1.EvidenceAttachment, bindingUID string, asOf time.Time) []Observation {
	var out []Observation
	for i := range records {
		if Withdrawn(&records[i]) {
			continue
		}
		if o, ok := Observe(&records[i], bindingUID, asOf); ok {
			out = append(out, o)
		}
	}
	return out
}
