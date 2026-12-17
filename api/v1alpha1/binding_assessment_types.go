package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Duration is a positive Kubernetes/Go duration string such as "24h" or
// "2160h". Days ("90d"), cron expressions, zero, negative, and values that
// overflow a duration are rejected.
// +kubebuilder:validation:MinLength=2
// +kubebuilder:validation:MaxLength=32
// +kubebuilder:validation:XValidation:rule="self.matches('^([0-9]+(\\\\.[0-9]+)?(ns|us|ms|s|m|h))+$')",message="must be a duration such as 24h, 90m or 2160h; days, cron expressions and signs are not supported"
// +kubebuilder:validation:XValidation:rule="!self.matches('^([0-9]+(\\\\.[0-9]+)?(ns|us|ms|s|m|h))+$') || duration(self) > duration('0s')",message="must be a positive duration"
type Duration string

// BindingAssessment configures continuous assessment of a binding. Changing
// it is a reporting-only edit: it never changes the enforcement epoch, engine
// policy identities, or accepted exceptions. An explicit null is equivalent to
// omitting a setting: the API server prunes it and applies the default (CEL
// cannot distinguish null from an absent field), so null is never stored.
type BindingAssessment struct {
	// interval between scheduled snapshots, measured from a persisted anchor.
	// +optional
	// +kubebuilder:default="24h"
	Interval Duration `json:"interval,omitempty"`
	// maxEvidenceAge is the oldest source evaluation accepted as current
	// evidence at snapshot closure.
	// +optional
	// +kubebuilder:default="2h"
	MaxEvidenceAge Duration `json:"maxEvidenceAge,omitempty"`
	// collectionTimeout bounds how long a run waits for evidence.
	// +optional
	// +kubebuilder:default="5m"
	CollectionTimeout Duration `json:"collectionTimeout,omitempty"`
	// retention is how long published packages are kept, fixed at
	// publication. 90 days is 2160h.
	// +optional
	// +kubebuilder:default="2160h"
	Retention Duration `json:"retention,omitempty"`
	// destinationRef overrides the central default evidence destination for
	// this binding by name and UID. Requests inherit it. An unusable
	// selection fails visibly and never falls back to the default.
	// +optional
	DestinationRef *DestinationReference `json:"destinationRef,omitempty"`
	// scan authorizes scans for fresh evidence through a registered
	// provider that allows Scan. Omitted means scans are disabled, so
	// existing bindings never scan after an upgrade. Only compliance
	// administrators write bindings; requests, runs, content and provider
	// registrations cannot enable, broaden or parameterize a scan.
	// +optional
	Scan *ScanAuthorization `json:"scan,omitempty"`
}

// BindingAssessmentStatus is written only by the assessment controller
// (server-side apply, field manager konstapel-assessments). The targeting
// controller carries it forward unchanged. It is bounded and holds no
// inventory.
type BindingAssessmentStatus struct {
	// schedule is the persisted snapshot schedule.
	// +optional
	Schedule *AssessmentSchedule `json:"schedule,omitempty"`
	// current is the continuously reconciled evidence state. It is separate
	// from historical snapshots and from EngineReady, which never asserts
	// compliance.
	// +optional
	Current *CurrentEvidence `json:"current,omitempty"`
	// latestRun is the newest run started for this binding.
	// +optional
	LatestRun *RunReference `json:"latestRun,omitempty"`
	// destination is the resolved evidence destination selection.
	// +optional
	Destination *DestinationSelection `json:"destination,omitempty"`
	// scanReservation enforces spec.assessment.scan.limits.minInterval
	// across runs, triggers and controller replicas.
	// +optional
	ScanReservation *ScanReservation `json:"scanReservation,omitempty"`
}

// AssessmentSchedule persists the schedule anchor so restarts and leader
// changes resume the same cadence. Scheduled times are anchor + k*interval.
type AssessmentSchedule struct {
	Anchor metav1.Time `json:"anchor"`
	// interval in effect when anchor was set.
	Interval Duration `json:"interval"`
	// lastScheduled is the scheduled time of the newest scheduled run.
	// +optional
	LastScheduled *metav1.Time `json:"lastScheduled,omitempty"`
	// +optional
	NextDue *metav1.Time `json:"nextDue,omitempty"`
	// outstandingSince is the earliest scheduled time, including missed
	// times coalesced into a later run, whose obligation has not yet been
	// met by a scheduled run that closed with an assessment export
	// (complete or incomplete). A diagnostic or lost capture does not meet
	// it; manual and namespace runs never do. Absent when nothing is
	// outstanding. It is an observation of the schedule and never changes
	// when runs start.
	// +optional
	OutstandingSince *metav1.Time `json:"outstandingSince,omitempty"`
	// activeRun holds the binding's single run slot.
	// +optional
	ActiveRun *RunReference `json:"activeRun,omitempty"`
	// missedTotal counts every missed scheduled time, including gaps
	// dropped from the bounded list.
	// +optional
	// +kubebuilder:validation:Minimum=0
	MissedTotal int32 `json:"missedTotal,omitempty"`
	// gaps are the most recent missed intervals, oldest first. Each was
	// coalesced into one later run; none was assessed.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=10
	Gaps []MissedInterval `json:"gaps,omitempty"`
}

// MissedInterval is a range of scheduled times that were not run.
type MissedInterval struct {
	From metav1.Time `json:"from"`
	To   metav1.Time `json:"to"`
	// +kubebuilder:validation:Minimum=1
	Missed int32 `json:"missed"`
}

// CurrentEvidence is the binding's current evidence state.
type CurrentEvidence struct {
	Evidence EvidenceSummary `json:"evidence"`
	Outcomes OutcomeCounts   `json:"outcomes"`
	// evaluatedAt is when the controller last evaluated current evidence.
	EvaluatedAt metav1.Time `json:"evaluatedAt"`
	// nextExpiry is when the oldest attributable evidence becomes stale.
	// +optional
	NextExpiry *metav1.Time `json:"nextExpiry,omitempty"`
	// oldestEvaluation is the source evaluation time of the oldest
	// attributable observation: when the engine evaluated it, never a
	// collection, upload or report-update time. Absent when no observation
	// is attributable, and on status recorded before this field existed.
	// +optional
	OldestEvaluation *metav1.Time `json:"oldestEvaluation,omitempty"`

	// limitations explain why evidence is incomplete, most significant first.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MaxLength=256
	Limitations []string `json:"limitations,omitempty"`

	// coverage is the binding's newest published full-binding coverage
	// report, judged against the binding's current scope and clock. It is
	// never re-evaluated and never changes the evidence above.
	// +optional
	Coverage *CurrentCoverage `json:"coverage,omitempty"`

	// basis identifies current evidence that comes from the binding's
	// last full-binding assessment run, not from continuous observation.
	// Absent means continuous observation (the policy-engine path). When
	// its state is not Usable, the evidence and outcome counts above are
	// unavailable: their zero values are not known zeroes.
	// +optional
	Basis *CurrentBasis `json:"basis,omitempty"`
}

// CurrentBasisSource is where current evidence comes from.
// +kubebuilder:validation:Enum=LastAssessment
type CurrentBasisSource string

// CurrentBasisLastAssessment: current evidence is the summary of the
// binding's last concluded full-binding run.
const CurrentBasisLastAssessment CurrentBasisSource = "LastAssessment"

// CurrentBasisState is whether the last assessment is usable as current
// evidence now.
// +kubebuilder:validation:Enum=Usable;Expired;Changed;Unusable;Unknown;NoAssessment
type CurrentBasisState string

const (
	// BasisUsable: the basis run's inputs still apply, the controller
	// observed them without a gap since the run started, and its evidence
	// has not aged out. The counts are the run's own. Usable describes the
	// basis, not the evidence: evidence.completeness says whether every
	// expected observation is attributable, and a basis without
	// attributable evidence has no pass, no fail and no expiry.
	BasisUsable CurrentBasisState = "Usable"
	// BasisExpired: the evidence-age limit passed for the oldest recorded
	// source evaluation time.
	BasisExpired CurrentBasisState = "Expired"
	// BasisChanged: the controller observed present inputs other than the
	// ones the basis run froze. It stays Changed for that run.
	BasisChanged CurrentBasisState = "Changed"
	// BasisUnusable: the basis run closed as a diagnostic or a lost
	// capture, has no summary, or failed without a closure.
	BasisUnusable CurrentBasisState = "Unusable"
	// BasisUnknown: applicability cannot be established, for example
	// because the run recorded no applicability basis, or because the
	// controller did not observe the inputs without a gap since the run
	// started (a restart, or a time window recorded in continuityLost).
	BasisUnknown CurrentBasisState = "Unknown"
	// BasisNoAssessment: no full-binding run of this binding concluded and
	// no watermark is recorded.
	BasisNoAssessment CurrentBasisState = "NoAssessment"
)

// CurrentBasis is the last-assessment basis of a binding's current
// evidence. Only the assessment controller writes it.
// +kubebuilder:validation:XValidation:rule="self.state != 'NoAssessment' || (!has(self.run) && !has(self.closed) && !has(self.watermark) && !has(self.earliestExpiry))",message="a NoAssessment basis names no run"
// +kubebuilder:validation:XValidation:rule="!has(self.closed) || has(self.run)",message="closed requires run"
type CurrentBasis struct {
	// +required
	Source CurrentBasisSource `json:"source"`
	// +required
	State CurrentBasisState `json:"state"`
	// run is the basis run. Absent for NoAssessment.
	// +optional
	Run *RunReference `json:"run,omitempty"`
	// closed is the basis run's collection closure. Absent when it never
	// closed.
	// +optional
	Closed *metav1.Time `json:"closed,omitempty"`
	// changedAt is when the controller first observed a relevant input
	// change for the basis run. It is kept for that run, also while
	// another state is shown.
	// +optional
	ChangedAt *metav1.Time `json:"changedAt,omitempty"`
	// reason is why the state is not Usable.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Reason string `json:"reason,omitempty"`
	// watermark is the newest concluded full-binding run the controller
	// observed. An older run never replaces it, also after the run is
	// deleted or the controller restarts.
	// +optional
	Watermark *BasisWatermark `json:"watermark,omitempty"`
	// earliestExpiry is the earliest evidence expiry derived for the
	// watermark run. A longer evidence-age limit never moves it later.
	// +optional
	EarliestExpiry *metav1.Time `json:"earliestExpiry,omitempty"`
	// continuityLost is the most recent time window in which the
	// controller could not read the binding's present applicability
	// inputs, so it could not observe whether they changed. It is kept
	// across basis runs until a newer window replaces it. A basis run whose
	// collection did not start after the window was restored is not
	// Usable, also when the inputs return to the frozen values or the
	// controller restarts.
	// +optional
	ContinuityLost *ContinuityGap `json:"continuityLost,omitempty"`
}

// ContinuityGap is a time window in which the controller could not read a
// binding's present applicability inputs. Both times have the precision
// of the API (seconds): a basis run qualifies only when its collection
// started in a later second than restored.
// +kubebuilder:validation:XValidation:rule="!has(self.restored) || timestamp(self.since) <= timestamp(self.restored)",message="restored is not before since"
type ContinuityGap struct {
	// since is when the controller first could not read the inputs.
	// +required
	Since metav1.Time `json:"since"`
	// restored is when the controller first read the inputs again after
	// since. Absent while it cannot read them.
	// +optional
	Restored *metav1.Time `json:"restored,omitempty"`
}

// BasisWatermark is the ordering key of a concluded full-binding run: its
// closure, collection start and name for a closed run, or its creation
// time and name for a run that failed without a closure.
// +kubebuilder:validation:XValidation:rule="has(self.closed) ? (has(self.started) && !has(self.created)) : (has(self.created) && !has(self.started))",message="a closed run has closed and started; a run that failed without a closure has created only"
type BasisWatermark struct {
	// +required
	Run RunReference `json:"run"`
	// closed is the run's collection closure.
	// +optional
	Closed *metav1.Time `json:"closed,omitempty"`
	// started is the run's collection start, for a closed run.
	// +optional
	Started *metav1.Time `json:"started,omitempty"`
	// created is the run's creation time, for a run that failed without a
	// closure.
	// +optional
	Created *metav1.Time `json:"created,omitempty"`
}

// CurrentCoverageState is whether a published coverage report still
// describes the binding now.
// +kubebuilder:validation:Enum=Current;Expired;ScopeChanged;NoReport
type CurrentCoverageState string

const (
	// CoverageCurrent: the report's scope and selection are the binding's
	// current ones and its attributable evidence has not aged out.
	CoverageCurrent CurrentCoverageState = "Current"
	// CoverageExpired: the report's validUntil has passed, or its package
	// is no longer served. It still describes its own closure time.
	CoverageExpired CurrentCoverageState = "Expired"
	// CoverageScopeChanged: the binding's namespaces or profile selection
	// differ from what the report assessed, or the report's inputs were
	// not recorded.
	CoverageScopeChanged CurrentCoverageState = "ScopeChanged"
	// CoverageNoReport: no committed full-binding run exists, or the
	// newest one's package carries no coverage report.
	CoverageNoReport CurrentCoverageState = "NoReport"
)

// CurrentCoverage references the newest committed full-binding run's
// coverage report and states whether it is current.
type CurrentCoverage struct {
	State CurrentCoverageState `json:"state"`
	// run is the full-binding run whose published package holds the
	// report; download it to inspect the controls.
	// +optional
	Run *RunReference `json:"run,omitempty"`
	// summary is that run's coverage summary, as recorded at closure.
	// +optional
	Summary *CoverageSummary `json:"summary,omitempty"`
}
