package observability

import (
	"cmp"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

// Full-binding run selection shared by the metrics hub and the assessment
// controller (add-reporting-current-status task 3.1, design Decision 2).
//
// One pure function selects, from a binding object's runs, both the
// historical latest closed full-binding run (view="latest_closed",
// LatestClosed) and the newest concluded full-binding run that the current
// status of a reporting-only binding is based on. The two agree on the
// latest closed run. They differ only when a full-binding run failed
// without a closure after the newest closure (for example
// ProviderUnavailable at start): that failure concludes the sequence for
// current status, while history keeps the latest closed run.

// RunBindingLabel labels AssessmentRuns with their binding's UID. The
// assessment controller (controller.LabelRunBinding) sets it at creation.
const RunBindingLabel = "compliance.erenius.io/binding-uid"

// RunSelection is the selection of one binding object's full-binding runs.
type RunSelection struct {
	// LatestClosed is the latest closed full-binding run: the history
	// view, whatever its closure (complete, incomplete, diagnostic or a
	// lost capture). Nil when none closed.
	LatestClosed *v1alpha1.AssessmentRun
	// Current is the newest concluded full-binding run: LatestClosed, or a
	// newer full-binding run that failed without a closure. Nil when none
	// concluded. Runs in progress never conclude.
	Current *v1alpha1.AssessmentRun
}

// SelectRuns selects among runs those of the binding object with UID
// bindingUID. Namespace-scope runs are never selected, and neither are
// runs of another object with the same name.
//
// History (LatestClosed) takes the runs whose status.binding.uid is
// bindingUID and whose window closed, ordered by closure, then collection
// start, then name. Publication state plays no part.
//
// Current takes the same closed runs when they also carry the binding UID
// label, and the runs in phase Failed without a closure that carry the
// label and, when recorded, the same status.binding.uid (a run that fails
// before its start records no binding). All are ordered by
// CompareConclusions.
func SelectRuns(bindingUID string, runs []v1alpha1.AssessmentRun) RunSelection {
	var out RunSelection
	var current v1alpha1.BasisWatermark
	for i := range runs {
		r := &runs[i]
		if r.Spec.Scope != v1alpha1.RunScopeBinding {
			continue
		}
		recorded := r.Status.Binding != nil
		if recorded && r.Status.Binding.UID != bindingUID {
			continue
		}
		closed := r.Status.Window != nil && r.Status.Window.Closed != nil
		if closed && recorded && (out.LatestClosed == nil || compareClosed(r, out.LatestClosed) > 0) {
			out.LatestClosed = r
		}
		if r.Labels[RunBindingLabel] != bindingUID || closed && !recorded {
			continue
		}
		w, ok := WatermarkOf(r)
		if ok && (out.Current == nil || CompareConclusions(w, current) > 0) {
			out.Current, current = r, w
		}
	}
	return out
}

// compareClosed orders two closed runs by closure, then collection start,
// then name.
func compareClosed(a, b *v1alpha1.AssessmentRun) int {
	return cmp.Or(a.Status.Window.Closed.Compare(b.Status.Window.Closed.Time), a.Status.Window.Started.Compare(b.Status.Window.Started.Time),
		cmp.Compare(a.Name, b.Name))
}

// WatermarkOf is the ordering key of a concluded full-binding run: its
// closure, collection start and name when its window closed, or its
// creation time and name when it failed without a closure. It reports
// false for a run that has not concluded.
func WatermarkOf(r *v1alpha1.AssessmentRun) (v1alpha1.BasisWatermark, bool) {
	w := v1alpha1.BasisWatermark{Run: v1alpha1.RunReference{Name: r.Name, UID: string(r.UID)}}
	switch {
	case r.Status.Window != nil && r.Status.Window.Closed != nil:
		closed, started := second(r.Status.Window.Closed.Time), second(r.Status.Window.Started.Time)
		w.Closed, w.Started = &closed, &started
	case r.Status.Phase == v1alpha1.RunFailed:
		created := second(r.CreationTimestamp.Time)
		w.Created = &created
	default:
		return v1alpha1.BasisWatermark{}, false
	}
	return w, true
}

// second is t at the precision the API server stores.
func second(t time.Time) metav1.Time { return metav1.NewTime(t.UTC().Truncate(time.Second)) }

// CompareConclusions orders two concluded runs' keys (WatermarkOf). The
// primary time is a closed run's closure and a failed run's creation. At
// an equal primary time a failure without a closure is the newer one, so
// a tie never keeps an older usable result. Two closed runs are then
// ordered by collection start, and any remaining tie by name.
func CompareConclusions(a, b v1alpha1.BasisWatermark) int {
	at, bt := primary(a), primary(b)
	if c := at.Compare(bt); c != 0 {
		return c
	}
	switch af, bf := a.Closed == nil, b.Closed == nil; {
	case af && !bf:
		return 1
	case !af && bf:
		return -1
	case !af:
		if c := second(a.Started.Time).Compare(second(b.Started.Time).Time); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Run.Name, b.Run.Name)
}

func primary(w v1alpha1.BasisWatermark) time.Time {
	switch {
	case w.Closed != nil:
		return second(w.Closed.Time).Time
	case w.Created != nil:
		return second(w.Created.Time).Time
	}
	return time.Time{}
}
