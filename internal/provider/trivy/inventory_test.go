package trivy_test

// Task 3.1: the host's container inventory (collector.FreezeContainers),
// built from the real workload state retained by task 1.2, reproduces every
// expected container the 1.2 correlation rules were written against, with
// the same correlation verdicts, before any report is read. The scan subject
// derived here from the recorded owner chain is the 1.2 rule; task 3.2
// implements it in the adapter.

import (
	"slices"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
)

// ownerAPIVersions completes the sanitized fixtures' owner references,
// which drop apiVersion; the API server always sets it.
var ownerAPIVersions = map[string]string{"ReplicaSet": "apps/v1", "Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1",
	"Job": "batch/v1", "CronJob": "batch/v1"}

var listedResources = map[string]string{"Pod": "/v1/pods", "Deployment": "apps/v1/deployments", "StatefulSet": "apps/v1/statefulsets",
	"DaemonSet": "apps/v1/daemonsets", "Job": "batch/v1/jobs", "CronJob": "batch/v1/cronjobs", "ReplicaSet": "apps/v1/replicasets"}

func containersOf(cs []containerSpec) []any {
	out := []any{}
	for _, c := range cs {
		out = append(out, assessment.Object{"name": c.Name, "image": c.Image, "imagePullPolicy": c.ImagePullPolicy})
	}
	return out
}

func statusesOf(ss []containerStatus) []any {
	out := []any{}
	for _, s := range ss {
		out = append(out, assessment.Object{"name": s.Name, "image": s.Image, "imageID": s.ImageID})
	}
	return out
}

// objectOf rebuilds a Kubernetes-shaped object from a retained workload.
func objectOf(w workload) assessment.Object {
	refs := []any{}
	for _, r := range w.OwnerReferences {
		refs = append(refs, assessment.Object{"apiVersion": ownerAPIVersions[r.Kind], "kind": r.Kind, "name": r.Name, "uid": r.UID, "controller": r.Controller})
	}
	meta := assessment.Object{"namespace": w.Namespace, "name": w.Name, "uid": w.UID, "ownerReferences": refs}
	spec := assessment.Object{"containers": containersOf(w.Containers), "initContainers": containersOf(w.InitContainers)}
	switch w.Kind {
	case "Pod":
		return assessment.Object{"metadata": meta, "spec": spec,
			"status": assessment.Object{"containerStatuses": statusesOf(w.ContainerStatuses), "initContainerStatuses": statusesOf(w.InitContainerStatuses)}}
	case "CronJob":
		return assessment.Object{"metadata": meta, "spec": assessment.Object{"jobTemplate": assessment.Object{"spec": assessment.Object{"template": assessment.Object{"spec": spec}}}}}
	}
	return assessment.Object{"metadata": meta, "spec": assessment.Object{"template": assessment.Object{"spec": spec}}}
}

// hostListing splits a phase into the listed workloads of Trivy's content
// resources and the host Pods, ReplicaSets and Jobs. Reports are not input.
func hostListing(p phase) (workloads, host []collector.ListedObject) {
	for _, w := range p.Workloads {
		l := collector.ListedObject{Resource: listedResources[w.Kind], NamespaceUID: p.Namespace.UID, Object: objectOf(w)}
		if w.Kind != "ReplicaSet" {
			workloads = append(workloads, l)
		}
		if w.Kind == "Pod" || w.Kind == "ReplicaSet" || w.Kind == "Job" {
			host = append(host, l)
		}
	}
	return workloads, host
}

// scanSubject is the 1.2 rule applied to the recorded owner chain: the
// nearest controller, except a Job's CronJob; the Pod itself without one.
func scanSubject(u collector.ContainerUse) ownerRef {
	switch {
	case u.Pod == nil:
		return ownerRef{Kind: "CronJob", Name: u.Workload.Name, UID: u.Workload.UID}
	case len(u.Owners) == 0:
		return ownerRef{Kind: "Pod", Name: u.Pod.Name, UID: u.Pod.UID}
	case len(u.Owners) > 1 && u.Owners[0].Kind == "Job" && u.Owners[1].Kind == "CronJob":
		return ownerRef{Kind: "CronJob", Name: u.Owners[1].Name, UID: u.Owners[1].UID}
	}
	return ownerRef{Kind: u.Owners[0].Kind, Name: u.Owners[0].Name, UID: u.Owners[0].UID}
}

func TestHostInventoryReproducesCorrelationFixtures(t *testing.T) {
	for _, name := range []string{"owners", "platform", "recreate", "retag"} {
		for phaseName, p := range loadScenario(t, name) {
			workloads, host := hostListing(p)
			inv, err := collector.FreezeContainers(workloads, host, nil)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, phaseName, err)
			}
			if len(inv.Unattributed) != 0 {
				t.Errorf("%s/%s: unattributed Pods %+v", name, phaseName, inv.Unattributed)
			}
			want := map[string]expected{}
			for _, e := range inventory(p) {
				want[e.String()] = e
			}
			got := map[string]expected{}
			for _, u := range inv.Uses {
				// The 1.2 inventory is per Pod (and a CronJob without a Job);
				// the host inventory also associates each Pod container with
				// its listed controllers, under the same UseKey.
				if u.Workload.Resource != "/v1/pods" && !(u.Pod == nil && u.Workload.Resource == "batch/v1/cronjobs") {
					continue
				}
				pod := ""
				if u.Pod != nil {
					pod = u.Pod.Name
				}
				e := expected{Namespace: u.Workload.Namespace, NamespaceUID: u.Workload.NamespaceUID, Pod: pod, Subject: scanSubject(u),
					Container: u.Container.Name, Init: u.Container.Kind == collector.ContainerInit, Requested: u.Image.Requested, Runtime: u.Image.ImageID}
				got[e.String()] = e
				// The inventory never establishes a digest that the 1.2 rules
				// would reject without a report.
				v := correlate(e, p.Reports)
				if u.Image.Digest != "" && (v.Reason == noRuntimeDigest || v.Reason == requestedDigestMismatch) {
					t.Errorf("%s/%s %s: digest %s resolved, 1.2 verdict %q", name, phaseName, e, u.Image.Digest, v.Reason)
				}
				if u.Image.Digest == "" && v.Reason == resolved {
					t.Errorf("%s/%s %s: correlates under 1.2 but the inventory left it unresolved: %v", name, phaseName, e, u.Reasons)
				}
				if v.Reason == requestedDigestMismatch && !u.Has(collector.ReasonPinnedDigestMismatch) {
					t.Errorf("%s/%s %s: pinned digest mismatch not recorded: %v", name, phaseName, e, u.Reasons)
				}
			}
			for k, e := range want {
				g, ok := got[k]
				if !ok {
					t.Errorf("%s/%s: host inventory misses %s", name, phaseName, k)
					continue
				}
				if g != e {
					t.Errorf("%s/%s %s:\nhost %+v\n1.2  %+v", name, phaseName, k, g, e)
				}
				if correlate(g, p.Reports) != correlate(e, p.Reports) {
					t.Errorf("%s/%s %s: verdicts differ", name, phaseName, k)
				}
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					t.Errorf("%s/%s: host inventory adds %s", name, phaseName, k)
				}
			}
		}
	}
}

// Every Pod container reached through a listed controller is the same
// runtime use as the Pod's own association, never an independent one.
func TestControllerAssociationsShareThePodUse(t *testing.T) {
	p := loadScenario(t, "owners")["scanned"]
	workloads, host := hostListing(p)
	inv, err := collector.FreezeContainers(workloads, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	pods := map[string]bool{}
	for _, u := range inv.Uses {
		if u.Workload.Resource == "/v1/pods" {
			pods[u.UseKey()] = true
		}
	}
	controllers := map[string]bool{}
	for _, u := range inv.Uses {
		if u.Workload.Resource == "/v1/pods" || u.Pod == nil {
			continue
		}
		controllers[u.Workload.Resource] = true
		if !pods[u.UseKey()] {
			t.Errorf("%s %s/%s is not the Pod's use", u.Workload.Resource, u.Workload.Name, u.Container.Name)
		}
	}
	for _, res := range []string{"apps/v1/deployments", "apps/v1/statefulsets", "apps/v1/daemonsets", "batch/v1/jobs"} {
		if !controllers[res] {
			t.Errorf("no Pod association for %s", res)
		}
	}
	// The fixtures declare no operating system and retain no Node (and the
	// rebuilt Pods name none): without Node evidence every use records the
	// platform as unknown instead of assuming Linux.
	if !slices.ContainsFunc(inv.Uses, func(u collector.ContainerUse) bool { return u.Has(collector.ReasonPlatformUnknown) }) {
		t.Error("undeclared platform not recorded")
	}
	for _, u := range inv.Uses {
		if !u.Has(collector.ReasonPlatformUnknown) {
			t.Errorf("%s/%s: platform %+v without a declaration", u.Workload.Name, u.Container.Name, u.Platform)
		}
	}
}
