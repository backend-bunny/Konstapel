package collector

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/assessment"
)

// ContainerInventoryVersion is the format version of ContainerInventory. It
// is independent of CaptureV2Version, the envelope and every provider
// payload: the container inventory is an additional host-frozen input that
// only providers declaring provider.InventoryContainers receive. Workload-
// level captures (Kyverno CaptureV2, registered external inventories) never
// contain it, so their bytes and digests do not change.
//
// Version 2 resolves each Pod's platform from its spec and its assigned
// Node and freezes the source and the observed values (Platform). Version 1
// recorded only the Pod spec's declaration. No version 1 inventory was ever
// persisted: no production run calls the inventory, and no provider that
// declares it is registered. ReadContainerInventory and Validate therefore
// read version 2 only and refuse version 1 explicitly.
const ContainerInventoryVersion = 2

// ContainerHostResources are the namespaced host reads behind a container
// inventory, as "group/version/resource": Pods (container specs and the
// kubelet's container statuses) and the ReplicaSets and Jobs that connect a
// Pod to the Deployment or CronJob that controls it. They are host reads of
// the workload state, never provider reads, and never reports. The Nodes
// those Pods are assigned to (AssignedNodes) are the inventory's only other
// host read: cluster-scoped, by name, at freeze. Replay reads the frozen
// observation and never a Node.
var ContainerHostResources = []string{"/v1/pods", "apps/v1/replicasets", "batch/v1/jobs"}

// ContainerKind is how a container is declared in its Pod spec. Init and
// regular containers are distinct expected uses even when they run the
// same image.
type ContainerKind string

const (
	ContainerInit      ContainerKind = "Init"
	ContainerRegular   ContainerKind = "Regular"
	ContainerEphemeral ContainerKind = "Ephemeral"
)

// rank orders a Pod's containers as the kubelet starts them.
func (k ContainerKind) rank() int {
	switch k {
	case ContainerInit:
		return 0
	case ContainerRegular:
		return 1
	case ContainerEphemeral:
		return 2
	}
	return 3
}

// UseScope says whether a container use is in assessment scope.
type UseScope string

const (
	// UseIncluded: the use is expected inventory. Its Reasons may still
	// leave its identity or platform unresolved.
	UseIncluded UseScope = "Included"
	// UseExcluded: the use is outside scope with a reason (Windows). An
	// exclusion is never evidence of coverage.
	UseExcluded UseScope = "Excluded"
	// UseUnsupported: the container kind is not assessed (ephemeral
	// containers). It stays visible as a limitation.
	UseUnsupported UseScope = "Unsupported"
)

// UseReason is one explicit reason a use's identity, platform or scope is
// unresolved, excluded or unsupported. The inventory never guesses past
// one; consumers decide how a reason affects their evidence.
type UseReason string

const (
	// ReasonNoPod: no Pod realized the workload at freeze, so no runtime
	// identity exists. ScaledToZero and Suspended are the specific cases.
	ReasonNoPod UseReason = "NoPod"
	// ReasonScaledToZero: the workload declares zero replicas.
	ReasonScaledToZero UseReason = "ScaledToZero"
	// ReasonSuspended: the CronJob is suspended and has no Pod.
	ReasonSuspended UseReason = "Suspended"
	// ReasonImageIDUnavailable: the kubelet recorded no imageID for the
	// container (pending, waiting, or not yet started).
	ReasonImageIDUnavailable UseReason = "ImageIDUnavailable"
	// ReasonImageIDNotDigest: the imageID names no sha256 repository
	// digest (for example a node-local image ID).
	ReasonImageIDNotDigest UseReason = "ImageIDNotDigest"
	// ReasonPinnedDigestMismatch: the requested image pins a digest the
	// kubelet did not report, so which manifest runs is unproven (for
	// example a platform digest pinned while the node records the index).
	ReasonPinnedDigestMismatch UseReason = "PinnedDigestMismatch"
	// ReasonPlatformUnknown: no operating system is known for the use. The
	// Pod spec declares none (spec.os.name or a kubernetes.io/os node
	// selector), and no assigned Node reports one: the Pod is unscheduled,
	// its Node was not found at freeze, the Node lacks either its
	// kubernetes.io/os label or status.nodeInfo.operatingSystem, or there is
	// no Pod at all. An omitted declaration is never taken to mean Linux.
	ReasonPlatformUnknown UseReason = "PlatformUnknown"
	// ReasonPlatformConflict: the observed operating-system values disagree:
	// spec.os.name and the node selector, the Node's label and its reported
	// nodeInfo, or the declaration and the assigned Node. No value is
	// preferred.
	ReasonPlatformConflict UseReason = "PlatformConflict"
	// ReasonPlatformUnsupported: the agreed operating system is neither
	// linux nor windows.
	ReasonPlatformUnsupported UseReason = "PlatformUnsupported"
	// ReasonWindows: the resolved operating system is Windows (declared,
	// or reported by the assigned Node). The use is excluded.
	ReasonWindows UseReason = "WindowsWorkload"
	// ReasonUnsupportedContainerKind: an ephemeral container.
	ReasonUnsupportedContainerKind UseReason = "UnsupportedContainerKind"
	// ReasonDuplicateContainerName: another container of the Pod has the
	// same name, so the name does not identify the container.
	ReasonDuplicateContainerName UseReason = "DuplicateContainerName"
	// ReasonOwnerAmbiguous: an object in the Pod's owner chain names more
	// than one controller.
	ReasonOwnerAmbiguous UseReason = "OwnerAmbiguous"
	// ReasonOwnerUnavailable: a ReplicaSet or Job in the Pod's owner chain
	// was not listed, so the chain above it is unknown.
	ReasonOwnerUnavailable UseReason = "OwnerUnavailable"
)

var useReasons = map[UseReason]bool{ReasonNoPod: true, ReasonScaledToZero: true, ReasonSuspended: true, ReasonImageIDUnavailable: true,
	ReasonImageIDNotDigest: true, ReasonPinnedDigestMismatch: true, ReasonPlatformUnknown: true, ReasonPlatformConflict: true,
	ReasonPlatformUnsupported: true, ReasonWindows: true, ReasonUnsupportedContainerKind: true, ReasonDuplicateContainerName: true, ReasonOwnerAmbiguous: true,
	ReasonOwnerUnavailable: true}

// OwnerRef is one controller reference in a Pod's owner chain.
type OwnerRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

// PodInstance is the Pod a use runs in.
type PodInstance struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	Phase string `json:"phase,omitempty"`
	// Revision is the Pod's pod-template-hash label (ReplicaSets) or
	// controller-revision-hash label (StatefulSets, DaemonSets), when set.
	Revision string `json:"revision,omitempty"`
}

// ContainerRef identifies a container within its Pod spec.
type ContainerRef struct {
	Kind ContainerKind `json:"kind"`
	Name string        `json:"name"`
}

// ImageIdentity is what the host knows about a container's image. Digest
// is set only when the kubelet reported a sha256 repository digest that
// agrees with any pinned digest; the repository is not identity (the
// imageID can name another repository holding the same content).
type ImageIdentity struct {
	// Requested is the image as the Pod spec (or, without a Pod, the
	// workload's template) requests it.
	Requested string `json:"requested"`
	// Pinned is the sha256 digest Requested pins, if any.
	Pinned string `json:"pinned,omitempty"`
	// ImageID is the kubelet's status imageID, verbatim.
	ImageID string `json:"imageID,omitempty"`
	// Digest is the resolved digest, or empty when unresolved.
	Digest string `json:"digest,omitempty"`
}

// PlatformSource says where a use's resolved operating system comes from.
// Empty means unresolved; the use then carries a platform reason.
type PlatformSource string

const (
	// PlatformPodSpec: the Pod spec (or, without a Pod, the workload
	// template) declares the operating system (spec.os.name and/or the
	// kubernetes.io/os node selector, agreeing). No assigned Node confirmed
	// it: the Pod is unscheduled, its Node was not found, or the Node
	// reports no operating system.
	PlatformPodSpec PlatformSource = "PodSpec"
	// PlatformPodSpecAndNode: the Pod spec declares the operating system
	// and the assigned Node's reported values agree with it.
	PlatformPodSpecAndNode PlatformSource = "PodSpecAndNode"
	// PlatformNode: the Pod spec declares nothing; the assigned Node's
	// kubernetes.io/os label and status.nodeInfo.operatingSystem are both
	// present and agree.
	PlatformNode PlatformSource = "Node"
)

// Platform is the use's resolved operating system and architecture, where
// they came from, and every value observed at freeze. Validate re-derives
// OS, Architecture, Source and the platform reason from Observed, so a
// replay uses the frozen observation and never reads a Node.
type Platform struct {
	// OS is set only when resolved: linux or windows.
	OS string `json:"os,omitempty"`
	// Architecture is recorded where the observed values agree. It is
	// informational: no eligibility depends on it.
	Architecture string              `json:"architecture,omitempty"`
	Source       PlatformSource      `json:"source,omitempty"`
	Observed     PlatformObservation `json:"observed"`
}

// PlatformObservation is what the host observed about one Pod's (or one
// template's) platform at freeze. Every use of the same Pod carries the
// same observation; a Node's values are never applied to another Pod.
type PlatformObservation struct {
	// PodOS is spec.os.name.
	PodOS string `json:"podOS,omitempty"`
	// NodeSelectorOS and NodeSelectorArch are the spec's kubernetes.io/os
	// and kubernetes.io/arch node selector values.
	NodeSelectorOS   string `json:"nodeSelectorOS,omitempty"`
	NodeSelectorArch string `json:"nodeSelectorArch,omitempty"`
	// NodeName is the Pod's spec.nodeName: empty for an unscheduled Pod and
	// for a use without a Pod.
	NodeName string `json:"nodeName,omitempty"`
	// Node is the assigned Node as read at freeze, or nil when NodeName is
	// empty or no Node of that name existed.
	Node *NodeObservation `json:"node,omitempty"`
}

// NodeObservation is the identity and the platform values of a Node as
// read at freeze. Nothing else of the Node (addresses, conditions, kernel
// or runtime versions) is retained.
type NodeObservation struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
	// OSLabel and ArchLabel are the kubernetes.io/os and kubernetes.io/arch
	// labels.
	OSLabel   string `json:"osLabel,omitempty"`
	ArchLabel string `json:"archLabel,omitempty"`
	// OperatingSystem and Architecture are status.nodeInfo's, as the
	// kubelet reports them.
	OperatingSystem string `json:"operatingSystem,omitempty"`
	Architecture    string `json:"architecture,omitempty"`
}

// ContainerUse is one expected use of a container image: a container of a
// Pod (or, when no Pod exists, of the workload's template) associated with
// one listed workload. A Pod container reached from several listed
// workloads (the Pod itself and its Deployment) is one use per association;
// UseKey identifies the shared runtime container so consumers never count
// it as independent scans.
type ContainerUse struct {
	Workload Workload `json:"workload"`
	// Pod is nil when no Pod realized the workload at freeze.
	Pod *PodInstance `json:"pod,omitempty"`
	// Owners is the Pod's controller chain, nearest first (for example the
	// ReplicaSet, then its Deployment). Empty for a Pod without a
	// controller or a use without a Pod.
	Owners    []OwnerRef    `json:"owners,omitempty"`
	Container ContainerRef  `json:"container"`
	Image     ImageIdentity `json:"image"`
	Platform  Platform      `json:"platform"`
	Scope     UseScope      `json:"scope"`
	// Reasons are sorted and explicit; none means the use's identity and
	// platform are resolved.
	Reasons []UseReason `json:"reasons,omitempty"`
}

// Key is the use's identity in the inventory: workload association, Pod
// instance and container.
func (u ContainerUse) Key() string {
	pod := ""
	if u.Pod != nil {
		pod = u.Pod.UID
	}
	return strings.Join([]string{u.Workload.NamespaceUID, u.Workload.Resource, u.Workload.UID, pod, string(u.Container.Kind), u.Container.Name}, "\x00")
}

// UseKey identifies the runtime container behind the use, shared by every
// workload association of the same Pod container. Without a Pod it is the
// workload template's container.
func (u ContainerUse) UseKey() string {
	if u.Pod != nil {
		return strings.Join([]string{u.Workload.NamespaceUID, "pod", u.Pod.UID, string(u.Container.Kind), u.Container.Name}, "\x00")
	}
	return strings.Join([]string{u.Workload.NamespaceUID, u.Workload.Resource, u.Workload.UID, string(u.Container.Kind), u.Container.Name}, "\x00")
}

// Has reports whether the use carries reason r.
func (u ContainerUse) Has(r UseReason) bool { return slices.Contains(u.Reasons, r) }

// UnattributedPod is a Pod in a scope namespace whose owner chain could not
// be followed, so it is associated with no listed workload but itself.
type UnattributedPod struct {
	Namespace    string    `json:"namespace"`
	NamespaceUID string    `json:"namespaceUID"`
	Name         string    `json:"name"`
	UID          string    `json:"uid"`
	Reason       UseReason `json:"reason"`
}

// ContainerInventory is the host-frozen container and image inventory of a
// run's listed workloads. It is derived from workload state alone (Pod
// specs, container statuses and owner references) and the assigned Nodes'
// platform values, never from reports, so a missing report leaves its use
// in the inventory.
type ContainerInventory struct {
	Version      int               `json:"version"`
	Uses         []ContainerUse    `json:"uses"`
	Unattributed []UnattributedPod `json:"unattributed"`
}

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// digestAfterAt is the part of an image reference after its last "@".
func digestAfterAt(ref string) string {
	if i := strings.LastIndex(ref, "@"); i >= 0 {
		return ref[i+1:]
	}
	return ""
}

// listedWorkload is the frozen identity of a listed object, exactly as
// FreezeScope records it.
func listedWorkload(l ListedObject) (Workload, error) {
	meta := assessment.Map(l.Object["metadata"])
	w := Workload{Resource: l.Resource, Namespace: assessment.Str(meta["namespace"]), NamespaceUID: l.NamespaceUID, Name: assessment.Str(meta["name"]), UID: assessment.Str(meta["uid"]),
		StateSHA256: WorkloadState(l.Object), OS: DeclaredOS(l.Object)}
	if w.UID == "" || w.Name == "" || w.NamespaceUID == "" || w.Resource == "" {
		return w, fmt.Errorf("listed %s object %s/%s lacks identity", l.Resource, w.Namespace, w.Name)
	}
	return w, nil
}

func controllers(obj assessment.Object) []OwnerRef {
	var out []OwnerRef
	refs, _ := assessment.At(obj, "metadata", "ownerReferences").([]any)
	for _, r := range refs {
		m := assessment.Map(r)
		if c, _ := m["controller"].(bool); c {
			out = append(out, OwnerRef{APIVersion: assessment.Str(m["apiVersion"]), Kind: assessment.Str(m["kind"]), Name: assessment.Str(m["name"]), UID: assessment.Str(m["uid"])})
		}
	}
	return out
}

// intermediates are the controllers the chain follows upward through a
// listed object: a ReplicaSet to its Deployment, a Job to its CronJob.
var intermediates = map[string]string{"apps/ReplicaSet": "apps/v1/replicasets", "batch/Job": "batch/v1/jobs"}

func ownerKey(r OwnerRef) string {
	group, _, _ := strings.Cut(r.APIVersion, "/")
	if !strings.Contains(r.APIVersion, "/") {
		group = ""
	}
	return group + "/" + r.Kind
}

// ownerChain follows a Pod's controller references through the listed
// ReplicaSets and Jobs of its namespace (by UID). It stops at a controller
// it does not follow; a missing intermediate or a second controller is a
// reason, never a guess.
func ownerChain(pod assessment.Object, byUID map[string]ListedObject, namespaceUID string) ([]OwnerRef, UseReason) {
	var chain []OwnerRef
	obj := pod
	for range 8 {
		cs := controllers(obj)
		switch {
		case len(cs) == 0:
			return chain, ""
		case len(cs) > 1:
			return chain, ReasonOwnerAmbiguous
		}
		ref := cs[0]
		chain = append(chain, ref)
		res, follow := intermediates[ownerKey(ref)]
		if !follow {
			return chain, ""
		}
		next, ok := byUID[ref.UID]
		if !ok || next.Resource != res || next.NamespaceUID != namespaceUID {
			return chain, ReasonOwnerUnavailable
		}
		obj = next.Object
	}
	return chain, ReasonOwnerAmbiguous
}

// podSpecOf returns the Pod spec of a Pod, or the Pod template spec of a
// controller or CronJob. The listed resource, not the object's kind, says
// which: typed objects converted from the client carry no kind.
func podSpecOf(resource string, obj assessment.Object) assessment.Object {
	if resource == "/v1/pods" {
		return assessment.Map(obj["spec"])
	}
	for _, path := range [][]string{{"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}} {
		if s := assessment.Map(assessment.At(obj, path...)); s != nil {
			return s
		}
	}
	return nil
}

// observePlatform records what a Pod spec declares and, for a Pod, the
// Node it is assigned to as read at freeze (nodes by name; a missing name
// is a Node not found). pod is nil for a template use.
func observePlatform(spec, pod assessment.Object, nodes map[string]NodeObservation) PlatformObservation {
	selector := assessment.Map(spec["nodeSelector"])
	o := PlatformObservation{PodOS: assessment.Str(assessment.At(spec, "os", "name")), NodeSelectorOS: assessment.Str(selector["kubernetes.io/os"]),
		NodeSelectorArch: assessment.Str(selector["kubernetes.io/arch"])}
	if pod != nil {
		o.NodeName = assessment.Str(assessment.At(pod, "spec", "nodeName"))
		if n, ok := nodes[o.NodeName]; ok && o.NodeName != "" {
			o.Node = &n
		}
	}
	return o
}

// agreed is the single distinct non-empty value of vs, "" when there is
// none, and false when two differ.
func agreed(vs ...string) (string, bool) {
	out := ""
	for _, v := range vs {
		switch {
		case v == "":
		case out == "":
			out = v
		case out != v:
			return "", false
		}
	}
	return out, true
}

// supportedOS are the operating systems the inventory resolves. Anything
// else is PlatformUnsupported; Windows is resolved and then excluded.
var supportedOS = map[string]bool{"linux": true, "windows": true}

// resolvePlatform derives a use's platform from its frozen observation
// alone. An explicit declaration is checked against the assigned Node when
// the Node reports an operating system; without a declaration, the Node's
// label and nodeInfo must both be present and agree. Missing, conflicting
// and unsupported values leave the platform unresolved with a reason; no
// value is ever preferred over another, and omission never means Linux.
func resolvePlatform(o PlatformObservation) (Platform, UseReason) {
	p := Platform{Observed: o}
	var nodeOS, nodeOSLabel, nodeArch, nodeArchLabel string
	if o.Node != nil {
		nodeOS, nodeOSLabel, nodeArch, nodeArchLabel = o.Node.OperatingSystem, o.Node.OSLabel, o.Node.Architecture, o.Node.ArchLabel
	}
	if a, ok := agreed(o.NodeSelectorArch, nodeArchLabel, nodeArch); ok {
		p.Architecture = a
	}
	declared, ok := agreed(o.PodOS, o.NodeSelectorOS)
	if !ok {
		return p, ReasonPlatformConflict
	}
	reported, ok := agreed(nodeOSLabel, nodeOS)
	if !ok {
		return p, ReasonPlatformConflict
	}
	var os string
	var src PlatformSource
	switch {
	case declared != "" && reported != "" && declared != reported:
		return p, ReasonPlatformConflict
	case declared != "" && reported != "":
		os, src = declared, PlatformPodSpecAndNode
	case declared != "":
		os, src = declared, PlatformPodSpec
	case nodeOSLabel != "" && nodeOS != "":
		os, src = reported, PlatformNode
	default:
		return p, ReasonPlatformUnknown
	}
	if !supportedOS[os] {
		return p, ReasonPlatformUnsupported
	}
	p.OS, p.Source = os, src
	return p, ""
}

// platformReasons are the reasons resolvePlatform gives.
var platformReasons = []UseReason{ReasonPlatformUnknown, ReasonPlatformConflict, ReasonPlatformUnsupported}

type declaredContainer struct {
	kind  ContainerKind
	name  string
	image string
}

func declaredContainers(spec assessment.Object) []declaredContainer {
	var out []declaredContainer
	for _, f := range []struct {
		field string
		kind  ContainerKind
	}{{"initContainers", ContainerInit}, {"containers", ContainerRegular}, {"ephemeralContainers", ContainerEphemeral}} {
		cs, _ := spec[f.field].([]any)
		for _, c := range cs {
			m := assessment.Map(c)
			out = append(out, declaredContainer{kind: f.kind, name: assessment.Str(m["name"]), image: assessment.Str(m["image"])})
		}
	}
	return out
}

// imageIDs maps a Pod's container statuses by kind and name.
func imageIDs(pod assessment.Object) map[ContainerRef]string {
	out := map[ContainerRef]string{}
	for _, f := range []struct {
		field string
		kind  ContainerKind
	}{{"initContainerStatuses", ContainerInit}, {"containerStatuses", ContainerRegular}, {"ephemeralContainerStatuses", ContainerEphemeral}} {
		ss, _ := assessment.At(pod, "status", f.field).([]any)
		for _, s := range ss {
			m := assessment.Map(s)
			out[ContainerRef{Kind: f.kind, Name: assessment.Str(m["name"])}] = assessment.Str(m["imageID"])
		}
	}
	return out
}

// uses derives the uses of one Pod spec. pod is nil for a workload without
// a Pod; noPod is then the reason.
func uses(w Workload, spec assessment.Object, pod assessment.Object, nodes map[string]NodeObservation, owners []OwnerRef, ownerReason, noPod UseReason) []ContainerUse {
	platform, platformReason := resolvePlatform(observePlatform(spec, pod, nodes))
	var inst *PodInstance
	var ids map[ContainerRef]string
	if pod != nil {
		meta := assessment.Map(pod["metadata"])
		labels := assessment.Map(meta["labels"])
		rev := assessment.Str(labels["pod-template-hash"])
		if rev == "" {
			rev = assessment.Str(labels["controller-revision-hash"])
		}
		inst = &PodInstance{Name: assessment.Str(meta["name"]), UID: assessment.Str(meta["uid"]), Phase: assessment.Str(assessment.At(pod, "status", "phase")), Revision: rev}
		ids = imageIDs(pod)
	}
	declared := declaredContainers(spec)
	names := map[string]int{}
	for _, c := range declared {
		names[c.name]++
	}
	out := make([]ContainerUse, 0, len(declared))
	recorded := map[ContainerRef]bool{}
	for _, c := range declared {
		ref := ContainerRef{Kind: c.kind, Name: c.name}
		if recorded[ref] {
			// A repeated name of the same kind is one use, already
			// recorded as ambiguous; it is never a second, guessed use.
			continue
		}
		recorded[ref] = true
		u := ContainerUse{Workload: w, Pod: inst, Owners: slices.Clone(owners), Container: ref, Platform: platform, Scope: UseIncluded,
			Image: ImageIdentity{Requested: c.image}}
		if p := digestAfterAt(c.image); sha256Digest.MatchString(p) {
			u.Image.Pinned = p
		}
		reasons := map[UseReason]bool{}
		add := func(r UseReason) {
			if r != "" {
				reasons[r] = true
			}
		}
		add(platformReason)
		add(ownerReason)
		if names[c.name] > 1 || c.name == "" {
			add(ReasonDuplicateContainerName)
		}
		if pod == nil {
			add(noPod)
		} else {
			u.Image.ImageID = ids[ref]
			d := digestAfterAt(u.Image.ImageID)
			switch {
			case u.Image.ImageID == "":
				add(ReasonImageIDUnavailable)
			case !sha256Digest.MatchString(d):
				add(ReasonImageIDNotDigest)
			case u.Image.Pinned != "" && u.Image.Pinned != d:
				add(ReasonPinnedDigestMismatch)
			default:
				u.Image.Digest = d
			}
		}
		if c.kind == ContainerEphemeral {
			u.Scope = UseUnsupported
			add(ReasonUnsupportedContainerKind)
		}
		if platform.OS == "windows" {
			u.Scope = UseExcluded
			add(ReasonWindows)
		}
		if reasons[ReasonDuplicateContainerName] {
			// A name that does not identify the container cannot carry a
			// resolved identity.
			u.Image.Digest = ""
		}
		for r := range reasons {
			u.Reasons = append(u.Reasons, r)
		}
		slices.Sort(u.Reasons)
		out = append(out, u)
	}
	return out
}

// noPodReason says why a workload without a Pod has none.
func noPodReason(resource string, obj assessment.Object) UseReason {
	if r, ok := assessment.At(obj, "spec", "replicas").(int64); ok && r == 0 {
		return ReasonScaledToZero
	}
	if r, ok := assessment.At(obj, "spec", "replicas").(float64); ok && r == 0 {
		return ReasonScaledToZero
	}
	if s, _ := assessment.At(obj, "spec", "suspend").(bool); s && resource == "batch/v1/cronjobs" {
		return ReasonSuspended
	}
	return ReasonNoPod
}

// AssignedNodes are the distinct Node names (spec.nodeName) of the Pods
// among workloads and host, sorted: the Nodes a container inventory needs,
// and the only ones the host reads for it. Unscheduled Pods name none.
func AssignedNodes(workloads, host []ListedObject) []string {
	seen := map[string]bool{}
	for _, l := range slices.Concat(workloads, host) {
		if l.Resource != "/v1/pods" {
			continue
		}
		if n := assessment.Str(assessment.At(l.Object, "spec", "nodeName")); n != "" {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// nodeObservations keeps the identity and platform values of each Node
// object, by name. A Node without a name or UID, or listed twice, is an
// error.
func nodeObservations(nodes []assessment.Object) (map[string]NodeObservation, error) {
	out := map[string]NodeObservation{}
	for _, n := range nodes {
		labels := assessment.Map(assessment.At(n, "metadata", "labels"))
		o := NodeObservation{Name: assessment.Str(assessment.At(n, "metadata", "name")), UID: assessment.Str(assessment.At(n, "metadata", "uid")),
			OSLabel: assessment.Str(labels["kubernetes.io/os"]), ArchLabel: assessment.Str(labels["kubernetes.io/arch"]),
			OperatingSystem: assessment.Str(assessment.At(n, "status", "nodeInfo", "operatingSystem")),
			Architecture:    assessment.Str(assessment.At(n, "status", "nodeInfo", "architecture"))}
		if o.Name == "" || o.UID == "" {
			return nil, fmt.Errorf("node %q lacks identity", o.Name)
		}
		if _, dup := out[o.Name]; dup {
			return nil, fmt.Errorf("node %s is listed twice", o.Name)
		}
		out[o.Name] = o
	}
	return out, nil
}

// FreezeContainers derives the container inventory of a run's listed
// workloads (the same listed objects FreezeScope receives) from host-listed
// Pods, ReplicaSets and Jobs (ContainerHostResources) of the scope
// namespaces, and the Nodes those Pods are assigned to (read by the host by
// name, AssignedNodes; a Node not found is simply absent). It reads no
// report. Every listed workload contributes its Pods' containers (init,
// regular and ephemeral, each explicit), each with the platform of its own
// Pod and Node, or its template's containers with a NoPod reason when no
// Pod realizes it. A Pod whose owner chain cannot be followed is recorded
// as unattributed. FreezeScope and its CaptureV2 are unaffected.
func FreezeContainers(workloads, host []ListedObject, nodes []assessment.Object) (ContainerInventory, error) {
	inv := ContainerInventory{Version: ContainerInventoryVersion, Uses: []ContainerUse{}, Unattributed: []UnattributedPod{}}
	byNode, err := nodeObservations(nodes)
	if err != nil {
		return inv, err
	}
	byUID := map[string]ListedObject{}
	type podChain struct {
		obj    assessment.Object
		ns     string
		owners []OwnerRef
		reason UseReason
	}
	var pods []podChain
	for _, h := range host {
		if !slices.Contains(ContainerHostResources, h.Resource) {
			return inv, fmt.Errorf("host object of %s is not a container inventory read", h.Resource)
		}
		w, err := listedWorkload(h)
		if err != nil {
			return inv, err
		}
		if _, dup := byUID[w.UID]; dup {
			return inv, fmt.Errorf("host object %s %s/%s is listed twice", h.Resource, w.Namespace, w.Name)
		}
		byUID[w.UID] = h
	}
	for _, h := range host {
		if h.Resource == "/v1/pods" {
			owners, reason := ownerChain(h.Object, byUID, h.NamespaceUID)
			pods = append(pods, podChain{obj: h.Object, ns: h.NamespaceUID, owners: owners, reason: reason})
			if reason != "" {
				meta := assessment.Map(h.Object["metadata"])
				inv.Unattributed = append(inv.Unattributed, UnattributedPod{Namespace: assessment.Str(meta["namespace"]), NamespaceUID: h.NamespaceUID,
					Name: assessment.Str(meta["name"]), UID: assessment.Str(meta["uid"]), Reason: reason})
			}
		}
	}
	seen := map[string]bool{}
	for _, l := range workloads {
		w, err := listedWorkload(l)
		if err != nil {
			return inv, err
		}
		if seen[w.Resource+"\x00"+w.UID] {
			return inv, fmt.Errorf("workload %s %s/%s is listed twice", w.Resource, w.Namespace, w.Name)
		}
		seen[w.Resource+"\x00"+w.UID] = true
		var realized []ContainerUse
		for _, p := range pods {
			uid := assessment.Str(assessment.At(p.obj, "metadata", "uid"))
			if p.ns != w.NamespaceUID {
				continue
			}
			self := uid == w.UID
			owned := slices.ContainsFunc(p.owners, func(o OwnerRef) bool { return o.UID == w.UID })
			if !self && !owned {
				continue
			}
			// The listed workload's own state is authoritative for a Pod
			// listed as a workload; a host Pod realizes the others.
			obj := p.obj
			if self {
				obj = l.Object
			}
			reason := p.reason
			if !self {
				// A broken chain above this workload does not affect its
				// association: the chain reached it.
				reason = ""
			}
			realized = append(realized, uses(w, podSpecOf("/v1/pods", obj), obj, byNode, p.owners, reason, "")...)
		}
		if len(realized) == 0 && w.Resource == "/v1/pods" {
			// A Pod listed as a workload but not among the host Pods is
			// realized by itself.
			owners, reason := ownerChain(l.Object, byUID, w.NamespaceUID)
			realized = uses(w, podSpecOf(l.Resource, l.Object), l.Object, byNode, owners, reason, "")
		}
		if len(realized) == 0 {
			realized = uses(w, podSpecOf(l.Resource, l.Object), nil, byNode, nil, "", noPodReason(l.Resource, l.Object))
		}
		inv.Uses = append(inv.Uses, realized...)
	}
	inv.sort()
	return inv, inv.Validate()
}

func (inv *ContainerInventory) sort() {
	slices.SortFunc(inv.Uses, func(a, b ContainerUse) int {
		pa, pb := "", ""
		na, nb := "", ""
		if a.Pod != nil {
			pa, na = a.Pod.UID, a.Pod.Name
		}
		if b.Pod != nil {
			pb, nb = b.Pod.UID, b.Pod.Name
		}
		return cmp.Or(cmp.Compare(a.Workload.NamespaceUID, b.Workload.NamespaceUID), cmp.Compare(a.Workload.Resource, b.Workload.Resource),
			cmp.Compare(a.Workload.Name, b.Workload.Name), cmp.Compare(a.Workload.UID, b.Workload.UID), cmp.Compare(na, nb), cmp.Compare(pa, pb),
			cmp.Compare(a.Container.Kind.rank(), b.Container.Kind.rank()), cmp.Compare(a.Container.Name, b.Container.Name))
	})
	slices.SortFunc(inv.Unattributed, func(a, b UnattributedPod) int {
		return cmp.Or(cmp.Compare(a.NamespaceUID, b.NamespaceUID), cmp.Compare(a.Name, b.Name), cmp.Compare(a.UID, b.UID))
	})
}

// Validate checks the inventory's version and internal consistency: unique
// sorted uses with known kinds, scopes and reasons; a resolved digest only
// without an identity reason and only as the imageID's digest; exclusion
// and unsupported scope only with their reasons.
func (inv ContainerInventory) Validate() error {
	if inv.Version != ContainerInventoryVersion {
		return fmt.Errorf("container inventory version %d is not %d", inv.Version, ContainerInventoryVersion)
	}
	podPlatform := map[string]PlatformObservation{}
	if inv.Uses == nil || inv.Unattributed == nil {
		return errors.New("container inventory requires uses and unattributed lists")
	}
	sorted := inv
	sorted.Uses = slices.Clone(inv.Uses)
	sorted.Unattributed = slices.Clone(inv.Unattributed)
	sorted.sort()
	if !slices.EqualFunc(sorted.Uses, inv.Uses, func(a, b ContainerUse) bool { return a.Key() == b.Key() }) ||
		!slices.Equal(sorted.Unattributed, inv.Unattributed) {
		return errors.New("container inventory is not in canonical order")
	}
	seen := map[string]bool{}
	for _, u := range inv.Uses {
		w := u.Workload
		if w.UID == "" || w.Name == "" || w.NamespaceUID == "" || w.Resource == "" {
			return fmt.Errorf("use of %s/%s lacks workload identity", w.Namespace, w.Name)
		}
		if seen[u.Key()] {
			return fmt.Errorf("use %s/%s %s %s is recorded twice", w.Namespace, w.Name, u.Container.Kind, u.Container.Name)
		}
		seen[u.Key()] = true
		if u.Container.Kind.rank() > 2 {
			return fmt.Errorf("use %s/%s: unknown container kind %q", w.Namespace, w.Name, u.Container.Kind)
		}
		if !slices.IsSorted(u.Reasons) || len(slices.Compact(slices.Clone(u.Reasons))) != len(u.Reasons) {
			return fmt.Errorf("use %s/%s %s: reasons are not sorted and unique", w.Namespace, w.Name, u.Container.Name)
		}
		for _, r := range u.Reasons {
			if !useReasons[r] {
				return fmt.Errorf("use %s/%s %s: unknown reason %q", w.Namespace, w.Name, u.Container.Name, r)
			}
		}
		if u.Pod == nil && !u.Has(ReasonNoPod) && !u.Has(ReasonScaledToZero) && !u.Has(ReasonSuspended) {
			return fmt.Errorf("use %s/%s %s has no Pod and no reason", w.Namespace, w.Name, u.Container.Name)
		}
		if u.Image.Digest != "" && (u.Pod == nil || !sha256Digest.MatchString(u.Image.Digest) || digestAfterAt(u.Image.ImageID) != u.Image.Digest ||
			(u.Image.Pinned != "" && u.Image.Pinned != u.Image.Digest) || u.Has(ReasonDuplicateContainerName)) {
			return fmt.Errorf("use %s/%s %s: digest %q is not the resolved imageID digest", w.Namespace, w.Name, u.Container.Name, u.Image.Digest)
		}
		if err := u.validatePlatform(); err != nil {
			return fmt.Errorf("use %s/%s %s: %w", w.Namespace, w.Name, u.Container.Name, err)
		}
		if u.Pod != nil {
			// One Pod, one observation: every use of a Pod container carries
			// its own Pod's Node, never another Pod's.
			if prev, ok := podPlatform[u.Pod.UID]; ok && !samePlatformObservation(prev, u.Platform.Observed) {
				return fmt.Errorf("use %s/%s %s: Pod %s has differing platform observations", w.Namespace, w.Name, u.Container.Name, u.Pod.Name)
			}
			podPlatform[u.Pod.UID] = u.Platform.Observed
		}
		switch u.Scope {
		case UseIncluded:
			if u.Has(ReasonWindows) || u.Has(ReasonUnsupportedContainerKind) {
				return fmt.Errorf("use %s/%s %s is included despite its exclusion", w.Namespace, w.Name, u.Container.Name)
			}
		case UseExcluded:
			if !u.Has(ReasonWindows) {
				return fmt.Errorf("use %s/%s %s is excluded without a reason", w.Namespace, w.Name, u.Container.Name)
			}
		case UseUnsupported:
			if !u.Has(ReasonUnsupportedContainerKind) || u.Has(ReasonWindows) {
				return fmt.Errorf("use %s/%s %s is unsupported without its reason", w.Namespace, w.Name, u.Container.Name)
			}
		default:
			return fmt.Errorf("use %s/%s %s: unknown scope %q", w.Namespace, w.Name, u.Container.Name, u.Scope)
		}
	}
	for _, p := range inv.Unattributed {
		if p.Reason != ReasonOwnerAmbiguous && p.Reason != ReasonOwnerUnavailable {
			return fmt.Errorf("unattributed pod %s/%s: reason %q", p.Namespace, p.Name, p.Reason)
		}
	}
	return nil
}

func samePlatformObservation(a, b PlatformObservation) bool {
	an, bn := a.Node, b.Node
	a.Node, b.Node = nil, nil
	return a == b && (an == nil) == (bn == nil) && (an == nil || *an == *bn)
}

// validatePlatform re-derives the use's platform from its frozen
// observation: the resolved values, the source and the platform reason
// must be exactly what resolvePlatform gives, and the scope must follow a
// resolved Windows. A use without a Pod observes no Node.
func (u ContainerUse) validatePlatform() error {
	o := u.Platform.Observed
	if u.Pod == nil && (o.NodeName != "" || o.Node != nil) {
		return errors.New("a use without a Pod observes a Node")
	}
	if o.Node != nil && (o.Node.Name != o.NodeName || o.Node.Name == "" || o.Node.UID == "") {
		return fmt.Errorf("observed Node %q is not the assigned Node %q", o.Node.Name, o.NodeName)
	}
	want, reason := resolvePlatform(o)
	if u.Platform.OS != want.OS || u.Platform.Architecture != want.Architecture || u.Platform.Source != want.Source {
		return fmt.Errorf("platform %s/%s from %q is not the observation's %s/%s from %q", u.Platform.OS, u.Platform.Architecture, u.Platform.Source,
			want.OS, want.Architecture, want.Source)
	}
	for _, r := range platformReasons {
		if u.Has(r) != (r == reason) {
			return fmt.Errorf("platform reasons %v do not match the observation (%q)", u.Reasons, reason)
		}
	}
	if u.Has(ReasonWindows) != (want.OS == "windows") {
		return errors.New("the Windows exclusion does not match the resolved platform")
	}
	return nil
}

// ReadContainerInventory decodes a frozen container inventory strictly (no
// unknown members, no trailing data) and validates it, re-deriving every
// platform from its frozen observation. It is the offline reader: it takes
// no client and reads no Node, workload or report.
func ReadContainerInventory(b []byte) (ContainerInventory, error) {
	var inv ContainerInventory
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return ContainerInventory{}, fmt.Errorf("container inventory: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return ContainerInventory{}, errors.New("container inventory: data after the inventory")
	}
	if err := inv.Validate(); err != nil {
		return ContainerInventory{}, err
	}
	return inv, nil
}
