//go:build live

package controller

// TestLiveBundlesImageSourcesMatrix (bundles acceptance group) is the live
// Kyverno outcome matrix of the two image-source checks
// (expand-workload-policy-bundles task 3.4, the #362 release gate).
//
// konstapel-image-sources is built from this checkout (definition.json),
// signed with a per-run in-memory key and served from a disposable TLS
// registry through the production verifier, as in
// TestLiveBundlesHostIsolationMatrix. One profile selects both checks and
// the bundle's one named baseline (format v2); the registry check gets the
// allowedRegistries parameter under the generic parameter contract
// konstapel.policy.parameters/v1, written unsorted and with a duplicate.
// Delivery records and renders exactly these effective parameters, in order
// and with the duplicate: nothing is sorted, removed or rewritten. The
// profile is bound in Deny to img-deny and in Audit, with assessments, to
// img-audit.
//
// The cases are both pass (also with an allowed port and a tag with a
// digest), each check as the sole failure (the registry also through an
// unqualified Docker Hub reference), both fail (also on two different
// containers), each check failing on an init container or on an ephemeral
// container, and an explicitly Windows workload with an image that fails
// both checks: an image reference does not depend on the operating system,
// so both checks apply to it as to a Linux workload (it is applicable,
// counted and fails both). Admission-only cases add deceptive registry
// hosts, other ports, Docker Hub forms, tags without digests and malformed
// digests; no object with these images is ever stored. Workload Pods carry a
// node selector that no node matches, and every controller has no replicas,
// is suspended or selects no node, so no image is ever pulled.
//
//   - Deny: each case is dry-run created in img-deny as each of the eight
//     supported forms (Pod, ReplicationController, Deployment, StatefulSet,
//     DaemonSet, ReplicaSet, Job and CronJob). Admission rejects exactly the
//     failing cases and the rejection names exactly the failing checks'
//     engine policies. The installed Kyverno configuration excludes some
//     kinds from admission in every namespace (the chart default excludes
//     ReplicaSet): such a form is admitted and recorded, never counted as a
//     pass; its Pod form and its background evidence stay required. A
//     dry-run ephemeral container update of a Pod that
//     exists before the policies is rejected by exactly the checks that the
//     Pod fails, and an ephemeral container with each image of the matrix,
//     added to a compliant Pod, by exactly the checks that the image fails.
//   - Audit: every case, form and ephemeral update is admitted in img-audit.
//     Each case exists there as every form (an ephemeral case as a Pod)
//     before any policy is installed, so only background scanning reports
//     them, and they are not deleted or rewritten. The scheduled run's
//     published package attributes both checks on every subject
//     independently: one Attributable observation per check and subject with
//     its own engine policy, binding UID, enforcement revision, check index 0
//     and its own report result. Nothing is Missing: a missing sibling report
//     would fail the run, never count as a pass.
//   - Parameters and revisions: both rendered registry policies carry the
//     effective allowlist as the CEL literal of variables.params, keep the
//     source allowedRegistries expression and record the effective
//     parameters; the digest policies have no parameter. The configuration
//     digest is the effective configuration digest of the contract and the
//     effective parameters. The package freezes the same allowlist and the
//     selected baseline with the registry contribution and its engine
//     policy, re-renders every engine policy from the packaged content, and
//     an edited frozen allowlist does not verify.
//   - Export and replay: the package validates offline, replays to exactly
//     its stored evaluation from its frozen inputs and applied content, and
//     its OSCAL attributes every subject of every check to its own report
//     result, Windows subjects included, with one finding per mapped
//     statement.
//   - Negative cases: the run's own frozen capture, re-evaluated with a
//     passing sibling result, a failing sibling result or a whole report
//     removed, or with a subject's results older than the evidence-age
//     limit, makes exactly the affected observations Missing or Rejected and
//     the run Incomplete; the other check keeps its own outcome.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
	"github.com/backend-bunny/Konstapel/internal/bundle/parameters"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
	"github.com/backend-bunny/Konstapel/internal/targeting"
)

const (
	imgBundle     = "konstapel-image-sources"
	imgDefinition = "../../bundles/" + imgBundle + "/definition.json"
	imgRegistry   = "restrict-image-registries"
	imgDigest     = "require-image-digest"
	// imgParameters is the allowlist as the profile writes it: unsorted and
	// with a duplicate. Docker Hub is not allowed.
	imgParameters = `{"allowedRegistries":["trusted.example","registry.example.com:5000","trusted.example"]}`
	// imgEffective is the effective parameters that delivery records
	// (compliance.erenius.io/parameters) and freezes: the canonical JSON of
	// imgParameters under the schema, which has no default. The contract
	// keeps the order and the duplicate.
	imgEffective = imgParameters
	// imgLiteral is the CEL literal of imgEffective that delivery renders
	// as variables.params (parameters.Literal).
	imgLiteral = `{"allowedRegistries": dyn(["trusted.example", "registry.example.com:5000", "trusted.example"])}`
	// imgAllowedExpression is the source expression of the allowedRegistries
	// variable, which delivery keeps unchanged: the docker.io alias is CEL.
	imgAllowedExpression = `variables.params.?allowedRegistries.orValue([]).map(registry, registry == 'docker.io' ? 'index.docker.io' : registry)`
	// imgSchema is the registry check's parameter schema in this checkout.
	imgSchema = "../../content/image-sources/schemas/restrict-image-registries.json"
	imgHex    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	imgAt     = "@sha256:" + imgHex
)

// imgChecks are the bundle's two checks, in definition order.
var imgChecks = []string{imgRegistry, imgDigest}

// imgStatements are the catalog statements the bundle maps (component
// definition): both checks map cm-6_smt.b, the registry check cm-7_smt.b.
var imgStatements = []string{"cm-6_smt.b", "cm-7_smt.b"}

// imgImage is an image reference and the checks it fails alone. The
// outcomes are those of the reference table in internal/imagesources, which
// the Kyverno CLI suites check against the pinned engine.
type imgImage struct {
	ref   string
	fails []string
}

var (
	imgGood     = imgImage{"trusted.example/team/app" + imgAt, nil}
	imgPortTag  = imgImage{"registry.example.com:5000/team/app:1.0" + imgAt, nil}
	imgUntrust  = imgImage{"untrusted.example/team/app" + imgAt, []string{imgRegistry}}
	imgHub      = imgImage{"team/app" + imgAt, []string{imgRegistry}}
	imgTagOnly  = imgImage{"trusted.example/team/app:1.0", []string{imgDigest}}
	imgBothFail = imgImage{"untrusted.example/team/app:1.0", []string{imgRegistry, imgDigest}}
)

// imgCase is one outcome combination: the images of the regular, init and
// ephemeral containers. An ephemeral case exists only as a Pod: the API
// adds ephemeral containers only through the Pod subresource.
type imgCase struct {
	name      string
	app       []imgImage
	init      *imgImage
	ephemeral *imgImage
	windows   bool
}

func (c imgCase) images() []imgImage {
	out := slices.Clone(c.app)
	for _, i := range []*imgImage{c.init, c.ephemeral} {
		if i != nil {
			out = append(out, *i)
		}
	}
	return out
}

// fails are the checks the case fails, in check order. A Windows case
// fails like a Linux case: both checks apply to it.
func (c imgCase) fails() []string {
	var out []string
	for _, check := range imgChecks {
		for _, i := range c.images() {
			if slices.Contains(i.fails, check) {
				out = append(out, check)
				break
			}
		}
	}
	return out
}

// imgCases are the stored matrix: every case exists before the policies.
func imgCases() []imgCase {
	return []imgCase{
		{name: "both-pass", app: []imgImage{imgGood}},
		{name: "both-pass-port-tag", app: []imgImage{imgPortTag}},
		{name: "registry-fail", app: []imgImage{imgUntrust}},
		{name: "registry-fail-docker-hub", app: []imgImage{imgHub}},
		{name: "digest-fail", app: []imgImage{imgTagOnly}},
		{name: "both-fail", app: []imgImage{imgBothFail}},
		{name: "both-fail-split", app: []imgImage{imgUntrust, imgTagOnly}},
		{name: "init-registry-fail", app: []imgImage{imgGood}, init: &imgUntrust},
		{name: "init-digest-fail", app: []imgImage{imgGood}, init: &imgTagOnly},
		{name: "ephemeral-registry-fail", app: []imgImage{imgGood}, ephemeral: &imgUntrust},
		{name: "ephemeral-digest-fail", app: []imgImage{imgGood}, ephemeral: &imgTagOnly},
		{name: "windows", app: []imgImage{imgBothFail}, windows: true},
	}
}

// imgAdmissionCases are deceptive and malformed references, tested only at
// admission (dry run): no object with them is stored.
func imgAdmissionCases() []imgCase {
	r, d, rd := []string{imgRegistry}, []string{imgDigest}, []string{imgRegistry, imgDigest}
	one := func(name, ref string, fails []string) imgCase {
		return imgCase{name: name, app: []imgImage{{ref, fails}}}
	}
	return []imgCase{
		one("lookalike-suffix", "trusted.example.evil/app"+imgAt, r),
		one("lookalike-hyphen", "evil-trusted.example/app"+imgAt, r),
		one("lookalike-subdomain", "evil.trusted.example/app"+imgAt, r),
		one("lookalike-path", "evil.example/trusted.example/app"+imgAt, r),
		one("lookalike-uppercase", "TRUSTED.EXAMPLE/app"+imgAt, r),
		one("lookalike-repo-digest", "trusted.example"+imgAt, r),
		one("port-missing", "registry.example.com/app"+imgAt, r),
		one("port-other", "registry.example.com:5001/app"+imgAt, r),
		one("port-443", "trusted.example:443/app"+imgAt, r),
		one("hub-docker-io", "docker.io/library/nginx"+imgAt, r),
		one("hub-short-tag", "nginx:1.27", rd),
		one("trusted-latest", "trusted.example/team/app:latest", d),
		one("trusted-untagged", "trusted.example/team/app", d),
		one("digest-short", "trusted.example/app@sha256:0123456789abcdef", rd),
		one("digest-uppercase-hex", "trusted.example/app@sha256:"+strings.ToUpper(imgHex), rd),
		one("digest-sha512", "trusted.example/app@sha512:"+strings.Repeat("ab", 64), rd),
	}
}

// imgForms are the supported workload forms.
var imgForms = []string{"Pod", "ReplicationController", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

// imgPodSpec is case c's Pod spec without its ephemeral container.
func imgPodSpec(c imgCase) corev1.PodSpec {
	s := corev1.PodSpec{NodeSelector: map[string]string{"konstapel.test/unschedulable": "true"}}
	for i, img := range c.app {
		s.Containers = append(s.Containers, corev1.Container{Name: fmt.Sprintf("app-%d", i), Image: img.ref})
	}
	if c.init != nil {
		s.InitContainers = []corev1.Container{{Name: "init", Image: c.init.ref}}
	}
	if c.windows {
		s.OS = &corev1.PodOS{Name: corev1.Windows}
	}
	return s
}

// imgWorkload is case c as form, named prefix+case. Controllers have no
// replicas, are suspended, or (a DaemonSet) select no node.
func imgWorkload(form, ns, prefix string, c imgCase) client.Object {
	name := prefix + c.name
	spec := imgPodSpec(c)
	labels := map[string]string{"app": strings.ToLower(form) + "-" + name}
	meta := metav1.ObjectMeta{Name: name, Namespace: ns}
	tmpl := func(restart corev1.RestartPolicy) corev1.PodTemplateSpec {
		s := spec
		s.RestartPolicy = restart
		return corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: s}
	}
	sel := &metav1.LabelSelector{MatchLabels: labels}
	zero, suspend := int32(0), true
	switch form {
	case "ReplicationController":
		t := tmpl(corev1.RestartPolicyAlways)
		return &corev1.ReplicationController{ObjectMeta: meta, Spec: corev1.ReplicationControllerSpec{Replicas: &zero, Selector: labels, Template: &t}}
	case "Deployment":
		return &appsv1.Deployment{ObjectMeta: meta, Spec: appsv1.DeploymentSpec{Replicas: &zero, Selector: sel, Template: tmpl(corev1.RestartPolicyAlways)}}
	case "StatefulSet":
		return &appsv1.StatefulSet{ObjectMeta: meta, Spec: appsv1.StatefulSetSpec{Replicas: &zero, ServiceName: name, Selector: sel, Template: tmpl(corev1.RestartPolicyAlways)}}
	case "DaemonSet":
		return &appsv1.DaemonSet{ObjectMeta: meta, Spec: appsv1.DaemonSetSpec{Selector: sel, Template: tmpl(corev1.RestartPolicyAlways)}}
	case "ReplicaSet":
		return &appsv1.ReplicaSet{ObjectMeta: meta, Spec: appsv1.ReplicaSetSpec{Replicas: &zero, Selector: sel, Template: tmpl(corev1.RestartPolicyAlways)}}
	case "Job":
		return &batchv1.Job{ObjectMeta: meta, Spec: batchv1.JobSpec{Suspend: &suspend, Template: tmpl(corev1.RestartPolicyNever)}}
	case "CronJob":
		return &batchv1.CronJob{ObjectMeta: meta, Spec: batchv1.CronJobSpec{Schedule: "0 * * * *", Suspend: &suspend,
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: tmpl(corev1.RestartPolicyNever)}}}}
	}
	spec.RestartPolicy = corev1.RestartPolicyNever
	return &corev1.Pod{ObjectMeta: meta, Spec: spec}
}

// imgEphemeral adds an ephemeral container with image to the existing Pod
// key through the pods/ephemeralcontainers subresource.
func (l *live) imgEphemeral(key client.Object, name, image string, opts ...client.SubResourceUpdateOption) error {
	return l.updateRetry(&corev1.Pod{}, key, func(o client.Object) error {
		p := o.(*corev1.Pod)
		p.Spec.EphemeralContainers = append(p.Spec.EphemeralContainers, corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: name, Image: image}})
		return l.c.SubResource("ephemeralcontainers").Update(l.ctx, p, opts...)
	})
}

// imgSeed creates case c in ns before any policy exists: every form, or a
// Pod with its ephemeral container for an ephemeral case. It returns the
// created objects, re-read after the ephemeral update.
func (l *live) imgSeed(ns string, c imgCase, forms []string) []client.Object {
	l.t.Helper()
	if c.ephemeral != nil {
		forms = []string{"Pod"}
	}
	var out []client.Object
	for _, form := range forms {
		o := imgWorkload(form, ns, "img-", c)
		if err := l.c.Create(l.ctx, o); err != nil {
			l.t.Fatalf("seed %s %s/%s: %v", form, ns, o.GetName(), err)
		}
		if c.ephemeral != nil {
			if err := l.imgEphemeral(o, "seeded", c.ephemeral.ref); err != nil {
				l.t.Fatalf("seed the ephemeral container of %s/%s: %v", ns, o.GetName(), err)
			}
			if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(o), o); err != nil {
				l.t.Fatal(err)
			}
		}
		out = append(out, o)
	}
	return out
}

// imgEngineFiltered are the workload forms that the installed Kyverno
// configuration (ConfigMap kyverno/kyverno, resourceFilters) excludes from
// admission in every namespace: the engine never evaluates their admission
// requests, so Deny cannot reject them. The Kyverno chart's default
// resourceFilters contain [ReplicaSet,*,*]. Background reports and the
// admission of the Pods such a controller creates are not affected.
func (l *live) imgEngineFiltered() map[string]bool {
	l.t.Helper()
	var cm corev1.ConfigMap
	if err := l.c.Get(l.ctx, client.ObjectKey{Namespace: "kyverno", Name: "kyverno"}, &cm); err != nil {
		l.t.Fatalf("read the Kyverno configuration: %v", err)
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`\[([^\]]*)\]`).FindAllStringSubmatch(cm.Data["resourceFilters"], -1) {
		parts := strings.Split(m[1], ",")
		if len(parts) == 3 && parts[1] == "*" && parts[2] == "*" && slices.Contains(imgForms, parts[0]) {
			out[parts[0]] = true
		}
	}
	return out
}

// imgVariable is the expression of the variable name of an engine policy,
// and whether it has one.
func imgVariable(p assessment.Object, name string) (string, bool) {
	vs, _ := assessment.At(p, "spec", "variables").([]any)
	for _, v := range vs {
		if vm := assessment.Map(v); vm["name"] == name {
			return assessment.Str(vm["expression"]), true
		}
	}
	return "", false
}

// imgParametersOf checks that an engine policy of check records exactly the
// effective allowlist, renders it as the literal of variables.params and
// keeps the source allowedRegistries expression (registry check), or has no
// parameter (digest check); it returns a mismatch or "". The removed typed
// parameters must not appear.
func imgParametersOf(check string, p assessment.Object) string {
	anns := assessment.Map(assessment.At(p, "metadata", "annotations"))
	ann, recorded := anns[targeting.AnnotationParameters]
	if types, ok := anns["compliance.erenius.io/parameter-types"]; ok {
		return fmt.Sprintf("records the removed typed parameters %v", types)
	}
	params, hasParams := imgVariable(p, "params")
	allowed, hasAllowed := imgVariable(p, "allowedRegistries")
	switch check {
	case imgRegistry:
		if !recorded || assessment.Str(ann) != imgEffective || params != imgLiteral || allowed != imgAllowedExpression {
			return fmt.Sprintf("records %v, renders params %q and allowedRegistries %q; want %s, %s and %s",
				ann, params, allowed, imgEffective, imgLiteral, imgAllowedExpression)
		}
	case imgDigest:
		if recorded || hasParams || hasAllowed {
			return fmt.Sprintf("records %v and renders params %q, allowedRegistries %q; the check has no parameter", ann, params, allowed)
		}
	}
	return ""
}

// imgPublish builds konstapel-image-sources from this checkout, signs it
// with a per-run in-memory key, pushes it to a disposable TLS registry and
// configures the bundle sources namespace ns for the production verifier,
// as hiPublish does for the host-isolation bundle.
func imgPublish(t *testing.T, l *live, s *baScenario, ns string) hiPublished {
	t.Helper()
	reg := startOBRegistry(t, l)
	s.containers = append(s.containers, reg.name)
	a, revision := bhBuildFrom(t, imgDefinition)
	bundleDigest := a.ManifestDigest
	var checks []string
	for _, p := range a.Descriptor.Policies {
		if len(p.Checks) != 1 || p.Checks[0].RuleID != p.Name {
			t.Fatalf("%s declares checks %+v, want exactly itself", p.Name, p.Checks)
		}
		checks = append(checks, p.Name)
	}
	if a.Descriptor.Name != imgBundle || !slices.Equal(checks, imgChecks) {
		t.Fatalf("%s@%s ships %v, want %v", a.Descriptor.Name, bundleDigest, checks, imgChecks)
	}
	signer, err := bundletest.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	const repoPath = "org/images/" + imgBundle
	src := bhSource(reg.host+"/"+repoPath, signer.Fingerprint, a.Descriptor.Source.Repository)
	src.Name = imgBundle
	res, err := signer.Result(a, src.Repository, bhBuilder, revision)
	if err != nil {
		t.Fatal(err)
	}
	bhPush(t, l, reg, src, res)
	l.record("published", map[string]any{"bundle": imgBundle, "version": a.Descriptor.Version, "digest": bundleDigest,
		"contentDigest": a.Descriptor.ContentDigest(), "sourceRevision": revision, "checks": checks})

	s.namespace(ns)
	for _, o := range []client.Object{
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCAConfig}, Data: map[string]string{"ca.crt": string(reg.caPEM)}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obCredSecret}, Type: corev1.SecretTypeDockerConfigJson,
			Data: map[string][]byte{corev1.DockerConfigJsonKey: obDockerConfig(reg.host, "reader-a", reg.users["reader-a"])}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obKeySecret}, Data: map[string][]byte{"cosign.pub": signer.PublicKey}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: obSourcesCM}, Data: map[string]string{"sources.yaml": obSourcesYAML(t, src)}},
	} {
		l.obApply(o)
	}
	return hiPublished{digest: bundleDigest, version: a.Descriptor.Version, content: a.Descriptor.ContentDigest(), revision: revision,
		konstapel: a.Descriptor.Compatibility.Konstapel, baseline: liveProfileBaseline(t, a), checks: checks, namespace: ns}
}

func TestLiveBundlesImageSourcesMatrix(t *testing.T) {
	l := newLive(t)
	l.installCRDs()
	s := newBAScenario(l)
	root, _ := filepath.Abs("../..")
	pub := startS3(t, l)
	ConfigureAssessments(AssessmentRuntime{Publisher: pub, StagingDir: t.TempDir(), ContentRoot: root, Poll: 3 * time.Second, PublishTimeout: time.Minute, Workers: 2,
		Ready: func(ctx context.Context) error { _, err := pub.Ready(ctx); return err }})
	t.Cleanup(func() { ConfigureAssessments(AssessmentRuntime{}) })

	img := imgPublish(t, l, s, "konstapel-bundles-images")
	bundleDigest, checks, ns := img.digest, img.checks, img.namespace
	var err error

	// Pre-existing subjects: created before any policy exists. In img-audit
	// only background scanning reports them; in img-deny their Pods receive
	// the ephemeral container updates.
	s.namespace("img-deny")
	s.namespace("img-audit")
	cases := imgCases()
	caseOf := map[string]imgCase{} // img-audit subject UID -> case
	var seeded []client.Object     // img-audit objects
	denyPods := map[string]client.Object{}
	for _, c := range cases {
		for _, o := range l.imgSeed("img-audit", c, imgForms) {
			caseOf[string(o.GetUID())] = c
			seeded = append(seeded, o)
		}
		denyPods[c.name] = l.imgSeed("img-deny", c, []string{"Pod"})[0]
	}
	deployments := 0
	for _, c := range cases {
		if c.ephemeral == nil {
			deployments++
		}
	}
	l.eventually("every seeded Deployment owns its ReplicaSet", func() (bool, string) {
		var sets appsv1.ReplicaSetList
		_ = l.c.List(l.ctx, &sets, client.InNamespace("img-audit"))
		n := 0
		for _, rs := range sets.Items {
			if owner := metav1.GetControllerOf(&rs); owner != nil && owner.Kind == "Deployment" {
				if c, ok := caseOf[string(owner.UID)]; ok {
					caseOf[string(rs.UID)] = c
					n++
				}
			}
		}
		return n == deployments, fmt.Sprintf("%d of %d", n, deployments)
	})
	seededAt := time.Now()

	stop := l.startBundleManagerAt(ns, t.TempDir(), img.konstapel)
	t.Cleanup(func() { s.teardown(); stop() })
	profile := &v1alpha1.ComplianceProfile{ObjectMeta: metav1.ObjectMeta{Name: "img-sources"},
		Spec: v1alpha1.ComplianceProfileSpec{Bundle: v1alpha1.BundleReference{Name: imgBundle, Digest: bundleDigest}, Baseline: img.baseline, Policies: []v1alpha1.ProfilePolicy{
			{Name: imgRegistry, Parameters: &apiextensionsv1.JSON{Raw: []byte(imgParameters)}},
			{Name: imgDigest},
		}}}
	if err := l.c.Create(l.ctx, profile); err != nil {
		t.Fatal(err)
	}
	s.profiles = append(s.profiles, profile.Name)
	s.hmBind("img-deny", "img-deny", profile.Name, v1alpha1.ModeDeny)
	ab := bindingObj("img-audit", profile.Name, v1alpha1.ModeAudit, map[string]v1alpha1.LabelValue{envLabel: "img-audit"})
	ab.SetUID("")
	ab.Spec.Assessment = &v1alpha1.BindingAssessment{Interval: "24h", CollectionTimeout: "180s"}
	if err := l.c.Create(l.ctx, ab); err != nil {
		t.Fatal(err)
	}
	s.bindings = append(s.bindings, ab.Name)
	deny := l.hmDelivered("img-deny", imgBundle, bundleDigest, v1alpha1.ModeDeny, checks)
	audit := l.hmDelivered("img-audit", imgBundle, bundleDigest, v1alpha1.ModeAudit, checks)
	l.record("delivered", map[string]any{"deny": deny, "audit": audit})

	// Generic parameters: each delivered registry policy records the
	// effective allowlist, in the profile's order and with its duplicate,
	// and renders it as the CEL literal of variables.params; the digest
	// policies have no parameter. Both checks of a binding have their own
	// revision. The registry check's configuration digest is the effective
	// configuration digest of the contract and the effective parameters
	// (computed here with the pinned schema), the digest check's the
	// configuration digest of its profile policy.
	schemaRaw, err := os.ReadFile(imgSchema)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := parameters.CompileSchema(schemaRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, effective, err := schema.EffectiveJSON([]byte(imgParameters)); err != nil || string(effective) != imgEffective {
		t.Fatalf("effective parameters %s (%v), want %s", effective, err, imgEffective)
	}
	configs := map[string]string{}
	for _, pp := range profile.Spec.Policies {
		if pp.Name == imgRegistry {
			configs[pp.Name] = targeting.EffectiveConfigurationDigest(parameters.ContractV1, json.RawMessage(imgEffective),
				v1alpha1.ExceptionSettings{Eligibility: v1alpha1.ExceptionsForbidden})
			continue
		}
		if configs[pp.Name], err = targeting.ConfigurationDigest(pp); err != nil {
			t.Fatal(err)
		}
	}
	if configs[imgRegistry] == configs[imgDigest] {
		t.Fatalf("the two checks share the configuration digest %s", configs[imgRegistry])
	}
	revisions := map[string]string{} // engine policy -> enforcement revision
	for binding, pols := range map[string]map[string]string{"img-deny": deny, "img-audit": audit} {
		for _, check := range checks {
			p := l.policy(pols[check])
			if got := imgParametersOf(check, assessment.Object(p.Object)); got != "" {
				t.Errorf("%s %s (%s): %s", binding, check, pols[check], got)
			}
			ann := p.GetAnnotations()
			if ann[targeting.AnnotationConfiguration] != configs[check] || ann[targeting.AnnotationRevision] == "" {
				t.Errorf("%s %s: configuration %s revision %q, want configuration %s", binding, check, ann[targeting.AnnotationConfiguration], ann[targeting.AnnotationRevision], configs[check])
			}
			revisions[pols[check]] = ann[targeting.AnnotationRevision]
		}
		if revisions[pols[imgRegistry]] == revisions[pols[imgDigest]] {
			t.Errorf("%s: both checks have revision %s", binding, revisions[pols[imgRegistry]])
		}
	}
	l.record("parameters", map[string]any{"profile": json.RawMessage(imgParameters), "effective": json.RawMessage(imgEffective), "literal": imgLiteral,
		"allowedRegistries": imgAllowedExpression, "contract": parameters.ContractV1, "configurations": configs, "revisions": revisions})

	// Deny: wait until Kyverno enforces every case, then check the whole
	// matrix on every form once.
	created := slices.Concat(cases, imgAdmissionCases())
	created = slices.DeleteFunc(created, func(c imgCase) bool { return c.ephemeral != nil })
	l.eventually("Kyverno enforces the image-source checks in img-deny", func() (bool, string) {
		for _, c := range created {
			if got := smDenial(l.c.Create(l.ctx, imgWorkload("Pod", "img-deny", "img-dry-", c), client.DryRunAll), deny, c.fails()); got != "" {
				return false, c.name + ": " + got
			}
		}
		return true, ""
	})
	// A form that the engine configuration excludes from admission is
	// admitted in Deny whatever it fails: this is recorded, never counted as
	// a pass. Its background evidence (img-audit) and the Pod form of the
	// same spec stay required. Pods are the enforcement point and must
	// never be excluded.
	filtered := l.imgEngineFiltered()
	if filtered["Pod"] {
		t.Fatalf("the Kyverno configuration excludes Pods from admission: %v", filtered)
	}
	denials, filteredAdmitted := map[string]string{}, map[string][]string{}
	for _, c := range created {
		for _, form := range imgForms {
			err := l.c.Create(l.ctx, imgWorkload(form, "img-deny", "img-dry-", c), client.DryRunAll)
			want := c.fails()
			if filtered[form] {
				want = nil
				if len(c.fails()) > 0 {
					filteredAdmitted[form] = append(filteredAdmitted[form], c.name)
				}
			}
			if got := smDenial(err, deny, want); got != "" {
				t.Errorf("Deny %s/%s (fails %v, engine-filtered %v): %s", form, c.name, c.fails(), filtered[form], got)
			}
			if err != nil {
				denials[form+"/"+c.name] = err.Error()
			}
		}
	}
	// The ephemeral container update is evaluated against the full Pod: a
	// compliant ephemeral container on each pre-existing Pod fails exactly
	// the Pod's checks, and each image of the matrix as an ephemeral
	// container of the compliant Pod fails exactly the image's checks.
	for _, c := range cases {
		err := l.imgEphemeral(denyPods[c.name], "debug", imgGood.ref, client.DryRunAll)
		if got := smDenial(err, deny, c.fails()); got != "" {
			t.Errorf("Deny compliant ephemeral update of %s (fails %v): %s", c.name, c.fails(), got)
		}
		if err != nil {
			denials["ephemeral/"+c.name] = err.Error()
		}
	}
	ephemeralImages := map[string]imgImage{}
	for _, c := range slices.Concat(cases, imgAdmissionCases()) {
		for _, i := range c.images() {
			ephemeralImages[i.ref] = i
		}
	}
	for ref, i := range ephemeralImages {
		err := l.imgEphemeral(denyPods["both-pass"], "debug", ref, client.DryRunAll)
		if got := smDenial(err, deny, i.fails); got != "" {
			t.Errorf("Deny ephemeral container %s (fails %v): %s", ref, i.fails, got)
		}
		if err != nil {
			denials["ephemeral-image/"+ref] = err.Error()
		}
	}
	l.record("deny-matrix", map[string]any{"forms": append(slices.Clone(imgForms), "pods/ephemeralcontainers"), "cases": len(created),
		"ephemeralImages": len(ephemeralImages), "denials": denials, "engineFiltered": filtered, "engineFilteredAdmitted": filteredAdmitted})

	// Audit: every case is admitted on every form and ephemeral update.
	for _, c := range created {
		for _, form := range imgForms {
			if err := l.c.Create(l.ctx, imgWorkload(form, "img-audit", "img-dry-", c), client.DryRunAll); err != nil {
				t.Errorf("Audit denied %s/%s: %v", form, c.name, err)
			}
		}
	}
	auditPods := 0
	for _, o := range seeded {
		if _, ok := o.(*corev1.Pod); ok {
			auditPods++
			if err := l.imgEphemeral(o, "debug", imgGood.ref, client.DryRunAll); err != nil {
				t.Errorf("Audit denied the ephemeral update of %s: %v", o.GetName(), err)
			}
			if caseOf[string(o.GetUID())].name == "both-pass" {
				for ref := range ephemeralImages {
					if err := l.imgEphemeral(o, "debug", ref, client.DryRunAll); err != nil {
						t.Errorf("Audit denied the ephemeral container %s: %v", ref, err)
					}
				}
			}
		}
	}
	l.record("audit-admitted", map[string]any{"forms": imgForms, "cases": len(created), "ephemeral": auditPods, "ephemeralImages": len(ephemeralImages)})

	// Background: the scheduled run's published package.
	var run *v1alpha1.AssessmentRun
	l.eventually("scheduled background run published", func() (bool, string) {
		var runs v1alpha1.AssessmentRunList
		_ = l.c.List(l.ctx, &runs)
		for i := range runs.Items {
			r := &runs.Items[i]
			if r.Spec.BindingRef.Name == ab.Name && r.Status.Phase == v1alpha1.RunCompleted && r.Status.Publication != nil && r.Status.Publication.Phase == "Committed" {
				run = r
				return true, ""
			}
		}
		return false, toJSON(l.binding(ab.Name).Status.Assessment)
	})
	rc, _, err := pub.Open(l.ctx, publication.RunRef{ClusterID: run.Status.Scope.ClusterID, BindingUID: run.Status.Binding.UID, RunUID: string(run.UID)})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	untar(t, archive, dir)
	for _, f := range []string{"capture.json", "evaluation.json", "assessment-results.json"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			_ = os.WriteFile(filepath.Join(l.out, "TestLiveBundlesImageSourcesMatrix-"+f), b, 0o644)
		}
	}
	if _, err := s3store.ValidatePackage(dir); err != nil {
		t.Fatalf("package does not validate: %v", err)
	}
	rawCapture, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(rawCapture, installed.Registry())
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := doc.Frozen()
	if err != nil {
		t.Fatalf("the package records no frozen evaluation inputs: %v", err)
	}
	capture := frozen.Capture
	var evaluation collector.Evaluation
	if err := assessment.Read(filepath.Join(dir, collector.EvaluationFile), &evaluation); err != nil {
		t.Fatal(err)
	}

	// Every case is each form (and the Deployment's ReplicaSet), or one Pod
	// for an ephemeral case. Both checks apply to Windows subjects as to
	// Linux subjects, so nothing is not applicable; each subject fails
	// exactly its case's checks (a Windows subject both).
	subjects := len(caseOf)
	expectedCount, fails, notApplicable := int32(len(checks)*subjects), int32(0), int32(0)
	for _, c := range caseOf {
		fails += int32(len(c.fails()))
	}
	sum := run.Status.Summary
	if sum == nil || sum.Export != "Assessment" || sum.Evidence.Completeness != "Complete" || sum.Evidence.Expected != expectedCount ||
		sum.Evidence.Missing != 0 || sum.Outcomes.Fail != fails || sum.Outcomes.NotApplicable != notApplicable ||
		sum.Outcomes.Pass != expectedCount-fails-notApplicable {
		t.Fatalf("background run summary (want %d expected, %d fail, %d not applicable, %d pass, none missing): %s",
			expectedCount, fails, notApplicable, expectedCount-fails-notApplicable, toJSON(run.Status))
	}
	if int32(len(capture.Expected)) != expectedCount || int32(len(evaluation.Observations)) != expectedCount {
		t.Fatalf("package: %d expected, %d observations, want %d", len(capture.Expected), len(evaluation.Observations), expectedCount)
	}

	inventory, resources := map[string]bool{}, map[string]int{}
	for _, w := range capture.Workloads {
		if w.Namespace != "img-audit" {
			continue
		}
		if _, ok := caseOf[w.UID]; !ok {
			t.Errorf("unexpected subject %s/%s %s in the inventory", w.Namespace, w.Name, w.Resource)
		}
		inventory[w.UID] = true
		resources[w.Resource]++
	}
	if len(inventory) != subjects {
		t.Errorf("inventory has %d seeded subjects, want %d: %v", len(inventory), subjects, resources)
	}
	bindingUID := string(l.binding(ab.Name).UID)
	expected := map[string]collector.Expected{}
	for _, e := range capture.Expected {
		expected[e.Key()] = e
	}
	results := map[string]int{}             // subject UID / report / result index -> observations
	seen := map[string]int{}                // subject UID / check -> observations
	outcomes := map[string]map[string]int{} // check -> outcome -> count
	for _, o := range evaluation.Observations {
		e, ok := expected[o.Key]
		if !ok {
			t.Errorf("observation %s has no expected entry", o.Key)
			continue
		}
		check, c := e.Contribution.LogicalPolicy, caseOf[e.Workload.UID]
		seen[e.Workload.UID+"/"+check]++
		results[fmt.Sprintf("%s/%s/%d", e.Workload.UID, o.Report, o.Index)]++
		if o.State != collector.Attributable || o.Evaluated == nil || o.Report == "" || o.Applicability != "" {
			t.Errorf("%s (%s) %s: state %s evaluated %v report %q applicability %q (want applicable) reasons %v",
				e.Workload.Name, c.name, check, o.State, o.Evaluated, o.Report, o.Applicability, o.Reasons)
			continue
		}
		if o.Evaluated.Before(seededAt.Add(-5 * time.Second)) {
			t.Errorf("%s %s: evaluated %s, before the subjects existed (%s)", e.Workload.Name, check, o.Evaluated, seededAt)
		}
		if e.Check.EnginePolicy != audit[check] || e.Contribution.EnginePolicy != audit[check] || e.Check.Index != 0 ||
			e.Contribution.BindingUID != bindingUID || e.Contribution.Revision == "" || e.Contribution.Revision != revisions[audit[check]] ||
			e.Contribution.Mode != string(v1alpha1.ModeAudit) || e.Cluster != capture.Cluster {
			t.Errorf("%s %s: not attributed to its own policy, check 0, binding %s and revision %s: %+v", e.Workload.Name, check, bindingUID, revisions[audit[check]], e)
		}
		want := "pass"
		if slices.Contains(c.fails(), check) {
			want = "fail"
		}
		if o.Outcome != want {
			t.Errorf("%s (%s) %s: outcome %q, want %q", e.Workload.Name, c.name, check, o.Outcome, want)
		}
		if outcomes[check] == nil {
			outcomes[check] = map[string]int{}
		}
		outcomes[check][o.Outcome+o.Applicability]++
	}
	for r, n := range results {
		if n != 1 {
			t.Errorf("report result %s backs %d observations, want 1", r, n)
		}
	}
	for uid, c := range caseOf {
		for _, check := range checks {
			if seen[uid+"/"+check] != 1 {
				t.Errorf("%s subject %s: %d observations of %s, want 1 (a missing sibling is never a pass)", c.name, uid, seen[uid+"/"+check], check)
			}
		}
	}
	l.record("background", map[string]any{"run": run.Name, "expected": sum.Evidence.Expected, "missing": sum.Evidence.Missing, "completeness": sum.Evidence.Completeness,
		"fail": sum.Outcomes.Fail, "pass": sum.Outcomes.Pass, "notApplicable": sum.Outcomes.NotApplicable, "subjects": subjects, "resources": resources,
		"outcomesByCheck": outcomes, "revisions": revisions})

	// Audit does not delete or rewrite the existing workloads.
	for _, o := range seeded {
		cur := o.DeepCopyObject().(client.Object)
		if err := l.c.Get(l.ctx, client.ObjectKeyFromObject(o), cur); err != nil || cur.GetUID() != o.GetUID() || cur.GetGeneration() != o.GetGeneration() {
			t.Errorf("Audit changed %s/%s: uid %s generation %d (was %s, %d): %v", o.GetNamespace(), o.GetName(), cur.GetUID(), cur.GetGeneration(), o.GetUID(), o.GetGeneration(), err)
		}
	}

	imgFrozenParameters(t, l, dir, capture, audit, img.baseline)
	hiReplay(t, l, dir, evaluation, bundleDigest)
	imgOSCAL(t, l, dir, checks, caseOf, audit, revisions, bindingUID)
	imgNegative(t, l, frozen, caseOf, audit)
}

// imgFrozenParameters checks the parameters that the package freezes: the
// registry contribution records the effective allowlist and the digest
// contribution none, both record the selected baseline, the captured engine
// policies render them as delivered, every engine policy re-renders from
// the packaged content, and an edited frozen allowlist does not verify.
func imgFrozenParameters(t *testing.T, l *live, dir string, c collector.CaptureV2, audit map[string]string, baseline string) {
	t.Helper()
	byName := map[string]assessment.Object{}
	for _, p := range c.EnginePolicies {
		byName[assessment.Str(assessment.At(p, "metadata", "name"))] = p
	}
	frozen := map[string]string{}
	for _, cb := range c.Contributions {
		name := targeting.PolicyName(cb)
		if name != audit[cb.Policy] {
			continue
		}
		frozen[cb.Policy] = string(cb.Parameters)
		want := map[string]string{imgRegistry: imgEffective, imgDigest: ""}[cb.Policy]
		if string(cb.Parameters) != want || cb.Baseline != baseline {
			t.Errorf("frozen %s contribution parameters %s baseline %q, want %q and %q", cb.Policy, cb.Parameters, cb.Baseline, want, baseline)
		}
		p, ok := byName[name]
		if !ok {
			t.Errorf("the capture has no engine policy %s", name)
			continue
		}
		if got := imgParametersOf(cb.Policy, p); got != "" {
			t.Errorf("frozen engine policy %s: %s", name, got)
		}
	}
	if len(frozen) != len(imgChecks) {
		t.Fatalf("frozen contributions %v, want one per check", frozen)
	}
	if err := collector.VerifyPackage(dir); err != nil {
		t.Fatalf("the frozen engine policies do not re-render from the packaged content: %v", err)
	}
	sources, err := collector.PackageSources(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var edited collector.CaptureV2
	if err := json.Unmarshal(raw, &edited); err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := range edited.Contributions {
		if edited.Contributions[i].Policy == imgRegistry && targeting.PolicyName(edited.Contributions[i]) == audit[imgRegistry] {
			edited.Contributions[i].Parameters = json.RawMessage(`{"allowedRegistries":["evil.example"]}`)
			n++
		}
	}
	if n != 1 || collector.VerifyEnginePolicies(edited, sources) == nil {
		t.Errorf("a capture with another frozen allowlist (%d edited) verified", n)
	}
	l.record("frozen-parameters", map[string]any{"contributions": frozen, "verified": true})
}

// imgOSCAL checks the package's assessment results: per check, one OSCAL
// subject per subject, Windows subjects included, attributed to its own
// engine policy, binding, revision, index 0 and report result, with its
// own outcome; no subject is out of scope; findings target the mapped
// statements only, each once.
func imgOSCAL(t *testing.T, l *live, dir string, checks []string, caseOf map[string]imgCase, audit, revisions map[string]string, bindingUID string) {
	t.Helper()
	var ar assessment.Object
	if err := assessment.Read(filepath.Join(dir, "assessment-results.json"), &ar); err != nil {
		t.Fatal(err)
	}
	rs, _ := assessment.Map(ar["assessment-results"])["results"].([]any)
	if len(rs) != 1 {
		t.Fatalf("%d OSCAL results, want 1", len(rs))
	}
	r := assessment.Map(rs[0])
	by, desc := map[string][]assessment.Object{}, map[string]string{}
	obs, _ := r["observations"].([]any)
	for _, o := range obs {
		om := assessment.Map(o)
		check := assessment.Str(om["title"])
		desc[check] = assessment.Str(om["description"])
		ss, _ := om["subjects"].([]any)
		for _, s := range ss {
			by[check] = append(by[check], assessment.Map(s))
		}
	}
	subjects, windows := len(caseOf), 0
	for _, c := range caseOf {
		if c.windows {
			windows++
		}
	}
	if windows == 0 {
		t.Fatal("the matrix has no Windows subject")
	}
	results := map[string]int{} // report / result index -> subjects
	for _, check := range checks {
		ss := by[check]
		if len(ss) != subjects {
			t.Errorf("OSCAL %s: %d subjects, want %d (%d Windows)", check, len(ss), subjects, windows)
		}
		if strings.Contains(desc[check], "out of scope (declares Windows)") {
			t.Errorf("OSCAL %s states that Windows subjects are out of scope; the check applies to them: %s", check, desc[check])
		}
		seen, seenWindows := map[string]bool{}, 0
		for _, s := range ss {
			p := func(name string) string { v, _ := hiProp(s, name); return v }
			uid := p("resource-uid")
			c, ok := caseOf[uid]
			if !ok || seen[uid] {
				t.Errorf("OSCAL %s: unexpected or repeated subject %s", check, uid)
				continue
			}
			seen[uid] = true
			if c.windows {
				seenWindows++
			}
			if p("evidence-state") != string(collector.Attributable) || p("binding-uid") != bindingUID || p("enforcement-revision") != revisions[audit[check]] ||
				p("engine-policy") != audit[check] || p("validation-index") != "0" || p("mode") != string(v1alpha1.ModeAudit) {
				t.Errorf("OSCAL %s %s: not attributed to its own policy, revision, binding and index 0: %v", check, uid, s["props"])
			}
			results[p("source-report-uid")+"/"+p("source-result-index")]++
			want := "pass"
			if slices.Contains(c.fails(), check) {
				want = "fail"
			}
			if p("source-outcome") != want {
				t.Errorf("OSCAL %s %s (%s): outcome %q, want %q", check, uid, c.name, p("source-outcome"), want)
			}
		}
		if seenWindows != windows {
			t.Errorf("OSCAL %s: %d Windows subjects, want %d", check, seenWindows, windows)
		}
	}
	for k, n := range results {
		if n != 1 {
			t.Errorf("OSCAL: report result %s backs %d subjects, want 1", k, n)
		}
	}
	if len(results) != len(checks)*subjects {
		t.Errorf("OSCAL: %d distinct report results, want %d", len(results), len(checks)*subjects)
	}
	findings, _ := r["findings"].([]any)
	targets := map[string][]string{}
	for _, f := range findings {
		fm := assessment.Map(f)
		id := assessment.Str(assessment.At(fm, "target", "target-id"))
		targets[id] = append(targets[id], assessment.Str(assessment.At(fm, "target", "status", "state")))
	}
	for _, st := range imgStatements {
		if !slices.Equal(targets[st], []string{"not-satisfied"}) {
			t.Errorf("OSCAL findings for %s: %v, want one not-satisfied", st, targets[st])
		}
	}
	for id := range targets {
		if !slices.Contains(imgStatements, id) {
			t.Errorf("OSCAL finding targets unmapped %s", id)
		}
	}
	l.record("oscal", map[string]any{"subjectsPerCheck": subjects, "windowsSubjectsPerCheck": windows, "results": len(results), "findings": targets})
}

// imgNegative re-evaluates the run's own frozen capture with evidence
// removed or aged: exactly the affected observations become Missing or
// Rejected, never a pass, the run becomes Incomplete, and the other check
// keeps its own attributable outcome.
func imgNegative(t *testing.T, l *live, frozen collector.CaptureV3, caseOf map[string]imgCase, audit map[string]string) {
	t.Helper()
	base, err := frozen.Reevaluate()
	if err != nil {
		t.Fatal(err)
	}
	age, err := frozen.EvaluationInputs.Age()
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]collector.Expected{}
	for _, e := range frozen.Capture.Expected {
		expected[e.Key()] = e
	}
	podOf := func(name string) string {
		for _, w := range frozen.Capture.Workloads {
			if c, ok := caseOf[w.UID]; ok && c.name == name && strings.HasSuffix(w.Resource, "/pods") {
				return w.UID
			}
		}
		t.Fatalf("no %s Pod in the capture", name)
		return ""
	}
	// registry-fail fails the registry check and passes the digest check.
	mixed, pass := podOf("registry-fail"), podOf("both-pass")
	reportOf := func(r assessment.Object) string { return assessment.Str(assessment.At(r, "scope", "uid")) }
	// drop keeps the results of subject uid that keep(policy) accepts.
	drop := func(uid string, keep func(policy string) bool) func([]assessment.Object) []assessment.Object {
		return func(reports []assessment.Object) []assessment.Object {
			var out []assessment.Object
			for _, r := range reports {
				if reportOf(r) == uid {
					var kept []any
					for _, res := range r["results"].([]any) {
						if keep(assessment.Str(assessment.Map(res)["policy"])) {
							kept = append(kept, res)
						}
					}
					if len(kept) == 0 {
						continue
					}
					r["results"] = kept
				}
				out = append(out, r)
			}
			return out
		}
	}
	not := func(check string) func(string) bool { return func(p string) bool { return p != audit[check] } }
	for _, tc := range []struct {
		name     string
		uid      string
		affected []string
		state    collector.ObservationState
		edit     func([]assessment.Object) []assessment.Object
	}{
		{"missing passing sibling", mixed, []string{imgDigest}, collector.Missing, drop(mixed, not(imgDigest))},
		{"missing failing sibling", mixed, []string{imgRegistry}, collector.Missing, drop(mixed, not(imgRegistry))},
		{"missing report", pass, imgChecks, collector.Missing, drop(pass, func(string) bool { return false })},
		{"stale evidence", mixed, imgChecks, collector.Rejected, func(reports []assessment.Object) []assessment.Object {
			old := frozen.Capture.Window.Closed.Add(-age - time.Hour)
			for _, r := range reports {
				if reportOf(r) != mixed {
					continue
				}
				for _, res := range r["results"].([]any) {
					assessment.Map(res)["timestamp"] = map[string]any{"seconds": float64(old.Unix()), "nanos": float64(0)}
				}
			}
			return reports
		}},
	} {
		v := frozen
		v.Capture.Reports = tc.edit(hiCopyReports(t, frozen.Capture.Reports))
		ev, err := v.Reevaluate()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		before := map[string]collector.Observation{}
		for _, o := range base.Observations {
			before[o.Key] = o
		}
		lost := map[string]int{}
		for _, o := range ev.Observations {
			e := expected[o.Key]
			check := e.Contribution.LogicalPolicy
			if e.Workload.UID == tc.uid && slices.Contains(tc.affected, check) {
				if o.State != tc.state || o.Outcome != "" || o.Evaluated != nil {
					t.Errorf("%s: %s %s is %s %q, want %s without an outcome", tc.name, e.Workload.Name, check, o.State, o.Outcome, tc.state)
				}
				lost[before[o.Key].Outcome]++
				continue
			}
			if b := before[o.Key]; o.State != collector.Attributable || o.Outcome != b.Outcome || o.Applicability != b.Applicability {
				t.Errorf("%s: sibling %s %s is %s %q, was %s %q", tc.name, e.Workload.Name, check, o.State, o.Outcome, b.State, b.Outcome)
			}
		}
		want := base.Outcomes
		want.Pass -= lost["pass"]
		want.Fail -= lost["fail"]
		if ev.Evidence.Completeness != publication.Incomplete || ev.Evidence.Expected != base.Evidence.Expected ||
			ev.Evidence.Attributable != base.Evidence.Attributable-len(tc.affected) || ev.Outcomes != want {
			t.Errorf("%s: evidence %+v outcomes %+v, want incomplete with %d unattributed and outcomes %+v", tc.name, ev.Evidence, ev.Outcomes, len(tc.affected), want)
		}
		l.record("negative", map[string]any{"case": tc.name, "evidence": ev.Evidence, "outcomes": ev.Outcomes})
	}
}
