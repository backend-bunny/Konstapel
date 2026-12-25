# Compliance targeting API (v1alpha1)

Platform administrators configure compliance enforcement centrally. They use two
cluster-scoped resources in `compliance.erenius.io/v1alpha1`:

- **ComplianceProfile** pins bundle content by digest. It selects logical
  policies from that content. Each policy has optional parameters and an
  exception setting.
- **ComplianceBinding** applies one profile to the namespaces that its selector
  matches, in `Audit` or `Deny` mode.

This is an alpha API. The schema, validation, RBAC, shared contract, resolver,
engine delivery and the controller (`konstapel controller`) exist. Resolved scope
feeds the [continuous assessment collector](assessment-contract.md).
`add-helm-oci-distribution` owns the packaging of the controller as a Helm chart.
Enforcement requires the running controller, selected content, and a compatible
Kyverno installation. The installation of the CRDs alone does not enforce policy.
The capability spec is
[compliance-targeting](../../openspec/specs/compliance-targeting/spec.md).

## Files

| Path | Contents |
| --- | --- |
| `api/v1alpha1/` | Go types and the group registration. Generated `zz_generated.deepcopy.go`. |
| `config/crd/bases/` | Generated CRDs. Do not edit by hand. |
| `config/rbac/` | Platform-admin and viewer ClusterRoles. |
| `internal/targeting/` | The shared contribution, revision and eligibility contract. |
| `testdata/targeting/examples/` | Valid and invalid API examples, each tied to a spec scenario. |
| `testdata/targeting/resolver/` | Resolver input/output cases ([format](../../testdata/targeting/resolver/README.md)). |
| `testdata/targeting/contract/` | Serialized `targeting.Result` golden file. |

After you edit types in `api/`, regenerate the files in the Devbox environment:

```sh
devbox run -- scripts/generate.sh
```

`task lint` fails when the generated deepcopy code or CRDs are stale. Therefore
`task check` also fails. The tests in `api/v1alpha1` use `internal/crdtest`. They
run every example through the same create-time steps as the API server, with no
cluster. The steps are: CRD structural and CEL cost checks, null pruning,
defaulting, OpenAPI validation and CEL rules.

## Examples

```yaml
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceProfile
metadata:
  name: baseline
spec:
  bundle:
    name: example-workload-hardening
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
  baseline: nist-800-53-rev5-moderate
  policies:
    - name: disallow-privileged-containers
      exceptions:
        eligibility: SelfService
        maxLifetime: 720h
    - name: require-run-as-non-root   # exceptions default to Forbidden
---
apiVersion: compliance.erenius.io/v1alpha1
kind: ComplianceBinding
metadata:
  name: baseline-deny-production
spec:
  profileRef:
    name: baseline
  namespaceSelector:
    matchLabels:
      environment: production
  mode: Deny
```

## Rules

**Mode is explicit.** `spec.mode` is required and must be `Audit` or `Deny`.
There is no default. Therefore a binding cannot silently inherit the behaviour of
the prototype runner.

**Selectors are explicit.** `spec.namespaceSelector` is required. `{}` selects
every namespace, including namespaces that you create later. Admission rejects a
missing or `null` selector. It never treats it as "everything". The selector has
the same JSON shape and matching semantics as a Kubernetes `LabelSelector`. It
matches **Namespace** labels, not workload labels. Admission rejects the
following, with a field-specific message:

- operators other than `In`, `NotIn`, `Exists` or `DoesNotExist`
- `In` or `NotIn` without values, or `Exists` or `DoesNotExist` with values
- invalid label keys or values

The selector type has bounds: at most 64 `matchLabels`, 32 `matchExpressions`
and 64 values for each expression. Without bounds, the API server refuses to
install a CRD with these CEL rules, because the estimated rule cost is unbounded.
Use `NamespaceSelector.AsSelector()` to get a standard `labels.Selector`.

**Bindings are cumulative.** Bindings never override each other. Every matching
binding contributes its own policy instance. Therefore Audit cannot relax a Deny
contribution. The engine evaluates different parameters for the same policy
separately.

**Exceptions default to Forbidden.** Each profile policy has
`exceptions.eligibility`. It defaults to `Forbidden`. `SelfService` requires a
positive `maxLifetime`. `Forbidden` must not set one. Across all contributions
that apply to a policy in a namespace, any `Forbidden` wins, even from an Audit
binding. Otherwise the shortest `maxLifetime` applies. Unresolved configuration
never grants eligibility.

**Only Kyverno checks accept SelfService.** A check accepts `SelfService` only
when its provider declares workload-exception support for its kind. Only the
Kyverno provider does. A reporting-only check does not accept it, for example a
check of a registered external provider. For such a check, `SelfService` makes the
binding report `InvalidConfiguration` and name the check. The controller does not
change the profile
([exception eligibility of registered checks](external-provider-protocol.md#exception-eligibility-of-registered-checks)).

**Content is pinned.** `spec.bundle.digest` must be a `sha256:` digest. The
controller checks that policy names exist in that content after the content
resolves.

**A profile selects one baseline.** `spec.baseline` names one named baseline of
the pinned content, for example `ccm-v4`. Content in bundle format v2 declares
named baselines ([Named baselines](../policy-bundles.md#named-baselines)). For
this content, `spec.baseline` is necessary. Konstapel does not select a baseline
for the profile.

A missing or unknown baseline gives `InvalidConfiguration` for the profile and
for each binding, and the binding applies no policy. Each selected policy must
have a mapping in the selected baseline. A policy without a mapping gives
`InvalidConfiguration` for that policy. Konstapel does not remove the policy,
and it does not use a different baseline. To assess a different baseline, use a
second ComplianceProfile.

The selection of a baseline does not change the namespaces of a binding, and it
does not give exception eligibility. Each contribution records the selected
baseline in `baseline`, and its revision includes it. A change of
`spec.baseline` is a change of the profile. Thus each contribution gets a new
revision, and the engine policies get new names. A change back to the earlier
baseline also gets a new revision.

Content without named baselines does not resolve. This content is bundle
format v1 content or a vendored tree before task 6.1. The profile and each
binding report `InvalidConfiguration`, and the binding applies no new policy. To
move a profile to content with named baselines, use the
[profile migration for 0.7.0](../policy-bundles.md#profile-migration-for-070).

> **Status.** Implemented. The CRD schema and the preview make
> `spec.baseline` necessary. The official content and the vendored content
> declare the named baseline `nist-800-53-rev5-moderate`. No release contains
> this function. 0.7.0 is the first release that can contain it.

## Who controls scope

Bindings select namespaces by label. Therefore, whoever can change the labels of
a namespace can move it in or out of a binding. For scope that teams must not opt
out of, use labels that application teams cannot change. For example, use labels
that the namespace provisioning of the platform sets and that admission policy
protects. Konstapel has no implicit system-namespace exclusions. An empty
selector includes `kube-system`.

Only namespaced workload checks can be targeted. Namespace selection cannot
constrain cluster-scoped resources. Therefore the resolver reports an
`UnsupportedScope` error for such checks. It does not enforce them cluster-wide.

## RBAC

| ClusterRole | Grants |
| --- | --- |
| `konstapel-compliance-admin` | Full write access to profiles and bindings. Bind to platform administrators only. |
| `konstapel-compliance-viewer` | Read-only access to profiles, bindings and their status. |

Neither role is aggregated into the built-in `admin`, `edit` or `view` roles.
Therefore namespace teams never gain them through their namespace roles. Only the
controller writes status. `api/v1alpha1/rbac_test.go` checks every Role and
ClusterRole in `config/rbac/`, including roles that later changes add. Only
`konstapel-compliance-admin` may write profiles or bindings. No role except the
role of the controller may write their status.

## Status

Binding status reports resolution and engine readiness separately. It never
reports compliance. It has two conditions: `Resolved` and `EngineReady`.
`status.targetCount` is absent while unknown. `0` is a valid resolved scope. It
never implies a passing assessment. `status.profile` records the profile UID,
generation and bundle digest that the controller last resolved. For content
with named baselines, `status.profile.baseline` records the selected baseline.
`status.configurationRevision` records the revision in force.

## Resolver

`targeting.Resolve(Input) Result` is a pure function over a snapshot of
profiles, bindings, namespaces and available bundle metadata. It reads no
cluster state. It returns the same `Result`, revisions included, for any order
of its input lists. For each binding, `Result` contains:

- `targets`: the namespaces that its selector matches, by name and UID, sorted by
  name. `targetCount` is always present and may be `0`.
- `contributions`: one for each selected policy, sorted by policy. Each carries
  the cluster, binding and profile revisions, bundle name and digest,
  configuration digest, mode, selector, normalised exception settings and its
  `revision`. For content with named baselines, it also carries the selected
  `baseline`.
  A policy with a schema under the generic parameter contract also has
  `parameters`
  ([Effective parameters](#effective-parameters)). A reporting-only check whose provider selection states its
  evaluator also carries `check` (see
  [Reporting-only check revisions](#reporting-only-check-revisions)).
- `errors`: the reasons that the binding, or individual policies, did not resolve.

`Result.eligibility` has one entry for each namespace and policy with at least
one contribution. It is sorted by namespace and then policy.

### Reporting-only check revisions

The `revision` of a delivered contribution is its `EnforcementRevision`. Engine
policy names and exception acceptances are scoped to it. A reporting-only
check delivers no engine policy, so it does not get one. When the provider
selection states the evaluator, the `revision` of the contribution is its
`targeting.CheckRevision`. A built-in descriptor states the evaluator through
`Registry.TargetingSelector`. In this case `check` records the following:

- `provider` and `evaluatorVersion`: the provider evaluation contract
- `kind`: the check kind
- `parameters`: the profile parameters that the selection validated, in canonical
  JSON. The field is absent when the profile sets none.

The check revision covers these values:

- the evaluation contract and the evaluator version
- the bundle name and digest (including its mappings)
- the selected baseline, if the content declares named baselines
- the logical check and kind
- the configuration digest (parameters and exception settings)
- the cluster
- the binding UID and enforcement epoch
- the profile UID and generation

The resolver computes it during resolution. It never reads an engine resource, a
rendered policy name, or readiness. It is domain-separated from
`EnforcementRevision` and versioned by `CheckRevisionVersion`. Therefore a change
to it never rotates a delivered policy. It follows the same epoch rules:

- A restore of earlier parameters is a profile edit. It gets a new revision.
- A change to `profileRef`, `namespaceSelector` or `mode` advances the epoch.
- A change to the assessment timing settings in `spec.assessment` keeps the
  revision.

The selection of a registered provider does not state an evaluator, because the
evaluator is known only when a run freezes the registration. Those
contributions keep `EnforcementRevision` and have no `check`. Overlapping
delivered contributions are not affected. See
`TestOverlappingKyvernoRevisionsUnchanged` in `internal/provider/trivy`.

### Overlap

The resolver never merges or ranks contributions. Two bindings that select the
same policy for a namespace produce two contributions. Each has its own
parameters and mode, and the engine evaluates both. Adding Audit bindings never
removes or changes a Deny contribution. See
[`overlapping-parameters.yaml`](../../testdata/targeting/resolver/overlapping-parameters.yaml)
and
[`audit-all-deny-production.yaml`](../../testdata/targeting/resolver/audit-all-deny-production.yaml).

### Errors

| Reason | Scope | Effect |
| --- | --- | --- |
| `InvalidSelector` | binding | No targets and no contributions. Admission prevents this. It covers stored objects that bypassed validation. |
| `ProfileNotFound` | binding | Targets resolve, but there are no contributions. Every policy in those targets is ineligible for exceptions, because the missing settings could forbid them. |
| `ContentUnavailable` | binding | As `ProfileNotFound`. The resolver raises it when no available bundle has the pinned digest, or the bundle name does not match it. |
| `UnknownPolicy` | policy | The resolver skips that policy. The other policies of the profile still contribute. |
| `UnsupportedScope` | policy | The resolver skips a cluster-scoped check, even under `namespaceSelector: {}`. |
| `InvalidConfiguration` | policy or binding | Invalid parameters or exception settings, or an unknown mode. The resolver skips that policy. It is ineligible for exceptions in the targets of the binding. |

A binding-scope error blocks exceptions only in the namespaces that the binding
targets. Policy-scope errors block only that policy there. `eligibility[].errors`
lists every error that forced `Forbidden`. See
[`unresolved-reference.yaml`](../../testdata/targeting/resolver/unresolved-reference.yaml),
[`unresolved-blocks-eligibility.yaml`](../../testdata/targeting/resolver/unresolved-blocks-eligibility.yaml),
[`cluster-scoped-check.yaml`](../../testdata/targeting/resolver/cluster-scoped-check.yaml)
and
[`zero-targets.yaml`](../../testdata/targeting/resolver/zero-targets.yaml).

### Eligibility

For one policy in one namespace, `effective` is `SelfService` only if every
contribution is `SelfService` with a positive lifetime and no error applies.
Then `maxLifetime` is the shortest of their lifetimes. Mode does not matter. A
`Forbidden` Audit contribution still forbids. `contributors` lists every
contribution that the resolver considered, with its binding and profile
revisions, mode and `revision`. See
[`restrictive-eligibility.yaml`](../../testdata/targeting/resolver/restrictive-eligibility.yaml)
and
[`shortest-lifetime.yaml`](../../testdata/targeting/resolver/shortest-lifetime.yaml).

**Handoff to exceptions.** An exception acceptance records the contributor
`revision` values that it was granted against. When the revision of any
contributor changes, or a contributor is added, the acceptance no longer covers
the current configuration and must be revalidated.

### Membership

When you create or delete a namespace, or change its labels, `targets` and
`eligibility` change. The `revision` of a contribution never changes. A recreated
namespace has a new UID. Therefore evidence and eligibility never reuse the old
UID. See
[`membership-change.yaml`](../../testdata/targeting/resolver/membership-change.yaml).

## Delivery

Delivery turns resolved contributions into Kyverno `policies.kyverno.io/v1`
ValidatingPolicies. It makes one for each contribution. Each one is
cluster-scoped and owned by the binding.

### Content

`targeting.ContentSource` returns verified content for the pinned
`bundle.name` and `bundle.digest` of a profile, or `ErrContentUnavailable`.
`LocalContent` serves the vendored `content/` tree under a configured bundle
name. Its digest is `sha256:` plus the sha256 of `content/SHA256SUMS`. On each
call, it checks every listed file against that file. The controller and the
preview also give it the named baselines of the tree. The shared vendored
reader (`internal/bundle/vendored`) verifies them with the same checks as the
baselines of format v2 content. A tree before task 6.1 has no named
baselines, and a profile of it does not resolve.
`add-policy-bundle-distribution` supplies the verified OCI source behind the same
interface.

A policy can be namespace-targeted only if two conditions are true. It is a
`policies.kyverno.io/v1` ValidatingPolicy. Every resource that it matches is a
known namespaced workload resource. Wildcards and unknown resources count as
cluster scope. The resolver reports `UnsupportedScope` for them.

The resolver rejects profile `parameters` with `InvalidConfiguration` unless the
content declares how to render them. It never drops them silently. The vendored
policy accepts none. Konstapel renders parameters only under the generic
parameter contract. Refer to [Effective parameters](#effective-parameters).

### Rendering

`targeting.Render` copies the source policy unchanged. Then it sets only what
Konstapel owns:

- `metadata.name`: `konstapel-<policy, at most 36 characters>-<16 hex>`, at most
  63 characters. The suffix comes from the binding UID, policy and
  revision. Therefore a new revision always gets a new name.
- Labels: `app.kubernetes.io/managed-by: konstapel`,
  `compliance.erenius.io/binding-uid`, and `compliance.erenius.io/policy-hash`
  (a hash, because policy names can exceed label limits).
- Annotations under `compliance.erenius.io/`: revision, policy, binding name,
  profile name, UID and generation, bundle name and digest, configuration
  digest, source file digest, cluster and mode. For a source with a schema
  under the generic parameter contract, `compliance.erenius.io/parameters`
  records the canonical effective parameters. For content with named baselines,
  `compliance.erenius.io/baseline` records the selected baseline. Render
  removes this annotation from a source.
  The own annotations of the source stay. There is no binding generation. Reporting-only edits such as
  `spec.assessment` advance it, and they must not write to engine policies.
- A controller owner reference to the ComplianceBinding.
- Delivery may add `compliance.erenius.io/readiness-recheck` later (see
  [Readiness recheck](#ownership-readiness-and-transitions)). It is not part
  of the rendered policy. Drift repair, assessment verification and the
  consistency check of the policy-change preview ignore it. Captured engine
  policies in evidence keep it as observed.
- `spec.validationActions: [<mode>]`, `spec.evaluation.background.enabled: true`,
  and `spec.matchConstraints.namespaceSelector`. Render sets them from the
  binding.

Render rejects a source that sets its own `namespaceSelector`. It does not
overwrite it. It never changes rules and validations. Under the generic
parameter contract, it changes only the expression of the reserved variable
`params`. Refer to
[Rendering in a policy](../policy-bundles.md#rendering-in-a-policy).

The golden output for the Audit-all and Deny-production example is in
`testdata/targeting/rendered/`. `task policies:test` runs the Kyverno CLI
against it. Kyverno CLI 1.19 reports resources that a selector excludes as
passing. Therefore a Go test also checks selector inclusion.

### Image-registry allowlist

The registry check `restrict-image-registries` of `konstapel-image-sources`
uses the generic parameter contract
([Effective parameters](#effective-parameters)). Konstapel has no other
parameter path. A source that sets the annotation
`compliance.erenius.io/parameter-types` or `compliance.erenius.io/parameters`
makes the content unavailable or `Malformed`.

The schema `content/image-sources/schemas/restrict-image-registries.json`
requires one parameter, `allowedRegistries`. It is an array of 1 to 64
different strings. Each string has at most 253 characters, and it must agree
with a pattern for a lowercase registry authority. The source declares the reserved
variable `params` with the expression `"{}"`. Render replaces that expression
with the CEL literal of the effective parameters. A profile string never
becomes CEL source.

The variable `allowedRegistries` of the source reads `variables.params` and
changes the entry `docker.io` to `index.docker.io`:

```text
variables.params.?allowedRegistries.orValue([]).map(registry, registry == 'docker.io' ? 'index.docker.io' : registry)
```

The resolver reports `InvalidConfiguration` on the policy for a value that is
not valid against the schema. The profile status reports the same problem.

#### Registry authorities

An entry is a registry host name with an optional port. It is not a URL, a
repository prefix, a wildcard or a CEL expression. The check compares each
entry exactly with the string that `parseImageReference(image).registry()`
returns. That parser is the image reference parser of the pinned Kyverno
release (`go-containerregistry` `pkg/name`).

| Entry | Result |
|---|---|
| `registry.example.com` | Accepted without change. |
| `registry.example.com:5000` | Accepted. The port is part of the authority. The entry does not match `registry.example.com` or another port. |
| `localhost`, `localhost:5000`, `registry:5000` | Accepted. |
| `registry` (one label without a port) | Rejected. The parser reads `registry/app` as a Docker Hub repository, so the entry can never match. |
| `docker.io` | Accepted. This is the preferred spelling for Docker Hub. The CEL expression of the source changes it to `index.docker.io`. This is the only alias that the parser applies. |
| `index.docker.io` | Accepted. An unqualified reference such as `nginx` or `library/nginx` has this registry. |
| `registry-1.docker.io` | Accepted as a different authority. It is not an alias. |
| An entry with uppercase letters | Rejected. The parser does not change case, so the check compares exactly. An image with uppercase registry letters does not match. |
| Port `0`, a port above `65535`, a leading zero or an empty port | Rejected. |
| An IPv6 address, such as `[fd00::1]:5000` or `fd00::1` | Rejected. Use a DNS host name of the registry. |
| A scheme, a path, `*`, user information, a trailing dot or a space | Rejected. |
| A label of more than 63 characters | Rejected. |
| An entry of more than 253 characters, with the port included | Rejected. This is a limitation of the Konstapel image-sources check on the full registry authority. It is not the DNS limit for a host name. Thus the schema can reject a valid host name with a port, for example a host name of 250 characters with `:5000`. |
| An entry two times in the array | Rejected (`uniqueItems`). The schema does not remove the duplicate. `docker.io` and `index.docker.io` are different entries. |
| More than 64 entries | Rejected. |

#### Changes from typed parameters

Earlier `main` commits used a typed parameter path. The schema
keeps its limits, but these behaviors are different now:

- Konstapel does not sort the entries. The entries as written, with their
  order, are part of the effective parameters. Therefore a different order
  gives a new configuration digest, a new revision and a new engine policy
  name. This occurs also when the check allows the same images. This is
  acceptable for the release `0.7.0`.
- The schema rejects exact duplicate entries. It does not remove them.
- The pattern checks the 63-character limit for a label. The schema also
  limits the full registry authority, with the port included, to 253
  characters. This is a limitation of the Konstapel image-sources check. It
  is not the DNS limit for a host name. Thus the schema can reject a valid
  host name with a port.
- The errors are the generic messages of the schema validation, for example
  `does not match the pattern`. The three custom messages of the owner
  decision of 2026-12-20 are not available. The three limits of that decision
  (no uppercase letters, at most 64 entries, no IPv6 addresses) still apply.

#### Revisions and replay

The configuration digest is `EffectiveConfigurationDigest(contract, effective
parameters, exceptions)`. Therefore a changed allowlist gives a new
configuration digest, a new revision and a new engine policy name. Exception
acceptances of the earlier revision do not apply to the new revision.

The contribution records the effective parameters in
`contributions[].parameters`, and the selected baseline in `baseline`. The
engine policy records the parameters in `compliance.erenius.io/parameters`.
Assessment captures freeze the contributions, so replay renders each policy
with the frozen value. Drift checks render the policy again from the recorded
value and compare the result.

A capture that records parameters is Kyverno payload 4
([Kyverno payload 4](../assessment-providers.md#kyverno-payload-4-parameters-and-baselines)).
Capture readers up to 0.6.0 refuse it explicitly. The readers of this build
continue to replay payload 4 and older captures.

### Effective parameters

> **Status.** Partial. Task 3.3 of `enable-independent-bundle-authoring`
> implements the effective parameters in the resolver, the profile status,
> the rendering and the policy-change preview. An assessment of format v2
> content records the effective parameters in Kyverno capture payload 4 (task
> 4.3). No release contains this contract.

A format v2 policy can declare a parameter schema under the generic parameter
contract ([Parameter contract v1](../policy-bundles.md#parameter-contract-v1)).
For this policy, the values come only from `spec.policies[].parameters` of the
profile. The defaults come only from the schema in the pinned content. The
resolver calculates the effective parameters with
`targeting.EffectiveParameters`:

1. It uses the profile `parameters`. If the profile does not set
   `parameters`, it uses an empty object.
2. It applies the defaults of the schema
   ([Defaults](../policy-bundles.md#defaults)).
3. It validates the result against the schema.
4. It encodes the result as canonical JSON
   ([Canonical values](../policy-bundles.md#canonical-values)).

A value that is not valid gives `InvalidConfiguration` for that policy. The
message gives the path of each problem. A necessary property without a
default also fails when the profile sets no `parameters`. The other policies
of the binding stay available. The profile status reports the same message.

The provider selection sends the values to this check. A policy of the same
content without a schema accepts no parameters. A reporting-only selection
cannot use a schema under the contract, because only an engine policy
renders the values.

The contribution records the canonical effective parameters in `parameters`.
Render puts this value into `variables.params`, and the engine policy records
it in `compliance.erenius.io/parameters`. Render calculates the value again
from the schema and refuses a different value. Drift repair and the
assessment verification render the policy again from the recorded value.

**Configuration identity.** For this policy, `configurationDigest` is
`targeting.EffectiveConfigurationDigest`. It covers the parameter contract,
the effective parameters and the exception settings. It does not cover the
text of the profile `parameters`. The rules that follow apply:

- A changed value gives a new configuration digest and a new revision.
- A different order of an array gives a different effective value.
- A profile that writes a default value has the same configuration digest as
  a profile that does not write it.
- A profile edit always changes the profile generation. Thus an edit gives a
  new revision, also when the effective value does not change.
- A change back to earlier values gives the earlier configuration digest, but
  it does not give the earlier revision. Exception acceptances of the earlier
  revision do not apply again.
- A new bundle digest can have different defaults. A profile keeps the
  effective values of its pinned digest. A change of the pin is an
  administrator edit, and the policy-change preview shows the changed
  effective values.

**OSCAL control parameters.** The `set-parameters` of a baseline profile and
the parameters of the resolved catalog are not policy parameters. The
resolver does not read them. A policy parameter and an OSCAL parameter with
the same name do not change each other
([OSCAL control parameters and policy parameters](../policy-bundles.md#oscal-control-parameters-and-policy-parameters)).

### Contract version 2

Targeting `contractVersion` 2 adds the `baseline` of a contribution and the
effective parameters of the generic parameter contract. `EnforcementRevision`
includes the contract version. Thus an upgrade from a controller with
contract version 1 gives each delivered contribution a new revision:

- Each engine policy gets a new name. Delivery replaces the earlier policy as
  for each other new revision (see **Replacement** in
  [Ownership, readiness and transitions](#ownership-readiness-and-transitions)).
- Exception acceptances of a contract version 1 revision do not apply to the
  new revision. Application teams must request them again.
- A profile of content without named baselines does not resolve. Move each
  profile to content with named baselines before the upgrade (see
  [profile migration for 0.7.0](../policy-bundles.md#profile-migration-for-070)).

The owner accepted this change for the 0.7.0 transition. A rollback to a
controller with contract version 1 also gives each contribution a new
revision. Then the exception acceptances of contract version 2 do not apply.
Konstapel does not support a rollback of the controller while a binding uses
format v2 content.

### Ownership, readiness and transitions

`Delivery.Sync(binding UID, desired, hold)` is idempotent:

- **Create.** Sync creates missing desired policies. If an owned policy drifts,
  Sync restores its spec, labels and annotations.
- **Conflicts.** If a resource without Konstapel's labels and a controller
  reference to this binding holds a desired name, Sync reports it in `Conflicts`
  and leaves it unchanged. Labels alone do not confer ownership.
- **Readiness.** A policy is ready when Kyverno reports
  `RBACPermissionsGranted` and `WebhookConfigured`. `NotReady` lists desired
  policies that are not ready yet. `Readiness` explains each of them. It has one
  entry for each expected condition that is not `True`, with the reason and
  message of Kyverno (limited in bytes, otherwise as reported). A condition that
  Kyverno has not reported is `Missing`. A condition that Sync cannot read is
  `Malformed`. Both count as not ready. These details are diagnostic only. They
  never change which policies are ready, retained or removed.
- **Readiness recheck.** Kyverno 1.19 does not recompute
  `RBACPermissionsGranted` when RBAC changes. It recomputes it only when the
  policy object changes. So when a current policy reports that condition `False`
  or `Unknown`, `Delivery.Recheck` asks Kyverno to evaluate it again. It writes
  one annotation, `compliance.erenius.io/readiness-recheck:
  "<attempt>@<RFC3339 time>"`. The write is a metadata-only merge patch. It is
  conditional on the `resourceVersion` that Delivery read. The field manager is
  `konstapel`. The write never changes the spec, the generation, the revision,
  the enforcement epoch, the labels, the owner reference or any other
  annotation. The first recheck is 30 seconds after the policy was created. The
  next ones are 1, 2, 4 and 8 minutes after the previous one. After that, a
  recheck runs every 15 minutes while the failure lasts. Delivery never writes to
  a policy that is ready. It never writes to a policy that another binding owns,
  or that Konstapel does not own. It never writes to a policy at another
  revision, or a policy that is retained, held or marked for deletion. It never
  writes to a policy that fails another condition (`WebhookConfigured`, or a
  `Missing` or `Malformed` condition). Delivery reads each candidate again first.
  After an update conflict, it reads and judges the candidate again, at most
  three times for each reconcile. Therefore it never overwrites a newer write
  (Kyverno's status, or the recheck of another replica). The snapshot check runs
  before the first write. Delivery logs each recheck at info level ("asked the
  engine to recheck
  policy readiness after a permission failure", with the policy and
  attempt). Delivery returns recheck failures after it writes status. Therefore
  they never hide the diagnostic. See
  [Kyverno permissions](kyverno-rbac.md#after-applying-the-grant).
- **Replacement.** When a revision changes, Delivery creates the new policy next
  to the old one. The old one stays in `Retained` until every desired instance of
  that logical policy is ready. Only then does Delivery delete it. During the
  overlap the engine enforces both, so the stricter combination applies. A
  replacement that never becomes ready keeps the last applied revision in force
  indefinitely.
- **Holds.** Sync never removes owned policies for logical policies that are
  listed in `hold`. The controller holds every policy that failed to resolve.
  Therefore a missing profile or unavailable content leaves working enforcement
  in place. It never resolves to an empty desired set.
- **Removal.** Sync deletes an owned policy whose logical policy is no longer
  desired and is not held.
- **Stale snapshots.** With `Delivery.Current` set (the controller sets it), Sync
  reads the binding and profile again from the API server. It does this before
  the first write, before each create and again before any delete. If either
  changed, the Sync stops with `ErrStaleSnapshot`, and the binding resolves
  again. A change is a new UID or generation, a deletion timestamp on the
  binding, or a binding that does not exist. Deletes carry the UID and
  `resourceVersion` of the listed policy as preconditions. A delayed attempt
  from an old snapshot, such as a former leader that resumes, cannot withdraw
  a newer revision
  ([Controller availability](availability.md#delayed-former-leaders)).

`Delivery.Withdraw(binding UID)` deletes every policy that the binding owns,
including superseded revisions, and nothing else. Owner references also let
Kubernetes garbage-collect them when you delete the binding.

**Deletion limit in 0.7.0.** The binding has no finalizer. Kubernetes garbage
collection removes the policies after you delete the binding. Until then, a
policy of the binding can exist and enforce. Konstapel does not make sure that
enforcement stops immediately after the deletion. Konstapel also does not set a
time limit for the garbage collection.

The check before each create stops a reconcile that started before the
deletion. But a reconcile can do this check just before the deletion and then
create a policy. The garbage collector also removes that policy. To make sure
that no policy remains, list the policies that have the
`compliance.erenius.io/binding-uid` label of the binding. Issue
[#802](https://github.com/backend-bunny/Konstapel/issues/802) records a
coordinated deletion with a finalizer as later work.

### Rollback

To roll back, restore the earlier profile or binding spec. The restore is a new
generation. Therefore it gets a new revision and a new engine policy name.
Delivery never revives the old name, or any exception acceptance tied to it.
Delivery creates the new policy and retires the current one after the new one is
ready. To withdraw enforcement instead, delete the binding.

### Live acceptance

`task acceptance` runs `scripts/targeting-live.sh` on its disposable kind
cluster after the prototype checks. You can also run the script against any
disposable cluster that has Kyverno installed. You must give an explicit
kubeconfig, context and output directory. The `live`-tagged Go test
`TestLiveDelivery` does these steps:

1. It installs the generated CRDs. It creates a profile, an Audit binding for all
   namespaces and a Deny binding for `environment: production`. Then it checks
   that the API server rejects a binding without a selector.
2. It delivers both bindings. Then it shows these results. Privileged pods are
   denied in production (server-side dry run). They are admitted in development.
   A development PolicyReport reports them as failing.
3. It relabels the development namespace into production and back. Denial follows
   the label. The policy name does not change, and therefore the revision does
   not change.
4. It edits the profile. The controller creates a new revision. The old revision
   stays until the new one is ready. Then the controller removes it. Denial
   continues.
5. It withdraws the Deny binding. The controller removes exactly its policy, and
   production admits again.
6. It requires that a prototype-style unmanaged policy, which it created at the
   start, was never modified or adopted.

The test records each step in `targeting/targeting-live.json` in the acceptance
output.

The same script then runs the `live` tests of the controller against the running
manager. Each writes its steps to `targeting/<TestName>.json`:

| Test | Verifies |
| --- | --- |
| `TestLiveManager` | Manager delivery, the troubleshooting commands, restart without writes, relabel without new revisions, profile replacement, binding deletion. |
| `TestLiveTargetingWorkflow` | Audit everywhere (`namespaceSelector: {}`) with Deny in production. Audit evidence attributed to its binding. Namespace creation, relabel and deletion. Removal of one overlapping binding leaves the policies of the other unchanged and enforcing. |
| `TestLiveTargetingFailures` | Missing content for new and working bindings (last applied policies kept). An ownership conflict found after a restart, and its recovery. A Kyverno outage during replacement (`ReplacementPending`, old revision kept). No failure state reports Complete evidence. |
| `TestLiveEnforcementEpoch` | Enforcement epoch admission, migration and reporting-only edits. |
| `TestLiveAssessmentStatus`, `TestLiveAssessmentRuns`, `TestLiveEngineCorrelation` | The assessment side (see [assessment contract](assessment-contract.md)). |

[targeting-acceptance.json](targeting-acceptance.json) records a full run from
a clean state: versions, rendered engine policy identities, test results, and the
output package digests.

The policy of the assessment-loop prototype (`disallow-privileged-containers`,
labelled `konstapel.io/owner`) has no Konstapel controller reference, and its
name cannot collide with a rendered name. Delivery never adopts or removes it.
Remove it through the own workflow of the prototype.

## Controller

`konstapel controller` runs the targeting manager from the existing image
(`/usr/bin/konstapel controller`). It uses in-cluster configuration, or
`KUBECONFIG` when you run it outside a cluster.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--content-root` | `/usr/share/konstapel/content` | Vendored content, served as bundle `konstapel-vendored`. |
| `--health-probe-bind-address` | `:8081` | `/healthz` and `/readyz`. They report process health only, never engine readiness or compliance. |
| `--metrics-bind-address` | `0` (off) | controller-runtime metrics. |
| `--leader-elect` | `true` | Lease `konstapel-controller-leader-election` in the pod namespace, shared by every replica and supported revision. |
| `--leader-election-lease-duration`, `--leader-election-renew-deadline`, `--leader-election-retry-period` | `15s`, `10s`, `2s` | Election timings. Startup fails unless lease > renew > 1.2 × retry, all positive. |
| `--leader-election-namespace` | `$POD_NAMESPACE` | Namespace of the Lease. |

Profiles pin the vendored content as bundle `konstapel-vendored` at
`sha256:` plus the sha256 of the shipped `content/SHA256SUMS`. They select its
named baseline with `spec.baseline: nist-800-53-rev5-moderate`. To get the
digest, run this command:

```sh
echo "sha256:$(sha256sum content/SHA256SUMS | cut -d' ' -f1)"
```

#### Profiles pinning OCI bundles

A profile may instead pin a released or organization bundle by its OCI
manifest digest (`spec.bundle.name` and `spec.bundle.digest`). The controller
serves those only when you enable OCI bundle sources. See
[Controller wiring](../policy-bundles.md#controller-wiring). In the runtime
chart, the setting is `bundles.sourcesConfigMap`. See
[Helm charts](../charts.md#oci-policy-bundles). The central sources ConfigMap
says where the controller fetches each name and whom it trusts:

- **Official bundles:** store
  [`bundles/official-sources.yaml`](../../bundles/official-sources.yaml) as
  `sources.yaml`. It pins anonymous pulls from `ghcr.io/backend-bunny/bundles/`
  and the keyless identity of the bundle-release workflow of this repository.
- **Organization bundles or mirrors:** add one entry for each name. The entry has
  your repository, credential Secret, CA and publisher rule
  ([Private registry setup](../policy-bundles.md#private-registry-setup)). A
  mirror changes only `repository`.

Resolution, rendering and delivery are the same as for the vendored bundle.
The revision of the binding follows the manifest digest, not the repository or
credential. Unavailable content reports `ContentUnavailable` with a class, and
the applied policies stay in place
([Conditions and requeue](../policy-bundles.md#conditions-and-requeue)).
`TestLiveHelmBundles` runs an Audit binding over a profile that pins a signed
OCI bundle with the Helm-installed controller.
[Walkthrough: audit with the official signed bundle](bundle-audit-walkthrough.md)
does the same by hand with the released official bundle. It ends with the
assessment finding and the bundle identity in its package.

### Deployment and RBAC

Install the CRDs from `config/crd/bases/` first. The controller runs as service
account `konstapel-controller` in `konstapel-system`. `add-continuous-assessments`
shares that name, because its run-scope admission policy trusts it.
`scripts/generate.sh` generates `config/rbac/controller/role.yaml` from the
markers of the reconcilers. The file contains:

- ClusterRole `konstapel-controller`: it reads profiles, bindings and namespaces,
  writes only their `status`, and manages `policies.kyverno.io`
  ValidatingPolicies.
- Role `konstapel-controller` in `konstapel-system`: leader-election Leases and
  events.

Bind both to the service account. The controller cannot create or change
profiles or bindings. `api/v1alpha1/rbac_test.go` enforces that for every role
under `config/rbac/`.

### What it watches

- **ComplianceBinding** (spec changes) and **ComplianceProfile** (spec changes).
  The controller maps profile changes to the referencing bindings through a
  `spec.profileRef.name` index.
- **Namespace** label changes, creation and deletion. The controller reconciles
  only bindings whose selector matches the old or new labels. Only their status
  changes, because selectors are rendered into the policy and never expanded into
  names.
- **Owned ValidatingPolicies**, once discovery finds
  `policies.kyverno.io/v1 validatingpolicies`. The manager starts without
  Kyverno. Until the capability monitor finds the API usable, bindings report
  the precise reason (see the table below) and the controller retries them every
  5 seconds. Delivery reads engine policies uncached, so no Kyverno informer is
  necessary. Each engine watch registers when its own capability is available.
  After that, its informer re-lists and re-watches by itself when the API is
  removed and restored. See
  [Helm charts](../charts.md#external-engine-capabilities).

You do not need a finalizer to delete a binding. Its policies, including
superseded revisions, carry a controller owner reference, and Kubernetes garbage
collection removes them. A restart re-lists everything. When nothing changed, it
writes neither policies nor status.

### Reading status

Binding status separates three questions. None of them is a compliance result.

| Question | Where | Current only when |
| --- | --- | --- |
| Is the configuration resolved? | `Resolved` condition, `status.profile`, `status.targetCount` | `Resolved=True` and its `observedGeneration` equals `metadata.generation` |
| Is the engine enforcing the current revision? | `EngineReady` condition, `status.configurationRevision` | `EngineReady=True` with the same `observedGeneration` |
| Is the evidence for this scope complete? | An assessment run's `evidence.completeness` (`Complete`, `NoTargets` or `Incomplete`) | Decided by the collector, never by binding status ([rules](assessment-contract.md#collector-evidence-rules)) |
| Is the cluster compliant? | The run's check outcomes, which are kept separate from completeness | Never inferred from binding status or from completeness |

The answers are independent. `internal/controller/semantics_test.go` shows this
with the collector:

- **Ready but incomplete.** A binding with `Resolved=True` and
  `EngineReady=True` still yields `Incomplete` evidence until reports for every
  expected observation are attributable.
- **Stale scope is incomplete.** A binding whose configuration did not resolve
  becomes a `StaleScope` in `targeting.ExpectedEvidence`. The run counts it in
  `staleScopes`. Then the evidence is `Incomplete`, never `NoTargets`, even when
  nothing is expected.
- **Zero targets is `NoTargets`.** `targetCount: 0` with `EngineReady=True`
  gives `NoTargets` evidence, never `Complete`.

| `EngineReady` reason | Meaning |
| --- | --- |
| `Ready` | Every desired policy exists at the current revision and Kyverno reports it ready. The message says that this is not a compliance result. |
| `ReplacementPending` | New policies are not ready yet. Earlier revisions stay applied until they are. The message names the failing Kyverno readiness conditions for each policy (see [Readiness diagnostics](#readiness-diagnostics)). The controller retries every 5 seconds. It also rechecks an `RBACPermissionsGranted` failure with backoff (see [Ownership, readiness and transitions](#ownership-readiness-and-transitions)). |
| `StaleRevision` | Configuration did not resolve (see `Resolved`). The last applied policies, if any, stay in force. The message names them. |
| `OwnershipConflict` | An unmanaged resource holds a desired name. The controller leaves it untouched. The binding checks again every minute and delivers when the name is free. |
| `EngineAPINotServed` | `policies.kyverno.io/v1` is not served. Nothing is changed. |
| `EngineResourceMissing` | The group is served without `validatingpolicies`. Nothing is changed. |
| `EngineResourceUnsupported` | `validatingpolicies` has another kind or scope, or lacks a verb that Konstapel needs. Nothing is changed. |
| `EngineAccessDenied` | Discovery, or an operation on `validatingpolicies` that the controller needs, is forbidden to its service account. Nothing is changed. |
| `EngineUnavailable` | Discovery or the access review failed (transport, timeout, server error). Nothing is changed. |
| `NoContributions` | The binding resolved to no deliverable policies. |

`status.targetCount` is absent until the first reconcile. `0` means that no
namespace currently matches, while the policies stay installed for namespaces
that you create later. `status.configurationRevision` is the revision when there
is one contribution. Otherwise it is a digest of all contribution revisions.
Messages have a limit of 1024 bytes.

### Readiness diagnostics

A `ReplacementPending` message starts with the Kyverno readiness conditions
that block the binding. Then it lists the retained revisions:

```text
waiting for engine readiness: RBACPermissionsGranted=False RBACNotGranted: "<Kyverno message>" on konstapel-disallow-privileged-containers-0123456789abcdef; retained until ready: konstapel-disallow-privileged-containers-fedcba9876543210
```

- Each entry is `CONDITION=STATUS [REASON]: "MESSAGE" on POLICY`, where
  `POLICY` is the `ValidatingPolicy` name. A condition that Kyverno has not
  reported shows as `=Unknown (condition missing)`. An unreadable condition shows
  as `=Unknown (condition malformed)`. Neither is ever shown as ready.
- Policies that report the same condition, reason and message share one
  entry: `on POLICY1, POLICY2 and N more`.
- The controller sorts entries by policy and then condition. Therefore an
  unchanged engine state never rewrites status.
- Kyverno's text is made safe for display. Control and formatting
  characters (line breaks, the escape character, bidirectional overrides) and
  whitespace runs become one space. Invalid UTF-8 becomes U+FFFD. Double quotes
  become single quotes. The controller cuts reasons to 64 bytes and messages to
  200 bytes. A cut text ends in `...`.
- When entries do not fit the 1024-byte message, the message says
  `N more diagnostics not shown`. Whenever the controller cuts or leaves out
  anything, the message adds a command before the retained list. The command
  shows every condition in full:

  ```sh
  kubectl get validatingpolicies -l compliance.erenius.io/binding-uid=<binding UID> -o yaml
  ```

  The retained list has a limit of about 200 bytes. A cut list ends with
  `and N more`.

The message describes engine acceptance only. It is never a compliance
result. `Resolved=True` alongside it does not mean that enforcement or
evidence is in place. Messages never become metric labels.

Profile status has one `Resolved` condition: `ContentUnavailable`,
`UnknownPolicy`, `UnsupportedScope`, or `Resolved`.

### Engine exclusions

Konstapel adds no namespace exclusions. `namespaceSelector: {}` includes
`kube-system` and the namespace of the controller. Kyverno's own configuration
can still exempt resources, for example through its webhook
`namespaceSelector`, resource filters or excluded groups. Konstapel does not
detect those. Therefore an excluded namespace can be a target in status while
Kyverno never evaluates it. Review the exclusions of the engine when you choose
selectors. Rely on assessment evidence, not binding status, for what the engine
evaluated.

### Troubleshooting

Replace `BINDING` and `POLICY` with real names.

```sh
# Scope, readiness and revision per binding
kubectl get compliancebindings
kubectl get compliancebinding BINDING -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
# Engine policies a binding owns, with their revisions
kubectl get validatingpolicies -l compliance.erenius.io/binding-uid=$(kubectl get compliancebinding BINDING -o jsonpath='{.metadata.uid}') \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.annotations.compliance\.erenius\.io/revision}{"\n"}{end}'
# Kyverno's view of one policy
kubectl get validatingpolicy POLICY -o jsonpath='{.status.conditionStatus.conditions}'
```

- `Resolved=False`: the reason is `ProfileNotFound`, `ContentUnavailable`,
  `UnknownPolicy`, `UnsupportedScope`, `InvalidConfiguration` or
  `InvalidSelector`. Fix the profile or binding. Meanwhile, the previous
  enforcement stays in force.
- `EngineReady=False, ReplacementPending` for a long time: the message
  names the failing Kyverno condition and policy (see
  [Readiness diagnostics](#readiness-diagnostics)). For example,
  `RBACPermissionsGranted=False` with missing `pods/ephemeralcontainers`
  verbs means that the own service accounts of Kyverno lack permissions that the
  Kyverno operator has to grant. Konstapel never grants them. Use the
  inspection command in the message for full conditions. Check the
  Kyverno admission controller logs. The
  [verified permission matrix](kyverno-permission-matrix.json) records which
  grants the delivered policies need on the pinned Kyverno release, and why.
  [Kyverno permissions for official bundles](kyverno-rbac.md) has the
  operator-applied example and the commands to verify it. After the grant,
  the binding recovers at the next readiness recheck, within 15 minutes
  ([after applying the grant](kyverno-rbac.md#after-applying-the-grant)).
- `OwnershipConflict`: this binding did not create the named resource.
  Remove or rename it deliberately. Konstapel never adopts it.
- `EngineAPINotServed`, `EngineResourceMissing`, `EngineResourceUnsupported`:
  install Kyverno 1.19 with the `policies.kyverno.io/v1` ValidatingPolicy API.
- `EngineAccessDenied`: grant the generated RBAC of the controller
  (`config/rbac/controller/role.yaml`).
- `EngineUnavailable`: check the health of the API server and aggregation. The
  controller retries by itself.

## Metrics

The targeting domain (`domain="targeting"`) publishes these status fields as
Prometheus metrics. The [metrics guide](metrics.md) has the full contract and
query examples.

| Owner state | Metric |
| --- | --- |
| `Resolved` and `EngineReady` observed for the current generation | `konstapel_binding_condition{condition, status}` one-hot `true` or `false` |
| A condition missing, or observed for an older generation | that condition's `status="unknown"` |
| `status.targetCount` observed for the current generation | `konstapel_binding_target_namespaces`, `0` for a known empty scope |
| `targetCount` absent or stale | no `konstapel_binding_target_namespaces` series |
| Binding creation | `konstapel_binding_created_timestamp_seconds`, the boundary for queries that span a recreated name |
| `PolicyDelivery` / `Assessment` capability results | `konstapel_capability_condition{capability, status}`: available is `true`, missing API or denied access is `false`, a dependency that cannot be asked is `unknown` |

Limits on availability:

- Only the elected leader publishes, after its cache syncs. It refreshes at every
  binding change and every 30 seconds.
- A projection can be older than 2 minutes, or the leader can withdraw it
  because the cache cannot be read. Then the leader exposes no binding series and
  `konstapel_observation_ready{domain="targeting"} 0`.
- Assessment reporting can be `false` while delivery is `true`. The `EngineReady`
  condition of a binding reflects delivery only.

Producer tests: `TestBindingTargetingFromStatus`, `TestTargetingProjection`,
`TestRefresher` and the live `TestLiveObservability`.

## Downstream contract

These capabilities share the targeting contract:

| Consumer | Uses |
| --- | --- |
| `add-self-service-policy-exceptions` | `targeting.Eligibility` (effective eligibility, shortest lifetime, contributor revisions) and `Contribution.Revision`. An acceptance is scoped to a revision and is never reused across revisions. |
| Continuous assessments | Uses `spec.assessment`, AssessmentRequest/AssessmentRun, the admission-maintained enforcement epoch through `EnforcementInput.BindingEpoch`, and `targeting.ExpectedEvidence`. |
| `add-linux-workload-hardening-bundle` | Bundle policy metadata (logical name and resource scope) that the resolver reads. |

The repository has one Go module (`go.mod` at the root) and one API group
(`compliance.erenius.io/v1alpha1`, in `api/v1alpha1`). Downstream changes add
files there and do not create their own module or group. The exceptions change
compares accepted contributions by `Contribution.Revision`. Its native-grant
lifecycle is still in progress. The hardening bundle already serves its policy
variants alongside the privileged policy. `internal/targeting` exports the shared
contracts, and tests pin them. Coordinate changes with their consumers.

### Expected evidence

`targeting.ExpectedEvidence(result, content)` turns a resolver `Result` into the
expected-evidence subjects that `internal/collector` consumes. The original runner
and provider remain in `internal/assessment`. There is
one `EvidenceSubject` for each namespace UID × contribution. It carries:

- cluster, namespace name and UID, binding name and UID
- `revision` (the `EnforcementRevision` of the contribution) and `enginePolicy`
  (the rendered name)
- logical policy, mode, matched `resources` as `group/version/resource`
- profile name, UID and generation, and bundle, configuration and source digests
- `baseline`: the named baseline of the contribution, for content with named
  baselines. A subject of other content does not have this field.

Only Kyverno capture payload 4 records a subject with a `baseline`
([Kyverno payload 4](../assessment-providers.md#kyverno-payload-4-parameters-and-baselines)).

The rules:

- **Keyed by namespace UID.** A recreated namespace is a new subject. Old
  subjects are never reused.
- **Overlaps stay separate.** Overlapping bindings produce separate subjects with
  distinct revisions and engine policies. The collector must not count them as
  independent control coverage.
- **Checks are not enumerated here.** `checks` is empty for the vendored
  policy, whose validations are unnamed. The collector enumerates them from the
  rendered policy.
- **Stale scope is reported.** The output returns bindings or policies that did
  not resolve as `StaleScope` entries with their reason. Their last applied
  policies may still be in force, so the collector records a limitation rather
  than a silent gap.
- **Missing content is an error.** A contribution whose bundle digest has no
  content fails. It does not guess.

Subjects are sorted by namespace UID, binding UID, logical policy and revision.
`testdata/targeting/contract/evidence.json` pins the output. A change to the
output requires that you bump `targeting.ContractVersion`.

`targeting.EnforcementRevision` is the only place where the code calculates
revisions. Its binding-side input is the single `BindingEpoch` value. It comes
from the admission-maintained `spec.enforcementEpoch`, so reporting-only edits do
not rotate policies. Legacy bindings without that field fall back to
`metadata.generation` until admission initializes the epoch at their next write.

Namespace membership is not an input. A namespace that enters or leaves scope
does not create a new revision. A test pins the revision algorithm. A change to it
requires that you bump `targeting.ContractVersion`.
