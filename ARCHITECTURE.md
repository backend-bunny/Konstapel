# Konstapel architecture

Status: architecture direction with implementation in progress. The repository
contains the Kyverno integration prototype, controller/API, and continuous
assessment work. The [targeting API](docs/integration/targeting-api.md) and
[assessment workflows](docs/integration/assessment-workflows.md) describe the
implemented behavior. The Trivy integration in this document is planned in
[add-trivy-vulnerability-assessment](openspec/changes/add-trivy-vulnerability-assessment/proposal.md).
The project purpose is in [vision.md](vision.md).
The [architecture views](#architecture-views) show the system in four diagrams.

## Direction

Konstapel is a compliance controller. The project writes it in Go. It targets
NIST SP 800-53 and builds on **OSCAL Compass compliance-to-policy-go v2 (C2P-Go v2)**.
The initial target is Linux workloads in Kubernetes and NIST SP 800-53 Revision 5
Moderate.

The prototype demonstrates bounded technical AC-6 evidence. Broader
checks remain partial evidence, not whole-control or baseline verdicts. Provider
evaluation and operational metrics are framework neutral. Pinned OSCAL content
and authored mappings select the framework.

The runtime is a Kubernetes controller. It uses `controller-runtime`. It embeds
C2P-Go as a library behind a small integration boundary. Konstapel owns
reconciliation, policy delivery, and reporting state. C2P owns the translation
between OSCAL content, policy requirements, and assessment results. It works with
installed providers for policy engines and reporting-only checks.

## Inputs and outputs

The workflow needs three kinds of input:

- **Compliance scope:** versioned OSCAL catalog/profile content. It identifies
  the applicable NIST controls and parameters.
- **Implementation mappings:** OSCAL Component Definitions. They connect controls
  to policy rules and checks, with the conventions that C2P requires.
- **Check content:** engine-specific policy resources or reporting-only check
  definitions, parameter schemas, and provider compatibility requirements.

The OSCAL catalog supplies requirements. Authored mappings and check content
supply their technical implementation. Content resolution validates pinned
catalog/profile references and provider compatibility. Bundles select supported
installed providers. They cannot install arbitrary executables.

Outputs are reconciled policy resources, current status and coverage information,
and OSCAL Assessment Results linked to the inputs and observations that produced
them.

## Components and flow

```mermaid
flowchart TD
    Inputs[Profiles, bindings, verified OSCAL and check content] --> Resolve[Scope and provider resolution]
    Resolve --> Delivery[Kyverno policy generation and delivery]
    Delivery --> Kyverno[Separate Kyverno installation]
    Resolve --> Inventory[Expected workload and image inventory]
    Inventory --> Capture[Scoped immutable evidence capture]
    Kyverno -->|Evaluation reports| Capture
    Trivy[Separate Trivy Operator - planned] -->|Read-only scan evidence| Capture
    Exceptions[Governed acceptance snapshots] --> Capture
    Capture --> Evaluation[Shared provider evaluators]
    Evaluation --> Status[Current status and coverage]
    Evaluation --> C2P[C2P-Go v2 result conversion]
    C2P --> Assessment[OSCAL and retained evidence packages]
```

| Component | Responsibility |
| --- | --- |
| Konstapel reconciler | Resolve desired scope and input revisions, coordinate work, retry failures, and publish status. |
| C2P integration | Invoke C2P-Go v2 with the selected content and plugin configuration. Isolate upstream API changes. |
| C2P provider | Generate policy artifacts or local evaluation plans and convert frozen evidence to provider results. |
| Policy delivery | Apply the intended policies and track which resources Konstapel manages. |
| Policy engine | Evaluate resources and produce native reports. Enforce policies when configured to do so. |
| Trivy Operator (planned integration) | Own image scans, scan scheduling, registry credentials, and source reports. Remain separately installed. |
| Evidence collector and evaluators | Freeze expected inventory, attribute evidence, preserve freshness and provenance, and evaluate checks and risk disposition. |
| Assessment publishing | Preserve assessment artifacts and their provenance, and expose current coverage and findings. |

These are logical responsibilities, not separate services. Provider integration
reuses the controller manager, scheduling, and publication pipeline.

Built-in providers are in-tree code registered by descriptor. Kyverno is the
only built-in provider. The
[assessment provider guide](docs/assessment-providers.md) describes the
descriptor, registry, collection, capture, projection and conformance seams. It
also has the [provider-authoring recipe](docs/assessment-providers.md#authoring-a-provider).
The guide states which parts are versioned package contracts and which parts are
internal Go interfaces.

Separately installed provider services are partly implemented. They work for
reporting-only runs. The Helm chart enables them with `externalProviders.enabled`.
This setting is off by default.

When you enable it, the controller probes the
registrations. It collects evidence at the endpoint of the provider and evaluates
it at the separate evaluator endpoint. A CI acceptance group tests this with the
reference provider chart ([external assessment providers](docs/charts.md#external-assessment-providers)).
Scan requests are not supported yet.

The
[external provider authoring guide](docs/integration/external-provider-authoring.md)
builds, installs, registers, replays and uninstalls a reporting example.

## Architecture views

The architecture model has four views. They show the same system at four levels.
Open them on the
[documentation site](https://backend-bunny.github.io/Konstapel/architecture/).
The source is the model file [model.c4](docs/architecture/model.c4). Each box
states its status: implemented, partial or planned. The
[architecture guide](docs/architecture/README.md#read-the-views) explains how to
read and change the views.

- **System context.** It shows the people, Konstapel and the systems around it.
  Kyverno, the Kubernetes API, S3 and an OCI registry are the main neighbors.
  The Trivy Operator is planned and is not implemented.
- **Containers.** It shows the four executables: the controller, the evidence
  download service, the command-line tool and the C2P plugin. The controller runs
  the C2P library in its own process. It does not start the plugin.
- **Provider detail.** It shows the steps inside the controller. The host freezes
  the scope, and a provider never decides it. The controller collects evidence,
  freezes it in a capture, evaluates it, checks the namespace, converts the result
  to OSCAL and publishes the signed package. External providers are partial. They
  are opt-in and cover reporting-only runs. Scan requests are not supported.
- **Security boundaries.** It shows who owns each identity and credential of an
  external provider. The source worker and the evaluator have separate identities,
  and only the controller calls both. One ServiceAccount runs all features of the
  controller.

The Mermaid diagram in [Components and flow](#components-and-flow) shows the
logical responsibilities. The views show the executables and the boundaries. The
two kinds of diagram describe the same system.

## C2P-Go v2 integration

The dependency is
`github.com/oscal-compass/compliance-to-policy-go/v2`. Upstream currently develops
v2 on `main` and describes its API as experimental. Implementation should pin a
specific commit through a Go module version and upgrade deliberately.

V2 uses external plugin executables. They communicate over gRPC through
`hashicorp/go-plugin`. The embedded Go library therefore also requires compatible
plugin binaries. Konstapel must package and configure them. C2P manages their
lifecycle. Konstapel must handle plugin failures in reconciliation and status.

The prototype tests policy generation and result conversion with Kyverno 1.19.2.
It uses a pinned core and a focused provider for modern policies and reports.
Upstream also documents an Open Cluster Management integration.

The planned Trivy provider reuses the shared provider seams
([assessment providers](docs/assessment-providers.md)). These seams are the
installed registry, host-scoped bounded collection, the capture envelope, a pure
evaluator and the one C2P conversion. Continuous export and the existing
`konstapel-provider` plugin dispatch to this conversion. The Trivy provider adds
no second plugin executable.

GetResults converts a scoped frozen snapshot. The same evaluator that evaluates
the current controller status evaluates this snapshot. Generate creates no
Kubernetes objects. Kubernetes access remains in the collector. Offline replay
therefore requires neither a running cluster nor an image registry.

Replay converts the evaluation that a package stored at closure. It first
validates the evaluation against its capture. Replay re-evaluates a package only
when its capture records every evaluation input (Kyverno payload 3). The
re-evaluation uses those inputs alone. Earlier packages report re-evaluation as
unavailable
([replay](docs/assessment-providers.md#replay-retrieval-and-re-evaluation)).

## Provider capabilities and scope

The cluster-scoped ComplianceProfile and ComplianceBinding resources are in
`compliance.erenius.io`. Bindings use standard namespace LabelSelectors. An
explicit `{}` selects all namespaces. The current deployment targets the local
cluster. Captures retain cluster and namespace identities for future multicluster
support.

Kyverno performs configured Audit/Deny policy evaluation and enforcement. Planned
Trivy checks use dedicated Audit bindings with independent assessment cadence and
freshness settings. A Kyverno Deny binding can cover the same namespaces. Trivy
Deny or mixed-provider bindings return an explicit resolution error. Trivy does
not create admission policies or Kyverno PolicyException resources.

Provider readiness checks required APIs, supported semantics, and read access.
It remains separate from evidence completeness and assessment outcomes. Engine
enforcement is explicitly not applicable to reporting-only contributions. A
missing Trivy installation must not disable Kyverno-only operation.

## Planned vulnerability assessment

The Trivy adapter reads namespaced VulnerabilityReport evidence for regular and
init containers in Linux workloads. It does not create scan jobs, delete reports
to trigger rescans, or acquire image-registry credentials. Assessment requests
collect evidence. Trivy owns scanning and rescans.

Node/control-plane scanning
and vulnerability admission blocking are deferred. Windows workloads are out of
scope. Konstapel supports Linux workloads only.

Two checks remain independent:

- **Scan coverage:** every expected image needs attributable, fresh evidence.
  Inventory comes from workload state. Missing reports therefore cannot delete
  targets.
- **Vulnerability exposure:** evaluate findings against a configurable minimum
  severity. The default is High (High and Critical). Include vulnerabilities
  without an available fix. Preserve original severity, findings, and fix
  information.

Attribution uses namespace/workload UIDs, container and workload revision, and
immutable image digest. Freshness uses proven source evaluation time and the
maxEvidenceAge of the binding (default 2h). Report-update time is not
automatically scan time. Missing, stale, failed, filtered, or unattributable
evidence remains incomplete or unknown. Missing scanner/database provenance stays
explicit. Operator versions and configuration must pass compatibility tests before
the project claims support.

The initial read-only slice makes Trivy checks exception-ineligible. SelfService
eligibility for a Trivy check is rejected as an invalid configuration. The
separate governance follow-up,
[add-vulnerability-risk-governance](openspec/changes/add-vulnerability-risk-governance/proposal.md),
lets eligible findings reuse authenticated self-service risk acceptance. The
acceptance has a reason, a bounded expiry, explicit renewal/revocation, and
central Forbidden/SelfService rules.

The immutable target includes namespace identity, exact image digest,
vulnerability ID, and affected package. It applies to matching workloads in that
namespace. Another digest requires new acceptance. Original findings remain
visible with accepted-risk disposition. No acceptance can fill a scan gap.

Versioned captures retain provider/check revisions, inventory, source evidence,
provenance limitations and, with the governance follow-up, acceptance
snapshots. Namespace projection precedes export. Existing OSCAL/S3 publication
and retention handle the result. Initial RA-5 mappings describe partial technical
evidence. Implementation details and
dependency boundaries are in the
[Trivy design](openspec/changes/add-trivy-vulnerability-assessment/design.md).

## Reconciliation behavior

1. Load and validate desired scope, mappings, check content, and provider
   capabilities. Record their revisions.
2. Derive the expected checks from the scoped mappings. Identify controls
   without a supported implementation.
3. Generate and reconcile engine policies where applicable. Reporting-only
   contributions resolve checks. They create no engine resources. A repeat of the
   operation with unchanged inputs should converge without unnecessary writes.
4. Freeze expected inventory. Collect evidence attributable to the relevant
   checks, resource/image state, and revisions. Results can arrive after policy
   delivery or an independently scheduled scan.
5. Produce assessment results. Publish coverage, findings, and freshness.
6. Reconcile again when inputs or reports change. Also reconcile periodically to
   detect drift or stale evidence.

Konstapel must report policy application success and assessment outcomes
separately. Missing, stale, skipped, or errored evaluations must remain
distinguishable from passing checks. Changes in scope must not make old evidence appear current.
Policy deletion and replacement require an explicit ownership model.

## Bundle content and the controller

A policy bundle and the controller have separate responsibilities. The
content of a bundle holds the policy logic, the parameter schemas, the
fixtures and the OSCAL mappings. The controller holds the targeting, the
Audit or Deny mode, the ownership of delivered policies, the trust of a
publisher and the evidence. An administrator selects the baseline, the
checks and the parameter values in a ComplianceProfile.

These rules keep the division permanent:

- A new check is content. It needs no change of Go code. A check that needs
  controller code is not content.
- Each check is one `ValidatingPolicy` with one validation. The controller
  renders the parameter values as data into `variables.params`.
- OSCAL control parameters and policy parameters stay separate. Konstapel
  does not infer a relation between catalogs.
- A bundle holds no mutation policy. An administrator installs a mutation
  policy separately, and Konstapel examines the result.
- Konstapel does not install trust automatically. An administrator
  configures the publisher of each bundle source.

The [authoring guideline](docs/policy-bundles.md#authoring-guideline) gives
the details. The
[walkthrough](docs/policy-bundles.md#walkthrough-a-bundle-in-your-own-repository)
makes a bundle in an independent repository. The `bundle` commands are in
the standalone `konstapel` program. No release contains them yet.

## Detailed contracts and remaining work

The [targeting specification](openspec/specs/compliance-targeting/spec.md)
and [continuous assessment specification](openspec/specs/continuous-assessments/spec.md)
hold the decided behavior. The [active OpenSpec changes](openspec/changes) track
other production work, including exception governance, S3 publishing, signed OCI
bundles, and Helm distribution. Planning artifacts describe intended behavior.
Implementation and required acceptance tests establish support.

The first implementation step for Trivy is a focused compatibility investigation
of digest correlation, source scan times, filtering, and provenance.
Deterministic fixtures and real-operator acceptance must establish those
semantics. Its isolated CI acceptance group will run alongside existing groups. It
will verify collection, export, and offline replay. The project claims support
only for the operator versions that the group pins.

The initial slice is read-only and exception-ineligible. Exact-finding vulnerability exceptions are the
separate governance follow-up change. Trivy's
bundle checks use the provider-neutral reporting-only content that the shared
provider contract adds for every reporting-only provider.

## Upstream references

Reviewed at commit `45bfc1a8947e8b56b7e11391e13f8c1f2136cfaa`:

- [C2P-Go overview and v2 status](https://github.com/oscal-compass/compliance-to-policy-go/blob/45bfc1a8947e8b56b7e11391e13f8c1f2136cfaa/README.md)
- [V2 plugin interfaces and packaging](https://github.com/oscal-compass/compliance-to-policy-go/blob/45bfc1a8947e8b56b7e11391e13f8c1f2136cfaa/plugin/README.md)

The Go module pins this revision as
`v2.0.0-rc.1.0.20260824132548-45bfc1a8947e`. Upgrades are deliberate.
