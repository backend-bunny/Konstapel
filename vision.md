# Konstapel

Konstapel is a compliance controller written in Go. It brings compliance intent
into the reconciliation loop. It connects controls to technical policies,
vulnerability findings, observed system state, and assessment evidence. NIST
SP 800-53 is the first framework. The design should support other frameworks that
are available as OSCAL catalogs. It should do this without framework-specific
evaluation logic.

The project builds on the **compliance-to-policy-go v2** tooling of OSCAL Compass.
It uses OSCAL as the foundation to express compliance requirements and to keep
their connection to policy and assessment results. [ARCHITECTURE.md](ARCHITECTURE.md)
describes the intended technical design.

## Why it exists

People often maintain compliance requirements separately from the systems that
the requirements describe. Documents capture intent. Policies enforce selected
requirements. People assemble evidence later. These pieces drift apart when
systems change.

Konstapel aims to keep that relationship explicit and to reconcile it
continuously. Operators should be able to understand which requirements apply,
which policies implement them, and what the available evidence says about their
implementation.

## What we are building

Konstapel is a Kubernetes controller. It turns an approved compliance scope into an
ongoing operational workflow. The workflow has these steps:

1. Consume OSCAL content that describes the applicable controls and their scope.
2. Use compliance-to-policy tooling to connect those controls to technical
   policies and assessment checks.
3. Reconcile the intended policy configuration through supported integrations.
4. Collect policy evaluation and scanner evidence and relate it to source controls.
5. Expose coverage, findings, and evidence so people can assess the system and
   investigate changes.

Go is the implementation language for the controller. C2P-Go v2 connects authored
mappings and provider results to OSCAL assessments. Integrations must validate
their evidence semantics. They must also preserve the runtime requirements of the
tooling.

## Initial focus

The initial compliance framework is **NIST SP 800-53**, with Revision 5 as the
starting point and **Moderate** as the initial baseline. Technical checks provide
partial evidence for selected controls. The project leaves unassessed obligations
visible.

The first policy engine is **Kyverno**. Konstapel uses `policies.kyverno.io/v1`
resources. Centrally managed profiles and bindings select namespaces and configure
Audit or Deny behavior. The policy engine enforces the policies.

The initial deployment covers Linux workloads in the cluster where the controller
runs. The project designs identities and evidence boundaries to support multiple clusters
later. Windows is out of scope.

The planned next assessment integration is **Trivy Operator** for workload-image
vulnerabilities. It adds separate scan-coverage and vulnerability-exposure checks
through C2P. It uses dedicated Audit bindings.

Trivy remains separately installed. Trivy owns scanning and registry access. Konstapel reads its evidence.
Vulnerability admission blocking is deferred. See the
[Trivy assessment proposal](openspec/changes/add-trivy-vulnerability-assessment/proposal.md)
for the planned scope and implementation tasks.

## Principles

- **Traceability:** preserve the relationship between controls, policies,
  evaluated resources, and evidence.
- **Honest coverage:** distinguish supported, unsupported, unevaluated, and
  failing requirements. Missing, stale, or unattributable scan evidence must
  remain visible and cannot establish a clean result.
- **Governed self-service:** let application teams accept eligible risks with an
  authenticated reason and bounded expiry, within centrally controlled limits.
  Preserve findings and accepted risk separately. Acceptance is not a pass.
- **Continuous reconciliation:** respond to changes in compliance intent,
  policy configuration, and observed state.
- **Standards first:** build on OSCAL and OSCAL Compass capabilities. Extend
  them where necessary.
- **Clear boundaries:** technical checks provide evidence for an assessment.
  Organizational, procedural, and human judgments remain part of compliance.

## What success looks like

For the initial supported scope, an operator can select the applicable controls
and see the policies that relate to them. The operator can also inspect current
findings. Each finding has enough context to trace the result back to its
requirement. A change in scope or system state leads to updated results. The
results report gaps and failures clearly.

Konstapel should make compliance work repeatable, inspectable, and useful in
day-to-day operations. It does not claim that automated checks that pass establish
compliance with all of NIST SP 800-53. It does not claim that they grant an
authorization to operate.

The probe stops here; the probe starts there.
