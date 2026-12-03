# Proposal

## Why

Adding an independently maintained evidence source should not require rebuilding
Konstapel or granting its controller the source's credentials. Extend the shared
provider contract with independently installed services and a versioned protocol,
including an optional request for fresh evidence.

## What Changes

- Add administrator-owned AssessmentProvider registrations for authenticated,
  compatible external endpoints; retain the existing built-in Kyverno path.
- Define a versioned service protocol for capabilities, bounded collection
  against a host-frozen inventory with host-readable attribution, optional
  durable scan requests, and deterministic evaluation of frozen inputs at a
  separately authenticated evaluator endpoint.
- Run external providers in separate pods installed by platform operators through
  provider Helm charts and signed, digest-pinned OCI images. Konstapel does not
  install, upgrade, or execute provider binaries.
- Keep scheduling, scope authorization, OSCAL publication, signing, retention,
  and downloads in Konstapel. Providers own source access and scan execution.
- Authorize scans only through an optional, compliance-admin-owned
  `ComplianceBinding.spec.assessment.scan` block (contract pin, namespace
  targets, triggers, checks, timeout/minInterval/maxAttempts) and freeze each
  run's authorization, exact registration identity, scope and canonical input
  digest in `AssessmentRun.status.scan`. Requests cannot enable scans, there
  are no provider parameters in v1, dispatch re-checks authorization, and
  revocation or narrowing cancels in-flight scans (owner decisions 2026-12-03).
  These API fields are additive v1alpha1 fields; absent means disabled.
- Provide a Go authoring kit, language-neutral protocol, reference reporting
  service and synthetic scan-worker example, with executable conformance tests.
- Document a future Prowler provider using temporary CLI Jobs and dedicated cloud
  identity, without requiring Prowler's full application stack.

The shared in-tree contract remains a prerequisite, not replaced work. Production
Prowler/AWS targeting, Trivy integration, moving Kyverno delivery to a remote
service, local executable loading, arbitrary bundle-selected code, and remediation
are outside this change. This is not a 0.3.0 release gate.

## Capabilities

### New Capabilities

- `external-assessment-providers`: Administrator registration, authenticated
  service execution, optional scan requests, compatible replay, independent
  distribution, and the authoring/conformance contract.

### Modified Capabilities

- `continuous-assessments`: adds the binding's optional scan authorization
  block and the run's once-written scan freeze. Existing requirements are not
  redefined; existing assessment scope and lifecycle guarantees apply.
  `compliance-targeting` is unchanged: scan targets reuse its selector
  semantics as an intersection.

The active `add-assessment-provider-contract` plan is clarified so its
read-only collection interfaces remain distinct from this optional request
protocol; remote selection is an explicit extension of its installed catalog.

## Impact

Consumes `internal/provider` descriptors, limits and conformance, and the shared
reporting-only bundle content of `add-assessment-provider-contract` group 6;
integrates with collector/content ownership, manager lifecycle and the existing C2P adapter.
Adds generated API/RBAC/chart wiring for registration and a remote client,
additive ComplianceBinding (`spec.assessment.scan`, scan reservation and
`ScanReady` status) and AssessmentRun (`status.scan`) fields,
versioned protocol definitions, reference provider assets, and authoring docs.
Provider charts/images release independently of Konstapel; core and CRD charts
keep their existing aligned release contract. Cloud subject authorization and real
scanner compatibility remain separate prerequisite work for a production Prowler
integration.
