# Documentation

The Kubernetes API of Konstapel is alpha. Implementation continues. The guides
below describe implemented behavior. They also identify incomplete integration or
compatibility gates. Completion of OpenSpec planning does not mean that a feature
shipped.

## Purpose and design

- [Vision](../vision.md): project purpose, initial scope, and principles.
- [Architecture](../ARCHITECTURE.md): controller responsibilities, C2P providers,
  evidence flow, and planned vulnerability assessment.
- [Durable specifications](../openspec/specs): accepted capability contracts.
- [Active changes](../openspec/changes): proposed behavior and implementation
  checklists. Read the tasks of each change for the remaining work.

## Operate and assess

| Guide | Scope and status |
| --- | --- |
| [Targeting API](integration/targeting-api.md) | Implemented profiles, bindings, namespace selection, revision ownership, and Kyverno delivery. |
| [Assessment workflows](integration/assessment-workflows.md) | Implemented schedules, on-demand requests, results, and namespace downloads. |
| [Assessment contract](integration/assessment-contract.md) | Alpha APIs, scheduling, frozen captures, attribution, package/export contracts, and remaining integration boundaries. |
| [S3 evidence](integration/s3-evidence.md) | Implemented publishing, download and retention behavior. It also has details on the destination API, legacy-file migration, retirement, and orphaning. |
| [Evidence signing](integration/evidence-signing.md) | Implemented. It covers the signing and offline verification contract (keys, bundle format, `cosign verify-blob` workflow). It covers the EvidenceDestination signing policy. It covers key Secret setup and readiness. It covers frozen signing intents and the signed-commit gate (Required destinations never publish unsigned). It covers authorized signature downloads, key rotation and the signature lifecycle. It covers administrator signing recovery of a `SigningFailed` run (EvidenceSigningRequest roles, admission, outcomes, expiry bound, rollback). |
| [Linux hardening](integration/linux-hardening.md) | Shipped policy variants, partial mappings, live admission and background assessment coverage. Exception integration waits for exceptions. |
| [Control coverage](control-coverage.md) | Implemented. It covers baseline inventory, authored technical coverage model and attributed technical evidence. It also covers `coverage.json` and `coverage.txt` in every package, bounded status summaries and supporting-evidence context. Konstapel does not report accepted risk until exception integration exists. |
| [Supporting evidence](supporting-evidence.md) | Implemented platform-registered EvidenceAttachment records. The guide covers the API, authenticated registrant, association validation, upload, storage, download, lifecycle and package inclusion through the download service and `konstapel evidence`. |
| [Policy exceptions](integration/policy-exceptions.md) | The API, authenticated admission, revocation intent (`spec.revoked`), acceptance snapshots and independent revocation records exist. The guide documents the create, revoke, renew and delete workflow. Revocation processing ships off, and the chart cannot enable it. Native grants and withdrawal stay blocked until an upstream Kyverno release. |
| [Helm charts](charts.md) | CRD and runtime charts that the project publishes as signed OCI artifacts. The guide covers installation, both TLS modes and certificate rotation, values, feature availability and installed-image acceptance. The chart does not include exception admission. |
| [Grafana dashboards](integration/grafana-dashboards.md) | Administrator guide for the two Grafana dashboards. It covers the tested versions, the three delivery methods, the meaning of the counts and of missing data, and a troubleshooting walkthrough. |
| [Policy bundles](policy-bundles.md) | Payload contract, central sources, registry retrieval, signature and provenance verification, the content cache, controller and Helm wiring, and bundle releases. The first official bundle (`konstapel-privileged-containers` 0.1.0) is published. The `add-policy-bundle-distribution` change tracks the remaining work. |
| [Kyverno permissions](integration/kyverno-rbac.md) | The grant that the policies of the official bundles need on the reports controller of Kyverno (chart 3.9.2). It also covers the example that the operator applies, identity lookup and `kubectl auth can-i` verification. A bounded readiness recheck detects a late grant. |
| [Official bundle Audit walkthrough](integration/bundle-audit-walkthrough.md) | Copy-paste run on a disposable kind cluster. It has official sources, a profile that pins the released bundle by digest, and an Audit binding. A privileged Pod is admitted. The assessment finding has matching bundle and content digests. You run it by hand. CI does not run it. |
| [Assessment-loop prototype](integration/assessment-loop.md) | Standalone Kyverno/C2P runner and shared disposable-cluster acceptance commands. |
| [Policy change preview](policy-preview.md) | The read-only `konstapel preview` command. The guide covers rendered inputs, cluster observation under the kubeconfig of the caller, and semantic comparison. It also covers verified bundle content, evidence context, JSON report v1 and text, exit statuses, and verified local and CI examples. The command does not analyze the consequences of exception acceptance. A preview that could affect an observed exception is incomplete. |
| [Trivy proposal](../openspec/changes/add-trivy-vulnerability-assessment/proposal.md) | Planned reporting-only image vulnerability assessment. There is no implemented Trivy provider yet. |
| [Vulnerability risk governance proposal](../openspec/changes/add-vulnerability-risk-governance/proposal.md) | Planned follow-up to the Trivy slice. It adds exact-finding vulnerability risk acceptance through ComplianceException. Not implemented. Trivy checks are exception-ineligible until the follow-up is available. |

## Develop and release

- [Development](development.md): Devbox/direnv, Task workflows, parallel CI
  acceptance groups, log locations, and dependency ownership.
- [Assessment providers](assessment-providers.md): the built-in provider
  descriptor and registry, selection checks, the conformance harness, and the
  test-only provider boundary. The guide also has the
  [provider-authoring recipe](assessment-providers.md#authoring-a-provider)
  with its Devbox commands. It also has
  [package replay](assessment-providers.md#replay-retrieval-and-re-evaluation)
  (`konstapel replay` gives the stored evaluation and, for packages that record
  their inputs, its re-evaluation). Kyverno is the only supported provider.
- [External provider protocol](integration/external-provider-protocol.md):
  the `konstapel.provider.v1` reference (RPCs, versions, errors, limits,
  result transfer, transport and identity). This item also lists these guides:
  - The [authoring guide](integration/external-provider-authoring.md) (build,
    install, register, assess, replay, uninstall).
  - The [reporting quickstart](integration/external-provider-quickstart.md).
    You run it from an independent module. It has a
    [reference provider chart](integration/external-provider-chart.md)
    (test/demo).
  - The [synthetic scan walkthrough](integration/scan-walkthrough.md)
    (partial support). The walkthrough also describes the future Prowler shape
    and its separate prerequisites.

  Runs use a registered provider only when the
  [external provider client](charts.md#external-assessment-providers) of the
  chart is on. Konstapel supports no real provider yet.
- [Images](images.md): melange/apko, SBOMs, license notices, signing, and verification.
- [Releases](releases.md): release-please, required acceptance, and publication.
- [v0.6.0 readiness](release-readiness.md): what release 0.6.0 ships, the test
  behind each claim, upgrade and rollback constraints, and known limitations.
- [Contributor instructions](../AGENTS.md): branch/PR workflow and tooling rules.
- [Glossary](glossary.md): the terms of Konstapel, with one preferred term for each thing.
- [Architecture model and documentation site](architecture/README.md): the
  architecture model, the documentation site, the publication list, the local
  preview and the approval gate. The site is at
  <https://backend-bunny.github.io/Konstapel/>. The
  [architecture views](https://backend-bunny.github.io/Konstapel/architecture/) show the
  system, the provider detail and the security boundaries.

The current tool pins are in [devbox.json](../devbox.json) and
[devbox.lock](../devbox.lock). The current acceptance runtime inputs are in
[scripts/runtime.env](../scripts/runtime.env). Historical evidence records the
versions that the run used, not necessarily today's pins.

## Research and historical validation

- [Original assessment-loop validation](integration/validation-results.md) and
  [reconciled implementation record](integration/reconciliation.md).
- [Next-policy-bundle research](research/next-policy-bundle.md). The
  implementation guide follows it, under Linux hardening above.
- Committed JSON records alongside the integration guides preserve observed
  versions, results, and artifact digests. Interpret them at their recorded scope
  and date. Use current CI evidence for a new revision.
