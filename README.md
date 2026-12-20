# Konstapel

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/branding/konstapel-logo-dark.png">
    <img src="docs/assets/branding/konstapel-logo-light.png" alt="Konstapel: a bunny wearing a Swedish-inspired law officer cap with a K badge" width="480">
  </picture>
</p>

Konstapel is a compliance controller for Kubernetes. It is in development.
The project writes it in Go. It targets **NIST SP 800-53 Revision 5**. It builds on
[compliance-to-policy-go v2](https://github.com/oscal-compass/compliance-to-policy-go)
of OSCAL Compass. It connects compliance requirements, technical policies, and
assessment evidence.

> [!NOTE]
> The project uses [OpenSpec](openspec/) for requirements, design, and
> implementation planning. Large language models (LLMs) write all original
> project code. A human directs them. Vendored upstream content and
> dependencies keep their original authorship and licenses.

The name **Konstapel** is Swedish for **constable**, a traditional title for a
police officer. The name shows the role of the project. The project coordinates
policy enforcement and collects traceable compliance evidence.

The intended workflow has these steps:

1. Define the applicable controls through OSCAL content and authored
   control-to-check mappings.
2. Reconcile policies for supported engines and resolve reporting-only checks.
3. Collect attributable evidence and produce traceable OSCAL Assessment Results.
4. Report coverage, findings, and missing or stale evidence as systems change.

## Project status

Konstapel is in active development. It has an alpha Kubernetes API under
`compliance.erenius.io/v1alpha1`. The controller supports these functions:

- Centrally managed profiles and bindings.
- Namespace targeting.
- Kyverno policy delivery from vendored or verified OCI policy bundles.
- Continuous and on-demand assessments.
- Scoped OSCAL evidence with per-control coverage reports.
- S3-compatible publishing.
- Signed evidence packages, authorized downloads and retention.
- Platform-registered supporting documents.
- Authenticated Prometheus metrics.
- A read-only `konstapel preview` for proposed policy changes.

The initial framework is NIST SP 800-53 Rev. 5 Moderate. Technical checks provide
partial control evidence.

You install Kyverno separately. Kyverno enforces policies in Audit or Deny mode
through `policies.kyverno.io/v1`. The Linux hardening bundle extends the original
privileged-container check. Native self-service exceptions stay disabled. They
wait for the documented
[engine compatibility gates](docs/integration/policy-exceptions.md).

Konstapel has two Helm charts. The project distributes them as signed OCI
artifacts, together with a signed controller image. The image is pinned by digest.

You install the CRD chart first. The CRD chart keeps its CRDs on uninstall. The
runtime chart runs two replicas of the controller and two replicas of the download
service. See [Helm charts](docs/charts.md). The
[v0.6.0 readiness](docs/release-readiness.md) checklist lists exactly what release
0.6.0 ships, what the project tests it against, and what it leaves out.

[Trivy vulnerability assessment](openspec/changes/add-trivy-vulnerability-assessment/proposal.md)
is planned. It provides read-only scanner evidence through C2P, dedicated Audit
bindings, and separate scan-coverage and vulnerability-exposure checks.
Vulnerability admission blocking is deferred. The
[active OpenSpec changes](openspec/changes) track the remaining work.

## Documentation

Start with the [documentation index](docs/README.md). It lists implemented
workflows, in-progress capabilities, and historical validation records.

The documentation is also on the [documentation site](https://backend-bunny.github.io/Konstapel/).
It has four interactive
[architecture views](https://backend-bunny.github.io/Konstapel/architecture/). The
[architecture model and site guide](docs/architecture/README.md) explains how the
site works and how to preview it.

- [Helm charts](docs/charts.md): installation, TLS modes, values, upgrades and
  uninstall.
- [v0.6.0 readiness](docs/release-readiness.md): what ships, the test behind each
  claim, and known limitations.
- [Development](docs/development.md): Devbox/direnv setup, Task commands, CI,
  and dependency updates with Renovate.
- [Images](docs/images.md): melange/apko builds, SBOMs, signatures, provenance,
  and license notices.
- [Releases](docs/releases.md): release-please version PRs, changelogs and image tags.
- [Vision](vision.md): purpose, principles, and what success looks like.
- [Architecture](ARCHITECTURE.md): components, reconciliation flow, provider
  boundaries, and planned Trivy integration.
- [Targeting API](docs/integration/targeting-api.md): profiles, bindings,
  namespace scope, controller setup, and Kyverno delivery.
- [Assessment workflows](docs/integration/assessment-workflows.md): schedules,
  team requests, results, and scoped evidence downloads.
- [S3 evidence](docs/integration/s3-evidence.md): destinations, credentials,
  publication, retention, retirement, and orphaning.
- [Policy change preview](docs/policy-preview.md): `konstapel preview` shows
  how rendered profiles and bindings would change namespace scope and
  enforcement before GitOps applies them. The command is read-only. See the
  [local and CI examples](docs/policy-preview.md#local-and-ci-use).

## Assessment-loop prototype

The Go prototype delivers the shipped Kyverno v1 privileged-container check and
exports bounded AC-6 evidence through C2P v2. See the
[setup, acceptance and evidence guide](docs/integration/assessment-loop.md) and
[recorded validation results](docs/integration/validation-results.md).

## Development quick start

```sh
devbox install
direnv allow
task check
```

When the shell hook of direnv is active, `.envrc` activates the pinned Devbox
tools. Alternatively, run `devbox run -- task check` without direnv. Use
`task --list` to find the build, test, policy, and disposable-cluster acceptance
commands.

The license of Konstapel's own code is [Apache-2.0](LICENSE). See [NOTICE](NOTICE)
for attribution. Bundled content and dependencies keep their own licenses.
<!-- experiment 1797775441 -->
<!-- experiment 1797775895 -->
