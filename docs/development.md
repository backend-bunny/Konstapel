# Development tooling

Konstapel uses Devbox for the pinned development environment, direnv for optional automatic activation, Task for commands, and Renovate for dependency update PRs. The first supported development and acceptance platform is Linux amd64.

To run Claude Code and Codex loops, see [agent task routing](agent-task-routing.md). It describes the model selection for each task, the escalation and the contract of the external harness.

## Enter the environment

Install [Devbox](https://www.jetify.com/docs/devbox/installing_devbox/) and, optionally, [direnv](https://direnv.net/docs/installation.html) with its shell hook. CI uses Devbox 0.19.0 at this time. The `devbox.json` and the generated `devbox.lock` of the repository select the tools. The tools include Go, Task, Kyverno CLI, Chainsaw, kind, kubectl, Helm, shell utilities, and the Renovate configuration validator. The image tools include melange, apko, cosign, Syft, go-licenses and bubblewrap. See the [image guide](images.md) for the build and attestation commands.

Devbox also installs the OSCAL profile resolver `oscal-cli` 3.2.0 from the repository flake `nix/oscal-cli`. The flake pins the release archive by its hash and uses OpenJDK 21 from a pinned nixpkgs revision. Devbox does not write this package into `devbox.lock`. The `flake.lock` of the flake pins its nixpkgs input, and `task deps:check` checks it.

The Devbox environment sets `KONSTAPEL_REQUIRE_OSCAL_RESOLVER`. With that variable, a missing resolver fails the resolver tests. Without it, the tests stop without a result. Refer to [OSCAL profile resolver](policy-bundles.md#oscal-profile-resolver).

The Devbox environment also sets `KONSTAPEL_REQUIRE_KYVERNO`. With that variable, a missing or unsupported Kyverno CLI fails the Go tests of `konstapel bundle test`. Without it, these tests stop without a result. Refer to [Test toolchain](policy-bundles.md#test-toolchain).

To write a provider that runs as its own service, follow the [external provider authoring guide](integration/external-provider-authoring.md). `task test` runs its build and run steps from an independent directory.

```sh
devbox install
direnv allow
task --list
task check
```

The checked-in `.envrc` loads Devbox and watches its configuration and lockfile. Review changes to `.envrc` before you allow them. Devbox and direnv must be available outside this environment, so that they can activate it. Docker and its running daemon are host prerequisites for cluster acceptance. Devbox does not start a daemon.

Without direnv, enter `devbox shell` or run each command explicitly:

```sh
devbox run -- task check
```

`GOTOOLCHAIN=local` prevents Go from silently downloading a different compiler. The Go version in `go.mod` and the Go version in Devbox must agree. Use `devbox update` after you edit package versions on purpose. Commit the regenerated lockfile with the configuration. `devbox install` installs the existing locked environment.

## Commands

| Task | Behavior |
| --- | --- |
| `task build [-- archives [DIR]]` | Build the native CLI, the plugin and the C2P provider, including the provider manifests. With `-- archives`, build and check the four [native archives](#native-archives) in `DIR` (default `bin/archives`). |
| `task test [PACKAGES="./a ./b"] [PARTS=go,python]` | Run the Go tests (all packages, or only `PACKAGES`). They include the real provider handshake and the saved-evidence checks. Run the independent external-provider example module through `scripts/examples/external-provider.sh`. This covers tidiness, `gofmt`, `go vet`, its tests and the commands of the documented [quickstart](integration/external-provider-quickstart.md). Run the CI decision tests and the shell logging regression tests. Evaluate the documented Prometheus queries and the starter alerts that Helm renders (`promtool check rules`, `promtool test rules`). Use the promtool image that is pinned by digest (`scripts/promtool.sh`). |
| `task lint` | Check Go formatting, `go vet`, generated API files, Helm chart metadata, versions and values-schema fixtures (`scripts/charts/check.sh`), and shell syntax. |
| `task docs:preview [PORT=3000]` | Check the LikeC4 architecture model. Build the Docusaurus documentation site with the pinned Devbox Node runtime and the frozen `site/package-lock.json`. Serve the site at `http://127.0.0.1:PORT/Konstapel/`. The output stays in ignored directories. |
| `task content:check` | Check the vendored policy, OSCAL and schema checksums. |
| `task policies:test` | Run the vendored Kyverno CLI fixtures and the CLI checks of rendered targeting policies. |
| `task deps:check` | Check the Renovate configuration and the Devbox lock entries. Check that the manifest and the lockfile of the documentation site agree. Check the Go version agreement, the image digest format, the chart checksum and the agreement of the chart and CLI versions. Check that the Trillian images of the isolated Sigstore stack agree with the go.sum Trillian module. |
| `task check` | Run all the preceding checks and the build, in the same order as CI. |
| `task acceptance OUTPUT=/absolute/fresh/path [GROUP=all]` | Run full acceptance by default, or run one named CI group. The run uses a disposable kind cluster and keeps the evidence. `GROUP=bundles` is the policy-bundle acceptance that the `add-policy-bundle-distribution` change calls `bundles:acceptance` ([bundle acceptance](policy-bundles.md#bundle-acceptance)). It is a group of this task and not a separate task. |
| `task test:failures OUTPUT=/absolute/fresh/path` | Run the failure paths for missing evidence and for unexpected admission. |
| `task charts:package OUT=/fresh/path IMAGE_DIGEST=sha256:…` | From a clean checkout, package both charts. The runtime chart defaults to that image digest. Freeze the charts with `publication.json` ([Helm charts](charts.md#release-packaging-and-publication)). |
| `task charts:acceptance OUTPUT=/fresh/path ARCHIVES=/path IMAGE=ghcr.io/backend-bunny/konstapel@sha256:…` | From a clean checkout, run every release-required acceptance group in turn (`"release": true`: `charts`, `monitoring`, `availability` and `external-providers`). Each group runs on its own disposable cluster. The groups use those exact archives, and every node pulls that image by digest. The task writes `chart-acceptance.json` only if every required test passed. The file binds the per-test results to the frozen inputs. |
| `task bundles:package NAME=<bundle> OUT=/fresh/path` | From a clean checkout, build `bundles/<NAME>/definition.json` into a frozen OCI image layout plus `package.json` at that commit. Then verify the result again. Identical commits give identical digests. Publication is not available yet ([policy bundles](policy-bundles.md)). |
| `task clean` | Remove generated binaries and the Task cache. Keep the assessment evidence. |

After you edit Go types in `api/`, run `devbox run -- scripts/generate.sh`. It regenerates the deepcopy code and the CRDs with the pinned `controller-gen`. `task lint` fails when they are stale. See the [targeting API guide](integration/targeting-api.md) and the [continuous assessment contract](integration/assessment-contract.md). The same script regenerates the Go code of the external provider protocol (`pkg/providerapi`) from `proto/`. It uses the pinned `protoc`, `protoc-gen-go` and `protoc-gen-go-grpc`. `task lint` fails when that code is stale. `task deps:check` fails when `protoc-gen-go` differs from the `google.golang.org/protobuf` version in `go.mod`.

After you add a wire fixture under `proto/konstapel/provider/v1/testdata/wire/cases`, record its binary encoding with `devbox run -- go test ./pkg/providerkit -run TestWireFixtures -update-wire`. This command never rewrites an existing encoding. `TestProtocolReference` checks the generated tables of the [protocol reference](integration/external-provider-protocol.md). After a deliberate protocol change, rewrite the tables with `devbox run -- go test ./pkg/providerkit -run TestProtocolReference -update-protocol-doc`.

The example module `examples/external-provider/reporting` has its own `go.mod`. When a dependency bump in the root `go.mod` makes it stale, run `go mod tidy` in that directory.

`task check` needs no cluster. Its only Docker use is the pinned promtool image (`KONSTAPEL_PROMTOOL_IMAGE` in `scripts/runtime.env`, tracked by Renovate and checked for format by `task deps:check`). The `prometheus` package of Devbox ships promtool only in a separate output, which would change the `devbox.json` package format. Without a Docker daemon, that step prints a notice and the task skips it. CI requires it.

The first installation of tools and modules needs network access. The download of the chart, with checksum verification, also needs network access. The pinned Devbox Kyverno CLI replaces the previous manual download of the release archive.

To author or change an assessment provider, follow the [provider-authoring recipe](assessment-providers.md#authoring-a-provider). Its registration checks, conformance-fixture checks and replay checks are package-level `go test` runs through `devbox run --`. `task test` includes all of them. There is no separate task.

To preview a change of a compliance configuration against a cluster, build the binary (`task build`) and run `bin/konstapel preview` directly. There is no Task wrapper. See the [local and CI examples](policy-preview.md#local-and-ci-use), which `task test` verifies against a recording API server.

Task delegates orchestration to `scripts/`. You can use the scripts directly inside the environment. The Taskfile exposes recurring workflows. Helper scripts do not each need a task. Follow the [tooling guidelines](../AGENTS.md#taskfile-scope) when you extend it. Build workflows check the agreement of the application version internally.

Full acceptance requires a fresh output directory. It selects its own explicit kubeconfig and context, and it refuses existing clusters. It tears down its owned cluster and keeps the diagnostic evidence. See the [assessment guide](integration/assessment-loop.md) for package inspection and for the manual commands to create, smoke-test and delete the environment.

GitHub Actions installs the same Devbox lock. In the `checks` job, on every PR, main push and manual test run, `scripts/ci/run-checks.sh` runs the steps of `task check` in the same order. A test keeps the two lists identical. The same job then builds the documentation site with `devbox run -- scripts/docs-site.sh build` (model validation, strict link and anchor checks, and the site build). It sets `DOCS_SOURCE_REF` to the PR head, so that links to unpublished repository content point at a commit that exists on GitHub. The job fails if the build changed `site/package-lock.json`.

Contributors run the same command locally, or `task docs:preview` to serve the result. See the [architecture guide](architecture/README.md). The site build is not part of `task check` on purpose. The job that builds and signs the release image must not install the npm dependencies of the site. That job does not run `task check` again. It requires the successful `checks` job of the main `test` run for the same commit, and that job runs all of `task check`.

### PR test scoping

`scripts/ci/classify.py` reads the complete PR diff and decides which work the diff can affect. The `test` and `image` workflows use its decision. It uses only Git and the Python standard library, and the pinned Go to find which Go packages a change reaches.

Every changed path goes through the rules in `scripts/ci/scope-rules.json`. A rule lists the steps that the path feeds: `deps`, `content`, `build`, `lint`, `go`, `python`, `example`, `promtool`, `policies` and `image`. It also says whether live acceptance is required.

| Change | Runs |
| --- | --- |
| Code under `cmd/`, `internal/` or `pkg/` | Build, lint, Python tests, the image, live acceptance, and the Go tests of the changed packages and of every package that imports them |
| A test fixture under a package's `testdata/` | The Go tests of that package, plus the tests that read the file |
| `docs/` or `openspec/` files that Go tests read | The Go tests that read the file, and the Python tests. Live acceptance runs only if a live test or an acceptance script reads the file (`docs/examples/**` always) |
| Other `docs/` files and OpenSpec files | The Python tests (they read some `openspec/` and `docs/` files) |
| `README.md`, root prose, `docs/research/`, `docs/architecture/`, `site/` sources | Nothing, apart from the documentation site build |
| `site/package.json`, `site/package-lock.json` | `deps:check` |
| `charts/konstapel/dashboards/**`, `charts/konstapel/templates/*dashboard*`, the `KONSTAPEL_GRAFANA_*` and `KONSTAPEL_BROWSER_*` pins of `scripts/runtime.env`, `scripts/fetch-grafana-operator.sh`, `testdata/charts/grafana-operator/`, `testdata/observability/dashboard-*.test.yml` and the Grafana live test files | The Go tests that read the file, the Python tests, the promtool tests and live acceptance (all groups). A pin change also runs `deps:check`. The change of `scripts/runtime.env` must touch only these pins |
| `go.mod`, `go.sum`, `api/**`, `proto/**`, `.github/**`, `scripts/**` (except `scripts/docs-site.sh`), `Taskfile.yml`, `devbox.*`, other chart files, other `scripts/runtime.env` lines, `config/`, `content/`, `testdata/`, bundles, and any path no rule covers | Everything |
| An empty diff, an unreadable diff, missing revisions, a main push, a schedule, a manual run | Everything |

The classifier fails closed. It never skips a step that it cannot prove unaffected.

Tests read files that are not Go code, so the classifier must know which tests read which paths. It derives that map at run time from the Git revisions of the PR. Nothing stores the map, so it cannot go stale. The derivation reads Git objects only (`git ls-tree` and `git cat-file`). It needs no network, it does not change your checkout, and it gives the same answer for the same revisions. It reads three revisions and uses the union of their maps:

| Revision | Why it is read |
| --- | --- |
| The merge base of the PR | A deleted, moved or renamed input, and a deleted test, are visible only here |
| The PR head | A new reader, and a new input, that the PR adds |
| The tested checkout (`HEAD`, or the merge result in Actions) | A reader that reached `main` after the PR branched |

The scan finds `../` paths, `filepath.Join` calls, string constants joined to the repository root, and repository paths in shell scripts. If a test builds a path from the repository root at run time and the scan cannot resolve it, the package becomes a wildcard reader. A wildcard package runs for every change except prose, and the `checks` summary names the file and line. Make the path a literal or a package-level constant to remove the warning. Eight packages are wildcard readers today. Together they take about 30 seconds.

A test also reads a `../` path when it names a package-level string constant that has this path. Thus the scan also finds a live test that reads a page through a constant of a file without a build tag.

The classifier runs everything and prints the cause in two cases. It cannot read a revision (a shallow clone, a missing object). Or it cannot compute the Go package closure. Both PR workflows check out the full history (`fetch-depth: 0`) for this reason. `go list` runs offline.

To see the map, run:

```sh
devbox run -- python3 scripts/ci/classify.py --print-map [--rev REV | --worktree]
```

The default revision is `HEAD`. `--worktree` shows tests that you did not commit yet. It is for local inspection only. CI always reads revisions. `scripts/ci/test_scope.py` checks two things. Every path that a test reads selects the package that reads it. Every path that a live test or an acceptance script reads requires acceptance.

In CI, the `checks` job summary shows the selection. A "Selection reasons" table has one row for each changed path. The row shows the rule that matched, what it runs, and the selected packages, each with the revision that named it. A "Diagnostics" list says why the classifier widened a run and how to fix it. The `image` job summary shows the same diagnostics.

The classifier writes these as the job outputs `reasons`, `diagnostics` and `acceptance-groups`. Each output is on one line. It has at most 50 paths and 20 diagnostics, with a count of the items that the classifier left out. The acceptance groups are all of them or none, because acceptance is not narrowed per group.

`SCOPE_ENFORCE` is a repository variable that only the maintainer sets. While it is not `true` (shadow mode), the whole suite runs as before, and live acceptance follows the original prose allowlist. The classifier still computes its selection, and the `checks` job summary shows it. `::warning::` annotations name any failing step or Go package that the selection would skip. When `SCOPE_ENFORCE` is `true`, pull requests run only the selected steps. Unset the variable to return to shadow mode. No code change is necessary.

`task test` takes two optional variables for this. `PACKAGES` is a list of package patterns that spaces separate (default `./...`). `PARTS` is a comma-separated subset of `go,example,python,promtool` (default all). `task check` always runs everything.

The `checks` and `acceptance` jobs always report, because required status checks cannot be path-filtered. Skipping happens inside the jobs. The `acceptance` gate also checks that the mode is consistent with the event. In shadow mode, the applied decision must equal the allowlist decision. The gate refuses enforcement outside pull requests.

A bot workflow that opens a PR with `GITHUB_TOKEN` dispatches the `test` workflow on the PR branch. The `bot-pr-checks` job of that run reports the two checks on the head commit of the PR. Refer to [bot pull requests](releases.md#bot-pull-requests).

Live acceptance is binary for now. It runs all groups or none. In shadow mode, the original prose allowlist stays the applied decision:

| Change or event | Full acceptance in shadow mode |
| --- | --- |
| PR containing only root README, vision, architecture, agent guidelines, changelog, license/notice files, OpenSpec Markdown, root `openspec/config.yaml`, research Markdown, the architecture model and guide (`docs/architecture/`), the documentation site sources and lockfile (`site/`), or `scripts/docs-site.sh` | Skipped with an explicit reason |
| Any other PR path, including Go, dependencies, workflows, scripts, policies, charts, and integration documentation | Required |
| Unknown paths, incomplete history, or an empty diff | Required |
| Main push or manual test run | Required |

The allowlist inspects the complete Git diff, including deletions and both sides of renames. The system cancels only superseded PR runs. Main runs remain available for publication.

The `acceptance-live` matrix runs every group in `scripts/acceptance-groups.json` concurrently. Each group has its own runner, its own disposable kind cluster, and test-owned S3 and registry services:

| Group | Coverage |
| --- | --- |
| `admission` | Runner admission and background evidence, Chainsaw, offline replay, targeting and delivery, and Linux hardening |
| `assessments` | Assessment status and runs, engine correlation, integrated assessments, integrated supporting evidence, and authenticated exception admission. The supporting evidence tests cover one document for two bindings, independently authorized downloads, namespace confidentiality, and independent source and package retention. |
| `storage` | Destination and credential changes, downloads, retention and orphaning. Evidence signing: destination configuration and readiness, signed downloads, and the signed-publication workflow. Supporting-evidence attachment storage, its authenticated transfers through the `konstapel evidence` CLI, and its lifecycle. The lifecycle tests cover expiry without an event, unavailable bytes, withdrawal across restarts, and refused cleanup. |
| `recovery` | Kyverno outages and assessment and publication faults. Supporting-evidence recovery: transfer replica loss, lost commit response, interrupted upload, unavailable source storage, withdrawal during capture, leader loss and denied cleanup. The signing-recovery claim of a retained `SigningFailed` run: racing requests, a successor, and deleted and terminal holders. Signing-recovery faults: concurrent requests and leader loss after signature storage. Also crashes after the status writes of the run and of the namespace request (with a restart after the attempt deadline). More faults: a lost commit response, expiry during the attempt, an orphan handoff in flight, a replaced or lost staged archive, and a key mismatch. |
| `capabilities` | Engine API and permission loss and recovery without a controller restart. The missing ephemeral-container grant of Kyverno: actionable binding diagnostics, the documented operator grant, and readiness recovery through bounded readiness rechecks with retained enforcement. |
| `charts` | The CRD chart lifecycle and the controller image that Helm installs (both TLS modes, downloads, rotation, follower serving). The documented runtime-chart upgrade between archives with different image digests (all Pods run the new image, and a `--reuse-values` regression case). OCI policy bundles from a disposable TLS registry. These tests cover chart RBAC, watches, revocation, follower pins, also under rotated trust, upgrade and rollback. Authenticated metrics scrapes. Supporting evidence through the installed download service: chart attachment limits and retention. Also protected packages that the system writes only while every download replica runs the image of the controller. The opt-in exception admission webhooks and revocation processing. These tests cover fail-closed admission, cert-manager CA injection, readiness, enable and disable order, and no exception writes by an over-granted controller without the flag. The group installs cert-manager and builds the image. |
| `monitoring` | The controller that Helm installs, scraped by a pinned real Prometheus Operator and Prometheus ([verified Operator setup](charts.md#verified-operator-setup)). That Prometheus evaluates the starter alerts through real failures and recoveries ([integrated acceptance](integration/metrics.md#integrated-acceptance)). The failures are rule overrides, publication and cleanup faults, evidence expiry, and lost reporting access. The other failures are no leader, leader loss, binding recreation, certificate and token rotation, and revocation. The group also starts the pinned Grafana, the pinned dashboard sidecar and a pinned headless browser. It loads the dashboards of the chart, queries each panel through Grafana and checks the rendered panels in the browser. The group needs network access to `quay.io` and `docker.io`. It installs cert-manager and the Operator, runs the test S3 service and the fault proxy, and builds the image. |
| `providers` | The [reference chart](integration/external-provider-chart.md) of the example reporting provider, installed with Helm. Its image is built from this checkout (`scripts/examples/reference-provider-image.sh`, loaded by digest). The tests check these items: no registration, and the permissions of the worker and of the evaluator by SubjectAccessReview and real token requests. They also check that the evaluator has no API token and that NetworkPolicy denies its egress. They run an assessment through the worker. They check TLS rotation of the worker, the host trust and the evaluator without a restart. The group also covers the [signing fixture](integration/external-provider-chart.md#signing-fixture) (`scripts/examples/reference-provider-signing.sh`). The group signs and attests that image and a chart that pins it with disposable keys in disposable local registries. The group then verifies them as documented, with twelve fixtures that the verification must reject. It also runs the signature payload check of the controller image (`scripts/image/verify-signature-payload.sh`). The check must reject an attestation-only image. Cosign 3.1.6 rejects it at `cosign verify`. Up to 3.1.3, only the payload check rejected it. The group builds that image and not the image of the controller. |
| `external-providers` | The controller image that Helm installs, which consumes the reporting protocol of the [reference provider chart](integration/external-provider-chart.md) that Helm installs (`TestLiveHelmExternalProviders`). The test uses a reporting-only bundle signed with a per-run key in a disposable TLS registry, and the documented `oci-bundles.yaml` and `external-providers.yaml` values. The installed controller probes an `AssessmentProvider` and finds it Ready. The worker collects a scheduled run over mutual TLS, and the evaluator evaluates it. The system exports it to OSCAL with C2P, publishes it to the test S3 service and acknowledges it. A platform operator then downloads it through the installed download service (a ServiceAccount without the role is refused). The download is validated offline and replayed without source access. The failover tests cover controller leader loss and a replaced worker pod (the next run completes). They also cover the evaluator gone (`Failed`, nothing published). They also cover the worker gone (a `CollectionIncomplete` Diagnostic, or a refused selection once the probe reports it unavailable) and its return. The scan tests use `scan.enabled=true` on the reference chart, with the defaults of the chart and no scan flag. They check the authorization of a compliance admin (a provider administrator is refused). A scheduled run of a binding that authorizes only manual scans is `NotPerformed` (`TriggerNotAuthorized`), and no Job runs. A manual scan runs as one disposable Job. The system retrieves, captures, evaluates, exports, publishes and downloads its result (`Completed`/`ResultAssessed`), also across a replaced worker Pod. Controller leader loss in the middle of a scan gives `CaptureLost`, and the system cancels and confirms the one operation. A Job that someone deletes outside the provider gives `Uncertain` and `Unconfirmed`. Later scans give `PreviousScanUnterminated` until the exact acknowledgement. The last test patches the removed `--experimental-scan-dispatch` flag onto the Deployment (both replicas Ready, a deprecation warning, a leader). A test-owned ValidatingAdmissionPolicy holds scan Pods while each fault is injected. The group is release-required. It builds both images and runs the reference provider signing fixture. |
| `bundles` | OCI policy bundles on an in-process controller. The official keyless release is read anonymously from `ghcr.io`. It verifies, but it is format v1 content and does not resolve. The organization-key fixture (the official format v2 candidate, signed in memory) is read from a disposable TLS registry and runs in Audit and Deny. Other cases are unsigned, wrong-key and tampered bundles, warm-cache outage, cold-cache failure, credential rotation, and trust revocation and recovery. The hardening 0.2.0 staged migration and split outcome matrix runs in Deny and in background Audit ([bundle acceptance](policy-bundles.md#bundle-acceptance)). The group also builds an external project with the authoring commands. The pinned Cosign signs and attests it with a throwaway key. The controller delivers it in Deny under the rule of its author. The group needs network access to `ghcr.io` and fails without it. It also runs the policy-change preview against the private source, including the built `konstapel preview` command as a reader-RBAC ServiceAccount ([policy preview](policy-preview.md#local-and-ci-use)). |
| `availability` | The image that Helm installs, on a multi-node cluster (two workers). The tests cover placement, PDB, rolling and capacity-blocked upgrades, co-location, development values, controller outage, and leader pod and node loss. They also cover leader loss during an S3 outage and leader loss in the middle of signing. They also cover failover under admission and download traffic (graceful replacement, abrupt kill, leader API loss with a grant revoked meanwhile, node loss). The group builds the image. |

`scripts/acceptance-groups.json` defines the matrix and the Go test selection. The normal `task test` checks that every compiled `TestLive*` test is assigned exactly once, and that every group states `"release": true` or `false`. The release groups (`charts`, `monitoring`, `availability`, `external-providers`) install the Helm charts and the controller image. For this reason [release acceptance](charts.md#release-packaging-and-publication) runs them again on the frozen archives and on the published image digest. `task test` fails if a test that installs the charts or the image is in a non-release group.

The other groups run in-process managers against a disposable cluster and install no chart. A release relies on their main-branch pass for the tagged commit (`scripts/ci/require-acceptance.py`). Tests stay sequential inside each cluster for three reasons. Failure probes stop shared Kyverno deployments. Managers watch cluster-wide resources. Tests configure process-global assessment settings.

No acceptance group covers Trivy. The owner deferred the live Trivy group while registration is blocked. `task check` runs the cluster-free Trivy evaluator, reader, replay and conformance tests. Reader-only support is not live integration support. 

The live Trivy reproduction tooling stays runnable: the Trivy pins of `scripts/runtime.env`, `scripts/capture-trivy-fixtures.sh` and `testdata/trivy-operator/attribution/reproduce.sh`. Run a targeted producer or provenance investigation when a pin bump or an upstream provenance change requires it. Before registration or production writing, the live Trivy group must exist, pass and be a release acceptance gate. See [deferred live Trivy coverage](assessment-providers.md#deferred-live-trivy-coverage).

Matrix fail-fast is disabled, so every group can finish and upload diagnostics even if another group fails.

Every group also states `"timeoutMinutes"`, its run budget. The budget is about 1.5 times the longest successful CI run of that group, rounded up to 5 minutes (at least 15). The `test` workflow passes it as `KONSTAPEL_ACCEPTANCE_TIMEOUT`. It sets the job timeout of the group 20 minutes higher, for the setup, the diagnostics after a timeout, the teardown and the evidence upload. Release acceptance runs each release group under the same budget, and the timeout of the acceptance job of the `charts` workflow covers their sum. `task test` checks both. Raise a budget when the successful runs of a group grow towards it.

The stable `acceptance` gate requires successful `checks` and every matrix group, or an explicit allowlisted prose-only PR skip. `checks` and `acceptance` are the required status checks on `main`. Individual matrix jobs remain conditional.

Local `task acceptance OUTPUT=/absolute/fresh/path` still runs the entire suite sequentially in one cluster. To reproduce one CI group, run for example `task acceptance GROUP=storage OUTPUT=/tmp/konstapel-storage-1`. A group result proves only the coverage of that group. `acceptance-result.json` records its name.

Admission CI enables unprivileged user namespaces with the same AppArmor sysctl and `bwrap` smoke check as [the setup action of container-dropshipping](https://github.com/backend-bunny/container-dropshipping/blob/2096015fe369a0cab0db589f037126a543e72666/.github/actions/setup-tools/action.yml). This host prerequisite does not by itself prove that a nested kind Pod can run. Full and admission runs also prepare their disposable node with the additional unmasked sysfs mount that [kind #3436](https://github.com/kubernetes-sigs/kind/issues/3436) describes. The hardening test must then verify the runtime isolation of the Pod. Missing runtime evidence fails the prepared acceptance run. The mount disappears with the node.

Acceptance streams stdout and stderr to the terminal and to the Actions log, and it keeps a log file for each stage. It also writes timestamped stage markers to `progress.log`. `targeting/targeting-live.log` includes verbose Go test progress. Expiry and recovery tests can take several minutes. Before the split into groups, full CI took about 26 minutes. Parallel jobs reduce the elapsed time, but they repeat the setup on each runner. A pipe through `tee` preserves failures. `acceptance-result.json` and `result.txt` record the final outcome after teardown.

The test S3 service for local work is `scripts/s3-compat.sh` (the RustFS image of `scripts/runtime.env`, pinned by digest). `devbox run -- bash scripts/s3-compat.sh OUTPUT` runs the S3 compatibility suites in all three versioning modes and records the RustFS version. `--serve OUTPUT` keeps the service running with an attachment bucket and a 0600 `dev.env` of random credentials until Ctrl-C. Each run removes its own container and named volume, which a label identifies. See [supporting evidence](supporting-evidence.md#local-development).

Every run records `version-matrix.json` before it creates the cluster. The file records the tested source commit (and whether it had uncommitted changes). It records the chart source trees or, in release acceptance, the SHA-256 of the frozen archives. It also records the tool versions on `PATH`, the `devbox.lock` checksum and every pin of `scripts/runtime.env`.

Before teardown, `scripts/acceptance-evidence.sh diagnostics` writes `diagnostics/`. It does this on success, failure, timeout and cancellation. The directory holds these items:

- Kubernetes events
- The Conditions of nodes, workloads, CRDs, APIServices and the Kyverno, cert-manager and Prometheus Operator resources
- The full status of Konstapel resources (ComplianceBinding, AssessmentRun, EvidenceDestination, ...)
- Pod container states and image IDs
- Leases
- Helm releases
- Test-owned containers that are still present
- Recent logs of every Pod outside the kind system namespaces

The script then adds the server and node versions, the Helm charts and the running image IDs to the version matrix. It never reads Secrets, Pod specs or container environments. `diagnostics/collect.log` lists a failed collection step, and the result does not change. Resources that a test already deleted in its own cleanup are gone by then. Their events are in the test log.

`acceptance-result.json` records the `outcome`: `passed`, `failed`, `timed-out` or `interrupted`. `KONSTAPEL_ACCEPTANCE_TIMEOUT` (for example `45m`) stops a hung run, including every process that it started. CI sets the `timeoutMinutes` of the group. The stop lets the diagnostics and the teardown finish inside the job timeout. When cleanup starts, it ignores further INT/TERM signals. Only SIGKILL stops it.

CI uploads test-owned evidence as `acceptance-evidence-<group>` (release acceptance: `chart-acceptance-evidence`) only through `scripts/ci/stage-evidence.py`. The script copies the output without kubeconfigs, compiled test binaries, the rendered Kyverno manifest, node logs, symlinks and special files. It scans every copied file, including archive members, for these items:

- PEM or base64-encoded private keys (Cosign keys too)
- Kubeconfig client keys and tokens
- Bearer and basic authorization
- JWTs
- Cloud and S3 access keys or credential assignments
- Registry auths and htpasswd entries
- age and GitHub tokens
- Kubernetes Secret data and key-material file names

A finding fails the job, and the job uploads nothing. The step summary names the file, the line and the rule, and never the value. Run the script locally with `devbox run -- python3 scripts/ci/stage-evidence.py OUTPUT FRESH_DIR`.

The task tears down its cluster and test service on success or failure. Teardown errors fail the task and remain in its logs. After teardown, the task checks that the kind cluster is gone. It also checks that no container remains that a live test labelled `konstapel.acceptance=<cluster name>` (test S3, fault proxy and registry services). A leftover fails the run. The task lists it in `teardown.log` and then removes it.

CI checks that the execution did not change the dependency locks.

The setup action caches Nix packages and Go downloads and build outputs. It does not use a separate Go version, and it does not download an independently selected Kyverno CLI. CI reuses Go build caches only under the same `devbox.lock`. Go keys cached cgo output by compiler version and not by Nix store path, and `runtime/cgo` records the glibc loader of the C toolchain. A cache from an older lock therefore links test binaries against a loader that a fresh runner does not have. The tests then fail with `fork/exec …test: no such file or directory`.

The same failure happens locally after Nix garbage-collects the previous toolchain. After such an update, run `devbox run -- go clean -cache`.

## User command boundary

The `preview`, `evidence`, `replay` and `status` commands are user commands. The `internal/usercmd` package contains their flags, output and exit statuses. An entry point such as `cmd/konstapel` does not parse the flags of these commands. The second entry point is `cmd/kubectl-konstapel`, the plugin for kubectl. It uses the same package.

To run a user command from an entry point, do these steps:

1. Find the command with `usercmd.Lookup`. For a name that is not a user command, `usercmd.Lookup` returns `false`.
2. Before the command starts, call `usercmd.ProcessSignals` with the command name.
3. Call the stop function that `usercmd.ProcessSignals` returns after the command.
4. Give the command a `usercmd.Env` value with the standard input, output and error streams and the build version.
5. Use the return value of the command as the exit status of the process.

The package does not read the process arguments, the standard streams or the build version. It does not stop the process. Only `preview` ignores `SIGPIPE`, so a closed standard output is an output error with exit status 1. An interrupt or `SIGTERM` stops a preview with an incomplete report and exit status 1. The other commands keep the default signal behavior.

The user commands use the kubeconfig credentials of the caller. The `evidence upload` and `evidence download` commands also use the bearer token of the download service. The package does not start the controller manager, the download server, the C2P provider, delivery or a metrics server. The `internal/servicecmd` package contains these service and prototype commands. The test `TestNoServiceStartup` makes sure that `internal/usercmd` does not import the startup packages.

The `usercmd.Env` value has a `Name` field. It is the invocation name that help and error text show, for example `kubectl konstapel`. An empty name selects `konstapel`.

The `cmd/kubectl-konstapel` entry point supports only the user commands, `help` and `version`. It rejects every other command with exit status 1. It does not import the controller packages, and its test `TestNoServiceStartup` checks this.

The test `TestKubectlDiscoversThePlugin` builds the plugin, puts it in `PATH` and runs the real kubectl. The Devbox environment provides kubectl. The test fails in CI when kubectl is absent. `task build` builds the plugin with `bin/konstapel`. There is no separate Task for it.

The tests `TestPreviewCallerAccess`, `TestEvidenceCallerAccess` and `TestReplayIsOffline` in `cmd/kubectl-konstapel` build the two programs. They run each case through `konstapel`, `kubectl-konstapel` and the real kubectl. A test API server authenticates bearer tokens and uses the RBAC roles of `config/rbac` and of the preview reader example. The download service of the evidence test has its own service tokens. The tests compare the exit status, the output and the API requests of the three runs.

The tests also make sure that preview sends only reads and that replay sends no request. A denied or missing credential does not cause a fallback to other credentials.

The test `TestCredentialSelection` runs `preview`, `status` and `evidence` through the three invocations. It checks that an invalid `--kubeconfig`, an invalid `KUBECONFIG` or an unknown `--context` fails with no request. It also checks the result when no kubeconfig exists. The test cannot check a successful in-cluster fallback, because client-go reads the ServiceAccount files from a fixed path.

The test `TestStatusCallerAccess` in `cmd/kubectl-konstapel` runs the `status` views in the same way. It uses the [status reader roles](examples/status/reader-rbac.yaml) and the role `konstapel-compliance-viewer`. It compares the requests of each view with the requests that the design permits. The tests of `internal/usercmd/status_test.go` examine the run references, the read errors and the time limit of each request.

The tests of `internal/usercmd/status_report_test.go` and `status_compact_test.go` examine the compact text, the verbose text and the JSON reports. The golden files are in `internal/usercmd/testdata/status`. They check unavailable counts, elapsed expiry, stale generations, the scan and publication states, the exit statuses and the output errors. They compare the examples of `docs/examples/status` with the output.

Keep the same flags, defaults, output and exit statuses for each entry point. The test file `cmd/konstapel/dispatch_test.go` compares the standalone CLI with a direct call of each shared command.

## User command tree

The native CLI and the plugin use one command tree. The `internal/cli` package contains it, and it uses Cobra. The runtime image does not use this tree. See [Service build boundary](#service-build-boundary).

The tree only selects the command. Each user command keeps its parser, help text, output and exit statuses in `internal/usercmd`. The tree does not parse the flags of a command. It gives the arguments after the command name to the command with no change. The flags, the defaults and the two meanings of `-o` do not change. Cobra does not write error text or usage text.

The first argument selects the command:

| First argument | Result |
| --- | --- |
| No argument | `konstapel` writes the usage of the service commands to standard error. `kubectl konstapel` writes the root help to standard error. The exit status is 1. |
| `-h`, `--help` or `help` | The root help on standard output, exit status 0 |
| `version` or `--version` | The version on standard output, exit status 0 |
| `preview`, `evidence`, `replay` or `status` | The user command. Its help flag `-h` keeps its output stream and exit status. For example, `replay -h` exits with status 1. |
| A service or prototype command | Only `konstapel`. The command of `internal/servicecmd`. |
| `bundle` | Only `konstapel`. The bundle authoring commands of `internal/authorcmd`: `bundle init`, `bundle lock`, `bundle validate`, `bundle test`, `bundle build`, `bundle push` and `bundle profile`. See [Bundle projects](policy-bundles.md#bundle-projects) and [Generate a profile](policy-bundles.md#generate-a-profile). |
| `completion bash` or `completion zsh` | Only `konstapel`. The completion script on standard output, exit status 0. See [Shell completion](policy-preview.md#shell-completion). |
| Other argument | The text `unknown command` and the root help on standard error, exit status 1 |

The bundle authoring commands are only in `konstapel`. The entry point gives them to the command tree in `cli.Options.Authoring`, so `internal/cli` does not import them. The tests in `cmd/kubectl-konstapel/authoring_test.go` make sure that the plugin does not list, run or contain them.

A flag before the command name is an unknown command. For example, `konstapel --context lab preview` fails. Write the flags after the command name. An unknown command does not start a service or the C2P provider. The root help of `konstapel` also lists the service and prototype commands.

The `internal/cli` package also contains the shell completion. The file `complete.go` gives the completion functions of the user commands. Because the leaves do not parse flags, Cobra gives these functions the words after the command name. The functions read the words with the flag sets of `usercmd.Flags`. The commands define their flags with the same functions, so the completion does not have a second parser. The map `flagValues` gives the type of the value of each flag. `TestFlagValuesMatchTheCommands` fails when a flag of a command has no entry in this map.

Cobra adds the hidden command `__complete`. It is the internal interface between the shell completion and the program. Do not use it in scripts.

The plugin has no `completion` command. Kubectl runs the adapter `cmd/kubectl-konstapel/kubectl_complete-konstapel`, and the adapter runs `kubectl-konstapel __complete`. Completion of commands, flags, flag values and contexts sends no request. Completion of `status` names sends one `list` request with the client of the `status` command (`usercmd.NewStatusReader`).

The tests of `internal/cli` compare each user command through the tree with a direct call of the command. They also examine the root help, the version, unknown commands and flags before the command name. The test `TestRootHelpAndUnknownCommandsStartNothing` in `cmd/konstapel` makes sure that help and unknown commands do not start a service or the provider.

The completion tests are in `internal/cli/complete_test.go` and `cmd/kubectl-konstapel/completion_test.go`. The second file runs the standalone program, the plugin, the adapter and the real kubectl against the RBAC test API server. It examines denied lists, unknown contexts, time limits and the named `get` without the `list` permission. `TestBashCompletion` runs the Bash scripts of the standalone program and of kubectl.

`TestInstalledCompletion` assembles an installation prefix with the layout of a native archive. The directory name of the prefix has a space. The test reaches the files through a directory of symbolic links, as a Nix profile does. It completes in real Bash and real Zsh. Bash loads the installed script with the loader of `bash-completion` through `XDG_DATA_DIRS`. Zsh loads it through `fpath` and `compinit`.

The test replaces the Zsh primitives `_describe`, `_arguments` and `compadd`, which need a terminal, with functions that print their candidates. Both tests need `bash-completion` and Zsh. The Devbox environment contains them and sets `KONSTAPEL_REQUIRE_SHELL_COMPLETION`. With that variable, a missing shell or package fails the test. Without it, the test stops without a result. To use a `bash-completion` outside Devbox, set `KONSTAPEL_TEST_BASH_COMPLETION` to the path of the `bash_completion` file.

## Service build boundary

The runtime image and the native CLI are two different builds. Each build has its own dependency closure.

| Program | Package | Where it ships |
| --- | --- | --- |
| `konstapel` in the image | `cmd/konstapel-service` | The runtime image, as `/usr/share/konstapel/bin/konstapel` |
| `konstapel` | `cmd/konstapel` | The native archives and the Nix package |
| `kubectl-konstapel` | `cmd/kubectl-konstapel` | The native archives and the Nix package |

`scripts/build.sh image` builds the image payload. It builds `cmd/konstapel-service` as `bin/konstapel` and does not build the user CLI programs. `melange.yaml` uses this mode. Without an argument, `scripts/build.sh` builds the native CLI, the plugin and the provider.

The image keeps the `controller` and `download-server` commands with the same arguments, so the Helm chart does not change. It also keeps the prototype commands and the user commands `preview`, `evidence`, `replay` and `status`. The `internal/servicecmd` package dispatches these commands without a command framework. The user commands use the flag parsers of `internal/usercmd`.

The controller excludes interactive CLI functionality. The image does not contain a Konstapel command tree, completion code, a completion adapter, the native CLI or the kubectl plugin. The `internal/cli` package contains the command tree of the native CLI. Put the completion code of the native CLI there too. The service build must not import that package.

The controller binary is not free of Cobra. The metrics filter of controller-runtime links Cobra through Kubernetes libraries. The file `cmd/konstapel-service/testdata/cobra-paths.txt` records each import edge of that path. The owner approved this path, and a new path needs a review.

These checks enforce the boundary:

- `TestServiceBuildCobraPaths` lists the closure of the image build with `go list -deps` for linux/amd64. It fails on each edge to Cobra that the file does not record. It also fails on each recorded edge that the build does not have.
- `TestServiceBuildHasNoUserCLI` fails when the image build links a user CLI package or a completion package.
- `TestServiceExecutableMetadata` builds the image entry point as the image does. It reads the build information with `go version -m`. The main package must be `cmd/konstapel-service`, and Cobra must have the `go.mod` version.
- `TestServiceBuildHasNoAuthoring` and `TestServiceExecutableHasNoAuthoring` fail when the image build or the image executable contains a bundle authoring package (`internal/authorcmd`, `internal/bundle/scaffold`, `internal/bundle/importlock`, `internal/bundle/fixtures`, `internal/bundle/baseline`, `internal/bundle/oscalresolve`, `internal/bundle/projectbuild`, `internal/bundle/publish` or `internal/bundle/profilegen`). As a control, the tests find these packages in the native CLI. Each `bundle` command of the image fails and writes no file.
- `TestChartInvocationsKeepTheirFlags` makes sure that the image build defines each flag that the chart gives to `controller` and `download-server`.
- `task image:test` runs the two closure tests and `TestServiceBuildHasNoAuthoring`. It reads the build information of each Go executable in the image. It also checks the entrypoint, the `/usr/bin/konstapel` link, the version, the help of each command and the absence of completion files. It fails when the image or its SBOM contains an external authoring tool. These tools are a Kyverno CLI, an OSCAL CLI, a Java runtime and a Java archive.

Do not search the bytes of the image for "cobra". That search also finds the approved path. To review a new path, find the importer in the test output. Record the edge only after the owner approves it.

## Native archives

`task build -- archives` runs `scripts/package-archives.sh`. It builds the archives for linux and darwin, each for amd64 and arm64. The build uses `CGO_ENABLED=0` and the pinned Go of Devbox. It does not need a C toolchain or a runner of the target platform. A build is not evidence that a target runs. The [native smoke checks](#native-smoke-checks) run each archive on its own platform.

The archive `konstapel_<version>_<os>_<arch>.tar.gz` has one directory with the same name. The directory has `bin/konstapel`, `bin/kubectl-konstapel`, `bin/kubectl_complete-konstapel`, `share/konstapel/content`, `share/bash-completion/completions/konstapel`, `share/zsh/site-functions/_konstapel`, `LICENSE` and `NOTICE`.

The two completion scripts are the output of `konstapel completion bash` and `konstapel completion zsh`. The script builds one program for the host to write them, because they do not depend on the target. The adapter is the file `cmd/kubectl-konstapel/kubectl_complete-konstapel`.

The content tree is the vendored content with its `SHA256SUMS`. See [Installation layout](policy-preview.md#installation-layout-and-vendored-content). The `<version>` is the content of the `VERSION` file. The same commit gives the same archives.

The script checks each archive after it writes the archive. It checks these items:

- The file names and the permissions of the programs and the adapter.
- The completion scripts and the adapter, against their source.
- The content, against the repository and against `SHA256SUMS`.
- The version in both programs.

For the platform of the host, the script runs both programs. They must print the same version.

The script also writes `konstapel_<version>_checksums.txt`, with the SHA-256 of the four archives. The script does not make attestations. Only the release workflow makes them. See [Command-line archives](releases.md#command-line-archives).

## Native smoke checks

`scripts/native-smoke.sh` checks that an installed archive runs on the platform of the host. The script does not need Go, Devbox or kubectl for the `check` mode. It needs a POSIX shell, `tar` and a SHA-256 tool.

To check the archive of your host, run these commands:

```sh
devbox run -- task build -- archives
devbox run -- scripts/native-smoke.sh check
```

The first command writes the archives to `bin/archives`. The second command writes a frozen replay package, extracts the archive for your host, and runs the checks. To use an existing package, run `scripts/native-smoke.sh check ARCHIVE_DIR PACKAGE_DIR`. To write only the package, run `devbox run -- scripts/native-smoke.sh package /new/absolute/dir`. The package comes from the test `TestWriteReplaySmokePackage`, which exports the saved capture of `testdata/assessments/kyverno-1.19.2-background` with frozen evaluation inputs.

The check extracts the archive to a relocated prefix with a space in its name. It runs both programs with an empty `PATH`, a new `HOME`, no kubeconfig and a working directory outside the source tree. For this reason kubectl is absent. The check fails if any of these conditions is false:

- `konstapel version` and `kubectl-konstapel version` print the same text, and the text contains the content of `VERSION`.
- `kubectl-konstapel --help` lists `preview`, `evidence`, `replay`, `status` and `version`.
- `preview`, `evidence`, `replay` and `status` print a usage text for `-h` in both programs. The check does not use the exit status of `-h`.
- `kubectl-konstapel` rejects an unknown command.
- `kubectl-konstapel --help` does not list `completion` or `controller`.
- `konstapel --help` exits with status 0. It lists the user commands, `completion`, `controller` and `download-server`. `konstapel` rejects an unknown command with an error.
- In both programs, `evidence -h` exits with status 0. `evidence` without a command, with an unknown command, or `evidence status` without a name exits with status 1.
- `status` uses a kubeconfig with a closed local port as the API server. The overview, the binding view and the run view exit with status 1 and show `Query: INCOMPLETE`. The compact text does not show the read time, and the two programs print the same text.
- `status --verbose` shows the read time. `status --format json` writes an incomplete `KonstapelStatusReport`. `status --limit 0` exits with status 1.
- The packaged content in `share/konstapel/content` matches its `SHA256SUMS`.
- The archive has the Bash and Zsh scripts in the standard locations and the executable adapter. The scripts are the output of `konstapel completion bash` and `konstapel completion zsh`. The plugin has no `completion` command.
- The adapter and the plugin give the same completion for `status --format`. This is true when the adapter runs the plugin next to it with an empty `PATH`. It is also true when the adapter runs through a link in another directory, with the plugin in `PATH`.
- `konstapel __complete status --format ""` gives the same completion as the plugin, without a kubeconfig.
- `replay --package` exits with status 0 in both programs. The reports show `Recomputed` and `equivalent: true`, and the two reports are the same.
- `konstapel bundle --help` lists `init`, `lock`, `validate`, `test`, `build`, `push` and `profile`, and each of these commands prints a usage text for `-h`. `kubectl-konstapel --help` does not list `bundle`. The plugin rejects each `bundle` command as unknown and creates no project.
- With an empty `PATH`, `bundle test` names the Kyverno CLI 1.19.2 and `bundle validate` names `oscal-cli` 3.2.0. The commands do not download a tool.

The replay reads only the package. It does not read the packaged content. The content check shows that the archive has complete content at the relocated prefix. The preview commands that read the packaged content need a cluster. The Linux acceptance workflows run them (see below).

### Authoring workflow in the smoke check

The `check` mode runs the offline bundle authoring workflow when you set `KONSTAPEL_SMOKE_TOOL_PATH`. This variable is the `PATH` for the workflow. It must give `kyverno`, `oscal-cli`, a Java runtime for `oscal-cli` and `git`. Set `JAVA_HOME` if the Java runtime is not in that `PATH`. Without the variable, the script prints that the workflow did not run.

The workflow runs in a new directory outside the source tree with a new `HOME`. Each proxy variable and the kubeconfig name a closed local port. The workflow has these steps:

1. `bundle init` creates a project. `bundle lock` reports that the project needs no lock file.
2. `bundle validate` refuses the mapping placeholder. The script then replaces the placeholder and adds a `LICENSE` file.
3. `bundle validate` and `bundle test` pass. `bundle test` writes `test-result.json`.
4. The script commits the project to a new Git repository.
5. `bundle build` runs two times. The two builds must give the same manifest digest.
6. `bundle profile` writes a `ComplianceProfile` for that digest and the baseline `custom`.

To install the tools as the [bundle authoring documentation](policy-bundles.md#native-installation) describes, run `scripts/native-smoke.sh tools /new/absolute/dir`. The mode downloads the Kyverno CLI archive and the OSCAL CLI archive for the host platform. It compares each archive with its pinned SHA-256 and writes `bin/kyverno` and `bin/oscal-cli` in the directory. It does not install a Java runtime. The pins in the script must agree with `fixtures.KyvernoVersion`, `oscalresolve.SupportedVersion`, `docs/policy-bundles.md` and `nix/oscal-cli/flake.nix`. Go tests in `internal/bundle/fixtures` and `internal/bundle/oscalresolve` compare them.

To check the authoring commands of another installed prefix, run `scripts/native-smoke.sh authoring PREFIX`. The prefix must contain `bin/konstapel` and `bin/kubectl-konstapel`. The `nix` workflow uses this mode on the Nix package with the tools of the Devbox environment. Thus it also tests the authoring workflow with OpenJDK 21 of the `nix/oscal-cli` flake.

The `native-smoke` workflow runs the check on four runners. One Linux job builds the archives and the package with the pinned tools, and it uploads them as one workflow artifact. Each target job downloads the artifact, checks that the runner has the platform of the target, and runs `scripts/native-smoke.sh check`. Before the check, the job installs Azul Zulu 25 with `actions/setup-java` and the authoring tools with `scripts/native-smoke.sh tools`. The check then runs the authoring workflow. Only these setup steps download files.

The native smoke check used Eclipse Temurin 25 until 2026-12-24. On that date, the Adoptium API (`api.adoptium.net`) returned HTTP 403, and `actions/setup-java` could not install Temurin. Thus the check uses Azul Zulu 25 temporarily. The Java major version and the OSCAL CLI version do not change. [Issue #804](https://github.com/backend-bunny/Konstapel/issues/804) records the decision to keep or revert the change.

| Target | Runner label | Coverage |
| --- | --- | --- |
| `linux/amd64` | `ubuntu-26.04` | Native run |
| `linux/arm64` | `ubuntu-24.04-arm` | Native run |
| `darwin/amd64` | `macos-15-intel` | Native run |
| `darwin/arm64` | `macos-15` | Native run |

The runner labels are the labels of the GitHub-hosted runners at the time of writing. Change a label in `.github/workflows/native-smoke.yml` if GitHub retires it. A job fails if the runner platform differs from the target, so a wrong label cannot report a false pass.

The plugin flows that need a cluster run in the existing Linux acceptance groups, without a new cluster. `TestLivePolicyPreviewCLI` in the `bundles` group runs a no-op preview and an impact preview through `kubectl-konstapel`. It compares them with the standalone preview, and it checks the same documented reads. `TestLiveSupportingEvidenceAcceptance` in the `assessments` group reads a registered evidence record through `kubectl-konstapel evidence status`. These tests build the plugin with `go build` and call it by path. They do not use a real kubectl. `TestLiveStatusCLI` in the `assessments` group runs `status` through the standalone program, through `kubectl-konstapel` and through a real `kubectl konstapel`. The callers use the tokens of two ServiceAccounts with the documented status reader roles. The test compares the exit status, the output and the requests of the three programs.

## Nix package

The `flake.nix` file builds the `konstapel` and `kubectl-konstapel` programs as one Nix package. The package has the same layout as a native archive: `bin/konstapel`, `bin/kubectl-konstapel`, `bin/kubectl_complete-konstapel`, `share/konstapel/content` and the completion scripts.

`installShellCompletion` installs the scripts in `share/bash-completion/completions/konstapel.bash` and `share/zsh/site-functions/_konstapel`.

The loader of `bash-completion` also finds the name `konstapel.bash`. For the activation, see [Shell completion](policy-preview.md#shell-completion). The build verifies the content against `SHA256SUMS` before it installs the content. The package is for users of Nix and NixOS. Development and `task check` use Devbox and Task, and they do not use the flake. The package build does not run the tests. `task check` runs them.

The package contains the bundle authoring commands in `konstapel` and not in `kubectl-konstapel`. It does not contain the external authoring tools. The `nix` workflow runs `scripts/native-smoke.sh authoring` on the built package (refer to [Authoring workflow in the smoke check](#authoring-workflow-in-the-smoke-check)).

The `nix` workflow runs only on x86_64 Linux. `flake.nix` declares outputs for aarch64-linux, x86_64-darwin and aarch64-darwin, but no CI job builds or tests them. The `nix/oscal-cli` flake has no x86_64-darwin output. Thus the Nix package is verified only on x86_64 Linux. The [native smoke checks](#native-smoke-checks) test the native archives and not the Nix package.

To build the package, run `nix build github:backend-bunny/Konstapel`. The flake also gives the overlay `overlays.default`, which adds `konstapel` to `pkgs`.

The `vendorHash` value in `flake.nix` must agree with `go.sum`. The `nix` workflow builds the package and checks the hash. A stale hash gives a warning with the new hash, but it does not fail the workflow. After `main` receives a change to `go.mod` or `go.sum`, the `nix-vendor-hash` workflow opens the PR `chore/nix-vendor-hash` with the new hash. To write the new hash in your own PR, run `sh scripts/nix/vendor-hash.sh --write`.

## Documentation lint

The published documentation follows a writing rule. The rule is in the section "Documentation style" of `AGENTS.md`. It is a summary of the rules of ASD-STE100 Simplified Technical English and some project conventions. It is not the text of the specification. The project has not checked the summary against the official text. The official specification and dictionary are the authority.

The published documentation is `README.md`, `vision.md`, `ARCHITECTURE.md` and the Markdown files in `site/publish-allowlist.txt`. The rule applies to every new or changed sentence in these files.

The summary has these rules:

- Write short sentences. Use at most 20 words in a procedural sentence and 25 words in a descriptive sentence.
- Use at most six sentences in a paragraph.
- Write instructions in the active voice, with one instruction in each sentence.
- Do not use the semicolon. Write two sentences.
- Use one term for one thing. Use the terms of `docs/glossary.md`.
- Do not use contractions. This is a project convention and not a rule of ASD-STE100.

### Run the lint

Run `devbox run -- python3 scripts/docs-lint/docs_lint.py` to report the findings of all in-scope files. Add file names to check only those files. The report mode always exits with code 0. A finding is a warning for a reviewer.

The lint calls a vendored structural linter and adds checks for the 20-word limit, the six-sentence limit and contractions. It removes generated blocks before the check. Each finding is hard or advisory. Passive voice and present perfect are advisory, because they are heuristics. All other findings are hard.

### Strict mode

Run `devbox run -- python3 scripts/docs-lint/docs_lint.py --strict scripts/docs-lint/exceptions.json` to check all in-scope files. Add `--base REV` to check only the files that changed since `REV`. The command exits with code 1 in these cases:

- A hard finding has no recorded exception.
- A recorded exception does not match its findings exactly. This is a stale exception.
- An entry of the exceptions file is malformed.

Advisory findings never fail the check. The `checks` job in `.github/workflows/test.yml` runs strict mode on every pull request, for the in-scope files that the pull request changes. If the job cannot compute the diff, it checks all in-scope files. The check is not part of `task check`, because `publish.yml` runs that task.

### Add an exception

First, fix the text. Add an exception only when a change of the text would change the technical meaning. Examples are a table cell that a test reads, a quotation, a status notice and a fixed technical name.

To add an exception, edit `scripts/docs-lint/exceptions.json`:

1. Add a reason to `reasons`. The reason states why the text cannot follow the rule.
2. Add an entry to `exceptions`. Set `file`, `rule` and `line_starts_with`. The value of `line_starts_with` is the start of the source line, up to 70 characters.
3. Set `count` to the number of findings of the rule on lines that start with that text.
4. Set `reason` to the key of the reason.
5. Run strict mode again.

When you fix a finding, remove or lower its exception. Strict mode fails until you do. An entry survives edits of other lines, because it names the start of a line and not a line number.

### Limits

The lint checks measurable rules only. It does not check the approved words, the one meaning of a word, or the meaning of a text. It checks words against a word list only when a maintainer sets the environment variable `STE_WORDLIST` to a local list. The project does not commit the list. Every report says whether this check ran.

A report without findings is not proof of ASD-STE100 compliance. A reviewer must use the official specification and dictionary.

## Dependency ownership and Renovate

| Input | Source of truth |
| --- | --- |
| Development tools | `devbox.json` and `devbox.lock` |
| Go modules and required compiler version | `go.mod` and `go.sum`, with the matching Devbox Go pin |
| Kyverno chart version/checksum and test images | `scripts/runtime.env` |
| Trivy Operator chart, operator and scanner pins and the Trivy fixture workload images | `scripts/runtime.env`. Fixtures are recaptured with `scripts/capture-trivy-fixtures.sh` (`testdata/trivy-operator`). Its `correlation`, `scanner-behavior`, `evaluation-time` and `attribution` scenarios write the subdirectories of the same names. |
| Grafana, k8s-sidecar and Grafana Operator pins, and the vendored `GrafanaDashboard` CRD | `scripts/runtime.env`, and `scripts/fetch-grafana-operator.sh --refresh` for the CRD in `testdata/charts/grafana-operator` |
| GitHub Actions and CI Devbox version | `.github/`, with the matching Devbox schema version |
| Documentation site (Docusaurus, LikeC4, React) | `site/package.json` exact pins and `site/package-lock.json`, with the Devbox Node pin |
| Reviewed policy/NIST content and provenance | `content/` and its checksums |
| Previously observed validation versions | `docs/integration/versions.json` and other historical evidence |
| Image runtime APKs | `apko.yaml` and `apko.lock.json`, refreshed through reviewed PRs |
| Application releases | `VERSION`, `melange.yaml` and `CHANGELOG.md`, managed by release-please |

Renovate uses its Go, Devbox, GitHub Actions and npm managers. It also uses custom extraction for the runtime chart and checksum, the images that are pinned by digest, and the Devbox installer and schema version.

Renovate groups Go modules, the Kubernetes Go modules, the Go toolchain, development tools and Actions separately. The Kubernetes group contains the `k8s.io` modules, `sigs.k8s.io/controller-runtime` and the `sigs.k8s.io` libraries that the `k8s.io` modules pin. These modules must move together. When a Kubernetes update fails, the other Go updates can continue.

The npm manager of Renovate covers only `site/`. It updates `package.json` and the lockfile together in three groups, and it opens major updates as separate PRs. The three groups are the Docusaurus packages (which must share a version), LikeC4 with React and React DOM, and other minor and patch updates. A peer dependency couples LikeC4, React and React DOM.

Every update PR, like any PR, builds the site and checks its links in the `checks` job. `task deps:check` fails when a manifest pin and the lockfile disagree or when a pin is a range. Some updates need a release from the Dependency Dashboard before Renovate opens their update PRs. These are the updates of C2P integration, the Kyverno runtime, the Trivy Operator runtime and the Kubernetes test environment. All updates need review. Automerge is disabled. Lockfile maintenance runs weekly before 06:00 Monday, Europe/Stockholm.

The Bash pin needs manual updates at this time. The Devbox manager of Renovate rejects versions such as `5.3p20` during extraction. Update that pin with `devbox update` and commit the regenerated lockfile. The other tools use automated update PRs.

The cert-manager chart that the `charts` acceptance group uses for the default TLS mode of the runtime chart is pinned the same way. The pin is a version and an archive checksum in `scripts/runtime.env`. `scripts/fetch-chart.sh cert-manager` fetches the chart. `task deps:check` verifies the pin. Renovate updates the version and the checksum together.

The chart tests validate the rendered `ServiceMonitor` and `PrometheusRule` objects against the CRDs of a Prometheus Operator release. `KONSTAPEL_PROMETHEUS_OPERATOR_VERSION` pins that release, and `scripts/runtime.env` has a checksum of the vendored CRDs (`testdata/charts/prometheus-operator`). Renovate proposes the version. `scripts/fetch-operator-crds.sh --refresh` renews the files and prints the checksum. `task deps:check` fails until they agree.

The Grafana Operator release uses the same method. The pin is `KONSTAPEL_GRAFANA_OPERATOR_VERSION`, with checksums of the release asset, the vendored `GrafanaDashboard` CRD and the install manifest. Renovate proposes the version. Run `scripts/fetch-grafana-operator.sh --refresh` to renew the CRD file and print the new checksums. `task deps:check` fails until they agree. The Grafana and k8s-sidecar images each have a tag and a digest pin. A chart test checks that the vendored CRD still supports the dashboard delivery fields.

Kyverno chart and CLI updates are grouped. `task deps:check` verifies the actual `appVersion` of the chart against the CLI pin, and it verifies the chart archive checksum. Resolve update failures with compatible pins. Do not disable the check. Runtime or C2P updates also require all `acceptance-live (<group>)` and `acceptance` jobs before merge. A local `task acceptance` run provides useful evidence, but it does not replace the required CI gate. The `checks` job alone does not prove live compatibility.

### Renovate rules for the Sigstore test stack

The `KONSTAPEL_SIGSTORE_*_IMAGE` pins in `scripts/runtime.env` have extra rules in `renovate.json`. Patch and minor updates of nginx, PostgreSQL 17, Fulcio, the timestamp server and Rekor remain allowed.

- Rekor (`ghcr.io/sigstore/rekor/rekor-server`) is limited to `v1.x`. Upstream publishes bogus `v99.x` test tags.
- PostgreSQL (`docker.io/library/postgres`) is limited to `17.x-alpine`. The stack keeps PGDATA on tmpfs, and it was verified on 17. PostgreSQL 18 changed the data directory layout. To raise the major version, change the pin and the `allowedVersions` rule together. Then run the opt-in stack suite again (`KONSTAPEL_SIGSTORE_STACK=1`, registry-compat).
- The Trillian log server and signer images have updates disabled. `deps:check` requires their tag to equal the `github.com/google/trillian` version in `go.sum`, because the suite loads the PostgreSQL schema of that module. The module is transitive (it is not in `go.mod`), so Renovate cannot group it with the images. To bump the version, do these steps:
  1. Update the module version (for example `go get github.com/google/trillian@<v>` or through the dependency that requires it).
  2. Set both image tags and digests to that version.
  3. Run `task deps:check`.
  4. Run the opt-in stack suite.

### Temporary Go toolchain holds

The package index of Devbox stops at Go 1.27.3 at this time. The go-licenses package must use a Go 1.27 toolchain. The `crypto/mldsa` package is in the standard library of Go 1.27 only.

The `devbox.json` file pins go-licenses to the nixpkgs revision `9de57ddbd4f8f6001f08020a2db0187e2e499888` with a flake reference. A version pin alone does not pin the build. A later nixpkgs revision builds go-licenses 2.0.1 without the wrapper that exports `GOROOT`. The tool then does not find the Go 1.27.3 standard library of the `go` package. The `go-licenses report` command fails with "Package errors does not have module info", and `image:build` fails. Renovate lock maintenance caused this failure in pull request 605.

Keep the flake reference of go-licenses. The `GOROOT` that the wrapper exports must name a Go 1.27 store path. Renovate does not update a flake reference, so move the revision by hand. Choose a revision where `task image:build` passes. Then run `devbox update` and run `task image:build` again. Remove the flake reference and return to `go-licenses@<version>` only after both steps pass with the unpinned package. 

Rules in `renovate.json` still stop Renovate from opening PRs that did not yet pass `task check` and `task image:build`:

- The `go.mod` directive and the `go@` pin of `devbox.json` (one "Go toolchain" group) are held below 1.27.4.
- `golang.org/x/crypto` is held below 0.58.0 (`ssh/mldsa.go` imports `crypto/mldsa`), and `github.com/sigstore/sigstore` is held below 1.11.0 (its `pkg/cryptoutils` imports `crypto/mldsa`). `golang.org/x/net` is held below 0.61.0, and `github.com/prometheus/common` is held below 0.74.0 (they require x/crypto 0.58 or newer). The Go 1.26 build of go-licenses failed to load these packages, so `image:build` failed. With the Go 1.27.3 build, it passes for x/crypto 0.58.0.
- `github.com/sigstore/sigstore-go` is held below 1.4.0, with its coupled `rekor` (up to 1.5.3), `rekor-tiles/v2` (below 2.4.0) and `timestamp-authority/v2` (below 2.2.0). sigstore-go 1.4.0 requires rekor 1.5.5, which requires Trillian 1.8.0. At the same time, `task deps:check` pins both Trillian images to the version in `go.sum`.

The holds of x/crypto, sigstore/sigstore, x/net and prometheus/common no longer wait for Go 1.27.4. Lift them with steps 2 and 4. The hold of the Go directive waits for Devbox to index Go 1.27.4 (step 1). The hold of the sigstore-go set waits for Trillian 1.8.0 (step 3):

1. Set `go@1.27.4` in `devbox.json`. Regenerate `devbox.lock` with Devbox. Set the `go.mod` directive.
2. Bump the held set together. Use x/crypto 0.59.0 or newer, sigstore/sigstore 1.11.x, prometheus/common 0.74.0, x/net 0.62.0 and its x/sys, x/term and x/text. Then run `go mod tidy`.
3. Bump sigstore-go 1.4.0 with rekor 1.5.5, rekor-tiles 2.4.0 and timestamp-authority 2.2.0. Move both Trillian images (tag and digest in `scripts/runtime.env`) to Trillian 1.8.0. Run the opt-in Sigstore stack suite and the live acceptance groups.
4. Run `task check`, `task image:build` and `task image:test`. Then remove the holds from `renovate.json` and from this section.

### Kubernetes Go module hold

A rule in `renovate.json` holds the `k8s.io` staging modules below v0.38.0. These modules have the Kubernetes minor version, for example `k8s.io/api`, `k8s.io/apimachinery`, `k8s.io/apiserver`, `k8s.io/client-go` and `k8s.io/apiextensions-apiserver`. A second rule holds `sigs.k8s.io/controller-runtime` below v0.26.0. The `k8s.io/klog`, `k8s.io/utils` and `k8s.io/kube-openapi` modules have their own version series, and the rule does not hold them.

These are the reasons for the hold:

- Each minor version of controller-runtime supports one minor version of the `k8s.io` modules. The [compatibility table of controller-runtime](https://github.com/kubernetes-sigs/controller-runtime#compatibility) gives v0.25 for `k8s.io` v0.37 and v0.26 for `k8s.io` v0.38.
- On 2026-12-18, the latest controller-runtime release is v0.25.3. Its `go.mod` file uses `k8s.io` v0.37.0. No v0.26 release is available.
- The runtime pin is the Kyverno chart 3.9.2 with Kyverno v1.19.2. Kyverno v1.19.2 uses `k8s.io` v0.36.3 and controller-runtime v0.24.1. Kyverno v1.20.0 uses `k8s.io` v0.37.1 and controller-runtime v0.25.2. No Kyverno release uses `k8s.io` v0.38.
- With `k8s.io` v0.38.0, `go vet` fails in `api/v1alpha1/binding_scan_test.go` (Renovate pull request 680). A change to the test helper for the `NamedExpressionAccessor` interface alone does not show that the modules are compatible.

Examine the hold again when controller-runtime releases a v0.26 version that uses `k8s.io` v0.38. Then do these steps:

1. Examine the `go.mod` file of that controller-runtime release and of the Kyverno release that the runtime pin uses.
2. Remove the two hold rules from `renovate.json`. Renovate then opens one pull request for the Kubernetes group.
3. Make sure that the pull request moves all `k8s.io` staging modules and controller-runtime together.
4. Change the test helpers to the new interfaces. Do not remove or weaken a test.
5. Run `task check`.
6. Run all `acceptance-live (<group>)` jobs and the `acceptance` job in CI before merge.
7. Remove this section.

Renovate excludes vendored content, historical evidence and OpenSpec artifacts. Refresh policies, mappings and NIST content through their reviewed content-update workflow, with new provenance and checksums and the relevant assessments. Do not rewrite old validation results to describe a new dependency version.

The Renovate GitHub App (or an existing self-hosted Renovate installation) must be enabled for this repository to open update PRs. The checked-in configuration does not install the App and does not grant it repository permissions. You can run an extraction-only check locally without publishing changes:

```sh
devbox run -- renovate --platform=local --dry-run=extract
```
