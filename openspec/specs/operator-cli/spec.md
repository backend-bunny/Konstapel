# operator-cli Specification

## Purpose

Provide compatible Konstapel user commands for automation and interactive Kubernetes operators, with portable native installation.

## Requirements

### Requirement: Additive kubectl entry point

Konstapel SHALL provide `kubectl-konstapel` for invocation as `kubectl konstapel`. The plugin SHALL expose `preview`, `evidence`, `replay` and `status`, including existing evidence subcommands. The standalone CLI SHALL retain these commands without requiring kubectl, a container runtime or a source checkout.

#### Scenario: Operator invokes the plugin

- **WHEN** an installed `kubectl-konstapel` executable is on PATH and the operator invokes `kubectl konstapel evidence status NAME`
- **THEN** kubectl launches the evidence status command

#### Scenario: CI uses the standalone CLI

- **WHEN** CI invokes `konstapel preview` with valid arguments and kubectl is absent
- **THEN** preview executes without attempting to launch kubectl

### Requirement: Compatible command behavior

Both entry points SHALL preserve existing command flags, defaults other than portable content discovery and compact status text, machine-readable output schemas, exit codes and cancellation semantics. Equivalent inputs and observations SHALL produce equivalent results. Usage text SHALL name the invoked entry point. Machine-readable stdout MUST NOT include banners or operational logs.

#### Scenario: Preview finds impacts

- **WHEN** either entry point completes a preview with impacts and `--fail-on-impact`
- **THEN** it exits 2 and reports the same impact semantics
- **AND** an incomplete preview instead exits 1

#### Scenario: Existing output flags retain their meanings

- **WHEN** a caller uses preview `-o report.json --format json` or evidence status `-o json`
- **THEN** preview writes to the named file and evidence status selects JSON output under both entry points

#### Scenario: Replay cannot re-evaluate

- **WHEN** either replay entry point encounters a valid package for which re-evaluation is unavailable
- **THEN** it preserves exit 2 and the existing diagnostic semantics without reading the cluster or registry

### Requirement: Plugin command boundary

The plugin SHALL reject controller, download-server, prototype and unknown commands before service or provider startup. Root and command help SHALL describe the supported surface without cluster access. Existing standalone service commands SHALL remain available.

#### Scenario: Unsupported plugin command

- **WHEN** a user invokes `kubectl konstapel controller` or an unknown command
- **THEN** the plugin returns a nonzero exit with supported-command guidance and starts no controller, server or provider process

### Requirement: Caller authority remains unchanged

The plugin SHALL use the same caller kubeconfig selection and command-specific authorization as the standalone CLI. It MUST NOT inherit controller credentials, add RBAC, or treat kubectl invocation as authorization. Evidence transfer service credentials SHALL remain separate from Kubernetes API credentials. Cluster-scoped attachments SHALL remain cluster-scoped.

#### Scenario: Explicit context selection

- **WHEN** the caller passes `--context` and `--kubeconfig` to a supported cluster command after its command name
- **THEN** the command uses the selected caller credentials, and preview remains read-only with no in-cluster fallback

#### Scenario: Invalid explicit selection never switches credentials

- **WHEN** the caller passes an invalid `--kubeconfig`, an invalid `KUBECONFIG` or an unknown `--context` to `preview`, `status` or `evidence`
- **THEN** the command fails before any request and does not use the in-cluster ServiceAccount, and the result is the same through the standalone, plugin and kubectl invocations

#### Scenario: Metadata access does not permit document access

- **WHEN** a caller can read attachment metadata but lacks document-transfer authorization
- **THEN** plugin upload or download fails under the same checks as standalone execution without exposing credentials or document bytes

### Requirement: Portable native distribution

Release distribution SHALL provide archives for Linux and macOS on amd64 and arm64. Each archive SHALL supply both executable entry points, matching version identification and required vendored preview content. Installation SHALL work without a repository checkout. Release assets SHALL have verifiable checksums and authenticated provenance tied to the release source.

#### Scenario: Relocated archive installation

- **WHEN** an operator extracts a supported archive into a user-owned directory and follows its installation instructions
- **THEN** both entry points locate the matching vendored content without `/usr/share/konstapel/content` or a source checkout

#### Scenario: Verify release artifacts

- **WHEN** a user follows the documented verification procedure
- **THEN** the user can verify archive integrity and its authenticated association with the selected release source

### Requirement: Content resolution preserves trust

An explicit `--content-root` SHALL take precedence over packaged content discovery. Invalid explicit content MUST NOT silently fall back to another source. Packaged content SHALL retain the existing checksum and bundle-verification rules. Portable discovery MUST NOT change controller content defaults or bypass OCI source trust.

#### Scenario: Content is missing or corrupt

- **WHEN** required preview content is missing or fails verification
- **THEN** preview fails with an actionable diagnostic instead of using unverified content or reporting a complete result

### Requirement: Installation and automation guidance

Documentation SHALL cover supported platforms, verification, installation and removal, plugin discovery, standalone CI usage, context flags and evidence-service authentication. It SHALL distinguish offline replay from cluster commands and explain existing output-flag differences. Windows and Krew SHALL NOT be advertised as supported delivery paths in this version.

#### Scenario: User follows CI and interactive examples

- **WHEN** a user follows the documented standalone CI or kubectl example
- **THEN** each uses supported syntax and describes the same command outcome and exit-code contract

### Requirement: Read-only status commands

Both entry points SHALL provide `status` for a binding overview, `status binding NAME` for binding detail, and `status run NAME` for run detail. They SHALL read recorded Kubernetes state with caller credentials and bounded requests, without mutating resources, initiating assessments, contacting providers or downloading evidence documents.

#### Scenario: Binding overview

- **WHEN** a caller successfully lists bindings through `status`
- **THEN** the report shows each binding's recorded resolution, engine readiness and current evidence availability
- **AND** an empty list says no bindings rather than asserting compliance

#### Scenario: Named resource access

- **WHEN** a caller can get a named binding or run but cannot list its resource type
- **THEN** the corresponding named status command uses get access without requiring a list

### Requirement: Current evidence remains distinct from history

Status SHALL distinguish configuration readiness, current evidence, historical assessment results, scan state and publication. It MUST NOT infer compliance from EngineReady or successful publication. Missing or unusable current evidence SHALL remain unavailable, with no fabricated zero counts or fallback to older successful runs.

#### Scenario: Historical pass with expired current evidence

- **WHEN** a binding's historical run passed but its current basis is Expired, Changed, Unusable, Unknown or NoAssessment
- **THEN** binding status reports the recorded current limitation and keeps any accessible run results explicitly historical

#### Scenario: Recorded expiry passed before reconciliation

- **WHEN** the query time exceeds a recorded evidence expiry while controller status still reports usable evidence
- **THEN** status shows the recorded state and an elapsed-expiry warning separately without presenting the evidence as currently valid or recomputing outcomes

#### Scenario: Run detail

- **WHEN** a caller requests a run with incomplete evidence, a cancelled scan and successful publication
- **THEN** the output shows each state independently and does not equate publication success with complete evidence

### Requirement: Status references preserve resource identity

Binding detail SHALL follow only recorded latest-run and current-basis references, checking UID and binding identity. Missing, replaced or inaccessible referenced resources SHALL be explicit errors. Status SHALL retain observation time in JSON and verbose text, and show stale observed-generation conditions in all output modes without claiming an atomic cluster snapshot.

#### Scenario: A referenced run is replaced

- **WHEN** the run name resolves to a UID different from the binding's recorded reference
- **THEN** status marks that reference unresolved and does not display the replacement as the binding's historical or current basis

### Requirement: Status output and exit contract

Status SHALL default to text and support versioned JSON through `--format json`, with deterministic ordering for identical observations, explicit completeness and errors. A completed query SHALL exit 0 regardless of reported compliance state. Invalid input, required read failure, timeout or output failure SHALL exit 1. JSON stdout MUST contain no operational logs.

#### Scenario: A complete query reports failures

- **WHEN** all required reads succeed and recorded evidence contains failed checks
- **THEN** status exits 0 and exposes those failures in text or JSON without treating exit 0 as a compliance verdict

#### Scenario: Partial authorization

- **WHEN** the binding can be read but a referenced run is forbidden
- **THEN** status exits 1 with an incomplete report, retaining authorized information and an access error without treating the denied run as absent or healthy

### Requirement: Compact default status text

Default status text SHALL use a binding overview table or a concise named-resource summary. It SHALL distinguish readiness, current evidence and historical results, show relevant limitations once, and omit routine query-success footers and repeated explanatory disclaimers. Unknown, stale, incomplete and inaccessible evidence MUST remain visible. Unavailable counts MUST NOT render as healthy zeroes.

#### Scenario: Incomplete binding with no attributable evidence

- **WHEN** binding status has zero attributable observations and a historical incomplete run
- **THEN** default text shows readiness, current evidence counts, one explanation that outcomes are unavailable, and a compact historical run summary
- **AND** it does not recursively print full run diagnostics or repeat the same limitation as multiple warnings

#### Scenario: Output is redirected

- **WHEN** status text is redirected to a file or rendered without color
- **THEN** headings, states and errors remain understandable without terminal styling

### Requirement: Verbose diagnostics preserve full information

Status SHALL accept `--verbose` to expose diagnostic text including recorded identities, timestamps, revisions, conditions and publication details. Compact and verbose output SHALL use the same reads and exit semantics. `--format json` SHALL retain its existing schema and full information regardless of `--verbose`.

#### Scenario: JSON compatibility

- **WHEN** the same captured report is rendered as JSON with or without `--verbose`
- **THEN** the JSON result is identical and contains no presentation-only banners

### Requirement: Standalone and kubectl shell completion

Native CLI installations SHALL support Bash and Zsh completion for standalone and actual kubectl plugin invocations. Completion SHALL cover commands, flags, finite flag values, kubeconfig contexts and status binding/run names. Native archives and Nix packages SHALL include the required scripts and plugin completion adapter, with documented activation steps.

#### Scenario: Plugin completion after installation

- **WHEN** a user installs the package, activates documented shell and kubectl completion, and completes `kubectl konstapel status ` in Bash or Zsh
- **THEN** supported status operands are offered through kubectl's plugin completion integration

#### Scenario: Standalone completion without a cluster

- **WHEN** a user completes commands, flags or local context names with no reachable cluster
- **THEN** completion works from local information without API requests

### Requirement: Resource completion respects caller authority

Binding/run name completion SHALL use bounded read-only requests with the selected caller credentials and no in-cluster fallback. Failed or forbidden lists SHALL return no resource candidates without exposing protected data or escalating privileges. Manual named commands SHALL remain usable without list permission. Completion MUST NOT initiate assessments, mutate resources or disclose credential values.

#### Scenario: Named get without list authority

- **WHEN** a caller lacks list permission but can get a specific binding
- **THEN** completion supplies no binding candidates while manually entering that binding still permits the authorized status query

### Requirement: Controller builds exclude interactive CLI functionality

Production controller builds and runtime images SHALL exclude Konstapel interactive command trees, completion code, completion adapters and Cobra-linked user CLI executables. Completion code and adapters SHALL remain in user CLI distributions. The separation MUST preserve deployed controller and download-server invocation, flags and runtime behavior. Build and image validation SHALL enforce the boundary.

#### Scenario: Interactive CLI dependency is introduced

- **WHEN** the native CLI adopts Cobra for help or completion
- **THEN** production service dependency inspection and built-image validation show no Konstapel command tree, completion code, completion adapter or user CLI executable in the service build or image, while controller and download-server startup checks pass

### Requirement: Service build Cobra linkage is reviewed

The production service build MAY link Cobra only through the reviewed Kubernetes library path that controller-runtime's metrics authentication and authorization filter requires. Build validation SHALL record every import edge of that path. It SHALL fail when Cobra enters the service build through an unrecorded edge, until that edge is reviewed.

#### Scenario: A new path to Cobra enters the service build

- **WHEN** a code change or dependency update adds an import edge by which Cobra enters the production service build
- **THEN** build validation fails until the edge is reviewed and recorded

#### Scenario: Shipped Cobra metadata

- **WHEN** the image's service executable records the Cobra module in its build information
- **THEN** image validation accepts it only at the go.mod version, in the service executable, and only while the recorded path passes the dependency check
