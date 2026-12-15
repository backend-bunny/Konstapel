# External provider quickstart: a reporting provider

This walkthrough builds and runs a small synthetic *reporting* provider from
an independent Go module. It uses only the public protocol types
(`pkg/providerapi/v1`) and the authoring kit (`pkg/providerkit`). It talks to
a stand-in host over mutual TLS. The
[protocol reference](external-provider-protocol.md) describes the wire
contract.

**Scope.** This is a local demonstration of the protocol. It does not
install anything in a cluster, register a provider or run a real
assessment. The runtime chart can enable the client of the controller, which
probes registrations. [External assessment
providers](../charts.md#external-assessment-providers) explains TLS, roles
and platform installation. But no assessment run uses an external provider
yet.

The same code also runs in a cluster as a source worker and a
credential-free evaluator. The [reference provider
chart](external-provider-chart.md) installs them. Run integration and the
full authoring guide with conformance, packaging and replay are later tasks
of
[`add-external-assessment-providers`](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/tasks.md).
The example provider is not supported. This walkthrough reads no real
evidence source. In the chart, the worker reads Namespace labels.

`task test` runs every command on this page
(`scripts/examples/external-provider.sh`). The script fails if this page does
not quote one of the commands that the script runs.

## The example module

[`examples/external-provider/reporting`](../../examples/external-provider/reporting)
is its own Go module (`example.com/konstapel-reporting`). It has its own
`go.mod` and `go.sum`:

| Path | What it is |
| --- | --- |
| `provider/` | The provider. `Description()` is its `Describe` response: `example-reporting/v1`, protocol revision 2, evaluator 1, payload 1, capabilities Collect and Evaluate, check kind `reporting.example.test/v1/RequiredLabel`, and a 256-byte chunk limit. Because of the limit, even a small payload travels in several chunks. `Provider` implements the `Collector`, `Results` and `Evaluator` of the kit over a fixed in-memory source. `Serve` runs the protocol port over mutual TLS. The probes use a separate port. |
| `host/` | A stand-in for the Konstapel host. Through `providerkit.Client` it runs Describe, then Collect, then ReadResult, then Acknowledge at the source endpoint, then Evaluate at the evaluator endpoint. Each call has its own deadline. The single process of the quickstart is both endpoints. The options `-evaluator-addr` and `-evaluator-server-name` point `reporting-host` at a separate evaluator. |
| `certs/` | Throwaway CA, server and host certificates. The commands generate them at run time. |
| `cmd/quickstart-certs`, `cmd/reporting-provider`, `cmd/reporting-host` | The three commands that this page uses. `reporting-provider` runs the combined process by default. `-role worker` and `-role evaluator` are the two deployments of the [reference chart](external-provider-chart.md). |
| `provider/kubernetes.go`, `provider/roles.go` | The Kubernetes Namespace source of the worker and the split between worker and evaluator. `Forward` sends each evaluation to the evaluator. |
| `chart/`, `image/` | The [reference provider chart](external-provider-chart.md) and the melange and apko recipe of its image. |
| `imports_test.go` | Fails if the module depends, directly or transitively, on a Konstapel package other than `pkg/providerapi/v1`, `pkg/providerkit` and the conformance suite `pkg/providerkit/conformance`. Anything under `internal/` or `api/` is a particular case of this. |
| `provider/conformance_test.go` | Runs the reusable [conformance suite](#run-the-conformance-suite) against the provider. It also runs the mutation catalogue of the suite against deliberately broken copies of the provider. |
| `scan/conformance_test.go` | Runs the [scan section](#scan-providers) of the suite against the scan worker over a fake cluster. It also runs the scan mutation catalogue against deliberately broken copies of the worker. |
| `host/host_test.go` | Runs the same assessment in process. It checks that the provider refuses a wrong server name, an unauthorized host identity, a call without a deadline and an incompatible evaluator version. |

Its `go.mod` has
`replace github.com/backend-bunny/Konstapel => ../../..`. Thus it builds from
this checkout and does not fetch Konstapel. An author outside the repository
removes the `replace` and requires a published Konstapel module version
instead.

The synthetic source holds the namespaces `team-a` (labeled `owner=alice`)
and `team-b` (unlabeled). The frozen scope of the host is `team-a`, `team-b`
and `team-c`. Its one check, `namespace-owner`, requires an `owner` label.

## Run it

Run these commands from the repository root, inside the Devbox environment
(`devbox shell`, or direnv). Without direnv, add `devbox run --` before each
`go` command and run it from the root.

1. Build the three commands into a scratch directory:

   ```sh
   cd examples/external-provider/reporting
   work=$(mktemp -d)
   go build -mod=readonly -o "$work/" ./cmd/...
   ```

2. Generate throwaway mutual TLS material. It is one private CA, a
   provider certificate for `reporting.provider.example.test` and a host
   certificate for `host.konstapel.example.test`. The provider certificate and the host certificate each have
   exactly one DNS SAN. The directory of each side has `tls.crt`, `tls.key` and
   `ca.crt`, the layout of a `kubernetes.io/tls` Secret. The command writes
   the keys only to the scratch directory. Do not commit them:

   ```sh
   "$work/quickstart-certs" -out "$work/tls"
   ```

   ```text
   wrote /tmp/tmp.XXXX/tls/server (reporting.provider.example.test) and /tmp/tmp.XXXX/tls/host (host.konstapel.example.test), valid 24h
   ```

3. Start the provider. It serves the protocol on `127.0.0.1:18443`. It
   authorizes only the host identity `host.konstapel.example.test`. To change
   the identity, use `-authorized-hosts`. The probes run on
   `127.0.0.1:18444`. The protocol port admits only authenticated calls with
   a deadline, and probes are not such calls. The provider reads its
   certificate files again every 10 seconds. Thus it uses rotated files
   without a restart:

   ```sh
   "$work/reporting-provider" -tls-dir "$work/tls/server" &
   curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:18444/readyz
   ```

   ```text
   reporting-provider: … health probes on http://127.0.0.1:18444
   reporting-provider: … serving example-reporting/v1 on 127.0.0.1:18443 for [host.konstapel.example.test]
   ready
   ```

4. Run the host. It requires the certificate of the provider to name
   `reporting.provider.example.test`, for each address that it dials:

   ```sh
   "$work/reporting-host" -tls-dir "$work/tls/host"
   ```

   ```text
   describe: example-reporting/v1 protocol=[2] evaluator=1 payload=write 1 read [1] capabilities=[CAPABILITY_COLLECT CAPABILITY_EVALUATE]
   negotiated limits: max_result_bytes=1048576 max_chunk_bytes=256 max_observations=1000
   collect: result result-…, 557 bytes, sha256:…
   read result: 557 bytes verified in chunks of at most 256: 2 evidence items, 1 limitations
     limitation: namespace team-c is not in the synthetic source
   acknowledge: provider may release result-…
   evaluate: 3 observations, 0 stale scopes
     team-a namespace-owner: EVIDENCE_STATE_ATTRIBUTABLE OUTCOME_PASS (raw "present")
     team-b namespace-owner: EVIDENCE_STATE_ATTRIBUTABLE OUTCOME_FAIL (raw "absent")
     team-c namespace-owner: EVIDENCE_STATE_MISSING -
   ```

   The host collects for a frozen inventory. Each scope namespace is a
   subject that expects the `namespace-owner` check
   ([inventory](external-provider-protocol.md#inventory)). The result is a
   `CollectionResult`. It attributes one evidence item to each namespace that
   the source has. The negotiated chunk bound is the stricter 256 bytes of
   the provider. It is not the 1 MiB default of the kit.

   `team-c` is missing
   from the source. Thus it comes back as a subject limitation and as missing
   evidence, and never as a pass.

   The byte count can differ between builds.
   The provider stages its result with `protojson`, and the spacing of
   `protojson` is not stable.

5. Expect a different server identity. The handshake fails and the host
   sends no request:

   ```sh
   "$work/reporting-host" -tls-dir "$work/tls/host" -server-name other.provider.example.test
   ```

   ```text
   reporting-host: describe: ERROR_REASON_UNSPECIFIED: Unavailable: connection error: desc = "transport: authentication handshake failed: tls: failed to verify certificate: x509: certificate is valid for reporting.provider.example.test, not other.provider.example.test" (reason ERROR_REASON_UNSPECIFIED)
   ```

6. Stop the provider. Delete the scratch directory with the keys:

   ```sh
   kill %1
   rm -rf "$work"
   ```

To run the tests of the module, including the import check, run
`go test ./...` in `examples/external-provider/reporting`.

## Run the conformance suite

`github.com/backend-bunny/Konstapel/pkg/providerkit/conformance` is the
reusable conformance suite for remote reporting providers. Like the kit, it
imports nothing from the internal packages of Konstapel. Thus a provider
outside this repository runs it from its own tests. The example runs it in
`provider/conformance_test.go`. Run it from
`examples/external-provider/reporting`:

```sh
go test -mod=readonly -count=1 ./provider -run 'TestReferenceProviderConforms|TestConformanceCatchesBrokenReferenceProviders'
```

`task test` runs it as part of `go test ./...` of the module
(`scripts/examples/external-provider.sh`).

A case is a `conformance.Reporting`:

| Field | What it is |
| --- | --- |
| `Expect` | The `providerkit.Compatibility` of the registration. It must allow Collect and Evaluate, served on one endpoint. |
| `Target` | How the suite starts the provider. `conformance.Kit(desc, handlers)` serves a kit provider on a loopback port with the mutual TLS and limits of the kit. It uses fresh handlers for each run. Any other `Target` serves `ServeConfig.TLS` for the authorized `ServeConfig.AuthorizedHosts` and returns its address. |
| `Scope`, `Inventory` | The inputs of the collection that the host freezes. The source must hold evidence for at least one inventory subject. |
| `Outside` | At least one subject that the source holds and the inventory omits. Its UID and name occur nowhere in the scope, inventory or checks. |
| `Checks`, `Content`, `At` | The check definitions, content references and explicit evaluation time of the evaluation. |

The suite generates throwaway certificates for `provider.conformance.test`,
`host.conformance.test` and the unauthorized `intruder.conformance.test`. It
plays the host over the wire and checks:

| Kind | Checks |
| --- | --- |
| `credential` | The provider admits the authorized host. It refuses a client without a certificate. It refuses a client of a foreign CA under the name of the host. It also refuses a trusted client with another name. |
| `malformed-request` | The provider refuses these requests with their [error reason](external-provider-protocol.md#errors). A collect of another protocol revision, provider, contract version or payload version. A collect without a deadline or inventory. A collect with a subject outside the scope. An evaluation with a mismatched digest, an unsupported evaluator version or no evaluation time. |
| `malformed-response` | Every Collect and Evaluate response passes the protocol checks of the kit `Client`. |
| `negative-scope` | Evidence, supplements and limitations name only inventory subjects and their expected checks. The result never contains an `Outside` UID or name. |
| `bounded-transfer` | Results arrive in contiguous chunks within `max_chunk_bytes`. The chunks match their size and digest, and a read resumes from an offset. The provider refuses reads past the end and reads of an unknown result. It also refuses evaluations over `max_result_bytes` and evaluations with a chunk over `max_chunk_bytes`. |
| `duplicate-operation` | A repeated Collect stages an equivalent collection. An Acknowledge with the wrong digest is `ERROR_REASON_DIGEST_MISMATCH` and releases nothing. A repeated Acknowledge succeeds or is `NOT_FOUND` or `RESULT_EXPIRED`. An Acknowledge of one result leaves another result readable. |
| `deterministic-evaluation` | The captured payload evaluates again to the same observations, on the same connection and on a fresh connection. |

A case that would pass vacuously is a `setup` violation. Examples are a case
without evidence, observations or an `Outside` subject.
`conformance.Run(t, case)` reports each violation as a test error.
`conformance.Check` returns the violations.

`conformance.RunMutations(t, case)` requires the case to pass. Then it breaks
the provider once for each entry of `conformance.Mutations()`. It requires
the suite to report each break with its own kind:
- an unlisted host is authorized
- a foreign CA is trusted
- a request header is ignored
- out-of-scope subjects are dropped instead of refused
- a result reference has a wrong name
- an evaluation summary has a wrong count
- a collection goes beyond the inventory or to an unexpected check
- a chunk is oversized or corrupted
- a read offset is ignored or not checked
- an oversized payload chunk is accepted
- a repeated Collect differs
- an Acknowledge ignores the digest, refuses a repeat or releases every
  result
- an evaluation flaps

Mutations act through `ServeConfig.Handlers` and `ServeConfig.Server`, which
`Kit` applies. Run them against a case whose result spans several chunks and
whose evaluation has an attributable observation. If the case does not have
these properties, the mutations for the chunk size and for flapping go
undetected and `RunMutations` fails.

### Scan providers

The scan section checks a provider that serves `CAPABILITY_SCAN`. The
example runs it against its scan worker (`scan/`) in
`scan/conformance_test.go`. Run it from `examples/external-provider/reporting`:

```sh
go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'
```

A case is a `conformance.Scan`:

| Field | What it is |
| --- | --- |
| `Expect` | The `providerkit.Compatibility` of the registration. It must allow Scan. |
| `Target` | How the suite starts the provider and gets its `Work`. `conformance.KitScan(desc, provider)` serves a kit provider in the same way as `Kit`. |
| `Input` | The frozen scan. It is a [scan input version 1](external-provider-protocol.md#scan-input-version-1) for the contract of the provider, with `maxAttempts` 2 to 4 and `timeoutSeconds` 60 to 43200. A successful scan of it must have evidence. |
| `Outside` | At least one subject that the source holds and the input omits. Its UID and name do not occur in the input. |

`Work` is what the protocol does not show. It shows the number of logical
scans that the provider started. It shows whether the work of an operation
runs. It also shows the time until which its runtime lets it run.

Through `Work` the suite also makes an attempt succeed or fail and lets
cancelled work stop. The `Work` of
the example reads the Jobs of the fake cluster and plays the Job controller.
It runs a succeeding attempt with the own code of the scan Pod.

| Kind | Checks |
| --- | --- |
| `scan-input` | A Start is `ERROR_REASON_INVALID_REQUEST` if its input is not canonical, has an unknown member, is not version 1 or is for another contract. It is also `ERROR_REASON_INVALID_REQUEST` if its scope is not the cluster and namespace subjects of the input. An input that does not match the digest of the key is `ERROR_REASON_DIGEST_MISMATCH`. A refused Start starts no work. |
| `idempotent-start` | Concurrent first Starts of a key return the one operation and start one logical scan. Retries return it and start no new scan. The retries use the same connection or a fresh connection, a later deadline, or come after the operation ended. |
| `conflicting-input` | The same key with another input is `ERROR_REASON_OPERATION_CONFLICT` and changes nothing. |
| `operation-state` | An operation never goes back to `PENDING` after it runs. It never goes back to work after it is `CANCELING`. It never leaves a terminal state. It keeps its key, creation time and result. The provider reports work that succeeded as `SUCCEEDED`. An unknown operation is `ERROR_REASON_NOT_FOUND`. |
| `cancellation` | Cancel of running work returns `CANCELING` or a terminal state. A repeated Cancel succeeds. The provider never reports `CANCELED` while the work runs. Cancel of a terminal operation changes nothing, and this includes its result. |
| `scan-budget` | The runtime bound of the work is at most the frozen deadline, also after a retry with a later deadline. It is at most `timeoutSeconds` after the Start, within one second (`BoundTolerance`). No operation reports more attempts than `maxAttempts`. No attempt runs after that number of attempts failed. |

`credential`, `malformed-request`, `malformed-response`, `negative-scope`,
`bounded-transfer` and `duplicate-operation` apply to Start, Get, Cancel
and the scan result in the same way as they apply to collection.

The protocol does not require the items in this list, thus the suite does not
check them:
- A cancellation completes.
- An operation reports a terminal state after its deadline or its last
  failed attempt. The suite checks only that its work stops.
- A released result is no longer served.
- A Start whose deadline passed is refused.

The suite does not send an input over the subject bound.

`conformance.RunScanMutations(t, case)` requires the case to pass. Then it
breaks the provider once for each entry of `conformance.ScanMutations()`. It
requires the suite to report each break with its own kind:
- an unlisted host is authorized
- a Start header is ignored
- a Start is answered with another key
- an input is made canonical, is stripped of unknown members or is moved to
  the served contract, and the provider does not refuse it
- a scope is taken from the input
- a retry makes a new operation or a second scan
- a conflicting input is accepted
- unknown operations are invented
- a succeeded operation is reported as running again
- `CANCELED` is reported while the work stops
- a repeated Cancel is refused
- Cancel overwrites a terminal operation
- the deadline, timeout or attempt bound is ignored
- more attempts are reported than the frozen number
- a result goes beyond the input
- a result chunk is corrupted
- an Acknowledge ignores the digest

Passing the suite shows protocol conformance for the tested case only. It
does not make a provider supported. It also does not show that the evidence
of a provider is right for a real source or scanner.

The [synthetic scan walkthrough](scan-walkthrough.md) runs a scan of this
worker through a binding. Only the binding authorizes the scan. The page
also describes the future Prowler shape and its prerequisites.

## What to change for your own provider

- Pick your own provider name, contract version, payload version and
  evaluator version. Each one is a separate compatibility dimension
  ([versions](external-provider-protocol.md#request-header-and-versions)).
- Replace the in-memory source with your read-only evidence source. Keep
  staged results until the host acknowledges them or `expires_at` passes.
  Serve them unchanged until then. Release them on Acknowledge. Drop them
  after `expires_at` passes, even if nobody reads them again. The host
  acknowledges only durably captured results and leaves the others to
  expire. The example keeps them in memory. Thus a restart loses
  unacknowledged results, and the host reads this as lost evidence.
- Keep `Evaluate` pure. It may read only the start message and the payload.
- Replace the case of the example in `provider/conformance_test.go` with your
  own scope, inventory, `Outside` subjects and checks. Keep both
  `conformance.Run` and `conformance.RunMutations` in your tests.
- Return `providerkit.Errorf(reason, …)` to choose an
  [error reason](external-provider-protocol.md#errors). The provider serves
  any other error as `ERROR_REASON_UNAVAILABLE`.
- Use platform-issued certificates (for example cert-manager) that you mount
  from a Secret. Use the host identities that your deployment authorizes. Use
  a separate probe port.
