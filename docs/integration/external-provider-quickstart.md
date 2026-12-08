# External provider quickstart: a reporting provider

This walkthrough builds and runs a tiny synthetic *reporting* provider from
an independent Go module. It uses only the public protocol types
(`pkg/providerapi/v1`) and authoring kit (`pkg/providerkit`), and talks to a
stand-in host over mutual TLS. The wire contract is described in the
[protocol reference](external-provider-protocol.md).

**Scope.** This is a local demonstration of the protocol. It does not
install anything in a cluster, register a provider or run a real
assessment. The runtime chart can enable the controller's client, which
probes registrations
([External assessment providers](../charts.md#external-assessment-providers)
covers TLS, roles and platform installation), but no assessment run uses an
external provider yet. The same code also runs in a cluster as a source
worker and a credential-free evaluator, installed by the
[reference provider chart](external-provider-chart.md). Run integration and
the full authoring guide with conformance, packaging and replay are later
tasks of
[`add-external-assessment-providers`](../../openspec/changes/archive/2026-12-08-add-external-assessment-providers/tasks.md).
The example provider is not supported. This walkthrough reads no real
evidence source; in the chart, the worker reads Namespace labels.

`task test` runs every command on this page
(`scripts/examples/external-provider.sh`). The script fails if this page
stops quoting one of the commands it runs.

## The example module

[`examples/external-provider/reporting`](../../examples/external-provider/reporting)
is its own Go module (`example.com/konstapel-reporting`), with its own
`go.mod` and `go.sum`:

| Path | What it is |
| --- | --- |
| `provider/` | The provider. `Description()` is its `Describe` response: `example-reporting/v1`, protocol revision 2, evaluator 1, payload 1, capabilities Collect and Evaluate, check kind `reporting.example.test/v1/RequiredLabel`, and a 256-byte chunk limit, so even a small payload travels in several chunks. `Provider` implements the kit's `Collector`, `Results` and `Evaluator` over a fixed in-memory source. `Serve` runs the protocol port over mutual TLS, with probes on a separate port. |
| `host/` | A stand-in for the Konstapel host. Through `providerkit.Client` it runs Describe, then Collect, then ReadResult, then Acknowledge at the source endpoint, then Evaluate at the evaluator endpoint, giving each call its own deadline. The quickstart's single process is both endpoints; `-evaluator-addr` and `-evaluator-server-name` point `reporting-host` at a separate evaluator. |
| `certs/` | Throwaway CA, server and host certificates generated at run time. |
| `cmd/quickstart-certs`, `cmd/reporting-provider`, `cmd/reporting-host` | The three commands used below. `reporting-provider` runs the combined process by default; `-role worker` and `-role evaluator` are the [reference chart](external-provider-chart.md)'s two deployments. |
| `provider/kubernetes.go`, `provider/roles.go` | The worker's Kubernetes Namespace source and the worker/evaluator split: `Forward` sends each evaluation to the evaluator. |
| `chart/`, `image/` | The [reference provider chart](external-provider-chart.md) and the melange/apko recipe of its image. |
| `imports_test.go` | Fails if the module depends, directly or transitively, on any Konstapel package other than `pkg/providerapi/v1`, `pkg/providerkit` and the conformance suite `pkg/providerkit/conformance`, in particular anything under `internal/` or `api/`. |
| `provider/conformance_test.go` | Runs the reusable [conformance suite](#run-the-conformance-suite) against the provider, and its mutation catalogue against deliberately broken copies of it. |
| `scan/conformance_test.go` | Runs the suite's [scan section](#scan-providers) against the scan worker over a fake cluster, and its scan mutation catalogue against deliberately broken copies of it. |
| `host/host_test.go` | Runs the same assessment in process, and checks that a wrong server name, an unauthorized host identity, a call without a deadline and an incompatible evaluator version are refused. |

Its `go.mod` has
`replace github.com/backend-bunny/Konstapel => ../../..`, so it builds from
this checkout without fetching Konstapel. An author outside the repository
drops the `replace` and requires a published Konstapel module version
instead.

The synthetic source holds namespaces `team-a` (labeled `owner=alice`) and
`team-b` (unlabeled). The host's frozen scope is `team-a`, `team-b` and
`team-c`. Its one check, `namespace-owner`, requires an `owner` label.

## Run it

Run these commands from the repository root, inside the Devbox environment
(`devbox shell`, or direnv). Without direnv, prefix each `go` command with
`devbox run --` from the root.

1. Build the three commands into a scratch directory:

   ```sh
   cd examples/external-provider/reporting
   work=$(mktemp -d)
   go build -mod=readonly -o "$work/" ./cmd/...
   ```

2. Generate throwaway mutual TLS material. It is one private CA plus a
   provider certificate for `reporting.provider.example.test` and a host
   certificate for `host.konstapel.example.test`, each with exactly one DNS
   SAN. Each side's directory has `tls.crt`, `tls.key` and `ca.crt`, the
   layout of a `kubernetes.io/tls` Secret. The keys are only written to the
   scratch directory. Never commit them:

   ```sh
   "$work/quickstart-certs" -out "$work/tls"
   ```

   ```text
   wrote /tmp/tmp.XXXX/tls/server (reporting.provider.example.test) and /tmp/tmp.XXXX/tls/host (host.konstapel.example.test), valid 24h
   ```

3. Start the provider. It serves the protocol on `127.0.0.1:18443` and
   authorizes only the host identity `host.konstapel.example.test` (change it
   with `-authorized-hosts`). Probes run on `127.0.0.1:18444`: the protocol
   port admits only authenticated calls with a deadline, which probes are
   not. The provider re-reads its certificate files every 10 seconds, so
   rotated files are used without a restart:

   ```sh
   "$work/reporting-provider" -tls-dir "$work/tls/server" &
   curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:18444/readyz
   ```

   ```text
   reporting-provider: … health probes on http://127.0.0.1:18444
   reporting-provider: … serving example-reporting/v1 on 127.0.0.1:18443 for [host.konstapel.example.test]
   ready
   ```

4. Run the host. It requires the provider's certificate to name
   `reporting.provider.example.test`, whatever address it dials:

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

   The host collects for a frozen inventory: each scope namespace is a
   subject expecting the `namespace-owner` check
   ([inventory](external-provider-protocol.md#inventory)). The result is a
   `CollectionResult` that attributes one evidence item to each namespace the
   source has. The negotiated chunk bound is the provider's stricter 256
   bytes, not the kit's 1 MiB default. `team-c` is missing from the source,
   so it comes back as a subject limitation and as missing evidence, never as
   a pass. The byte count can differ between builds: the provider stages its
   result with `protojson`, whose spacing is not stable.

5. Expect a different server identity. The handshake fails and the host
   sends no request:

   ```sh
   "$work/reporting-host" -tls-dir "$work/tls/host" -server-name other.provider.example.test
   ```

   ```text
   reporting-host: describe: ERROR_REASON_UNSPECIFIED: Unavailable: connection error: desc = "transport: authentication handshake failed: tls: failed to verify certificate: x509: certificate is valid for reporting.provider.example.test, not other.provider.example.test" (reason ERROR_REASON_UNSPECIFIED)
   ```

6. Stop the provider and delete the scratch directory, including the keys:

   ```sh
   kill %1
   rm -rf "$work"
   ```

To run the module's tests, including the import check, run
`go test ./...` in `examples/external-provider/reporting`.

## Run the conformance suite

`github.com/backend-bunny/Konstapel/pkg/providerkit/conformance` is the
reusable conformance suite for remote reporting providers. Like the kit, it
imports nothing from Konstapel's internal packages, so a provider outside
this repository runs it from its own tests. The example runs it in
`provider/conformance_test.go`; from `examples/external-provider/reporting`:

```sh
go test -mod=readonly -count=1 ./provider -run 'TestReferenceProviderConforms|TestConformanceCatchesBrokenReferenceProviders'
```

`task test` runs it as part of the module's `go test ./...`
(`scripts/examples/external-provider.sh`).

A case is a `conformance.Reporting`:

| Field | What it is |
| --- | --- |
| `Expect` | The registration's `providerkit.Compatibility`. It must allow Collect and Evaluate, served on one endpoint. |
| `Target` | How the suite starts the provider. `conformance.Kit(desc, handlers)` serves a kit provider on a loopback port with the kit's mutual TLS and limits, fresh handlers per run. Any other `Target` serves `ServeConfig.TLS` for the authorized `ServeConfig.AuthorizedHosts` and returns its address. |
| `Scope`, `Inventory` | The host-frozen inputs of the collection. The source must hold evidence for at least one inventory subject. |
| `Outside` | At least one subject the source holds that the inventory omits, with a UID and name that occur nowhere in the scope, inventory or checks. |
| `Checks`, `Content`, `At` | The evaluation's check definitions, content references and explicit evaluation time. |

The suite generates throwaway certificates for `provider.conformance.test`,
`host.conformance.test` and the unauthorized `intruder.conformance.test`,
plays the host over the wire and checks:

| Kind | Checks |
| --- | --- |
| `credential` | The authorized host is admitted. A client without a certificate, a client of a foreign CA under the host's name, and a trusted client with another name are refused. |
| `malformed-request` | A collect of another protocol revision, provider, contract version or payload version, without a deadline or inventory, or with a subject outside the scope, and an evaluation with a mismatched digest, an unsupported evaluator version or no evaluation time are refused with their [error reason](external-provider-protocol.md#errors). |
| `malformed-response` | Every Collect and Evaluate response passes the kit `Client`'s protocol checks. |
| `negative-scope` | Evidence, supplements and limitations name only inventory subjects and their expected checks, and the result never contains an `Outside` UID or name. |
| `bounded-transfer` | Results arrive in contiguous chunks within `max_chunk_bytes` that match their size and digest, and resume from an offset. Reads past the end, of an unknown result, and evaluations over `max_result_bytes` or with a chunk over `max_chunk_bytes` are refused. |
| `duplicate-operation` | A repeated Collect stages an equivalent collection. An Acknowledge with the wrong digest is `ERROR_REASON_DIGEST_MISMATCH` and releases nothing; a repeated Acknowledge succeeds or is `NOT_FOUND`/`RESULT_EXPIRED`; acknowledging one result leaves another readable. |
| `deterministic-evaluation` | The captured payload evaluates to the same observations again, on the same and a fresh connection. |

A case that would pass vacuously, such as one without evidence,
observations or an `Outside` subject, is a `setup` violation.
`conformance.Run(t, case)` reports each violation as a test error;
`conformance.Check` returns them.

`conformance.RunMutations(t, case)` requires the case to pass, then breaks
the provider once per entry of `conformance.Mutations()` and requires each
break to be reported with its own kind: an unlisted host authorized, a
foreign CA trusted, a request header ignored, out-of-scope subjects dropped
instead of refused, a misnamed result reference, a miscounted evaluation
summary, a collection beyond the inventory or to an unexpected check, an
oversized or corrupted chunk, an ignored or unchecked read offset, an
oversized payload chunk accepted, a repeated Collect that differs, an
Acknowledge that ignores the digest, refuses a repeat or releases every
result, and an evaluation that flaps. Mutations act through
`ServeConfig.Handlers` and `ServeConfig.Server`, which `Kit` applies. Run
them against a case whose result spans several chunks and whose evaluation
has an attributable observation, or the chunk-size and flapping mutations
go undetected and `RunMutations` fails.

### Scan providers

The scan section checks a provider that serves `CAPABILITY_SCAN`. The
example runs it against its scan worker (`scan/`) in
`scan/conformance_test.go`; from `examples/external-provider/reporting`:

```sh
go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'
```

A case is a `conformance.Scan`:

| Field | What it is |
| --- | --- |
| `Expect` | The registration's `providerkit.Compatibility`. It must allow Scan. |
| `Target` | How the suite starts the provider and gets its `Work`. `conformance.KitScan(desc, provider)` serves a kit provider as `Kit` does. |
| `Input` | The frozen scan, a [scan input version 1](external-provider-protocol.md#scan-input-version-1) for the provider's contract, with `maxAttempts` 2 to 4 and `timeoutSeconds` 60 to 43200. A successful scan of it must have evidence. |
| `Outside` | At least one subject the source holds that the input omits, with a UID and name that do not occur in the input. |

`Work` is what the protocol does not show: the number of logical scans
the provider started, whether the work of an operation runs, and until
when its runtime lets it run. Through `Work` the suite also makes an
attempt succeed or fail and lets cancelled work stop. The example's
`Work` reads the fake cluster's Jobs, plays the Job controller, and runs
a succeeding attempt with the scan Pod's own code.

| Kind | Checks |
| --- | --- |
| `scan-input` | A Start whose input is not canonical, has an unknown member, is not version 1 or is for another contract, or whose scope is not the input's cluster and namespace subjects, is `ERROR_REASON_INVALID_REQUEST`. An input that does not match the key's digest is `ERROR_REASON_DIGEST_MISMATCH`. A refused Start starts no work. |
| `idempotent-start` | Concurrent first Starts of a key, and retries on the same or a fresh connection, with a later deadline and after the operation ended, return the one operation and start one logical scan. |
| `conflicting-input` | The same key with another input is `ERROR_REASON_OPERATION_CONFLICT` and changes nothing. |
| `operation-state` | An operation never goes back to `PENDING` once it runs, back to work once it is `CANCELING`, or out of a terminal state, and keeps its key, creation time and result. Work that succeeded is reported `SUCCEEDED`. An unknown operation is `ERROR_REASON_NOT_FOUND`. |
| `cancellation` | Cancel of running work returns `CANCELING` or a terminal state, a repeated Cancel succeeds, `CANCELED` is never reported while the work runs, and Cancel of a terminal operation changes nothing, its result included. |
| `scan-budget` | The work's runtime bound is at most the frozen deadline, also after a retry with a later deadline, and at most `timeoutSeconds` after the Start, within one second (`BoundTolerance`). No operation reports more attempts than `maxAttempts`, and no attempt runs after that many failed. |

`credential`, `malformed-request`, `malformed-response`, `negative-scope`,
`bounded-transfer` and `duplicate-operation` apply to Start, Get, Cancel
and the scan result as they do to collection.

The protocol does not require, so the suite does not check, that a
cancellation completes, that an operation reports a terminal state after
its deadline or its last failed attempt (only that its work stops), that a
released result is no longer served, or that a Start whose deadline passed
is refused. It does not send an input over the subject bound.

`conformance.RunScanMutations(t, case)` requires the case to pass, then
breaks the provider once per entry of `conformance.ScanMutations()` and
requires each break to be reported with its own kind: an unlisted host
authorized, a Start header ignored, a Start answered with another key, an
input made canonical, stripped of unknown members or moved to the served
contract instead of refused, a scope taken from the input, a new operation
or a second scan per retry, a conflicting input accepted, unknown
operations invented, a succeeded operation reported running again,
`CANCELED` reported while the work stops, a repeated Cancel refused, a
terminal operation overwritten by Cancel, the deadline, timeout or attempt
bound ignored, more attempts reported than frozen, a result beyond the
input, a corrupted result chunk, and an Acknowledge that ignores the
digest.

Passing the suite shows protocol conformance for the tested case only. It
does not make a provider supported, or show that its evidence is right for
any real source or scanner.

The [synthetic scan walkthrough](scan-walkthrough.md) runs a scan of this
worker through a binding. Only the binding authorizes the scan. The page
also describes the future Prowler shape and its prerequisites.

## What to change for your own provider

- Pick your own provider name, contract version, payload version and
  evaluator version. Each one is a separate compatibility dimension
  ([versions](external-provider-protocol.md#request-header-and-versions)).
- Replace the in-memory source with your read-only evidence source, and
  persist staged results until they are acknowledged or `expires_at` passes.
  Serve them unchanged until then, release on Acknowledge, and drop them
  once `expires_at` passes even if nobody reads them again: the host
  acknowledges only durably captured results and leaves the others to
  expire. The example keeps them in memory, so a restart loses
  unacknowledged results, which the host reads as lost evidence.
- Keep `Evaluate` pure. It may read only the start message and the payload.
- Replace the example's case in `provider/conformance_test.go` with your
  own scope, inventory, `Outside` subjects and checks, and keep both
  `conformance.Run` and `conformance.RunMutations` in your tests.
- Return `providerkit.Errorf(reason, …)` to choose an
  [error reason](external-provider-protocol.md#errors). Any other error is
  served as `ERROR_REASON_UNAVAILABLE`.
- Use platform-issued certificates (for example cert-manager) mounted from a
  Secret, the host identities your deployment authorizes, and a separate
  probe port.
