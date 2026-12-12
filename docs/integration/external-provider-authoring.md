# Authoring an external reporting provider

This is the end-to-end guide for a *reporting* provider that runs as its own
service: build it from an independent module, install it, register it, run an
assessment, replay the retained package and uninstall it. It sequences the
[quickstart](external-provider-quickstart.md), the
[reference provider chart](external-provider-chart.md) and the
[protocol reference](external-provider-protocol.md); those pages hold the
detail and this one holds the order.

**Scope.** Steps 1 to 6 cover a *reporting* provider (`Collect` and
`Evaluate`). [Scan providers](#scan-providers) add the scan steps. Nothing
here makes a provider supported or part of a Konstapel release. The example
is a test/demo provider.

**Scans are not in a release yet.** The controller sends `Start`, `Get` and
`Cancel` when a binding authorizes a scan. It needs no other setting. No
Konstapel release has scan dispatch yet. A scan narrower than its run
carries the `ScanScopeNarrower` limitation. The controller flag
`--combined-scan-evidence` can reduce that limitation. The flag is off by
default and it is not a chart value. With the flag off, the behavior is the
behavior of release 0.6.0.

## What CI runs

`task test` runs `scripts/examples/external-provider.sh`, which:

1. copies the example module into a fresh directory outside the repository,
   pointing its `replace` at the checkout by absolute path, and in that copy
   runs `go mod tidy -diff`, `gofmt`, `go vet`, `go test` (including the
   module's check that it imports only `pkg/providerapi/v1` and
   `pkg/providerkit`) and the build and run commands of step 1, and the
   scan tests and scan conformance suite of the scan steps;
2. fails if this page stops quoting a command it runs.

The cluster steps (3 to 6) are exercised by acceptance group `providers`
(`TestLiveReferenceProviderChart`), which installs the chart from the same
kind of independent copy with the `helm install` of step 3, then drives
registration, registered runs, the upgrade recipe, replay and
`helm uninstall` against the disposable cluster
(`task acceptance GROUP=providers OUTPUT=/absolute/fresh/path`). The same
group installs the chart with `scan.enabled=true` and runs the
[scan walkthrough](scan-walkthrough.md) as written
(`TestLiveReferenceProviderScans`). Running
the installed controller against the chart is task 6.2.

## 1. Build, from an independent directory

Copy `examples/external-provider/reporting` out of the repository. Outside it,
drop the `replace` line from `go.mod` and require a released Konstapel
version; the module may import only `pkg/providerapi/v1` and
`pkg/providerkit`, never `internal/` or `api/`. Then, in the copy:

```sh
go mod tidy -diff
go vet -mod=readonly ./...
go test -mod=readonly -count=1 ./...
go build -mod=readonly -o "$work/" ./cmd/...
```

Replace the synthetic source in `provider/` with your read-only evidence
source ([what to change](external-provider-quickstart.md#what-to-change-for-your-own-provider)).
The [quickstart](external-provider-quickstart.md#run-it) runs the result
locally with throwaway certificates and a stand-in host.

## 2. Package the image

```sh
devbox run -- scripts/examples/reference-provider-image.sh /absolute/fresh/dir
```

This builds a digest-addressed, non-root image
([chart: Install](external-provider-chart.md#install), step 1). Load it into
your registry and take its manifest digest. Sign it and verify a provider
published by someone else first
([Verify and install](external-provider-chart.md#verify-and-install)).

## 3. Install

Create the two serving-certificate Secrets
([chart: Install](external-provider-chart.md#install), step 2), then, from the
independent copy:

```sh
helm install ref chart --namespace providers \
  --set image.repository=<repository> --set image.digest=sha256:<digest> \
  --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
  --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
```

Installing registers nothing.

## 4. Register and assess

A Konstapel administrator creates the `AssessmentProvider` that names the
worker and the evaluator endpoints separately
([chart: Install](external-provider-chart.md#install), step 4; fields in the
[protocol reference](external-provider-protocol.md#registration-selection-and-status)).
Wait until it is `Ready`:

```sh
kubectl get assessmentprovider example-reporting
```

A binding whose profile resolves to the provider's check kind then gets
runs like any other, and a request asks for one
([assessment workflows](assessment-workflows.md)). How a registered run
collects, evaluates, publishes and acknowledges is in
[Assessment runs of registered providers](external-provider-protocol.md#assessment-runs-of-registered-providers).

## 5. Replay

A retained package replays without the cluster or the source
([offline replay](external-provider-protocol.md#evidence-formats-and-offline-replay)).
Recomputing the evaluation needs an installed, compatible evaluator.

```sh
konstapel replay --package <package-directory>
```

## 6. Uninstall

Disable the registration, wait for in-flight runs, then remove the chart and
the registration
([upgrade, drain and uninstall](external-provider-chart.md#upgrade-drain-and-uninstall)):

```sh
helm uninstall ref --namespace providers
kubectl delete assessmentprovider example-reporting
```

Retained packages still validate and replay their stored evaluation.

## Scan providers

A scan provider also serves `CAPABILITY_SCAN`: it runs a scan on request, for
a scope that a binding authorized, and the host reads the result. Steps 1 to
6 still apply. These steps add to them. The cluster steps need no controller
flag, because the binding alone authorizes a scan (see the scope note above).

### S1. Implement and test

Implement the kit's `providerkit.Scanner` (`Start`, `Get`, `Cancel`) and
serve the scan's result through `providerkit.Results`, which the kit's
`ReadResult` streams in bounded, resumable chunks
([protocol reference](external-provider-protocol.md)). The kit parses and
checks the frozen input for you (`providerkit.ParseScanInput` in
[`scaninput.go`](../../pkg/providerkit/scaninput.go), applied by `Server.Start`):
scan input version 1 only, canonical bytes, and a Start scope that equals the
input's cluster and namespace subjects. `Start` must record the key before it
starts work, return the original operation for a repeated key with the same
input digest, fail with `ERROR_REASON_OPERATION_CONFLICT` for another digest,
and never run longer than the frozen deadline or the input's
`timeoutSeconds`. The example's `scan/` package is a worker that runs each
scan as one disposable Job. In the independent copy of step 1:

```sh
go test -mod=readonly -count=1 ./scan
```

### S2. Run the scan conformance suite

```sh
go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'
```

This runs the scan section of
[`pkg/providerkit/conformance`](../../pkg/providerkit/conformance/doc.go)
(`RunScan` and `RunScanMutations`) against the worker. Read its
[honest gaps](external-provider-quickstart.md#scan-providers) before you rely
on it: the protocol does not require, so the suite does not check, that a
cancellation completes, that an operation ends after its deadline, that a
released result is no longer served, or that a Start past its deadline is
refused; it does not send an input over the subject bound. Passing shows
protocol conformance for the tested case only.

### S3. Package and install

Use the image of step 2 and install with the scan option; the chart then adds
the scan ServiceAccount (read-only on exactly what the worker reads), the
worker's Role for the scan ConfigMaps and Jobs, and the scan Pods'
NetworkPolicy:

```sh
helm install ref chart --namespace providers --set scan.enabled=true \
  --set image.repository=<repository> --set image.digest=sha256:<digest> \
  --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
  --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
```

A scan input never sets an image, command or credential; every scan Pod runs
the chart's image.

### S4. Register and authorize

Register the worker with `Scan` among its capabilities
(`capabilities: [Collect, Evaluate, Scan]`, step 4). `Scan` makes scans
available; it does not authorize one. A compliance administrator authorizes
each scan in the binding, under `spec.assessment.scan`, and a request cannot
enable one. The [synthetic scan walkthrough](scan-walkthrough.md#1-authorize-the-scan-in-the-binding)
holds the binding, the run, the revocation and the cleanup; this guide does
not repeat it.

### S5. Replay

A scan's retained package replays as in step 5. Report only the scan
input's subjects and checks. The host withholds anything else with the
diagnostic `OutsideScanScope`, and it never counts.

A scan can be narrower than its run. Two cases exist:

- **Flag off (the default).** The scan result is the only capture. The
  expectations outside the scan stay missing, and the run carries the
  limitation `ScanScopeNarrower`.
- **Flag `--combined-scan-evidence` on.** The controller divides the run
  inventory by expectation, before it collects more. The scan partition is
  the expectations that the scan input authorized, by target and by check.
  The existing evidence partition is every other expectation. The
  controller sends `Collect` for the existing evidence partition only.
  Each expectation has one source. The scan never falls back to existing
  evidence. The package is a combined package (provider record version 2),
  and the scan disposition is `Completed` with the reason
  `ResultAssessedWithExistingEvidence`.

Your provider does not need a change for combined runs. It must answer
`Collect` for a partition that has some of the checks of a workload. Do not
report an item that names expectations of the scan partition and of the
existing evidence partition. The host withholds such an item whole, with the
diagnostic `CrossesSourcePartition`. The limitation `ScanScopeNarrower`
remains when the existing evidence is not collected, for example when
`Collect` stops or the collection window ends. See the
[walkthrough, step 5](scan-walkthrough.md#5-a-scan-narrower-than-the-run).

A revoked or unfinished scan is disposed `Started`, not `Completed`
([dispositions](scan-walkthrough.md#dispositions-in-this-walkthrough)).

### S6. Uninstall and drain

Remove the scan authorization from the binding first, so that the controller
cancels running scans, and wait for them to end before step 6. A cancellation
that cannot be confirmed leaves the termination `Unconfirmed`, and the
binding's later scans stay blocked (`PreviousScanUnterminated`) until
termination is confirmed or a compliance administrator acknowledges the exact
operation with `acknowledgedUnconfirmedScan`; check at the provider that it
stopped first. See the
[unconfirmed termination runbook](assessment-contract.md#unconfirmed-termination).
Then `helm uninstall` and `kubectl delete assessmentprovider` as in step 6;
the chart's scan Jobs and ConfigMaps live in its release namespace.

## Conformance

Run the reusable conformance suite for remote reporting providers,
[`pkg/providerkit/conformance`](../../pkg/providerkit/conformance/doc.go),
from your module's tests against your provider endpoint. It plays the host
and checks credentials, malformed requests and responses, negative scope,
bounded transfer, duplicate operations and deterministic evaluation over the
wire, and imports only public packages. The steps above do not depend on it.
Its scan section checks Start, Get and Cancel of a scan provider
([scan providers](external-provider-quickstart.md#scan-providers)).
