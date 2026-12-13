# Authoring an external reporting provider

This is the end-to-end guide for a *reporting* provider that runs as its own
service. Build it from an independent module, install it and register it.
Then run an assessment, replay the retained package and uninstall it. This
guide gives the order of the steps. It sequences the
[quickstart](external-provider-quickstart.md), the
[reference provider chart](external-provider-chart.md) and the
[protocol reference](external-provider-protocol.md). Those pages give the
detail.

**Scope.** Steps 1 to 6 cover a *reporting* provider (`Collect` and
`Evaluate`). [Scan providers](#scan-providers) add the scan steps. Nothing
here makes a provider supported or part of a Konstapel release. The example
is a test and demonstration provider.

**Scans are not in a release yet.** The controller sends `Start`, `Get` and
`Cancel` when a binding authorizes a scan. It needs no other setting. No
Konstapel release has scan dispatch yet.

A scan narrower than its run
carries the `ScanScopeNarrower` limitation. The controller flag
`--combined-scan-evidence` can reduce that limitation. The flag is off by
default and it is not a chart value. With the flag off, the behavior is the
behavior of release 0.6.0.

## What CI runs

`task test` runs `scripts/examples/external-provider.sh`. The script does
these actions:

1. It copies the example module into a fresh directory outside the
   repository. It points the `replace` of the copy at the checkout by
   absolute path. In the copy it runs `go mod tidy -diff`, `gofmt`,
   `go vet` and `go test`. The `go test` run includes the check of the
   module that it imports only `pkg/providerapi/v1` and `pkg/providerkit`.
   It also runs the build and run commands of step 1. It also runs the
   scan tests and the scan conformance suite of the scan steps.
2. It fails if this page does not quote a command that the script runs.

The acceptance group `providers` (`TestLiveReferenceProviderChart`) tests the
cluster steps (3 to 6). It installs the chart from the same kind of
independent copy with the `helm install` of step 3. Then it drives
registration, registered runs, the upgrade recipe, replay and
`helm uninstall` against the disposable cluster
(`task acceptance GROUP=providers OUTPUT=/absolute/fresh/path`). The same
group installs the chart with `scan.enabled=true`. It runs the
[scan walkthrough](scan-walkthrough.md) as written
(`TestLiveReferenceProviderScans`). A run of the installed controller
against the chart is task 6.2.

## 1. Build, from an independent directory

Copy `examples/external-provider/reporting` out of the repository. Outside
the repository, remove the `replace` line from `go.mod` and require a released
Konstapel version. The module may import only `pkg/providerapi/v1` and
`pkg/providerkit`. It must never import `internal/` or `api/`. Then, in the
copy, run:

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

This command builds a digest-addressed, non-root image
([chart: Install](external-provider-chart.md#install), step 1). Load the image
into your registry and take its manifest digest. Sign the image. Before you
install a provider that someone else published, verify it first
([Verify and install](external-provider-chart.md#verify-and-install)).

## 3. Install

Create the two serving-certificate Secrets
([chart: Install](external-provider-chart.md#install), step 2). Then, from the
independent copy, run:

```sh
helm install ref chart --namespace providers \
  --set image.repository=<repository> --set image.digest=sha256:<digest> \
  --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
  --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
```

The installation registers nothing.

## 4. Register and assess

A Konstapel administrator creates the `AssessmentProvider` that names the
worker endpoint and the evaluator endpoint separately
([chart: Install](external-provider-chart.md#install), step 4). The
[protocol reference](external-provider-protocol.md#registration-selection-and-status)
describes the fields. Wait until it is `Ready`:

```sh
kubectl get assessmentprovider example-reporting
```

A binding whose profile resolves to the check kind of the provider then gets
runs like any other binding. A request asks for a run
([assessment workflows](assessment-workflows.md)).
[Assessment runs of registered providers](external-provider-protocol.md#assessment-runs-of-registered-providers)
describes how a registered run collects, evaluates, publishes and
acknowledges.

## 5. Replay

A retained package replays without the cluster or the source
([offline replay](external-provider-protocol.md#evidence-formats-and-offline-replay)).
To recompute the evaluation, you need an installed, compatible evaluator.

```sh
konstapel replay --package <package-directory>
```

## 6. Uninstall

Disable the registration. Wait for the runs in progress. Then remove the
chart and the registration
([upgrade, drain and uninstall](external-provider-chart.md#upgrade-drain-and-uninstall)):

```sh
helm uninstall ref --namespace providers
kubectl delete assessmentprovider example-reporting
```

Retained packages still validate. They still replay their stored evaluation.

## Scan providers

A scan provider also serves `CAPABILITY_SCAN`. It runs a scan on request, for
a scope that a binding authorized, and the host reads the result. Steps 1 to
6 still apply. These steps add to them. The cluster steps need no controller
flag, because the binding alone authorizes a scan (see the scope note above).

### S1. Implement and test

Implement the `providerkit.Scanner` of the kit (`Start`, `Get`, `Cancel`).
Serve the result of the scan through `providerkit.Results`. The `ReadResult`
of the kit streams it in bounded, resumable chunks
([protocol reference](external-provider-protocol.md)). The kit parses and
checks the frozen input for you (`providerkit.ParseScanInput` in
[`scaninput.go`](../../pkg/providerkit/scaninput.go), applied by `Server.Start`).
It accepts scan input version 1 only, with canonical bytes and with a Start
scope that equals the cluster and namespace subjects of the input.

`Start`
must record the key before it starts work. For a repeated key with the same
input digest, it must return the original operation. For another digest, it
must fail with `ERROR_REASON_OPERATION_CONFLICT`. It must never run longer
than the frozen deadline or the `timeoutSeconds` of the input. The `scan/`
package of the example is a worker that runs each scan as one disposable Job.

In the independent copy of step 1, run:

```sh
go test -mod=readonly -count=1 ./scan
```

### S2. Run the scan conformance suite

```sh
go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'
```

This command runs the scan section of
[`pkg/providerkit/conformance`](../../pkg/providerkit/conformance/doc.go)
(`RunScan` and `RunScanMutations`) against the worker. Before you rely on the
suite, read its
[honest gaps](external-provider-quickstart.md#scan-providers). The protocol
does not require the items in this list, thus the suite does not check them:
- A cancellation completes.
- An operation ends after its deadline.
- A released result is no longer served.
- A Start past its deadline is refused.

The suite does not send an input over the subject bound. A passing run shows
protocol conformance for the tested case only.

### S3. Package and install

Use the image of step 2 and install with the scan option. The chart then adds
three objects. The first is the scan ServiceAccount (read-only on exactly what
the worker reads). The second is the Role of the worker for the scan ConfigMaps
and Jobs. The third is the NetworkPolicy of the scan Pods:

```sh
helm install ref chart --namespace providers --set scan.enabled=true \
  --set image.repository=<repository> --set image.digest=sha256:<digest> \
  --set 'worker.authorizedHosts[0]=konstapel-controller.konstapel-system.svc' \
  --set 'evaluator.authorizedHosts[0]=konstapel-controller.konstapel-system.svc'
```

A scan input never sets an image, command or credential. Every scan Pod runs
the image of the chart.

### S4. Register and authorize

Register the worker with `Scan` among its capabilities
(`capabilities: [Collect, Evaluate, Scan]`, step 4). `Scan` makes scans
available. It does not authorize a scan. A compliance administrator
authorizes each scan in the binding, under `spec.assessment.scan`. A request
cannot enable a scan. The
[synthetic scan walkthrough](scan-walkthrough.md#1-authorize-the-scan-in-the-binding)
shows the binding, the run, the revocation and the cleanup. This guide does
not repeat them.

### S5. Replay

The retained package of a scan replays as in step 5. Report only the
subjects and checks of the scan input. The host withholds anything else with
the diagnostic `OutsideScanScope`, and it never counts.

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

The disposition of a revoked or unfinished scan is `Started`, not `Completed`
([dispositions](scan-walkthrough.md#dispositions-in-this-walkthrough)).

### S6. Uninstall and drain

First, remove the scan authorization from the binding. The controller then
cancels the running scans. Wait for them to end before step 6. If the
controller cannot confirm a cancellation, the termination stays `Unconfirmed`.
The later scans of the binding stay blocked (`PreviousScanUnterminated`)
until the termination is confirmed.

A compliance administrator can also
acknowledge the exact operation with `acknowledgedUnconfirmedScan`. Before
the acknowledgement, check at the provider that the scan stopped. See the
[unconfirmed termination runbook](assessment-contract.md#unconfirmed-termination).
Then run `helm uninstall` and `kubectl delete assessmentprovider` as in
step 6. The scan Jobs and ConfigMaps of the chart live in its release
namespace.

## Conformance

Run the reusable conformance suite for remote reporting providers,
[`pkg/providerkit/conformance`](../../pkg/providerkit/conformance/doc.go),
from the tests of your module against your provider endpoint. It plays the
host. Over the wire, it checks credentials, malformed requests and
responses, negative scope, bounded transfer, duplicate operations and
deterministic evaluation. It imports only public packages. The steps above do
not depend on it. Its scan section checks Start, Get and Cancel of a scan
provider
([scan providers](external-provider-quickstart.md#scan-providers)).
