# Authoring an external reporting provider

This is the end-to-end guide for a *reporting* provider that runs as its own
service: build it from an independent module, install it, register it, run an
assessment, replay the retained package and uninstall it. It sequences the
[quickstart](external-provider-quickstart.md), the
[reference provider chart](external-provider-chart.md) and the
[protocol reference](external-provider-protocol.md); those pages hold the
detail and this one holds the order.

**Scope.** Reporting providers only (`Collect` and `Evaluate`). Scan
providers, and the guide's scan steps, are open
([task 6.3.2](../../openspec/changes/add-external-assessment-providers/tasks.md)):
they wait for the scan dispatch work (group 4), which is not approved. Nothing
here makes a provider supported or part of a Konstapel release. The example is
a test/demo provider.

## What CI runs

`task test` runs `scripts/examples/external-provider.sh`, which:

1. copies the example module into a fresh directory outside the repository,
   pointing its `replace` at the checkout by absolute path, and in that copy
   runs `go mod tidy -diff`, `gofmt`, `go vet`, `go test` (including the
   module's check that it imports only `pkg/providerapi/v1` and
   `pkg/providerkit`) and the build and run commands of step 1;
2. fails if this page stops quoting a command it runs.

The cluster steps (3 to 6) are exercised by acceptance group `providers`
(`TestLiveReferenceProviderChart`), which installs the chart from the same
kind of independent copy with the `helm install` of step 3, then drives
registration, registered runs, the upgrade recipe, replay and
`helm uninstall` against the disposable cluster
(`task acceptance GROUP=providers OUTPUT=/absolute/fresh/path`). Running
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

## Conformance

Run the reusable conformance suite for remote reporting providers,
[`pkg/providerkit/conformance`](../../pkg/providerkit/conformance/doc.go),
from your module's tests against your provider endpoint. It plays the host
and checks credentials, malformed requests and responses, negative scope,
bounded transfer, duplicate operations and deterministic evaluation over the
wire, and imports only public packages. The steps above do not depend on it.
Its scan section checks Start, Get and Cancel of a scan provider
([scan providers](external-provider-quickstart.md#scan-providers)).
