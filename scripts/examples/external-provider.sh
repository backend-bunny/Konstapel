#!/usr/bin/env bash
# Check the independent external-provider example module and run its
# documented quickstart (docs/integration/external-provider-quickstart.md):
# build the binaries, generate throwaway certificates, start the provider,
# wait for readiness, run the host, and confirm a wrong server identity is
# refused. Called by `task test`; needs no cluster or network beyond the Go
# module cache. Private keys only ever live in a temporary directory.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
example="$root/examples/external-provider/reporting"
doc="$root/docs/integration/external-provider-quickstart.md"
cd "$example"

# The module must be tidy and formatted, and build without network fetches.
if ! go mod tidy -diff >/dev/null; then
  echo "examples/external-provider/reporting/go.mod or go.sum is stale; run 'go mod tidy' there" >&2
  go mod tidy -diff >&2 || true
  exit 1
fi
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  printf 'Run gofmt on examples/external-provider/reporting:\n%s\n' "$unformatted" >&2
  exit 1
fi
go vet -mod=readonly ./...
go test -mod=readonly -count=1 ./...

# Every command below is quoted verbatim in the quickstart, so the guide and
# this run cannot drift apart.
documented=(
  'go build -mod=readonly -o "$work/" ./cmd/...'
  '"$work/quickstart-certs" -out "$work/tls"'
  '"$work/reporting-provider" -tls-dir "$work/tls/server" &'
  'curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:18444/readyz'
  '"$work/reporting-host" -tls-dir "$work/tls/host"'
  '"$work/reporting-host" -tls-dir "$work/tls/host" -server-name other.provider.example.test'
)
for line in "${documented[@]}"; do
  if ! grep -qF -- "$line" "$doc"; then
    echo "quickstart no longer documents: $line" >&2
    exit 1
  fi
done

work=$(mktemp -d)
server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

go build -mod=readonly -o "$work/" ./cmd/...
"$work/quickstart-certs" -out "$work/tls"
"$work/reporting-provider" -tls-dir "$work/tls/server" &
server_pid=$!
curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:18444/readyz
"$work/reporting-host" -tls-dir "$work/tls/host"
if "$work/reporting-host" -tls-dir "$work/tls/host" -server-name other.provider.example.test; then
  echo "the host reached a provider whose certificate does not name the expected server" >&2
  exit 1
fi
echo "external provider quickstart: ok"

# Replay walkthrough (docs/integration/external-provider-protocol.md): the
# retained package is replayed with source access denied, and the recompute
# path and unsupported versions are checked. Commands are quoted verbatim.
cd "$root"
protocol="$root/docs/integration/external-provider-protocol.md"
replay_documented=(
  'go build -mod=readonly -o "$work/konstapel" ./cmd/konstapel'
  'KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/package'
  "go test -mod=readonly -count=1 ./internal/controller -run 'TestExternalReplayFixture|TestExternalReplayRefusesUnsupportedVersions'"
  'KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/combined-package'
  "go test -mod=readonly -count=1 ./internal/controller -run 'TestCombinedReplayFixture|TestCombinedPackageMutationsAreRefused'"
)
for line in "${replay_documented[@]}"; do
  if ! grep -qF -- "$line" "$protocol"; then
    echo "replay walkthrough no longer documents: $line" >&2
    exit 1
  fi
done
go build -mod=readonly -o "$work/konstapel" ./cmd/konstapel
status=0
out=$(KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/package) || status=$?
if [ "$status" -ne 2 ] || ! grep -q '"status": "Unavailable"' <<<"$out"; then
  echo "stored replay did not report Unavailable with exit 2 (exit $status)" >&2
  exit 1
fi
go test -mod=readonly -count=1 ./internal/controller -run 'TestExternalReplayFixture|TestExternalReplayRefusesUnsupportedVersions'
# The combined package (add-narrow-scan-combined-evidence): both sources
# are reported, and its stored evaluation is never presented as recomputed.
status=0
out=$(KUBECONFIG=/nonexistent HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 "$work/konstapel" replay --package testdata/providers/replay/combined-package) || status=$?
if [ "$status" -ne 2 ] || ! grep -q '"status": "Unavailable"' <<<"$out" || ! grep -q '"source": "Existing"' <<<"$out"; then
  echo "combined replay did not report both sources and Unavailable with exit 2 (exit $status)" >&2
  exit 1
fi
go test -mod=readonly -count=1 ./internal/controller -run 'TestCombinedReplayFixture|TestCombinedPackageMutationsAreRefused'
echo "external provider replay walkthrough: ok"

# Authoring guide (docs/integration/external-provider-authoring.md), step 1:
# the same commands run from an independent copy of the example module outside
# the repository, with its replace pointing at this checkout by absolute path.
guide="$root/docs/integration/external-provider-authoring.md"
guide_documented=(
  'go mod tidy -diff'
  'go vet -mod=readonly ./...'
  'go test -mod=readonly -count=1 ./...'
  'go build -mod=readonly -o "$work/" ./cmd/...'
  'go test -mod=readonly -count=1 ./scan'
  "go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'"
  'helm install ref chart --namespace providers --set scan.enabled=true'
  'devbox run -- scripts/examples/reference-provider-image.sh /absolute/fresh/dir'
  "helm install ref chart --namespace providers"
  'kubectl get assessmentprovider example-reporting'
  'konstapel replay --package <package-directory>'
  'helm uninstall ref --namespace providers'
  'kubectl delete assessmentprovider example-reporting'
)
for line in "${guide_documented[@]}"; do
  if ! grep -qF -- "$line" "$guide"; then
    echo "authoring guide no longer documents: $line" >&2
    exit 1
  fi
done
# Stop the quickstart provider before the independent copy runs its own.
cleanup
trap - EXIT
indep=$(mktemp -d)
trap 'rm -rf "$indep"' EXIT
cp -R "$example/." "$indep/"
# Prove the copy is independent: only the replace target ties it to the checkout.
(cd "$indep" && go mod edit -replace "github.com/backend-bunny/Konstapel=$root")
(
  cd "$indep"
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  go mod tidy -diff
  go vet -mod=readonly ./...
  go test -mod=readonly -count=1 ./...
  go test -mod=readonly -count=1 ./scan
  go test -mod=readonly -count=1 ./scan -run 'TestReferenceScanWorkerConforms|TestScanConformanceCatchesBrokenReferenceWorkers'
  go build -mod=readonly -o "$work/" ./cmd/...
  "$work/quickstart-certs" -out "$work/tls"
  "$work/reporting-provider" -tls-dir "$work/tls/server" -listen 127.0.0.1:18453 -health-listen 127.0.0.1:18454 &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT
  curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:18454/readyz
  "$work/reporting-host" -tls-dir "$work/tls/host" -addr 127.0.0.1:18453
)
echo "external provider authoring guide (independent directory): ok"
