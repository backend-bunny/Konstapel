#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/image/lib.sh
docker load -i out/image/image.tar
# Name the exact locally loaded image ID, so cleanup never removes another tag.
id=$(docker image inspect "$IMAGE:build-amd64" --format '{{.Id}}')
trap 'docker image rm "$id" >/dev/null 2>&1 || true' EXIT
test "$(docker image inspect "$id" --format '{{.Config.User}}')" = 65532
options=(--rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev)
docker run "${options[@]}" "$id" generate --output /tmp/generated
docker run "${options[@]}" -v "$PWD/testdata:/evidence:ro" "$id" convert --capture /evidence/capture.json --output /tmp/converted
# The image starts the service entry point (add-kubectl-plugin 5.1): the
# entrypoint is unchanged, version reports the release, the deployed service
# commands keep their flags, and the retained user commands answer help.
test "$(docker image inspect "$id" --format '{{json .Config.Entrypoint}}')" = '["/usr/bin/konstapel"]'
test "$(docker run "${options[@]}" "$id" version)" = "konstapel version $(cat VERSION)"
help() { docker run "${options[@]}" "$id" "$@" 2>&1 || true; }
out=$(help controller -h)
for flag in -leader-elect -health-probe-bind-address -metrics-bind-address -protected-package-readers; do
  grep -q -- "^  $flag" <<<"$out" || { echo "controller does not define $flag" >&2; exit 1; }
done
out=$(help download-server -h)
for flag in -listen -tls-cert-file -audience -attachment-max-bytes; do
  grep -q -- "^  $flag" <<<"$out" || { echo "download-server does not define $flag" >&2; exit 1; }
done
for command in preview evidence status replay; do
  out=$(help "$command" -h)
  grep -qi "^usage: konstapel $command" <<<"$out" || { echo "$command help missing" >&2; exit 1; }
done
# The image build boundary: Cobra enters the service build only through the
# reviewed Kubernetes library path, and no user CLI package is linked. The
# executable metadata checks below rely on these closure checks.
# The image build also links no bundle authoring package
# (enable-independent-bundle-authoring 5.4).
go test -count=1 -run '^TestServiceBuild(CobraPaths|HasNoUserCLI|HasNoAuthoring)$' ./cmd/konstapel-service
python3 - <<'PY'
import json
from pathlib import Path
from scripts.image.sources import image_files
files = dict(image_files('out/image/image.tar', lambda p: p in ('bin/sh', 'usr/bin/sh', 'sbin/apk', 'usr/bin/apk', 'usr/share/konstapel/NOTICE') or Path(p).name.startswith('kubectl')))
assert 'usr/share/konstapel/NOTICE' in files, 'NOTICE missing from image'
assert not any(p in files for p in ('bin/sh', 'usr/bin/sh', 'sbin/apk', 'usr/bin/apk')), 'Unexpected shell/package manager'
assert not any(Path(p).name.startswith('kubectl') for p in files), 'Unexpected kubectl binary (including versioned names)'
sbom = json.loads(Path('out/image/sbom-complete.spdx.json').read_text())
assert not any(p['name'].startswith('kubectl') for p in sbom['packages']), 'kubectl package remains in SBOM'
assert any(p['name'] == 'github.com/oscal-compass/compliance-to-policy-go/v2' for p in sbom['packages']), 'C2P module missing from SBOM'
# The test-only reporting provider and the conformance harness never ship
# (add-assessment-provider-contract 4.3): no Konstapel file in the image,
# binaries, plugin manifest or content, carries their package paths or
# identities (internal/provider/installed checks the same markers before
# the image is built). Neither does the example reporting provider
# (examples/external-provider/reporting, add-external-assessment-providers
# 5.1), which only its own reference image and chart carry.
markers = [b'internal/provider/reporttest', b'internal/provider/conformance', b'konstapel-reporttest', b'reporttest.konstapel.io',
           b'example-reporting', b'reporting.example.test', b'example.com/konstapel-reporting']
payload = dict(image_files('out/image/image.tar', lambda p: p.startswith('usr/share/konstapel/')))
for name in ('usr/share/konstapel/bin/konstapel', 'usr/share/konstapel/bin/konstapel-provider', 'usr/share/konstapel/bin/c2p-konstapel-kyverno-manifest.json'):
    assert name in payload, f'{name} missing from image'
assert json.loads(payload['usr/share/konstapel/bin/c2p-konstapel-kyverno-manifest.json'])['metadata']['id'] == 'konstapel-kyverno', 'unexpected C2P plugin manifest'
# One konstapel-provider executable, the Kyverno C2P plugin manifest and the
# konstapel-trivy package-reader manifest, no Trivy scanner, no second
# provider executable (add-trivy 5.2, 3.14). The Trivy entry names the same
# executable and serves conversion only: its only option is the required
# capture, so it cannot render policy, and it advertises no Trivy support.
bindir = sorted(n for n in payload if n.startswith('usr/share/konstapel/bin/'))
trivy_manifest = 'usr/share/konstapel/bin/c2p-konstapel-trivy-manifest.json'
assert bindir == ['usr/share/konstapel/bin/c2p-konstapel-kyverno-manifest.json', trivy_manifest, 'usr/share/konstapel/bin/konstapel', 'usr/share/konstapel/bin/konstapel-provider'], f'unexpected plugin payload: {bindir}'
kyverno_m = json.loads(payload['usr/share/konstapel/bin/c2p-konstapel-kyverno-manifest.json'])
trivy_m = json.loads(payload[trivy_manifest])
assert trivy_m['metadata']['id'] == 'konstapel-trivy' and trivy_m['metadata']['types'] == ['pvp'], 'unexpected konstapel-trivy manifest identity'
assert trivy_m['executablePath'] == kyverno_m['executablePath'] == 'konstapel-provider' and trivy_m['sha256'] == kyverno_m['sha256'], 'the konstapel-trivy manifest names another executable'
assert trivy_m['configuration'] == [{'name': 'capture', 'required': True}], f"the konstapel-trivy manifest is not conversion only: {trivy_m['configuration']}"
assert 'not supported' in trivy_m['metadata']['description'], 'the konstapel-trivy manifest advertises Trivy support'
assert [p for p in dict(image_files('out/image/image.tar', lambda p: 'trivy' in p.lower()))] == [trivy_manifest], 'Trivy binary or file in image'
assert not any('trivy' in p['name'].lower() for p in sbom['packages']), 'Trivy package in SBOM'
leaks = sorted({(p, m.decode()) for p, data in payload.items() for m in markers if m in data})
assert not leaks, f'test-only provider shipped in the image: {leaks}'
# The build boundary (add-kubectl-plugin 5.1, design decision 7): no user
# CLI program, interactive command tree, shell completion file or
# completion adapter ships. Go executables are identified by their build
# information (go version -m), not by a byte scan: the service executable
# links Cobra through the reviewed Kubernetes library path
# (cmd/konstapel-service/testdata/cobra-paths.txt), which a byte scan would
# also find.
import subprocess
import tarfile
import tempfile
completion = ('bash-completion', 'zsh/', 'site-functions', 'fish/', 'completion')
names = [p for p, _ in image_files('out/image/image.tar', lambda p: True)]
assert not [p for p in names if any(c in p.lower() for c in completion) or Path(p).name.startswith(('_konstapel', 'kubectl'))], \
    'completion files or a completion adapter in the image'
links = {}
with tarfile.open('out/image/image.tar') as image:
    for layer_name in json.load(image.extractfile('manifest.json'))[0]['Layers']:
        with tarfile.open(fileobj=image.extractfile(layer_name), mode='r:*') as layer:
            links.update({m.name.removeprefix('./').lstrip('/'): m.linkname for m in layer if m.issym()})
assert links.get('usr/bin/konstapel') == '/usr/share/konstapel/bin/konstapel', f"usr/bin/konstapel links to {links.get('usr/bin/konstapel')}"
module = 'github.com/backend-bunny/Konstapel'
cobra_version = subprocess.check_output(['go', 'list', '-m', '-f', '{{.Version}}', 'github.com/spf13/cobra'], text=True).strip()
mains = {}
with tempfile.TemporaryDirectory() as tmp:
    for path, data in image_files('out/image/image.tar', lambda p: True):
        if not data.startswith(b'\x7fELF'):
            continue
        exe = Path(tmp) / 'exe'
        exe.write_bytes(data)
        info = subprocess.run(['go', 'version', '-m', str(exe)], capture_output=True, text=True)
        if info.returncode != 0:
            continue  # not a Go executable
        fields = [line.strip().split('\t') for line in info.stdout.splitlines()]
        main = next(f[1] for f in fields if f[0] == 'path')
        deps = {f[1]: f[2] for f in fields if f[0] == 'dep'}
        mains[path] = main
        if 'github.com/spf13/cobra' in deps:
            assert main == module + '/cmd/konstapel-service', f'{path} ({main}) links Cobra outside the reviewed service build path'
            assert deps['github.com/spf13/cobra'] == cobra_version, f'{path} links Cobra {deps["github.com/spf13/cobra"]}, go.mod has {cobra_version}'
assert mains == {'usr/share/konstapel/bin/konstapel': module + '/cmd/konstapel-service',
                 'usr/share/konstapel/bin/konstapel-provider': module + '/cmd/konstapel-provider'}, \
    f'unexpected Go executables (the native CLI and the kubectl plugin must not ship): {mains}'
assert all(not p['name'].startswith('github.com/spf13/cobra') or p.get('versionInfo') == cobra_version for p in sbom['packages']), \
    'the SBOM records Cobra at another version than go.mod'
# The external bundle authoring tools stay in native installations
# (enable-independent-bundle-authoring 5.4): no Kyverno CLI, OSCAL CLI,
# Java runtime or Java archive in the image or its SBOM. The Go executable
# check above already refuses a Kyverno CLI by its build information.
tools = [p for p in names if Path(p).name in ('kyverno', 'oscal-cli', 'oscal-cli.bat', 'java') or p.endswith('.jar')]
assert not tools, f'authoring tool files in the image: {tools}'
tool_pkgs = [p['name'] for p in sbom['packages'] if any(t in p['name'].lower() for t in ('oscal-cli', 'openjdk', 'temurin', 'jdk', 'jre'))]
assert not tool_pkgs, f'authoring tool packages in the SBOM: {tool_pkgs}'
PY
cp out/image/build.sha256 out/image/tested.sha256
