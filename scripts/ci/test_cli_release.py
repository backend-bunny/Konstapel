"""Release integration of the native command-line archives
(add-kubectl-plugin 4.1). Three parts:

* Publication gating: only the release-please workflow on main publishes
  the archives, and only after release-please created a release. Pull
  requests and ordinary main pushes cannot reach those jobs.
* Source and version binding and write-once attachment: scripts/cli-release.sh
  runs on real archives (scripts/package-archives.sh) in a clean clone with a
  disposable release tag. `gh release` is stubbed: the GitHub Release is a
  directory of assets.
* A non-public verification rehearsal: internal/clirelease issues
  look-alike GitHub attestation bundles from a disposable in-memory CA and
  timestamp authority, and the real `gh attestation verify` checks them
  offline (--bundle, --custom-trusted-root) without a GitHub login. Altered
  archives, a rewritten checksums file and wrong identities must fail.
Nothing contacts GitHub, Sigstore or a registry, and nothing is published.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
VERSION = (ROOT / "VERSION").read_text().strip()
TAG = "v" + VERSION
TARGETS = ["linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"]
ARCHIVES = [f"konstapel_{VERSION}_{t.replace('/', '_')}.tar.gz" for t in TARGETS]
CHECKSUMS = f"konstapel_{VERSION}_checksums.txt"
BUNDLE = f"konstapel_{VERSION}_provenance.sigstore.json"
CLI_JOBS = ("cli-archives", "cli-smoke", "publish-cli")
# The output of scripts/package-archives.sh for this commit, from a clean
# checkout. Without it the test assembles host-built archives.
REAL_ARCHIVES = os.environ.get("KONSTAPEL_CLI_ARCHIVES")


def job(workflow, name):
    """The text of one job of a workflow file (no YAML parser in Devbox)."""
    text = (WORKFLOWS / workflow).read_text()
    found = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  \S|\Z)", text)
    assert found, f"{workflow} has no job {name}"
    return found.group(1)


def triggers(workflow):
    text = (WORKFLOWS / workflow).read_text()
    block = re.search(r"(?ms)^on:\n(.*?)(?=^\S)", text).group(1)
    return set(re.findall(r"(?m)^  (\w+):", block))


def permissions(body):
    block = re.search(r"(?m)^    permissions:\n((?:      .*\n)+)", body)
    assert block, "the job must state its permissions"
    return dict(re.findall(r"(?m)^      ([\w-]+): (\w+)", block.group(1)))


def needs(body):
    m = re.search(r"(?m)^    needs: (.*)$", body).group(1)
    return set(re.findall(r"[\w-]+", m))


class GatingTests(unittest.TestCase):
    """A pull request or an ordinary push to main cannot publish the archives."""

    def test_only_the_release_workflow_publishes_command_line_archives(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text()
            with self.subTest(workflow=path.name):
                self.assertNotIn("pull_request_target", text)
                self.assertNotIn("KONSTAPEL_ATTESTATION_TRUSTED_ROOT", text, "the rehearsal trust root is for tests only")
                if path.name == "release-please.yml":
                    continue
                for publishing in ("cli-release.sh attach", "cli-release.sh check-source", "cli-release-inputs",
                                   "konstapel_*", "gh release upload"):
                    self.assertNotIn(publishing, text)
        native = (WORKFLOWS / "native-smoke.yml").read_text()
        self.assertNotRegex(native, r"(?m)^\s+(id-token|attestations|contents|packages): write")
        self.assertNotIn("actions/attest", native)
        self.assertNotIn("cosign", native)

    def test_release_workflow_runs_only_for_main_pushes_and_dispatch(self):
        self.assertEqual(triggers("release-please.yml"), {"push", "workflow_dispatch"})
        text = (WORKFLOWS / "release-please.yml").read_text()
        self.assertRegex(text, r"(?m)^  push:\n    branches: \[main\]\n")
        # A dispatch from another branch skips release-please, so it creates
        # no release and every job below is skipped.
        self.assertIn("    if: github.ref == 'refs/heads/main'\n", job("release-please.yml", "release-please"))

    def test_cli_jobs_run_only_after_release_please_created_a_release(self):
        archives = job("release-please.yml", "cli-archives")
        self.assertEqual(needs(archives), {"release-please"})
        self.assertIn("    if: needs.release-please.outputs.release_created == 'true'\n", archives)
        # The later jobs have no own condition, so a skipped or failed
        # predecessor skips them; always() or continue-on-error would not.
        self.assertEqual(needs(job("release-please.yml", "cli-smoke")), {"release-please", "cli-archives"})
        self.assertEqual(needs(job("release-please.yml", "publish-cli")), {"release-please", "cli-archives", "cli-smoke"})
        for name in CLI_JOBS:
            body = job("release-please.yml", name)
            with self.subTest(job=name):
                if name != "cli-archives":
                    self.assertNotRegex(body, r"(?m)^    if:")
                self.assertNotIn("always()", body)
                self.assertNotIn("continue-on-error", body)
                self.assertNotIn("github.event.pull_request", body)
                for ref in re.findall(r"(?m)^          ref: (.*)$", body):
                    self.assertEqual(ref, "${{ needs.release-please.outputs.tag_name }}")
        notes = job("release-please.yml", "release-notes")
        self.assertIn("publish-cli", needs(notes))
        self.assertIn('bash scripts/cli-release.sh notes "$RELEASE_TAG" "$RUNNER_TEMP/release-notes.md"', notes)

    def test_only_the_publishing_job_can_write_or_sign(self):
        self.assertEqual(permissions(job("release-please.yml", "cli-archives")), {"contents": "read", "actions": "read"})
        self.assertEqual(permissions(job("release-please.yml", "cli-smoke")), {"contents": "read"})
        self.assertEqual(permissions(job("release-please.yml", "publish-cli")),
                         {"contents": "write", "id-token": "write", "attestations": "write"})
        # The publish job uses the same attestation permissions as the image
        # job of this workflow, so it needs no new repository setting.
        self.assertEqual({k: v for k, v in permissions(job("release-please.yml", "publish-release")).items()
                          if k in ("id-token", "attestations")}, {"id-token": "write", "attestations": "write"})

    def test_release_build_is_accepted_and_bound_before_any_upload(self):
        archives = job("release-please.yml", "cli-archives")
        order = [archives.index(s) for s in ("git merge-base --is-ancestor HEAD origin/main",
                                             "scripts/ci/require-acceptance.py --commit",
                                             "task build -- archives",
                                             "scripts/cli-release.sh check-source \"$RELEASE_TAG\"",
                                             "actions/upload-artifact@")]
        self.assertEqual(order, sorted(order))
        publish = job("release-please.yml", "publish-cli")
        order = [publish.index(s) for s in ("cli-release.sh check-source", "actions/attest-build-provenance@",
                                            "cli-release.sh verify", "cli-release.sh attach")]
        self.assertEqual(order, sorted(order))
        self.assertIn("subject-path: ${{ runner.temp }}/cli/archives/konstapel_*\n", publish)
        self.assertNotIn("push-to-registry", publish)

    def test_every_target_runs_its_native_smoke_check_before_publication(self):
        smoke = job("release-please.yml", "cli-smoke")
        native = job("native-smoke.yml", "smoke")
        matrix = re.findall(r"\{target: ([\w/]+), runner: ([\w.-]+)\}", smoke)
        self.assertEqual([t for t, _ in matrix], TARGETS)
        self.assertEqual(matrix, re.findall(r"\{target: ([\w/]+), runner: ([\w.-]+)\}", native))
        self.assertIn("fail-fast: false", smoke)
        self.assertIn('test "$os/$arch" = "$TARGET"', smoke)
        self.assertIn('scripts/native-smoke.sh check "$RUNNER_TEMP/cli/archives" "$RUNNER_TEMP/cli/package"', smoke)
        script = (ROOT / "scripts/package-archives.sh").read_text()
        self.assertIn('targets="' + " ".join(TARGETS) + '"', script)
        self.assertIn('targets="' + " ".join(TARGETS) + '"', (ROOT / "scripts/cli-release.sh").read_text())


GH = r'''#!/usr/bin/env bash
set -euo pipefail
rel=$FAKE_RELEASE
case "$1 $2" in
  "release view")
    [ "$3" = "$FAKE_TAG" ] || { echo "release not found" >&2; exit 1; }
    ls "$rel" | jq -R . | jq -s --argjson draft "$(cat "$FAKE_DRAFT")" '{isDraft: $draft, assets: map({name: .})}' ;;
  "release download") cp "$rel/$5" "$7/" ;;
  "release upload") shift 3; for f in "$@"; do [[ -e $rel/$(basename "$f") ]] && { echo "asset exists" >&2; exit 1; }; cp "$f" "$rel/"; echo "uploaded $(basename "$f")" >> "$FAKE_LOG"; done ;;
  "attestation verify") exec "$REAL_GH" "$@" ;;
  *) echo "unexpected gh $*" >&2; exit 2 ;;
esac
'''


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("gh", "go", "jq", "git"):
            assert shutil.which(tool), f"{tool} is required (run inside Devbox)"
        cls.base = Path(tempfile.mkdtemp())
        cls.clone = cls.base / "repo"
        subprocess.run(["git", "clone", "--quiet", "--no-hardlinks", str(ROOT), str(cls.clone)], check=True)
        cls.head = run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True).stdout.strip()
        subprocess.run(["git", "checkout", "--quiet", cls.head], cwd=cls.clone, check=True)
        subprocess.run(["git", "tag", "-f", TAG, cls.head], cwd=cls.clone, check=True, capture_output=True)
        cls.built = cls.base / "built"
        if REAL_ARCHIVES:
            shutil.copytree(REAL_ARCHIVES, cls.built)
        else:
            cls.assemble()
        cls.bundles = cls.base / "bundles"
        cls.bundles.mkdir()
        cls.issue_bundles()

    @classmethod
    def assemble(cls):
        """Archives in the layout of scripts/package-archives.sh, from one
        host build of this commit, because eight cross builds take minutes.
        The native-smoke workflow runs this test on the real archives
        (KONSTAPEL_CLI_ARCHIVES), and the release smoke-tests each platform."""
        host = cls.base / "host"
        for cmd in ("konstapel", "kubectl-konstapel"):
            p = run(["go", "build", "-mod=readonly", "-trimpath", "-ldflags", f"-s -w -X main.version={VERSION}", "-o",
                     str(host / cmd), f"./cmd/{cmd}"], cwd=cls.clone, env=dict(os.environ, CGO_ENABLED="0"))
            assert p.returncode == 0, p.stderr
        cls.built.mkdir()
        for archive in ARCHIVES:
            name = archive[: -len(".tar.gz")]
            tree = cls.base / "trees" / name
            shutil.copytree(host, tree / "bin")
            shutil.copytree(cls.clone / "content", tree / "share/konstapel/content")
            for f in ("LICENSE", "NOTICE"):
                shutil.copy(cls.clone / f, tree)
            subprocess.run(["tar", "-C", str(tree.parent), "-czf", str(cls.built / archive), name], check=True)
        sums = run(["sha256sum", *ARCHIVES], cwd=cls.built, check=True).stdout
        (cls.built / CHECKSUMS).write_text(sums)

    @classmethod
    def issue_bundles(cls):
        subjects = [str(cls.built / f) for f in ARCHIVES + [CHECKSUMS]]
        good = {"subjects": subjects, "repo": "backend-bunny/Konstapel", "workflow": ".github/workflows/release-please.yml",
                "ref": "refs/heads/main", "commit": cls.head, "runner": "github-hosted"}
        variants = {
            "good": {},
            "other-commit": {"commit": "0" * 40},
            "other-workflow": {"workflow": ".github/workflows/native-smoke.yml"},
            "pull-request": {"ref": "refs/pull/1/merge"},
            "self-hosted": {"runner": "self-hosted"},
            "fork": {"repo": "someone/Konstapel"},
            "untrusted-ca": {"untrusted": True},
        }
        spec = [dict(good, name=n, **v) for n, v in variants.items()]
        (cls.base / "spec.json").write_text(json.dumps(spec))
        env = dict(os.environ, KONSTAPEL_REHEARSAL_SPEC=str(cls.base / "spec.json"), KONSTAPEL_REHEARSAL_OUT=str(cls.bundles))
        p = run(["go", "test", "-mod=readonly", "-count=1", "-run", "^TestWriteRehearsalAttestations$", "./internal/clirelease"],
                cwd=ROOT, env=env)
        assert p.returncode == 0, p.stdout + p.stderr
        assert (cls.bundles / "good.sigstore.json").is_file(), p.stdout

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base)

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=self.base))
        self.archives = self.dir / "archives"
        shutil.copytree(self.built, self.archives)
        self.release = self.dir / "release"
        self.release.mkdir()
        self.log = self.dir / "log"
        self.log.write_text("")
        self.draft = self.dir / "draft"
        self.draft.write_text("false")
        bin_ = self.dir / "bin"
        bin_.mkdir()
        (bin_ / "gh").write_text(GH)
        (bin_ / "gh").chmod(0o755)
        config = self.dir / "gh-config"
        config.mkdir()
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GH_HOST")}
        # No GitHub login: the bundle path of gh must not need one.
        self.env = dict(env, PATH=f"{bin_}:{os.environ['PATH']}", REAL_GH=shutil.which("gh"), GH_CONFIG_DIR=str(config),
                        GH_NO_UPDATE_NOTIFIER="1", FAKE_RELEASE=str(self.release), FAKE_LOG=str(self.log),
                        FAKE_DRAFT=str(self.draft), FAKE_TAG=TAG, GITHUB_SHA=self.head,
                        KONSTAPEL_ATTESTATION_TRUSTED_ROOT=str(self.bundles / "trusted_root.jsonl"))
        self.addCleanup(shutil.rmtree, self.dir)

    def cli(self, *args, cwd=None, **env):
        return run(["bash", "scripts/cli-release.sh", *map(str, args)], cwd=cwd or self.clone, env=dict(self.env, **env))

    def bundle(self, name):
        return self.bundles / f"{name}.sigstore.json"

    def assertFails(self, p, message):
        self.assertNotEqual(p.returncode, 0, p.stdout)
        self.assertIn(message, p.stderr)

    # ---- source and version binding -------------------------------------

    def test_archives_and_checksums_come_from_one_build(self):
        if not REAL_ARCHIVES:
            self.skipTest("set KONSTAPEL_CLI_ARCHIVES to the output of scripts/package-archives.sh (the native-smoke workflow does)")
        self.assertEqual(sorted(p.name for p in self.built.iterdir()), sorted(ARCHIVES + [CHECKSUMS]))
        lines = (self.built / CHECKSUMS).read_text().splitlines()
        self.assertEqual([line.split("  ")[1] for line in lines], ARCHIVES)

    def test_real_archives_hold_the_programs_and_the_completion_assets(self):
        """The release ships the archives of package-archives.sh unchanged,
        so the attested archives hold the 5.5 completion assets."""
        if not REAL_ARCHIVES:
            self.skipTest("set KONSTAPEL_CLI_ARCHIVES to the output of scripts/package-archives.sh (the native-smoke workflow does)")
        executables = {"bin/konstapel", "bin/kubectl-konstapel", "bin/kubectl_complete-konstapel"}
        files = {"share/bash-completion/completions/konstapel", "share/zsh/site-functions/_konstapel",
                 "share/konstapel/content/SHA256SUMS", "LICENSE", "NOTICE"}
        for archive in ARCHIVES:
            name = archive[: -len(".tar.gz")]
            with tarfile.open(self.built / archive) as tar:
                members = {m.name: m for m in tar.getmembers()}
                self.assertEqual({n.split("/", 1)[0] for n in members}, {name}, archive)
                for f in executables | files:
                    member = members.get(f"{name}/{f}")
                    self.assertIsNotNone(member, f"{archive}: no {f}")
                    self.assertTrue(member.isfile(), f"{archive}: {f} is not a file")
                    if f in executables:
                        self.assertEqual(member.mode & 0o777, 0o755, f"{archive}: {f} mode {oct(member.mode)}")
                self.assertEqual(tar.extractfile(f"{name}/share/zsh/site-functions/_konstapel").readline(), b"#compdef konstapel\n")
                self.assertEqual(tar.extractfile(f"{name}/bin/kubectl_complete-konstapel").read(),
                                 (ROOT / "cmd/kubectl-konstapel/kubectl_complete-konstapel").read_bytes(), archive)
                extra = {n for n in members if not n.startswith(f"{name}/share/konstapel/content/")} \
                    - {f"{name}/{f}" for f in executables | files} \
                    - {name, f"{name}/bin", f"{name}/share", f"{name}/share/konstapel", f"{name}/share/konstapel/content",
                       f"{name}/share/bash-completion", f"{name}/share/bash-completion/completions",
                       f"{name}/share/zsh", f"{name}/share/zsh/site-functions"}
                self.assertEqual(extra, set(), f"{archive}: unexpected entries")

    def test_source_binding_accepts_the_release_build(self):
        p = self.cli("check-source", TAG, self.archives)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(f"version {VERSION} from {self.head} ({TAG})", p.stdout)

    def test_source_binding_refuses_another_run_commit(self):
        self.assertFails(self.cli("check-source", TAG, self.archives, GITHUB_SHA="1" * 40), "rerun the release run")

    def test_source_binding_refuses_a_tag_for_another_version_or_commit(self):
        self.assertFails(self.cli("check-source", "v9.9.9", self.archives), "VERSION is")
        self.assertFails(self.cli("check-source", "release-1", self.archives), "not a release tag")
        other = self.dir / "other"
        subprocess.run(["git", "clone", "--quiet", str(self.clone), str(other)], check=True)
        subprocess.run(["git", "checkout", "--quiet", self.head], cwd=other, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet",
                        "--allow-empty", "-m", "later"], cwd=other, check=True)
        subprocess.run(["git", "tag", "-f", TAG, self.head], cwd=other, check=True, capture_output=True)
        self.assertFails(self.cli("check-source", TAG, self.archives, cwd=other), "is not the commit")

    def test_source_binding_refuses_a_modified_checkout(self):
        other = self.dir / "dirty"
        subprocess.run(["git", "clone", "--quiet", str(self.clone), str(other)], check=True)
        subprocess.run(["git", "checkout", "--quiet", TAG], cwd=other, check=True, capture_output=True)
        with open(other / "README.md", "a") as f:
            f.write("changed\n")
        self.assertFails(self.cli("check-source", TAG, self.archives, cwd=other), "changes to tracked files")

    def test_source_binding_refuses_altered_missing_or_extra_assets(self):
        with open(self.archives / ARCHIVES[1], "ab") as f:
            f.write(b"\0")
        self.assertFails(self.cli("check-source", TAG, self.archives), "does not match")
        shutil.copy(self.built / ARCHIVES[1], self.archives / ARCHIVES[1])
        (self.archives / "extra.txt").write_text("x")
        self.assertFails(self.cli("check-source", TAG, self.archives), "must hold exactly")
        (self.archives / "extra.txt").unlink()
        (self.archives / ARCHIVES[2]).unlink()
        self.assertFails(self.cli("check-source", TAG, self.archives), "must hold exactly")

    def test_source_binding_refuses_programs_from_another_commit(self):
        # A well-formed archive set with matching checksums, but the programs
        # of a newer commit: check-source reads the commit that Go recorded.
        other = self.dir / "newer"
        subprocess.run(["git", "clone", "--quiet", str(self.clone), str(other)], check=True)
        subprocess.run(["git", "checkout", "--quiet", "-B", "newer", self.head], cwd=other, check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "--quiet",
                        "--allow-empty", "-m", "newer"], cwd=other, check=True)
        work = self.dir / "swap"
        name = ARCHIVES[0][: -len(".tar.gz")]
        work.mkdir()
        subprocess.run(["tar", "-C", str(work), "-xzf", str(self.archives / ARCHIVES[0])], check=True)
        newer_bin = self.dir / "konstapel"
        p = run(["go", "build", "-mod=readonly", "-trimpath", "-ldflags", f"-s -w -X main.version={VERSION}", "-o",
                 str(newer_bin), "./cmd/konstapel"], cwd=other, env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64"))
        self.assertEqual(p.returncode, 0, p.stderr)
        shutil.copy(newer_bin, work / name / "bin/konstapel")
        subprocess.run(["tar", "-C", str(work), "-czf", str(self.archives / ARCHIVES[0]), name], check=True)
        sums = run(["sha256sum", *ARCHIVES], cwd=self.archives, check=True).stdout
        (self.archives / CHECKSUMS).write_text(sums)
        self.assertFails(self.cli("check-source", TAG, self.archives), f"is not built from {self.head}")

    # ---- verification rehearsal -----------------------------------------

    def test_documented_verification_accepts_the_released_archives(self):
        p = self.cli("verify", TAG, self.archives, self.bundle("good"))
        self.assertEqual(p.returncode, 0, p.stderr)
        for f in ARCHIVES + [CHECKSUMS]:
            self.assertIn(f"verified {f}", p.stdout)

    def test_altered_archive_fails_the_checksums(self):
        with open(self.archives / ARCHIVES[3], "ab") as f:
            f.write(b"\0")
        self.assertFails(self.cli("verify", TAG, self.archives, self.bundle("good")), f"does not match {CHECKSUMS}")

    def test_altered_archive_with_rewritten_checksums_fails_the_provenance(self):
        # An attacker who can replace assets also rewrites the checksums:
        # the checksums pass, the attestation does not.
        with open(self.archives / ARCHIVES[0], "ab") as f:
            f.write(b"\0")
        sums = run(["sha256sum", *ARCHIVES], cwd=self.archives, check=True).stdout
        (self.archives / CHECKSUMS).write_text(sums)
        self.assertFails(self.cli("verify", TAG, self.archives, self.bundle("good")), "the provenance does not verify")
        # gh itself refuses each altered file, not only the first one.
        for f in (ARCHIVES[0], CHECKSUMS):
            with self.subTest(file=f):
                p = run(["gh", "attestation", "verify", str(self.archives / f), "--bundle", str(self.bundle("good")),
                         "--custom-trusted-root", str(self.bundles / "trusted_root.jsonl"), "--repo", "backend-bunny/Konstapel"],
                        env=self.env)
                self.assertNotEqual(p.returncode, 0)

    def test_provenance_of_another_source_or_signer_fails(self):
        for name in ("other-commit", "other-workflow", "pull-request", "self-hosted", "fork", "untrusted-ca"):
            with self.subTest(bundle=name):
                self.assertFails(self.cli("verify", TAG, self.archives, self.bundle(name)), "the provenance does not verify")

    def test_documented_commands_match_the_verifier(self):
        # docs/releases.md tells users to run what `verify` runs.
        doc = (ROOT / "docs/releases.md").read_text()
        section = doc.split("### Verify the command-line archives", 1)[1].split("\n## ", 1)[0]
        script = (ROOT / "scripts/cli-release.sh").read_text()
        signer = "github.com/backend-bunny/Konstapel/.github/workflows/release-please.yml@refs/heads/main"
        self.assertIn(f"signer={signer}\n", script)
        self.assertIn("source_ref=refs/heads/main\n", script)
        for text in ("sha256sum --strict -c", "gh attestation verify", "--repo backend-bunny/Konstapel",
                     f"--signer-workflow {signer}", "--source-ref refs/heads/main", '--source-digest "$commit"',
                     "--deny-self-hosted-runners", f"--bundle konstapel_${{VERSION}}_provenance.sigstore.json"):
            with self.subTest(text=text):
                self.assertIn(text, section)
        for flag in ("--repo", "--signer-workflow", "--source-ref", "--source-digest", "--deny-self-hosted-runners", "--bundle"):
            self.assertIn(flag, script)

    # ---- write-once attachment ------------------------------------------

    def attach(self, bundle="good"):
        return self.cli("attach", TAG, self.archives, self.bundle(bundle))

    def test_attach_uploads_once_and_a_retry_is_a_no_op(self):
        p = self.attach()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(sorted(a.name for a in self.release.iterdir()), sorted(ARCHIVES + [CHECKSUMS, BUNDLE]))
        self.assertEqual((self.release / BUNDLE).read_bytes(), self.bundle("good").read_bytes())
        uploads = self.log.read_text()
        # A rerun of the publish job makes a new attestation; the attached
        # bundle stays because it verifies the same archives.
        p = self.attach("other-workflow")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.log.read_text(), uploads)
        self.assertEqual((self.release / BUNDLE).read_bytes(), self.bundle("good").read_bytes())

    def test_partial_attachment_resumes(self):
        shutil.copy(self.archives / ARCHIVES[0], self.release)
        p = self.attach()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn(f"uploaded {ARCHIVES[0]}", self.log.read_text())
        self.assertEqual(sorted(a.name for a in self.release.iterdir()), sorted(ARCHIVES + [CHECKSUMS, BUNDLE]))

    def test_attach_never_replaces_different_bytes(self):
        (self.release / ARCHIVES[2]).write_bytes(b"other bytes")
        self.assertFails(self.attach(), "a released asset is never replaced")
        self.assertEqual(self.log.read_text(), "")

    def test_attach_refuses_an_attached_bundle_that_does_not_verify(self):
        shutil.copy(self.bundle("other-commit"), self.release / BUNDLE)
        self.assertFails(self.attach(), f"the attached {BUNDLE} does not verify")
        self.assertEqual(self.log.read_text(), "")

    def test_attach_requires_a_published_release(self):
        self.draft.write_text("true")
        self.assertFails(self.attach(), "is not a published release")
        self.assertFails(self.cli("attach", "v9.9.9", self.archives, self.bundle("good")), "release not found")

    def test_release_notes_block_is_idempotent(self):
        notes = self.dir / "notes.md"
        notes.write_text("## Changes\n\n- feat: x\n\n<!-- konstapel-image:start -->\nimage\n<!-- konstapel-image:end -->\n")
        p = self.cli("notes", TAG, notes)
        self.assertEqual(p.returncode, 0, p.stderr)
        once = notes.read_text()
        self.assertEqual(self.cli("notes", TAG, notes).returncode, 0)
        self.assertEqual(notes.read_text(), once)
        self.assertTrue(once.startswith("## Changes\n\n- feat: x\n\n<!-- konstapel-image:start -->"))
        for f in ARCHIVES:
            self.assertIn(f"- `{f}`", once)
        self.assertIn("docs/releases.md#verify-the-command-line-archives", once)
        self.assertEqual(once.count("<!-- konstapel-cli:start -->"), 1)


if __name__ == "__main__":
    unittest.main()
