# DRAFT — #362 closure report (not posted)

> **Status: draft. Not posted to #362. Do not close #362 with it yet.**
> Prepared by task 1.3 of `expand-workload-policy-bundles` on 2026-12-19.
> `konstapel-linux-hardening` 0.2.0 is **not published**: the owner has not
> authorized the release. Every `<…>` placeholder below is filled only after
> the owner-authorized `bundle-release` run, the anonymous remote verification
> and the consumer walkthrough with the published digest
> (docs/policy-bundles.md, "Release candidate checklist", steps 11–14). Only the
> owner posts this report and closes #362 (step 15).

---

## Report text (paste into #362 after the placeholders are filled)

**Resolved by `konstapel-linux-hardening` 0.2.0** — published
`ghcr.io/backend-bunny/bundles/konstapel-linux-hardening@<published manifest digest>`,
tag `bundle/konstapel-linux-hardening/v0.2.0` at source commit `<40-hex release commit>`,
content digest `sha256:9a56a6b48708b7308057681550cda23d15b3ea600e11bae0c592be310c9082f0`
(pinned since the split change and unchanged through the release),
release run `<bundle-release run URL>` (`status=complete`).

### What changed

0.2.0 ships seven single-validation `ValidatingPolicy` checks instead of five
policies. The two multi-validation policies are split:

| 0.1.0 / vendored check | validation | 0.2.0 check |
| --- | --- | --- |
| `disallow-capabilities-strict` | 0 `drop-all` | `require-drop-all-capabilities` |
| `disallow-capabilities-strict` | 1 `add-net-bind-service-only` | `restrict-added-capabilities` |
| `restrict-seccomp-strict` | 0 `pod-profile-type` | `restrict-pod-seccomp-profile` |
| `restrict-seccomp-strict` | 1 `container-profile-type` | `require-container-seccomp-profile` |

Expressions, variables, matching, operations, the Windows guard and the
`exceptions.allowedImages`/`allowedValues` references are unchanged
(implementation: archived `split-hardening-policy-validations`; definition
unchanged since #404, change archived in #437).
The vendored bundle and the published 0.1.0 artifact are unchanged on purpose
(owner decision 2026-11-27); only a profile pinned to the 0.2.0 digest gets
independent outcomes. Migration: docs/integration/linux-hardening.md,
"Migrating to 0.2.0" (staged overlapping bindings, restrictions first;
`Forbidden` and acceptances are not inherited across renamed IDs).

### Acceptance criteria

1. **Live Kyverno test for both-pass, first-fail, second-fail and both-fail of
   each split pair.** `TestLiveBundlesHardeningSplitMatrix` (bundles
   acceptance). Candidate run 50524287218 at `96c8f3c` (= `main` `da2e319` +
   docs), kind Kubernetes v1.37.0, Kyverno v1.19.2 (chart 3.9.2): Deny
   rejected exactly the six failing cases as Pod, Deployment and CronJob, each
   rejection naming only the failing checks; Audit background run 147
   expected = 123 pass + 24 fail, **0 missing**. Independent second run: `main`
   push run 50523919137 at `da2e319`, same results. Latest CI on the release
   commit: `<run id / job id of acceptance-live (bundles) on the release commit>`.
2. **Each selected check has an independently attributable outcome; mixed
   outcomes no longer leave a sibling Missing.** Same run: one result per check
   and subject with its own policy, binding UID, revision and validation index
   0; each split check failed on 6 and passed on 15 subjects. With the
   published digest (consumer walkthrough, docs/policy-bundles.md, "Hardening
   0.2.0 consumer walkthrough"): Pod `one-of-each-pair` (drops `ALL`, adds
   `NET_ADMIN`, no seccomp profile) → run `<0.2.0 run name>`: `Complete`,
   7 expected, 7 attributable, 0 missing, 5 pass, 2 fail
   (`restrict-added-capabilities`, `require-container-seccomp-profile`). The
   same Pod under the published 0.1.0 → run `<0.1.0 run name>`: `Incomplete`,
   7 expected, 5 attributable, 2 missing — the #362 behaviour, still expected
   for 0.1.0 and the vendored bundle.
3. **Existing denial/audit behaviour and applicability/exception behaviour
   remain equivalent.** The split CLI suites (`tests/linux-hardening/split/`,
   part of the 24 fixture files that `bundlerelease freeze` runs on the frozen
   layer) show each original result is the conjunction of its pair; Windows Pods stay not
   applicable. `TestLiveBundlesHardeningMigration` (same runs): staged
   replacement, vendored and OCI cutover and rollback with 32 probe sweeps × 8
   cases, no admitted violation, no compliant denial. Exception eligibility,
   Forbidden precedence and non-transfer of acceptances:
   `TestSplitHardening*` (`internal/exception`). **Limit:** native Kyverno
   `PolicyException` grants are not enabled in Konstapel for any bundle; their
   rendering, bounds, bypass rejection, withdrawal and engine expiry for the
   0.2.0 checks did not run (blocked upstream: kyverno#18150 and
   namespace-UID matching; owned by `add-self-service-policy-exceptions`).
4. **Updated bundle mappings and provenance validate; old-ID migration is
   documented.** Signed provenance and signature of the published digest:
   `cosign verify` / `cosign verify-attestation` under the `bundle-release.yml`
   keyless identity and `bundlerelease verify-release` → `status=complete`,
   `content=sha256:9a56a6b4…`, record check against the run's publication
   record: `<paste verify-release output / verification.json digest>`. The
   split component definition keeps every statement of each original check;
   old IDs on a 0.2.0 pin fail with `UnknownPolicy`
   (`TestHardeningPinEditInPlace`). Published 0.1.0 still verifies and its tag
   still names `sha256:9f7eb0c411a48abac34d6fdf626bd9a7b3deb5fc4874add9e3427109450b27e3`:
   `<paste>`.
5. **Collector safeguards remain.** Nothing in 0.2.0 changes the collector:
   absent results stay Missing (the 0.1.0 comparison above is `Incomplete`, not
   pass), and `TestExportSplitHardeningIncompleteEvidence` keeps the
   missing/stale negatives incomplete.

### Not covered by this issue

Historical `Unresolved` observations caused by workload updates or deletions
(stated as separate in the issue). Native exception grants (above). Kyverno's
default `resourceFilters` (`ReplicaSet`, `kube-system`, `kube-public`,
`kube-node-lease`) — an open owner question, recorded in
docs/policy-bundles.md "Hardening 0.2.0 items not covered".

---

## Pre-publication evidence already gathered (task 1.3, 2026-12-19)

- `main` at `4302d81`: `bundlerelease verify` → tag
  `bundle/konstapel-linux-hardening/v0.2.0`; `task bundles:package` +
  `freeze` → content `sha256:9a56a6b4…` (= pin), 24 test files; `verify
  -package` accepted; manifest `sha256:ce280fca…`, layer `sha256:e6d69b5d…`
  (commit-dependent, not pins); second build byte-identical; definition
  sha256 `fbacaeb3…`; `content/SHA256SUMS` and the split `SHA256SUMS` verify;
  no content or bundle file differs from `origin/main`.
- `go test -v ./cmd/bundlerelease`: `TestReleaseRehearsalLinuxHardening`
  passed with every subtest, including the new `0.2.0 release inputs`
  (sources, licenses, provenance, identity mapping, both component
  definitions, minimum controller judged 0.1.0/0.2.0-rc.1 refused and
  0.2.0/0.6.0 accepted, seven single-validation policies without parameters,
  PolicyException only in test files, one keyless official rule). No skips.
- Anonymous registry read: `ghcr.io/backend-bunny/bundles/konstapel-linux-hardening`
  is public and holds only tag `0.1.0` → `sha256:9f7eb0c4…`; `0.2.0` is
  absent. Git tag `bundle/konstapel-linux-hardening/v0.2.0` is absent.
- The documented verification commands were exercised against the published
  0.1.0 digest: `cosign verify` + the `sign/v1` digest check,
  `cosign verify-attestation --type slsaprovenance1` and `verify-release`
  (`status=complete`, content `sha256:fa46e726…`) all passed; the tag loop
  printed the 0.1.0 digest and 404 for `0.2.0`.
- Not run in 1.3: any kind/cluster test (the live evidence is task 1.2), the
  consumer walkthrough (it needs the published digest), keyless signing and
  release notes (only the real workflow can do them).
