# Reconciled assessment implementation

This page is a historical integration and validation record for the
standalone assessment-loop prototype. See the
[documentation index](../README.md) for current controller workflows and
implementation status.

Two independent implementations of `prove-kyverno-v1-assessment-loop`
completed in parallel. PR #29 supplied the implementation that was already on
main. This merge keeps these parts of it:
- the `internal/assessment` package
- the Go runner and provider
- the version-1 capture format
- the source layout
- the Go schema validation
- CI and the upstream Chainsaw workflow

There is one maintained
implementation. The alternative runner and the duplicate vendored trees are
not installed with it.

The independent implementation contributes these items:
- full captured-spec verification against the shipped source and the selected
  overlay
- source and rendered digest artifacts
- all-missing export semantics
- unique disposable-cluster names
- teardown that checks UIDs
- independent rechecks of the identity of admitted resources
- retained failure snapshots
- complete live failure probes

Namespace validation and duplicate inventory checks also fail closed.
Regression tests cover these cases:
- drift, even when a test recomputes the self-reported digest of a capture
- changed package bytes
- replaced resource UIDs
- refusal to delete a replacement cluster

The completed OpenSpec change is archived. The nine requirements and the
fifteen scenarios are synced into
`openspec/specs/kyverno-assessment-loop/spec.md`. At reconciliation time, the
project preserved the original independent implementation locally on the
branch `backup/prove-kyverno-independent` for recovery and comparison. That
local branch is not a distributed repository artifact. Its capture format is
different. Its original artifacts remain separate from version-1 captures.

## Validation

- Go tests and go vet passed.
- The checks of the vendored source and schema checksums and the strict
  OpenSpec validation passed.
- All 44 upstream Kyverno CLI cases passed.
- The first clean reconciled acceptance passed admission, current background
  pass and fail evidence, OSCAL schemas and references, upstream Chainsaw,
  offline replay and owned-cluster cleanup.

Both clean reconciled acceptance runs passed, including upstream Chainsaw and
offline replay. They removed their own clusters. Each run captured four
expected subjects: a passing Pod and Deployment, and a failing pre-existing
Pod and a failing Audit-admitted Pod. The original violating resource
identities remained present until the owned cleanup.

| Run | Cluster identity | Evaluation boundary | Collected |
| --- | --- | --- | --- |
| `acceptance-reconciled-1` | `kube-system:7da4246f-0506-4222-8734-80686c84b706` | 2026-11-05T09:42:37.203740104Z | 2026-11-05T09:43:03.49183857Z |
| `acceptance-reconciled-2` | `kube-system:e9597aef-83b2-4f9c-b456-6a19c8a85de1` | 2026-11-05T09:46:42.072977188Z | 2026-11-05T09:47:08.213895409Z |

Original Assessment Results SHA-256 values:

```text
c7b8138d12c153e768bdd2913f0f83fbe8dd289f7cc568f7abe34e1d5656effa  acceptance-reconciled-1/package/assessment-results.json
91e6ea38a10a9051c99167ab7b6e2a23611e318596af14f938170cb9381987bd  acceptance-reconciled-2/package/assessment-results.json
```

`scripts/test-failures.sh artifacts/failure-probes-reconciled` passed both live
failure probes. The probe for missing evidence returned exit code 1. It
retained the raw capture and the incomplete reconciliation, and it identified
`required-missing-resource`. The admission probe returned exit code 1 after
the Deny response of this policy contradicted the expected Audit behavior.
Both probes retained the final policy, report, workload and admission
snapshots. Both removed their own clusters.

No kind clusters remained after the probes.

These combined runs supersede the independent acceptance runs for the
maintained runner. Historical evidence in validation-results.md remains
unchanged. This page does not present it as evidence for the newly added
safeguards.
