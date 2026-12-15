# Trivy provider conformance cases

These cases run `konstapel-trivy/v1` (`internal/provider/trivy`) through the
shared provider conformance suite (`internal/provider/conformance`). Each case
refers to the retained real reports and workloads of task 1.1 in
`testdata/trivy-operator`. The cases do not change a report. The adapter adds
only the `managedFields` entry that an API server records for the write of the
operator, because the task 1.1 capture does not keep managed fields.

These cases do not show that Trivy is supported. Trivy is not in the production
registry.

`conformance.Run` verifies each case:

- `superseded-revision-1.1`: the reports of the superseded ReplicaSet do not
  fill the gap. Every use is `Missing`.
- `unproven-findings-1.1`: the reports have Critical findings, one minute after
  the operator processed them. The findings are not usable evidence. Payload
  version 1 does not prove an evaluation time (owner decision A, design open
  point O1). Exposure does not fail and does not pass.
- `stale-findings-1.1`: the reports of the rollout after `maxEvidenceAge`, at
  the Critical threshold. Both checks are `Rejected` as stale. The findings
  stay in the reasons with the label "previously reported; current evidence
  stale". They do not fail.

No case shows an outcome. No case shows a pass or a failure of the exposure
check, or fresh coverage (design seam row 13, design open point O1).
`TestTrivyConformanceNeverPasses` checks this.

Regenerate `expected.json` with
`go test ./internal/provider/trivy -run TestTrivyConformance -update` and
review the diff.
