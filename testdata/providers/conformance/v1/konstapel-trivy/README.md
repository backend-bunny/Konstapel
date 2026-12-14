# Trivy provider conformance cases

These cases run `konstapel-trivy/v1` (`internal/provider/trivy`) through the
shared provider conformance suite (`internal/provider/conformance`). Each case
refers to the retained real reports and workloads of task 1.1 in
`testdata/trivy-operator`. The cases do not change a report. The adapter adds
only the `managedFields` entry that an API server records for the write of the
operator, because the task 1.1 capture does not keep managed fields.

These cases do not show that Trivy is supported. Trivy is not in the production
registry.

- `superseded-revision-1.1`: `conformance.Run` verifies this case.
- `persistent-failure/`: the shared suite refuses these cases for one reason
  only. A failure of the exposure check stays attributable after
  `maxEvidenceAge` (design Decision 4 rule 5, owner choice 17). The shared
  suite requires that attributable evidence becomes stale.
  `TestTrivyConformancePersistentFailure` pins this conflict.

No case shows a pass of the exposure check or fresh coverage (design seam row
13). `TestTrivyConformanceNeverPasses` checks this.

Regenerate `expected.json` with
`go test ./internal/provider/trivy -run TestTrivyConformance -update` and
review the diff.
