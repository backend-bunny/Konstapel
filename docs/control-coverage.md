# Control coverage

The control coverage view of Konstapel lists every control that the selected
compliance baseline contains. For each control, it shows the authored technical
checks that are available. It also shows whether the `ComplianceProfile` of the
binding selects them. The view lists every control in the baseline. A missing
check, a passing check, or an attached document never adds a control to the
list. It also never removes a control from the list.

> **Status.** `internal/coverage` implements the baseline reader, the mapping
> join, and the report model (`add-control-coverage-reporting` group 1). It
> also implements the join of the frozen technical evidence of the assessment
> owner (group 2). It implements the deterministic `coverage.json` and
> `coverage.txt` that the package of every assessment run now carries
> ([Reports in assessment packages](#reports-in-assessment-packages)).
>
> Run, request and binding status carry a bounded coverage summary
> ([Inspecting coverage](#inspecting-coverage)). Accepted risk is not joined
> yet. The projection of the exception owner does not exist, so no observation
> is reported as an accepted risk. Reports carry the versioned
> supporting-evidence section. The EvidenceAttachment records of the platform
> supply it ([Supporting evidence](#supporting-evidence)). Reports also apply
> the [scope projection](#scope-projection).
>
> **Named baselines.** Implemented. `internal/coverage` reads the named
> baselines of format v2 content (task 4.2 of
> `enable-independent-bundle-authoring`,
> [Named baselines](#named-baselines)). The package of an assessment of
> format v2 content carries a report of the selected named baseline (task
> 4.3). A reporting-only run uses the baseline of the frozen profile
> selection of the run (task 6.1). No release contains this function.

## Inputs

Coverage reads exactly one verified content handle:

| Handle | Constructor | Source |
| --- | --- | --- |
| Frozen bundle | `coverage.FromFrozen` | The frozen copy of an assessment (`bundle.ReadFrozen` or the `Freeze` of the content owner). |
| Cache entry | `coverage.FromDescriptor` | The descriptor and payload of a cache entry that passed the integrity check. |
| Vendored tree | `coverage.FromVendored` | The `content/` tree of the image. Its digest is the sha256 of `content/SHA256SUMS` and must equal the pinned digest. |

The reader opens only the files that the inventory of the handle lists. It
checks each file against its recorded digest again before it uses the file.
Imports must resolve inside that set of files. The reader never fetches an
import.

Since task 6.1, the vendored `SHA256SUMS` lists the files of the named
baseline `nist-800-53-rev5-moderate`. The controller then reads the vendored
tree as format v2 content with `coverage.FromDescriptor`. The shared vendored
reader (`internal/bundle/vendored`) supplies the descriptor and the payload.
A vendored tree before task 6.1 does not list the authored component
definitions. Its handle (`coverage.FromVendored`) therefore resolves the
baseline when the caller names the profile (`Options.Profile`), but its
mappings are unresolved.

The format v2 handle of the vendored tree serves each closure document at
`content/oscal/X` from the file `content/X`. A report of a vendored run names
the documents at `content/oscal/X`. Its `sources` name the packaged files at
`content/X` (`Packaging.PackagePath`).

The caller supplies the trusted OSCAL schemas that the controller owns
(`Options.Schemas`, keyed by version). The caller never supplies the copy
inside the bundle. Before the reader decodes a document, it checks that:

- no JSON key repeats.
- the document has a single OSCAL root.
- its `oscal-version` matches the version that the content declares for it.
- it is valid against the trusted schema for that version.

The supported versions are 1.1.3 (authored C2P component definitions) and
1.2.3 (the official NIST catalog and profile). The reader decodes each
document at its own version. It never decodes through an older export model,
so it does not silently drop selection or statement semantics.

## Supported profile resolution

The baseline is the single profile entry point that the content declares, or
the profile that `Options.Profile` names. The supported semantics have the
version `konstapel.io/oscal-profile-selection/v1` (`coverage.Semantics`,
recorded in every report):

- **Imports.** A profile can import a catalog or another profile inside the
  content. An import is either a relative `href` or `#uuid`. A `#uuid` names a
  back-matter resource. This resource must have exactly one JSON `rlink` that
  resolves to an inventoried file. The reader ignores remote links and links to
  other formats. It never fetches them.
- **Selection.** Use `include-all`, or `include-controls` by `with-ids`, with
  `with-child-controls` set to `yes` or `no`. `exclude-controls` works by
  `with-ids`. If an import of another profile selects a control, that profile
  must make the control available.
- **Merge.** `as-is`, `flat` or no merge, with combine `use-first` or `keep`.
  The inventory is a set of catalog control IDs. The structuring directives
  therefore do not change which controls are in it.
- **One catalog.** Every import in the chain must resolve to the same
  catalog (by digest).

Anything else makes the inventory **unresolved**. That covers `matching`
selection patterns, `custom` merge, combine `merge`, any `modify` (`alters` or
`set-parameters`), imports of other models, import cycles, and chains deeper
than 8 profiles. An unresolved report lists no controls. It lists only the
documents that the reader read and coded limitations. It never falls back to
the whole catalog, to the mapped subset, or to a zero-control success.

### Identity

- **Controls.** The digest of its catalog qualifies every control. A
  report has one catalog (`inventory.catalog`), so the `id` of a row together
  with that digest is the identity of the control. The reader never attributes
  an ID from another catalog revision to a control in this baseline.
- **Enhancements.** Selected enhancements keep their own IDs, with a `parent`
  reference. The reader indexes controls recursively under catalog groups, and
  `groups` lists the enclosing groups, outermost first. The catalog defines
  these groups, for example NIST families. The model assumes no framework.
- **Statements.** The statements of a control are its `statement` part and the
  nested `item` parts. The reader checks membership within the referenced
  control, not against every ID in the catalog. It rejects the mapping of
  `ac-6` to `cm-6_smt.b`, although `cm-6_smt.b` exists.
- **Duplicates.** The profile can select the same control more than once
  (repeated `with-ids`, or across imports). The control then counts once, and
  the reader records a `DuplicateSelection` notice.

## Mappings and coverage states

The reader takes authored mappings from every declared component definition.
It follows the C2P convention:

- Software components declare rule sets. A rule set has a `Rule_Id` with a
  `Rule_Description`, optionally with `Parameter_Id` declarations, grouped by
  `remarks`.
- Implemented requirements map rules (`Rule_Id` props) to statements. At
  requirement level, they map rules to the whole requirement.
- A validation component declares the `Check_Id` of each rule.

The checks of the bundle descriptor join a rule to its logical policy. The join
never assumes that the rule ID, the policy name and the validation index are
interchangeable. The `source` of a control implementation must resolve to the
catalog of the baseline, to its profile, or to an imported profile.

Each check under a control has a selection state:

| Check state | Meaning |
| --- | --- |
| `selected` | The profile selects the policy of the check. Its observations ([technical evidence](#technical-evidence)) are partial technical evidence within the authored limits. |
| `unselected` | The check is available in the content, but the profile omits its policy. Nothing is evaluated. |
| `unresolved` | The mapping cannot be trusted. For example, there is a wrong-control statement, an undeclared rule or check, an unknown parameter, or a selection that pins other content. |

Each control has an `automation` state:

| Control state | Meaning |
| --- | --- |
| `none` | No authored technical mapping targets the control. It has no automated assessment. The state is neither a pass nor "not applicable". |
| `unselected` | Mappings exist, but none of their checks is selected. |
| `partial` | At least one selected check is mapped. The authored description of each rule and statement bounds the coverage. |
| `unknown` | A mapping for the control is unresolved, or the reader could not read the mapping documents. In both cases, you cannot claim `none` or `partial`. |

There is no `full` state.

There is no count or percentage of satisfied
controls. Passing checks, or every selected check passing, never mark a
control, a statement or the baseline as satisfied. Some mappings are not
attributed, and they leave the controls that they name unchanged. This happens
when a mapping names a control that the catalog has but the baseline does not
select (`MappingControlNotSelected`). It also happens when a mapping names a
control that the catalog does not have (`MappingControlUnknown`), or a control
in another catalog (`MappingCatalogMismatch`). Each case appears as a report
limitation.

### Parameters

The report keeps three kinds of parameters apart:

| Field | What it is |
| --- | --- |
| Control `parameters` | The OSCAL parameters of the control (organization-defined parameters), as the profile resolves them. The supported semantics forbid `modify`, so these are the own parameters of the catalog. |
| Check `ruleParameters` and `oscalParameters` | Authored values in the component definition. A `set-parameter` that names the `Parameter_Id` of a rule configures that rule. A `set-parameter` that names an OSCAL parameter of the control is an authored setting of that parameter. Any other name is `ParameterUnresolved`. |
| Check `policyParameters` | The engine settings of the `ComplianceProfile` for a selected policy. |

`policyParameters` hold engine configuration. They never hold values of the
OSCAL parameters of the control, and the reader never matches them to those
parameters. A policy parameter contributes to a control parameter only through
an authored mapping in the component definition.

## Technical evidence

Coverage joins the technical evidence of one assessment run to the control
rows. The input (`coverage.Evidence`) is the frozen capture of the assessment
owner and its evaluation. These are `capture.json` and `evaluation.json` of a
package, or the same values in memory. See the
[assessment contract](integration/assessment-contract.md#collector-evidence-rules).

### The owner's results, unchanged

`internal/collector` decides the state of each expected observation when the
capture closes. The states are `Attributable`, `Missing`, `Rejected` and
`Unresolved`, with their reasons. Coverage takes those states as recorded:

- It does not evaluate freshness, attribution or continuity again. It has no
  evidence-age setting and it reads no clock. If the same capture gives a
  different report with a different `maxEvidenceAge`, the cause is only that
  the evaluation of the owner differs.
- The time of the report is the closure of the capture. The reader refuses a
  report that is built for another time (`EvidenceScopeMismatch`). A later
  reader therefore never renews or expires the evidence.
- Missing, rejected and unresolved observations stay what they are. They are
  never a pass, a failure or a finding. Conflicting results stay unresolved.
- Counts use the rules of the owner (`collector.Tally`, the function that
  `Evaluate` uses). A Kyverno `warn` counts once as `unknown`, and the raw
  `warn` stays in the observation record. A Linux-only check on a workload that
  declares Windows counts as `notApplicable` for that check. The control is not
  marked as not applicable.
- `technicalEvidence.evidence` and `.outcomes` are the summary of the owner.
  Coverage copies them verbatim. Every expected observation appears once in
  `technicalEvidence.observations`, with the identity of the expected
  observation and the evaluation of the owner, exactly as recorded.

The evaluation must match its capture. Coverage checks that the expected
inventory of the capture is its derived inventory (`CaptureV2.Validate`). It
also checks that each expected key has exactly one evaluation, and that the
summary of the owner counts those evaluations.

If any check fails, the evidence
is `unresolved` (`EvidenceInconsistent`). Coverage keeps the observations and
the summary as recorded, but it attributes none of them to a control. A capture
of another cluster is `EvidenceScopeMismatch`, and coverage treats it the same
way. A capture that contains a binding outside the binding of the report is
also `EvidenceScopeMismatch`. Coverage counts an identical repeated evaluation
entry once (`DuplicateObservation`).

`technicalEvidence.state` is `notProvided` when the report was built without
evidence. Then no row has evidence. This is not the same as having no findings.

### Joining observations to controls

An observation belongs to a binding contribution (binding, revision, engine
policy). The subject of the capture for that contribution names the bundle that
the contribution was applied from. The join assigns observations to the check
of a row through these items:

1. The bundle of the contribution. It must be the content of the report. A
   contribution that was applied from another bundle is `otherContent`, even if
   its policy or control identifiers are the same.
2. The logical policy of the contribution. This is the descriptor policy that
   provides the rule of the check.
3. Every sub-validation of the engine policy of that policy. A policy that
   declares more than one check cannot assign its sub-validations to one rule.
   The evidence of its checks is therefore unresolved
   (`EvidenceCheckAmbiguous`). The join never splits it by guess.

Only `selected` checks receive evidence. Each contribution in
`technicalEvidence.contributions` records its `attribution`:

| Attribution | Meaning |
| --- | --- |
| `attributed` | The policy provides a selected check of a baseline control. |
| `otherContent` | The contribution comes from another bundle (`EvidenceOtherContent`). |
| `notSelected` | The selection does not select the policy (`EvidenceNotSelected`). |
| `unmapped` | No selected baseline control maps the checks of the policy (`EvidenceUnmapped`). |
| `unresolved` | The inventory, the mappings, the check, or the evidence itself is unresolved (`EvidenceUnattributed`, or a blocking evidence limitation). |

Observations that are not attributed stay in the list. The summary of the owner
still counts them. The join does not reassign them to a guessed control.

### Counts: unique observations, not evaluations per row

Every count in a report counts unique expected observations (by key) with
the rules of the owner. The report counts observations at several levels:

| Level | Field | Counts |
| --- | --- | --- |
| Report | `technicalEvidence.evidence`, `.outcomes` | The summary of the owner for the whole capture. |
| Control | row `evidence` | Unique observations of the selected checks of the row. |
| Statement | row `statementEvidence[]` | Unique observations of the selected checks that are mapped to the statement. A requirement-level mapping counts only for the control. |
| Check | check `evidence` | Observations of the policy of the check, with one `contributions[]` entry for each binding contribution. |

A check can support several statements and controls. Each of those rows then
references its observations, and the `controls` of each observation record
lists them. They are never several independent evaluations. Row counts
therefore overlap and are **not additive**. No count of satisfied controls
exists, and there is no aggregate across rows.

Overlapping bindings, revisions and configurations of one check stay separate
`contributions`, each with its own observation keys. Each of them is a separate
expected observation in the inventory of the owner, so the check counts each
one. None of them adds coverage.

A stale scope makes the expected checks of its policy unknown. A binding-wide
stale scope does the same for every policy of the binding. Each view of an
affected check counts the stale scope (`staleScopes`) and is `Incomplete`. A
selected check with no expected observations and no stale scope is `NoTargets`.

It is not covered and it does not pass. Coverage does not invent a missing
observation for it. A control with automation `none` has no evidence at all.

An unresolved view (`resolved: false`) has no counts, because the reader could
not attribute part of its evidence.

### Evidence is not coverage

Automation states and evidence are separate dimensions. The `automation` of a
row says what is mapped and selected. Its `evidence` says what the selected
checks observed. Evidence never changes `automation`, never produces `full`,
and never makes a control, statement or baseline satisfied.

`TestControlCoverageDocExamples` regenerates the example below. It
selects all four hardening checks that are mapped to AC-6, and every
observation passes on both pods. The evidence for those checks is `Complete`,
but AC-6 is still `partial`, because each check keeps its authored limit. The
CM-6 and CM-7 rows reference subsets of the same observations. The row counts
therefore sum to more than the unique count of the report. The remaining
controls have no automated assessment.

<!-- coverage-evidence:begin -->
```
konstapel-linux-hardening, profile selects the 4 AC-6 checks: disallow-capabilities-strict, disallow-privilege-escalation, disallow-privileged-containers, require-run-as-nonroot
capture  1 binding, 2 pods, every expected observation passes
report   Complete: 8 expected, 8 attributable; pass 8 (unique observations)

  ac-6   partial  4 of 4 checks selected, Complete: 8 expected, pass 8
  cm-6   partial  3 of 4 checks selected, Complete: 6 expected, pass 6
  cm-7   partial  1 of 2 checks selected, Complete: 2 expected, pass 2
  rows sum to 16; the report has 8 unique observations
  none   284 controls, no automated assessment
```
<!-- coverage-evidence:end -->

An excerpt of the `ac-6` row of that example shows the evidence of the control
and the contribution of one check. The example shows observation keys with `|`
in place of their NUL separators.

<!-- coverage-evidence-row:begin -->
```
{
  "id": "ac-6",
  "automation": "partial",
  "evidence": {
    "resolved": true,
    "evidence": {
      "completeness": "Complete",
      "expected": 8,
      "attributable": 8,
      "missing": 0,
      "rejected": 0,
      "unresolved": 0
    },
    "outcomes": {
      "pass": 8,
      "fail": 0,
      "error": 0,
      "skip": 0,
      "acceptedRisk": 0,
      "notApplicable": 0,
      "unknown": 0
    }
  },
  "checks[0].ruleId": "disallow-capabilities-strict",
  "checks[0].evidence.contributions": [
    {
      "bindingUID": "bind-a",
      "revision": "r1",
      "enginePolicy": "konstapel-bind-a-disallow-capabilities-strict-r1",
      "mode": "Audit",
      "evidence": {
        "completeness": "Complete",
        "expected": 2,
        "attributable": 2,
        "missing": 0,
        "rejected": 0,
        "unresolved": 0
      },
      "outcomes": {
        "pass": 2,
        "fail": 0,
        "error": 0,
        "skip": 0,
        "acceptedRisk": 0,
        "notApplicable": 0,
        "unknown": 0
      },
      "observations": [
        "cluster-1|ns-uid-a|/v1/pods|uid-p1|state-p1|konstapel-bind-a-disallow-capabilities-strict-r1|0|check-konstapel-bind-a-disallow-capabilities-strict-r1-0|bind-a|r1|sha256:source-disallow-capabilities-strict|sha256:mapping",
        "cluster-1|ns-uid-a|/v1/pods|uid-p2|state-p2|konstapel-bind-a-disallow-capabilities-strict-r1|0|check-konstapel-bind-a-disallow-capabilities-strict-r1-0|bind-a|r1|sha256:source-disallow-capabilities-strict|sha256:mapping"
      ]
    }
  ]
}
```
<!-- coverage-evidence-row:end -->
## Limitations

Every limitation has a `code`, an optional `document` and `subject`, and a
message. A **blocking** limitation makes the thing that it qualifies
unresolved. This thing is the inventory, the mapping set, or one check. A
non-blocking limitation records a deduplication or a mapping that was not
attributed.

| Area | Codes |
| --- | --- |
| Documents | `DocumentUnavailable`, `DocumentInvalid`, `SchemaVersionUnsupported`, `SchemaVersionMismatch` |
| Profile | `ProfileNotDeclared`, `ProfileAmbiguous`, `ImportUnresolved`, `ImportExternal`, `ImportOutsideContent`, `ImportAmbiguous`, `ImportCycle`, `ImportDepth`, `SemanticsUnsupported`, `SelectionNotInSource`, `MultipleCatalogs`, `DuplicateCatalogID`, `EmptySelection`, `DuplicateSelection` (notice) |
| Mappings | `MappingSourceUnresolved`, `MappingCatalogMismatch` (notice), `MappingControlUnknown` (notice), `MappingControlNotSelected` (notice), `DuplicateMapping` (notice), `StatementNotInControl`, `RuleUndeclared`, `RuleNotInContent`, `CheckUndeclared`, `ParameterUnresolved` |
| Named baseline | `BaselineNotDeclared`, `BaselineNotNamed`, `BaselineUnknown`, `BaselineUnverified`, `MappingsUnverified`, `PolicyNotInBaseline` (notice) |
| Selection | `SelectionContentMismatch`, `PolicyNotInContent`, `SelectionUnavailable` |
| Evidence | `EvidenceInconsistent`, `EvidenceScopeMismatch`, `EvidenceCheckAmbiguous`, `DuplicateObservation` (notice), `EvidenceOtherContent` (notice), `EvidenceNotSelected` (notice), `EvidenceUnmapped` (notice), `EvidenceUnattributed` (notice), `EvidenceOtherBaseline` (notice), `EvidenceBaselineUnknown` (notice) |
| Supporting evidence | `SupportingEvidenceUnavailable`, `SupportingContextInvalid`, `SupportingNotAttributed` (notice), `SupportingWithheld` (notice), `SupportingAssociationNotValid` (notice) |
| Report diagnostics | `ContentUnavailable`, `BaselineNotSelected` |

## Examples: the pinned Moderate inventory

`TestControlCoverageDocExamples` in `internal/coverage` regenerates the blocks
below from the shipped bundles. If the pinned content changes, the test fails
until you update this page. To print the current blocks, run:

```sh
KONSTAPEL_UPDATE_DOCS=1 devbox run -- go test ./internal/coverage -run TestControlCoverageDocExamples -v
```

The Moderate profile selects every one of the 287 controls below, whichever
policies a profile selects. The 18 physical and environmental (`pe`) controls
have no technical mapping. They stay in the inventory with `none`. They do not
disappear, and the report does not count them as passing.

<!-- coverage-inventory:begin -->
```
profile  content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json
         Electronic (OSCAL) Version of NIST Special Publication 800-53 Revision 5.2.0 MODERATE IMPACT BASELINE
         OSCAL 1.2.3, sha256:e3a0f11237cfaac24dfcf1586e07683f17423757fd84208deb33196b12e8f590
catalog  content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json
         OSCAL 1.2.3, sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb
selected 287 controls (177 base controls, 110 enhancements) in 18 groups, 987 statement parts
physical (pe) 18: pe-1=none pe-2=none pe-3=none pe-4=none pe-5=none pe-6=none pe-6.1=none pe-8=none pe-9=none pe-10=none pe-11=none pe-12=none pe-13=none pe-13.1=none pe-14=none pe-15=none pe-16=none pe-17=none

konstapel-privileged-containers, profile selects disallow-privileged-containers
  partial    ac-6
  none       286 controls

konstapel-linux-hardening, profile selects disallow-privilege-escalation
  partial    ac-6, cm-6
  unselected cm-7
  none       284 controls
```
<!-- coverage-inventory:end -->

The `ac-6` row of the hardening example is shown below, abridged to two of its
four mapped checks. One check is selected and one is not. The row is
`partial`, and each check carries the authored limit of what it evidences. The
row does not claim that AC-6 or the Moderate baseline is satisfied. AC-6 has no
OSCAL parameters, so the row has no `parameters` field. The selected policy
has no profile parameters, so the check has no `policyParameters` field.

<!-- coverage-row:begin -->
```
{
  "id": "ac-6",
  "label": "AC-6",
  "title": "Least Privilege",
  "class": "SP800-53",
  "groups": [
    {
      "id": "ac",
      "title": "Access Control"
    }
  ],
  "statements": [
    "ac-6_smt"
  ],
  "qualifiedId": "sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb#ac-6",
  "automation": "partial",
  "checks": [
    {
      "ruleId": "disallow-privilege-escalation",
      "checkId": "disallow-privilege-escalation",
      "policy": "disallow-privilege-escalation",
      "policyDigest": "sha256:e24055b5...",
      "selection": "selected",
      "description": "Partial AC-6 and CM-6 technical evidence: requires every container to declare allowPrivilegeEscalation false, a declared privilege and configuration restriction. Does not observe privilege transitions at runtime, assess authorization or organizational procedures, or establish full AC-6/CM-6/Moderate satisfaction.",
      "checkDescription": "disallow-privilege-escalation",
      "requirementDescription": "Partial technical evidence only; each mapped check is a separate, bounded observation.",
      "statements": [
        {
          "id": "ac-6_smt",
          "description": "Least-privilege configuration evidence for workload containers; partial coverage only."
        }
      ],
      "definitions": [
        "content/linux-hardening/component-definition.json"
      ]
    },
    {
      "ruleId": "require-run-as-nonroot",
      "checkId": "require-run-as-nonroot",
      "policy": "require-run-as-nonroot",
      "policyDigest": "sha256:17af842e...",
      "selection": "unselected",
      "description": "Partial AC-6 and CM-6 technical evidence: requires every container to request non-root execution (runAsNonRoot true, set or inherited; user namespaces are no exemption). Does not observe the UID a process runs as, and does not establish full AC-6/CM-6/Moderate satisfaction.",
      "checkDescription": "require-run-as-nonroot",
      "requirementDescription": "Partial technical evidence only; each mapped check is a separate, bounded observation.",
      "statements": [
        {
          "id": "ac-6_smt",
          "description": "Least-privilege configuration evidence for workload containers; partial coverage only."
        }
      ],
      "definitions": [
        "content/linux-hardening/component-definition.json"
      ]
    }
  ]
}
```
<!-- coverage-row:end -->

## Reports in assessment packages

The package of every assessment run carries two files. Both files come from one
report model. They are `coverage.json` (schema version
`konstapel.io/coverage/v1`) and `coverage.txt`, a readable rendering of the
same report. They are summary files of the package. The descriptor of the
package inventories them with the roles `coverage-summary` and
`coverage-summary-text` (see the
[assessment contract](integration/assessment-contract.md#package-export)).

They are never OSCAL documents. They never change the OSCAL results, the
evidence and outcome counts, or the kind of the package. They also never change
the `EvidenceComplete` condition of the run.

### What a report is built from

The assessment controller builds the report when it exports the run. It uses
only what the package carries:

- **Baseline content.** The frozen content of the bundle that the profile of
  the binding selected when the run started. The controller reads it back from
  the package and verifies it again. It is a frozen OCI bundle under
  `bundles/<hex>/` (its manifest, layer and files). For a vendored run, it is
  the `content/` tree whose `SHA256SUMS` hashes to the pinned digest. For an
  OCI run, the controller never reads the live cache, the registry or the
  vendored tree of the image.
- **Selection.** The policy selection of the profile, frozen with the run when
  it started. If someone edits a profile during collection, the selection does
  not change.
- **Technical evidence.** The packaged capture and its evaluation, joined
  as described in [Technical evidence](#technical-evidence).

`asOf` is the closure time of the capture. The observation window is the
window of the capture, never the time of rendering. `scope` names the package
scope kind, the cluster, the binding (name and UID) and the namespaces.
`inputs.contentPath` is the package directory of the content (empty for the
package root). The document paths of `inventory` and `mappings` are relative to
it. `sources` lists every file that the report was built from, by
package-relative path and sha256. These files are each OSCAL document that the
reader read, `capture.json` and `evaluation.json`.

Since task 6.1, the `SHA256SUMS` of a vendored run lists the files of the
named baseline (see [Inputs](#inputs)). The report of that run resolves the
Moderate inventory and the mappings, as for a run of an OCI bundle. The
`SHA256SUMS` of a vendored tree before task 6.1 does not list the shipped
component definitions. The report of a run of that tree resolves the Moderate
inventory, but it reports the mappings as unresolved and every control as
`unknown`.

### Determinism and the text rendering

Both files are deterministic. The same frozen inputs render the same bytes,
whatever order the profile lists its policies in, or the evaluation lists its
observations in. The report orders controls by ID, checks by rule, statements
by ID, limitations by document, subject and code, observations by key and
sources by path. The JSON has an indent of two spaces and ends with a
newline.

The text names the JSON that it renders in its third line,
`Report JSON: coverage.json sha256 <hex>`.

It then states every value of
the report. These are the scope, the observation window, the inputs and their
digests, the inventory, the mappings, and the technical evidence with every
observation. They also include one block for each control (qualified ID,
automation, checks with their coverage limits, evidence views, limitations),
the report limitations and the sources. The renderer replaces control
characters in content strings. This excerpt of the `incomplete` golden fixture
(`internal/coverage/testdata/golden`) shows an enhancement without automation.
It also shows a control whose mapped check the profile does not select:

<!-- coverage-text:begin -->
```
  Control op1.e1 [none] Automated Rotation
    Qualified ID: sha256:09d49f9098789bece37472b4ff6693449edc0125ec15fe1ee44dabc2fa51eee0#op1.e1
    Parent: op1
    Group: ops Operations
    Statements: op1.e1-req
    Checks: none

  Control op2 [unselected] Privilege Limits
    Qualified ID: sha256:09d49f9098789bece37472b4ff6693449edc0125ec15fe1ee44dabc2fa51eee0#op2
    Group: ops Operations
    Statements: op2-req
    OSCAL parameter: op2-freq label review frequency values none
    Check no-root [unselected] policy no-root-policy
      Check ID: no-root
      Policy sha256: sha256:c36d17088312bf951045a51c65210b17560ee4388ea8e63a31dba3112b73e728
      Coverage limit: Partial: declared non-root execution only.
      Requirement: Non-root only.
      Statements: the requirement as authored (no statement named)
      Definitions: content/alt/component-definition.json
      OSCAL parameter setting: op2-freq values monthly
```
<!-- coverage-text:end -->

The golden fixtures `complete`, `incomplete` and `no-automation` use the
alternate-catalog fixture. After an intended change, regenerate them with
`devbox run -- go test ./internal/coverage -run TestRenderGolden -update`.

### Coverage diagnostics

Sometimes the reader cannot read any inventory. The package then still carries
both files, as a coverage diagnostic. `inventory.resolved` is false and
`controls` is empty. A blocking limitation explains why. Coverage keeps the
technical evidence as recorded, but it attributes the evidence to no control.
Coverage adds or changes no OSCAL finding for it.

| Code | When |
| --- | --- |
| `ContentUnavailable` | The package is a Diagnostic and carries no content. Or the selected bundle is not packaged with the run (no assessed contribution was applied from it). Or its packaged copy no longer verifies. Or the OSCAL schemas of the controller are unreadable. |
| `BaselineNotSelected` | The binding selected no profile when the run started. |
| `SelectionUnavailable` | The frozen selection of the run is missing (an earlier controller started the run). The controller never reads the current profile in its place. |

Problems inside readable content are the ordinary limitations above. An
example is an unresolved profile import or mapping.

Coverage never blocks the technical evidence. Sometimes the controller cannot
produce the report, or its references do not verify. The controller then logs
the reason and publishes the package without coverage files, exactly as it did
before coverage existed.

### Packages of in-tree reporting-only providers

The package of an in-tree reporting-only provider carries the same two coverage
files. The controller builds them from the frozen bundle of the run, the frozen
selection of the profile and the evaluated capture. The report states
completeness, raw outcomes and partial mappings separately for each check. A
combined package and the package of a registered external provider carry no
coverage files. The report never states that a control passes.

### Verification

`collector.VerifyCoverage` checks the coverage of a package against its
descriptor. It requires a known schema version, and a text that is bound to the
sha256 of the JSON. It also requires that every source is a clean relative path
to an inventoried, non-coverage file with the same sha256. This includes the
capture and the evaluation. `coverage.VerifyFiles` checks that the JSON is
canonical and strictly decodes (an unknown field fails). It also checks that
the text is exactly its rendering.

Export runs the first check. The controller
runs the second check before it hands the files to export. A package that the
controller keeps therefore always passes `s3store.ValidatePackage`. The S3
publisher runs `s3store.ValidatePackage` before staging, and
`s3store.ValidatePackage` runs both checks.

## Inspecting coverage

You read coverage from status and from downloaded packages. There is no coverage
dashboard, query API or extra command. Status carries a bounded summary and a
reference. The controls are in the package. You download the package with the
[existing download
workflow](integration/assessment-workflows.md#namespace-download-handoff).

### Status summaries

Every run whose package carries a coverage report records a summary of it
in `status.summary.coverage`. The summary of a namespace run is copied to its
`AssessmentRequest`. A team therefore reads the summary of the report of its
own namespace, without access to runs or bindings:

```sh
kubectl get assessmentrun <run> -o jsonpath='{.status.summary.coverage}'
kubectl -n team-a get assessmentrequest nightly-check -o jsonpath='{.status.summary.coverage}'
```

The summary is the same small object for any baseline size. It counts
controls by [automation state](#mappings-and-coverage-states) and limitations.

It lists at most eight distinct blocking limitation codes. It names no
control, statement, check, observation or document. No field counts
satisfied or passing controls. `sha256` is the digest of the `coverage.json`
of the package. `asOf` is its closure time. `inputsSha256` is a digest of the
binding UID, the namespace UIDs of the scope and the profile selection that was
frozen at run start. `validUntil` is the moment when the oldest attributable
observation that the report counts exceeds the `maxEvidenceAge` of the
binding, as the run evaluated it at closure. A package without coverage leaves
the field absent. The evidence, the outcomes and the `EvidenceComplete`
condition of the run are the same with or without coverage.

Platform operators read the current view of the binding in
`status.assessment.current.coverage`:

```sh
kubectl get compliancebinding <binding> -o jsonpath='{.status.assessment.current.coverage}'
```

It names the newest committed full-binding run (`run`) and copies the summary
of that run unchanged. Namespace runs, failed or unpublished runs, and runs of
other bindings never stand in for the binding. The assessment controller
decides its `state` every time that it reconciles the binding. The controller
requeues the binding at `validUntil`, so expiry needs no new event:

| State | Meaning |
| --- | --- |
| `Current` | The binding, the namespaces and the profile selection of the report are the current ones of the binding. Its package is served, and `validUntil` has not passed. |
| `ScopeChanged` | The namespaces of the binding, or the bundle, policies or parameters of its profile, differ from what the run assessed. Or the run did not record them. The controller checks this state first. |
| `Expired` | `validUntil` has passed, or the package of the run is no longer available. |
| `NoReport` | No committed full-binding run exists, or the package of the newest run has no coverage report. The status never shows an older report in its place. |

A state change never rewrites the run, its summary, or its package. An
expired or out-of-scope report still describes its own scope at its own
`asOf`, and reading it later is not a new assessment. The controller evaluates
the live evidence of the binding in `status.assessment.current` independently.
Coverage never changes it. For example, the vendored Moderate run of the
controller tests records this summary, and the binding reports it as current
until `validUntil`:

<!-- coverage-status:begin -->
```
{
  "state": "Current",
  "run": {
    "name": "audit-prod-s-39e429111cc500b9",
    "uid": "uid-audit-prod-s-39e429111cc500b9"
  },
  "summary": {
    "asOf": "2026-11-05T12:01:30Z",
    "sha256": "2a4a50801866e06e659fc9ca805b4f2f78933eea2baee66577fc8765a06cebd5",
    "inputsSha256": "9a016a298aa8fc441b16e87b11344339fc05d4c11e418292b2fab1ee99498f82",
    "bundle": {
      "name": "konstapel-vendored",
      "digest": "sha256:7fa297e74fad6a49ea4f638ea4be7437c2d6984cd0184b8985fcce6f354fd245"
    },
    "inventoryResolved": true,
    "mappingsResolved": true,
    "controls": 287,
    "enhancements": 110,
    "automation": {
      "none": 284,
      "unselected": 2,
      "partial": 1,
      "unknown": 0
    },
    "technicalEvidence": "resolved",
    "validUntil": "2026-11-05T14:01:00Z",
    "limitations": 0
  }
}
```
<!-- coverage-status:end -->

That run read the vendored content with its named baseline, so its mappings
are resolved (see [What a report is built from](#what-a-report-is-built-from)).
The selected policy partially automates one control. Policies that the profile
does not select map two controls.

### Package files

To see the controls, download the package of the run as you do for any
evidence. A team downloads the package of its request with
`GET /v1/namespaces/<namespace>/assessmentrequests/<name>/download?uid=<request uid>`.
A platform operator downloads any run with
`GET /v1/assessmentruns/<run uid>/download` (see the
[download handoff](integration/assessment-workflows.md#namespace-download-handoff)).
Unpack the archive. Check that the report is the one that status names:

```sh
mkdir pkg && tar -xzf package.tar.gz -C pkg
sha256sum pkg/coverage.json   # equals status.summary.coverage.sha256
less pkg/coverage.txt
```

`coverage.txt` is the readable report. `coverage.json` holds the same report
for tools. The queries below run against the `incomplete` golden fixture
(`internal/coverage/testdata/golden/incomplete.json`), a binding package with
one namespace:

<!-- coverage-jq:begin -->
```
$ jq -r '.scope.kind, .asOf, .inventory.resolved, .inventory.controls' pkg/coverage.json
Binding
2026-11-16T10:10:00Z
true
4
$ jq -r '.controls[] | [.id, .automation, (.evidence.evidence.completeness // "-")] | @tsv' pkg/coverage.json
fa1	none	-
op1	partial	Incomplete
op1.e1	none	-
op2	unselected	-
$ jq -c '.technicalEvidence.evidence' pkg/coverage.json
{"completeness":"Incomplete","expected":2,"attributable":1,"missing":1,"rejected":0,"unresolved":0}
$ jq -r '.technicalEvidence.observations[] | [.expected.workload.namespace, .expected.workload.name, .observation.state, (.observation.outcome // "-"), (.controls | join(","))] | @tsv' pkg/coverage.json
team-a	p1	Attributable	fail	op1
team-a	p2	Missing	-	op1
$ jq -r '.controls[] | select(.automation == "unselected") | .checks[] | "\(.ruleId) \(.selection) \(.policy)"' pkg/coverage.json
no-root unselected no-root-policy
$ jq -c '[.limitations[] | select(.blocking) | .code]' pkg/coverage.json
[]
```
<!-- coverage-jq:end -->

The report in the package of a namespace has the full baseline inventory of the
binding, but only the observations of that namespace. A sibling namespace never
appears in its rows or sources. The `sources` section lists every package file
that the report was built from, with its sha256. You can therefore trace a
finding in a row to `capture.json`, `evaluation.json` and the OSCAL documents of
the package.

## Scope projection

A report is built for one package scope. Before anything reads its inputs, the
inputs are projected for that scope. The JSON, the text, every limitation
and every coverage diagnostic see only the projected inputs.

| Scope `kind` | `supportingEvidence.projection` | What the report contains |
| --- | --- | --- |
| `Binding` (a platform package) | `platform` | The inputs as supplied. |
| `Namespace` (a team's package) | `namespace` | The full public baseline inventory and the authored mappings. The technical evidence of that one namespace. Sanitized supporting context. |
| anything else | `namespace` | The inventory only. No namespace is authorized, so the report has no technical evidence and no supporting context (`ScopeProjectionInvalid`). |

The report uses the technical evidence of a namespace package only when it is
verifiably the projection of the owner to that namespace. The capture is
projected to it and passes `collector.ValidateProjection`. Every evaluated
observation is one of its expected observations. The summary of the evaluation
counts exactly those observations. Otherwise the report contains none of the
evidence. `technicalEvidence.state` is `unresolved` with no summary or
observations. A blocking `EvidenceWithheld` limitation says so without a
repeat of the reason, because the reason could name another namespace.

The
binding package of the platform keeps the details.

A coverage diagnostic of a namespace package (see
[Coverage diagnostics](#coverage-diagnostics)) keeps its code, but it uses a
fixed message for it. The controller does not vet its detail for the scope.

## Supporting evidence

Supporting documents are context for a control. They are never evidence of its
technical checks. The `supportingEvidence` section of the report and the
`supportingEvidence` references of each row come from a separately versioned
input, `SupportingEvidenceContext`
(`konstapel.io/supporting-evidence-context/v2`,
`internal/coverage/supporting.go`). Coverage owns this contract. This version
writes version 2 and reads versions 1 and 2.
The attachments of [Supporting evidence](supporting-evidence.md) own everything
behind it: registration, attribution, storage, validity, association and
document copies.

> **Status.** The attachment integration (`add-supporting-evidence-attachments`
> task group 5) feeds the report of every run. The state is `available` with the
> entries of the binding (or none). The state is `unavailable` when the
> controller cannot read the records. The state is `disabled` only for a run
> that an earlier controller started. See
> [coverage and assessment packages](supporting-evidence.md#coverage-and-assessment-packages)
> for what a run freezes and what a package carries.

### The consumer contract

The attachment owner supplies one context for each report. It is frozen for the
run and already limited to the binding of the report:

| Field | Meaning |
| --- | --- |
| `version` | `konstapel.io/supporting-evidence-context/v2`. The reader also accepts `konstapel.io/supporting-evidence-context/v1` of 0.6.0, which has no `associationReason`. Any other version, an unknown field, or `associationReason` in a version 1 context fails (`ParseSupportingContext`). 0.6.0 refuses a version 2 context. |
| `integration` | `disabled` means no integration. Coverage does not consider documents, and this is not "no documents". `available` means that the integration supplied its context. An empty `entries` list then means that no document is associated. `unavailable` means that the integration could not supply its context. |
| `reason` | A CamelCase code. It is required for `unavailable` and forbidden otherwise. It is never free text. |
| `entries[]` | One entry for each document and binding, with the fields below. |

| Entry field | Meaning |
| --- | --- |
| `source` | The opaque identity of the document (the record UID). |
| `revision` | The `sha256:` digest of the registration. Platform metadata. |
| `observedAt` | When the owner observed the states of the entry. Never after the `asOf` of the report. |
| `bindingUID`, `catalogDigest`, `controls[]` | The association: exact binding UID, catalog digest, controls and optional statements. |
| `association` | `pending`, `valid` or `mismatched`: the resolution of the owner. |
| `associationReason` | Version 2 only. An optional CamelCase reason for an association that is not `valid`, for example `RunBaselineUnavailable`. It is forbidden for a `valid` association. |
| `content`, `contentReason` | `pending`, `available` or `unavailable`, with an optional CamelCase reason. |
| `validFrom`, `validUntil` | The declared, half-open validity. This is a platform claim, not an evaluation time. |
| `withdrawn`, `changed` | The entry was withdrawn during the capture. Or its association or content changed during the capture. |
| `access` | `included` (an authorized copy is in the package), `notIncluded` (metadata only), or `restricted` (sanitized: no private metadata). |
| `document` | Private platform metadata: `title`, `issuer`, `scope`, `mediaType`, `size`, `sha256`, and `copy` (a clean path under `supporting-evidence/`, only with `included`). |

There is no outcome, verdict or satisfaction field, and the decoder refuses
one. A context can break the contract in these ways. It can have a free-text
reason. It can be a disabled or unavailable context with entries. It can have
an empty validity window. It can have an entry that was observed after `asOf`.

It can have an `included` entry without a copy, or with a copy outside
`supporting-evidence/`. It can have a `restricted` entry with private metadata.
It can have a repeated source.

The report then shows `unavailable` with reason
`ContextInvalid` and a blocking `SupportingContextInvalid` limitation. The
report shows none of its entries, and the message names the rule that was
broken, never a value. An `unavailable` integration gives a blocking
`SupportingEvidenceUnavailable` limitation. The report shows neither case as an
empty list.

Coverage adds two things to each entry. `temporal` is the declared validity
at the `asOf` of the report: `notYetValid`, `current` or `expired`. A
historical report therefore keeps the state that it had at closure.

`attribution` is `attributed` only when all of these are true. The entry is for
the binding of the report. The inventory is resolved. `catalogDigest` is the
digest of the baseline catalog. Every control is selected. Every statement
belongs to its control. 

Otherwise it is `otherBinding`, `unresolved`,
`otherCatalog` or `notInBaseline`, and no row references it. A platform report
shows the entry with a `SupportingNotAttributed` notice. A namespace report
does not show it. Coverage never attributes the same identifier in another
catalog.

Each control row that an attributed entry names references that entry. A
reference repeats the states of the entry and lists the statements. It changes
nothing else. The `automation` of the row, its checks and its evidence views do
not change. The technical evidence, its counts and the automation counts of the
status summary do not change either. Whatever their states, documents never add
a check, an expected observation or an outcome. `sources` lists an included copy
with kind `supporting-document`, so package verification checks it.

For an attributed entry with an association that is not `valid`, the report
adds a `SupportingAssociationNotValid` notice with its `associationReason`. The
report thus shows that the document is not supporting evidence of the control.
Coverage report v2 shows `associationReason` in the entry. Coverage report v1
is released in 0.6.0 without this field, so its entries do not show it. The
notice gives the reason in its message. The reader refuses a coverage report
v1 with `associationReason`.

In a namespace package, the projection removes `document` and `revision`.
It sets `access` to `restricted`, and it drops entries for other bindings. A
team sees that platform material exists for a control, with its validity,
availability and opaque identity. The team sees no title, issuer, scope
description, digest, copy or link.

A namespace report shows only the entries that are `attributed`. This rule
applies to report v1 and to report v2. Another entry can show the catalog
identity and the controls of a selection that the namespace does not assess.
Coverage uses the identity that the report has: the binding UID, the catalog
digest, the selected controls and their statements. When coverage cannot find
the scope of an entry, the namespace report does not show the entry.

One `SupportingWithheld` notice tells that the platform report lists the
entries that the namespace report does not show. The notice does not identify
a document, a catalog, a control or a statement. A controller before 0.7.0
shows these entries in a namespace report v1, with a `SupportingNotAttributed`
notice. Konstapel does not change reports or signed packages that it wrote
before. The readers accept both forms.

### Example: a physical-security control

The shared fixture `current` is a datacenter audit that is associated with
`pe-3` (statement `pe-3_smt.a`) and `pe-6` for two bindings. Join it to a
binding package of the hardening bundle. Then `pe-3` keeps `automation: none`
and has no checks or evidence. It gains a reference to the document and no
verdict. The team-a namespace package of the same binding shows only the
sanitized entry. `TestControlCoverageDocExamples` regenerates these blocks:

<!-- coverage-supporting:begin -->
```
binding package, controls[] row pe-3:
{
  "id": "pe-3",
  "title": "Physical Access Control",
  "automation": "none",
  "checks": [],
  "evidence": null,
  "supportingEvidence": [
    {
      "source": "0f1e2d3c-aaaa-4bbb-8ccc-000000000001",
      "statements": [
        "pe-3_smt.a"
      ],
      "temporal": "current",
      "content": "available",
      "association": "valid",
      "access": "notIncluded"
    }
  ]
}

namespace package, supportingEvidence.entries[0]:
{
  "source": "0f1e2d3c-aaaa-4bbb-8ccc-000000000001",
  "observedAt": "2026-11-16T10:00:00Z",
  "bindingUID": "bind-a",
  "catalogDigest": "sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb",
  "controls": [
    {
      "id": "pe-3",
      "statements": [
        "pe-3_smt.a"
      ]
    },
    {
      "id": "pe-6"
    }
  ],
  "association": "valid",
  "content": "available",
  "validFrom": "2026-01-01T00:00:00Z",
  "validUntil": "2027-01-01T00:00:00Z",
  "access": "restricted",
  "temporal": "current",
  "attribution": "attributed"
}
```
<!-- coverage-supporting:end -->

This is the text rendering of the section and the row of the binding package.
The second entry, for `bind-b`, is `otherBinding`. The rendering omits the
OSCAL parameter lines:

<!-- coverage-supporting-text:begin -->
```
Supporting evidence: available (projection platform)
  Context version: konstapel.io/supporting-evidence-context/v1
  Entries: 2
    Entry 0f1e2d3c-aaaa-4bbb-8ccc-000000000001 [attributed] binding bind-a catalog sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb
      Control: pe-3 statements pe-3_smt.a
      Control: pe-6 statements none
      Declared validity: 2026-01-01T00:00:00Z to 2027-01-01T00:00:00Z (temporal current at the report's as of)
      Content: available; association valid; access notIncluded
      Observed: 2026-11-16T10:00:00Z
      Revision: sha256:7a1c0e5d9b3f2a4c6e8d0b1f3a5c7e9d1b3f5a7c9e1d3b5f7a9c1e3d5b7f9a1c
      Document: Datacenter physical access audit 2026 (Site Alpha)
        Issuer: Example Audit GmbH
        Scope: Hall 3, cages 12-14: racks hosting the production clusters
        Media type: application/pdf
        Size: 482113; sha256 5b2e8f0a1c3d4e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7
...
  Control pe-3 [none] Physical Access Control
    Qualified ID: sha256:64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb#pe-3
    Label: PE-3
    Class: SP800-53
    Group: pe Physical and Environmental Protection
    Statements: pe-3_smt, pe-3_smt.a, pe-3_smt.a.1, pe-3_smt.a.2, pe-3_smt.b, pe-3_smt.c, pe-3_smt.d, pe-3_smt.e, pe-3_smt.f, pe-3_smt.g
    Checks: none
    Supporting document 0f1e2d3c-aaaa-4bbb-8ccc-000000000001 (statements pe-3_smt.a): temporal current, content available, association valid, access notIncluded
```
<!-- coverage-supporting-text:end -->

### Consumer fixtures

`internal/coverage/testdata/supporting/` holds the fixtures that
`add-supporting-evidence-attachments` shares. All are for binding `bind-a` of
the pinned Moderate catalog:

| Fixture | Shows |
| --- | --- |
| `disabled.json` | No integration. |
| `empty.json` | Available, no associated document. |
| `unavailable.json` | Enabled but unavailable (`RecordsUnavailable`). |
| `current.json` | A current, available, valid datacenter audit for `bind-a` and `bind-b`. |
| `expired.json`, `future.json` | The same association, expired and not yet valid at the `asOf` of the report. |
| `restricted.json` | A sanitized entry, as a namespace sees it. |

`TestSupportingFixturesNeverChangeTechnicalEvidence` checks that no fixture
changes anything technical. The tests of the attachment integration should
produce contexts that these fixtures describe. They should parse the contexts
with `ParseSupportingContext`.

## Named baselines

A format v2 bundle declares one or more named baselines
([Named baselines](policy-bundles.md#named-baselines)). The bundle build
resolves the profile of each baseline into a resolved catalog and writes a
resolution record. The `ComplianceProfile` selects one baseline in
`spec.baseline`. For this content the reader does not resolve a profile:

- **Inventory.** Every control of the resolved catalog of the selected
  baseline is a row. The reader first examines the resolved catalog and each
  source document against the resolution record (`baselinecheck`). It does
  not run the resolver.
- **Identity.** The digest of the resolved catalog (`inventory.catalog`) and
  the ID identify a control or a statement. `qualifiedId` uses this digest.
  `sourceCatalog` of a row is the digest of the source catalog that defines the
  control. It is provenance only.
- **Mappings.** A row shows only the mappings that `baselinecheck` examined
  for the selected baseline. A mapping of another baseline is never
  attributed, also when its control has the same ID.
- **Selection.** A selected policy that the baseline does not map adds no
  check to a row. The report records a `PolicyNotInBaseline` notice.
  Targeting refuses this selection, so the notice occurs only for a selection
  that was not applied.

The report of a named baseline has `schemaVersion`
`konstapel.io/coverage/v2` and `inputs.semantics`
`konstapel.io/oscal-profile-selection/v2`. It adds these fields to v1:

| Field | Meaning |
| --- | --- |
| `inputs.selection.baseline` | The baseline that the profile selects. |
| `inventory.baseline` | The baseline name, its resolution record (`path`, `format`, `digest`), the resolver of the build, and the source documents of the profile closure with their digests and locked URLs. |
| `inventory.profile` | The source profile of the baseline. The reader identifies it, but it does not decode it. |
| `inventory.catalog` | The resolved catalog of the baseline. |
| `controls[].sourceCatalog` | The digest of the source catalog of the control. |

A v1 report never has these fields. A reader refuses a v1 report with one of
these fields, and a v2 report with the v1 semantics. Content without named
baselines keeps v1 reports.

The `sources` of a package report also list the resolution record (kind
`resolution`) and each source document of the closure.

### Unresolved and unknown states

The reader never selects a baseline for the profile. It never uses another
baseline, the source catalog or the v1 profile resolution in place of the
selected baseline. Each of these cases gives an unresolved inventory with no
rows:

| Case | Code |
| --- | --- |
| The content declares named baselines, and the selection names none. | `BaselineNotNamed` |
| The selection names a baseline that the content does not declare. Also: `Options.Baseline` and the selection name different baselines. | `BaselineUnknown` |
| The selection names a baseline, and the content declares no named baselines. | `BaselineNotDeclared` |
| The resolved catalog or a source document is not the one of the resolution record, or a file changed after the verification. | `BaselineUnverified` |

If the mappings of the content do not verify, the inventory stays resolved.
The mappings are then unresolved (`MappingsUnverified`), and each row is
`unknown`.

### Evidence of a named baseline

The revision of a contribution includes its baseline (targeting contract 2).
A capture records the baseline of each contribution. A report of a named
baseline attributes an observation only when the capture records the
contribution under the selected baseline:

- A contribution under another baseline of the same content has the
  attribution `otherBaseline` (`EvidenceOtherBaseline`). A row never counts
  its observations.
- A contribution without a recorded baseline has the attribution `unresolved`
  (`EvidenceBaselineUnknown`). The evidence views of its policy are
  unresolved, because a part of the evidence can belong to the baseline.

### Supporting documents of a named baseline

A supporting document of a named baseline names the digest of the resolved
catalog of that baseline. A document that names another baseline or a source
catalog has the attribution `otherCatalog`, also when the control IDs are
the same.

A namespace projection of a named baseline shows only the entries that are
attributed to the baseline. Other entries of the binding can show the catalog
identity and the controls of a selection that the namespace does not assess.
The namespace report therefore does not show them. A `SupportingWithheld`
notice tells that the platform report lists them. When the inventory is
unresolved, the namespace report shows no entry. The same rule applies to a
namespace report v1 (see [Supporting evidence](#supporting-evidence)).

## Framework neutrality

Nothing in the model is specific to NIST. Identifiers, labels, groups and
statement IDs come from the catalog. The authored mappings give the coverage
states. The test suite resolves a small non-NIST fixture with the same code.
The controls of that fixture look like `op1` and `op1.e1`, and its statements
look like `op1-req-a`. It uses a two-level profile chain and a C2P component
definition.

The fixture shows that the model works for another catalog. It is
not a production adapter for another framework. NIST SP 800-53 Rev. 5 Moderate
is the first real content.
