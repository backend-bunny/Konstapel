## ADDED Requirements

### Requirement: Reporting-only current status derives from the last full-binding assessment

For a binding whose content selects a reporting-only provider, registered or
in-tree, current status SHALL use the latest closed full-binding run, subject to newer terminal-failure invalidation, of
the same binding object. Status SHALL identify it as based on the last
assessment, naming the run and its closure time. The latest closed run SHALL
stay an unchanged historical view. Bindings on the policy-engine path SHALL
keep continuous current evaluation unchanged.

#### Scenario: A reporting-only run closes complete

- **WHEN** a full-binding run of a reporting-only binding closes with an assessment export and its inputs still apply
- **THEN** current status reports that run's evidence and outcome counts and its oldest source evaluation time
- **AND** status identifies the current status as based on the last assessment, with the run reference and its closure time
- **AND** the run's own summary and the latest closed view are unchanged by the derivation

#### Scenario: No full-binding run has closed

- **WHEN** a reporting-only binding has no closed full-binding run, terminal failure or prior basis watermark
- **THEN** current status reports that no assessment exists and never reports a pass

#### Scenario: Registered and in-tree providers share the contract

- **WHEN** one binding selects a registered external provider and another selects an in-tree reporting provider
- **THEN** both derive current status through the same rules, states and fields

#### Scenario: A policy-engine binding

- **WHEN** a binding takes the policy-engine path
- **THEN** its current status is evaluated continuously as before, carries no last-assessment basis, and its values are unchanged by this requirement

### Requirement: Last-assessment current status applies only while its inputs apply

Each reporting-only run SHALL record at start, once, the applicability inputs it
froze: binding identity and assessment-relevant configuration, provider
contract identity, check and content revisions, and target inventory. Current
status SHALL be usable only while the binding's present inputs match. A
relevant change SHALL invalidate it until a newer full-binding run closes. When
applicability cannot be established, current status SHALL be unknown.

#### Scenario: Assessment-relevant configuration changes

- **WHEN** the binding's namespace selection, profile selection, check parameters or other assessment-relevant configuration changes after the run froze its inputs
- **THEN** current status reports the change and no longer reports the run's counts as current

#### Scenario: Configuration that does not affect the assessment changes

- **WHEN** only the schedule interval, collection timeout, retention or destination of the binding changes
- **THEN** current status stays usable

#### Scenario: Provider contract changes

- **WHEN** the selected provider identity differs from the frozen one, such as another registration UID, release digest or contract, payload or evaluator version
- **THEN** current status reports the change

#### Scenario: Content or check revision changes

- **WHEN** the selected bundle or a check revision differs from the frozen one
- **THEN** current status reports the change

#### Scenario: A workload is replaced or rolled out

- **WHEN** an inventoried workload is deleted and created again with another UID, a new workload enters the scope, or a workload's assessed state revision changes
- **THEN** current status reports the change

#### Scenario: The scope changes

- **WHEN** a namespace enters or leaves the binding's scope
- **THEN** current status reports the change

#### Scenario: Applicability cannot be established

- **WHEN** the basis run recorded no applicability inputs, the present inputs cannot be read, or the binding's selection no longer resolves a provider
- **THEN** current status is unknown and never reports the run's counts as current

#### Scenario: Only metadata changes

- **WHEN** only labels or annotations of the binding, its profile or the provider registration change
- **THEN** current status stays usable

#### Scenario: A spec edit changes the expected revision without changing its meaning

- **WHEN** a profile spec edit changes the expected check revision, such as a new policy order or an empty parameters object instead of none
- **THEN** current status reports the change
- **AND** reverting the edit does not make the earlier run usable again; only a new run that recorded the expected revision does

#### Scenario: A change is reverted

- **WHEN** the controller observed a relevant change and the inputs later return to the frozen values
- **THEN** current status stays invalidated until a newer full-binding run closes

#### Scenario: A newer run establishes evidence again

- **WHEN** a newer full-binding run closes with an assessment export after a change
- **THEN** current status derives from that run under these rules

### Requirement: Last-assessment evidence expires from recorded source evaluation times

Last-assessment current status SHALL expire when its oldest recorded attributable
source evaluation time exceeds the applicable evidence-age limit. Run closure,
publication, scraping, status writes and reconciliation SHALL NOT refresh that
age. Expiry SHALL change current status without an event or another run.

#### Scenario: Evidence expires without another run

- **WHEN** no run closes and the oldest recorded source evaluation time plus the applicable evidence-age limit passes
- **THEN** current status becomes expired at that time without a cluster event
- **AND** it never reports a pass after that time

#### Scenario: Later activity does not refresh age

- **WHEN** the basis run's package is published, a scrape reads the metrics, or the binding reconciles again before expiry
- **THEN** the expiry time stays the same

#### Scenario: The expiry time is queryable

- **WHEN** last-assessment current status has an attributable observation
- **THEN** status records the expiry time and the oldest source evaluation time, both from the run's recorded times

#### Scenario: No attributable observation

- **WHEN** the basis run has no attributable observation
- **THEN** current status has no evidence expiry and still never reports a pass

#### Scenario: The evidence-age limit changes

- **WHEN** the binding's evidence-age limit changes after the run froze its own
- **THEN** a shorter limit applies at once to the recorded source evaluation time, and a longer limit never extends the earliest expiry already established for that basis, including after restart

### Requirement: Newer non-usable assessments never fall back to older results

Current status SHALL follow the newest concluded full-binding run of the
binding object, using deterministic closure ordering and creation ordering for failures without closure. A newer run that closed as a diagnostic or a
lost capture, or that failed without closing, SHALL make current status
unknown. An incomplete assessment SHALL report its own incomplete counts.
Namespace request runs and runs still in progress SHALL NOT replace the basis.

#### Scenario: A newer run is incomplete

- **WHEN** an older run closed complete and a newer full-binding run closes with an incomplete assessment
- **THEN** current status reports the newer run's incomplete counts, never the older complete ones

#### Scenario: A newer run closes as a diagnostic or loses its capture

- **WHEN** an older run closed with passing evidence and a newer full-binding run closes as a diagnostic or a lost capture
- **THEN** current status is unknown, names the newer run, and never reports the older passes as current

#### Scenario: A newer run fails without closing

- **WHEN** a full-binding run started after the basis run closed and it ends failed without a closure
- **THEN** current status is unknown and names that run

#### Scenario: A namespace request closes

- **WHEN** a namespace request run closes after the basis run
- **THEN** current status keeps the full-binding basis unchanged

#### Scenario: A run is in progress

- **WHEN** a newer full-binding run has neither closed its assessment nor failed terminally
- **THEN** current status keeps the latest concluded basis until that run concludes

#### Scenario: The basis run is deleted

- **WHEN** the run recorded as the basis is deleted and only older runs remain
- **THEN** current status is unknown and never falls back to an older run

### Requirement: Last-assessment current status contacts no provider

Deriving last-assessment current status, checking its applicability and
expiring it SHALL read only Kubernetes objects and the controller's own
records. It SHALL NOT contact a provider endpoint, request or start a scan,
create an assessment run or request, or write outside Konstapel status.

#### Scenario: Current status is derived for a registered provider

- **WHEN** a registered provider's binding reconciles, changes applicability or expires
- **THEN** no call reaches the provider's source or evaluator endpoint and no scan, run or request is created

### Requirement: Last-assessment current status survives restarts and keeps binding identity

Current status, its basis state and its expiry timer SHALL be reconstructed after
a restart or leader change from durable records only. A binding deleted and
created again under the same name SHALL NOT use runs or status of the earlier
object.

#### Scenario: The controller restarts before expiry

- **WHEN** a new controller instance starts with a usable basis whose expiry has not passed
- **THEN** it reconstructs the durable basis and expiry, verifies applicability before showing usable counts, and schedules re-evaluation without extending expiry

#### Scenario: Expiry passes while the controller is down

- **WHEN** the expiry time passes while no controller runs
- **THEN** the first reconciliation after start reports the status as expired

#### Scenario: Invalidation is observed before a restart

- **WHEN** the controller recorded a relevant change and then restarts
- **THEN** current status stays invalidated after the restart

#### Scenario: A binding is recreated under the same name

- **WHEN** a binding is deleted and created again with the same name while runs of the earlier object remain
- **THEN** the new binding reports that no assessment exists until one of its own full-binding runs closes

### Requirement: Reporting applicability is checked periodically and preserves continuity

Reporting-only applicability SHALL be checked through watches and a periodic
recheck at most every five minutes during healthy controller operation. Lost
observation continuity SHALL produce unknown status until applicability can be
safely established. A digest match alone SHALL NOT prove no transient change
occurred during downtime. No recheck SHALL initiate collection or scans.

#### Scenario: An event is missed

- **WHEN** a relevant current input changes but its watch event is missed
- **THEN** the periodic recheck detects the changed input within five minutes under healthy operation
- **AND** no provider is contacted

#### Scenario: Observation continuity is lost

- **WHEN** a restart or watch gap prevents establishing that the old basis still applies
- **THEN** current status stays unknown until new evidence or a proven continuity mechanism establishes applicability
- **AND** returning input values alone do not prove that no intervening change occurred

### Requirement: Unreadable present inputs end continuity until a later run

A time window in which the controller cannot read a reporting-only binding's
present inputs SHALL be recorded durably in the binding's status. Only a
full-binding run that started after the inputs could be read again SHALL make
current status usable again, under the usual rules.

#### Scenario: Present inputs cannot be read for a time

- **WHEN** the controller cannot read a binding's present inputs for a time and then reads them again with the frozen values
- **THEN** current status stays unknown, also after a controller restart, until a full-binding run that started after the inputs could be read again concludes under the usual rules
- **AND** a run that started before or during that time never makes current status usable

### Requirement: Reporting freshness requires proven source times

Current attributable outcomes SHALL require source evaluation times whose
meaning is established by the provider contract and sufficient durable metadata
to apply the frozen evidence-age limit. Unproven report times SHALL NOT become
proven through closure or publication. Pre-upgrade runs lacking required inputs
SHALL remain historical and yield unknown current status.

#### Scenario: A report records only an upper bound

- **WHEN** a Trivy report supplies processedAt but no proven scan evaluation time
- **THEN** current status does not report its findings as fresh pass or fail outcomes
- **AND** historical reported findings and provenance limitations remain unchanged

#### Scenario: A usable basis has no attributable evidence

- **WHEN** the basis run still applies but none of its expected observations is attributable
- **THEN** status, metrics and the policy preview report the evidence as incomplete, with no pass, no fail and no expiry
- **AND** none of them presents the zero pass and fail counts as a clean assessment

### Requirement: Current projection preserves scan validity and publication independence

Current projection SHALL honor scan authorization revocation and changes that
invalidate scan-derived contributions under the existing scan contract.
Publication failure alone SHALL NOT invalidate a durable valid assessment
summary. Missing summaries and lost captures SHALL NOT become usable through
publication status.

#### Scenario: Scan contribution is revoked

- **WHEN** revocation or scope narrowing invalidates a scan-derived contribution
- **THEN** the current view cannot restore it by ignoring scan configuration or matching an older digest

#### Scenario: A valid assessment fails publication

- **WHEN** applicable fresh evidence has a durable valid summary but package publication fails
- **THEN** assessment results remain available and publication failure is reported separately

#### Scenario: A failed basis without closure is deleted

- **WHEN** a terminal failure superseded current status and is then deleted before a restart
- **THEN** the durable supersession watermark prevents fallback to older passing runs
