# OSCAL mapping review: host-isolation and image-sources

> **Status: resolved by the owner on 2026-12-20.** Prepared on 2026-12-20.
> The owner confirmed every recommended row, added `disallow-host-network` to
> `ac-6_smt` and `cm-7_smt.b`, and ordered discrepancies 1–8 corrected
> (9 unchanged). See "Owner decisions (2026-12-20)" at the end. The
> corrections changed the component definitions and both candidate content
> digests. The analysis sections below keep the text of the review as
> prepared, except where marked "Resolved" or "Applied". Publication of
> either bundle still needs a separate owner authorization.

## Owner decision (verbatim, 2026-12-20)

> Review the exact NIST SP 800-53 Rev. 5 statements in our pinned OSCAL catalog
> before final confirmation. For each mapping, record what configuration fact
> the check establishes, why that supports the statement, and what remains
> unassessed. Keep the proposed narrow mappings as candidates. Do not widen
> host-network or add SC-7, SC-39 or AC-6 mappings without a supported
> rationale. Resolve the review before bundle publication; it need not block
> unrelated implementation.

## Reviewed inputs

| Input | Identity |
| --- | --- |
| Catalog | `content/upstream/nist/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json`, sha256 `64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb` (listed in `content/SHA256SUMS`); `usnistgov/oscal-content` at `f0de6d8d8c059d374f15e0ae07508d82e370fc1d` (`content/provenance.json`); metadata title "Electronic (OSCAL) Version of NIST SP 800-53 Rev 5.2.0 Controls and SP 800-53A Rev 5.2.0 Assessment Procedures", version `5.2.0`, OSCAL `1.2.3` |
| Moderate profile | `.../NIST_SP-800-53_rev5_MODERATE-baseline_profile.json`, sha256 `e3a0f11237cfaac24dfcf1586e07683f17423757fd84208deb33196b12e8f590` |
| Host-isolation component definition | `content/host-isolation/component-definition.json`, sha256 `7d291c9d4b0580e3749806c07fee977cdb5ffe2b33cf2af4af118d8a32722b14` (content pin `sha256:0879ce71…`) as reviewed; after the owner decisions sha256 `de8e08439a723b004427f96ddbd4d2e0e13b3a34efef4490ca5a5d434f9c661a` (content pin `sha256:057ba88d…`) |
| Image-sources component definition | `content/image-sources/component-definition.json`, sha256 `34c45efbf24328913e7c4a5d4608ad171fc2f525f7c93a7625fc122443f0d96a` (content pin `sha256:a5043497…`) as reviewed; after the owner decisions sha256 `aa49e857930ee455ec19c75ece2a2ee47921cdd548e369149172cdf16c72a05b` (content pin `sha256:6c24f23f…`) |
| Policies | `content/host-isolation/variants/*.yaml`, `content/image-sources/variants/*.yaml`, conventions in `content/image-sources/variants.json` |
| Source commit | `main` at `0b100f2` |

`ValidateContent` (internal/bundle/content.go) requires every referenced
control to be in the Moderate profile. Moderate membership is stated below for
each candidate, because a candidate outside Moderate cannot ship in these
bundles, which select the Moderate baseline, without a change of that rule.
"Outside this selected Moderate baseline" is a different finding from "not
supported by this check": absence from Moderate is a property of the baseline
that these bundles select. It does not prohibit a mapping under another
baseline that an administrator selects.

## Exact statement texts

The text is the `prose` of the statement part in the pinned catalog.
`{{ insert: param, … }}` placeholders are copied verbatim; the parameter label
follows in brackets.

Mapped statements:

- **`ac-6_smt`** (AC-6 Least Privilege, Moderate): "Employ the principle of
  least privilege, allowing only authorized accesses for users (or processes
  acting on behalf of users) that are necessary to accomplish assigned
  organizational tasks."
  Guidance (excerpt): "The principle of least privilege is also applied to
  system processes, ensuring that the processes have access to systems and
  operate at privilege levels no higher than necessary to accomplish
  organizational missions or business functions."
- **`cm-6_smt.b`** (CM-6 Configuration Settings, Moderate): "b. Implement the
  configuration settings;"
  Context: `cm-6_smt.a` is "a. Establish and document configuration settings
  for components employed within the system that reflect the most restrictive
  mode consistent with operational requirements using {{ insert: param,
  cm-06_odp.01 }};" [common secure configurations]. `cm-6_smt.c` (deviations)
  and `cm-6_smt.d` (monitor and control changes) are not mapped.
- **`cm-7_smt.b`** (CM-7 Least Functionality, Moderate): "b. Prohibit or
  restrict the use of the following functions, ports, protocols, software,
  and/or services: {{ insert: param, cm-7_prm_2 }}." [organization-defined
  prohibited or restricted functions, system ports, protocols, software,
  and/or services; aggregates `cm-07_odp.02` to `cm-07_odp.06`].

Candidates that are not mapped:

- **`sc-7_smt`** (SC-7 Boundary Protection, Moderate): "a. Monitor and control
  communications at the external managed interfaces to the system and at key
  internal managed interfaces within the system;" / "b. Implement subnetworks
  for publicly accessible system components that are {{ insert: param,
  sc-07_odp }} separated from internal organizational networks; and"
  [physically | logically] / "c. Connect to external networks or systems only
  through managed interfaces consisting of boundary protection devices
  arranged in accordance with an organizational security and privacy
  architecture."
- **`sc-7.5_smt`** (SC-7(5), Moderate): "Deny network communications traffic by
  default and allow network communications traffic by exception {{ insert:
  param, sc-07.05_odp.01 }}."
- **`sc-39_smt`** (SC-39 Process Isolation, Moderate): "Maintain a separate
  execution domain for each executing system process."
  Guidance (excerpt): "Systems can maintain separate execution domains for each
  executing process by assigning each process a separate address space."
- **`sc-4_smt`** (SC-4, Moderate): "Prevent unauthorized and unintended
  information transfer via shared system resources."
- **`ac-3_smt`** (AC-3, Moderate): "Enforce approved authorizations for logical
  access to information and system resources in accordance with applicable
  access control policies."
- **`ac-6.10_smt`** (AC-6(10), Moderate): "Prevent non-privileged users from
  executing privileged functions."
- **`cm-7.2_smt`** (CM-7(2), Moderate): "Prevent program execution in
  accordance with {{ insert: param, cm-07.02_odp.01 }}." [policies, rules of
  behavior, and/or access agreements regarding software program usage and
  restrictions | rules authorizing the terms and conditions of software
  program usage]
- **`cm-7.4_smt.b`** (CM-7(4), **not** in Moderate): "(b) Employ an allow-all,
  deny-by-exception policy to prohibit the execution of unauthorized software
  programs on the system; and"
- **`cm-7.5_smt.b`** (CM-7(5), Moderate): "(b) Employ a deny-all,
  permit-by-exception policy to allow the execution of authorized software
  programs on the system; and"
  Guidance (excerpt): "Authorized software programs can be limited to specific
  versions or from a specific source. [...] Organizations consider verifying
  the integrity of authorized software programs using digital signatures,
  cryptographic checksums, or hash functions."
- **`si-7_smt.a`** (SI-7, Moderate): "a. Employ integrity verification tools to
  detect unauthorized changes to the following software, firmware, and
  information: {{ insert: param, si-7_prm_1 }} ; and" [organization-defined
  software, firmware, and information]
- **`si-7.1_smt`** (SI-7(1), Moderate): "Perform an integrity check of {{
  insert: param, si-7.1_prm_1 }} {{ insert: param, si-7.1_prm_2 }}."
- **`si-7.6_smt`** (SI-7(6), **not** in Moderate): "Implement cryptographic
  mechanisms to detect unauthorized changes to software, firmware, and
  information."
- **`si-7.15_smt`** (SI-7(15), **not** in Moderate): "Implement cryptographic
  mechanisms to authenticate the following software or firmware components
  prior to installation: {{ insert: param, si-07.15_odp }}."
- **`cm-14_smt`** (CM-14, **not** in Moderate): "Prevent the installation of {{
  insert: param, cm-14_prm_1 }} without verification that the component has
  been digitally signed using a certificate that is recognized and approved by
  the organization."
- **`sr-11_smt.a`** (SR-11, Moderate): "a. Develop and implement anti-counterfeit
  policy and procedures that include the means to detect and prevent
  counterfeit components from entering the system; and"

## Common scope of every check

Each mapping below inherits these limits. They define what a `pass` result
means and are not repeated per mapping.

1. **Object.** A `pass` is a Kyverno `ValidatingPolicy` result on one stored
   workload object: Pod, ReplicationController, Deployment, StatefulSet,
   DaemonSet, ReplicaSet, Job or CronJob. The policy reads the Pod spec or the
   Pod template. It is configuration evidence about the API object, not about
   the node, the container runtime or the running process.
2. **Evidence path.** The OSCAL finding comes from the background (Audit)
   reports in a frozen capture, at the time of the assessment. `Deny` admission
   is the enforcement of the binding; a rejection is not evidence
   (design.md). In `Audit` mode no check prohibits anything.
3. **Namespaces.** Only the namespaces that the `ComplianceBinding` selector
   selects are in scope. The content has no namespace exclusion.
4. **Kyverno `resourceFilters`.** The Kyverno chart defaults exclude the kind
   `ReplicaSet` from admission and the namespaces `kube-system`,
   `kube-public` and `kube-node-lease`. Thus `Deny` admits a directly created
   ReplicaSet, and the live tests do not examine these namespaces. A missing
   result stays `Incomplete`, never an inferred pass. A change of the defaults
   is an open owner question (tasks 3.4, 4.1).
5. **Operating system.** An explicit `spec.os.name: windows` gives a raw
   `pass` that assessment records as not applicable. A Pod without
   `spec.os.name` gets the Linux rules. This is a convention; it does not
   attest the node OS.
6. **Upstream exception hooks.** The expressions keep the upstream
   `exceptions.allowedValues` / `exceptions.allowedImages` references. A
   Kyverno `PolicyException` that an administrator creates outside Konstapel
   can turn a violating object into a `pass`. Konstapel renders no such grant
   (eligibility `Forbidden`). This review did not verify whether assessment
   can tell such a pass from a pass without an exception.
   **Resolved (2026-12-20).** Verified behaviour, by level: the only observed
   results are the upstream Kyverno CLI suites (`task policies:test`), which
   run the upstream policies with the same exception expressions. There a
   `PolicyException` that lists `control:hostNetwork`, a `hostPath` path or a
   host port gives the CLI result `pass` for that value, an unlisted value
   gives `fail`, and a `PolicyException` without values gives `skip`. No test
   uses `control:hostPID`, `control:hostIPC` or `exceptions.allowedImages`
   (the image source has no exception suite). No test observed admission, a
   cluster policy report or a Konstapel assessment with a `PolicyException`;
   the assessment counts the report result (`Tally`), and no test shows that
   it can identify an exception-changed result. Konstapel's native exception
   grants stay unavailable (blocked upstream). The rationales and integration
   pages now state this without saying that an exception makes a workload
   "pass".
7. **Organization-defined parts.** The component definitions set no OSCAL
   parameter. CM-6 `a` (which settings, from which common secure
   configuration) and the CM-7 `cm-7_prm_2` list are organization-defined.
   The mappings hold only when the organization adopts these checks as its
   settings and lists the restricted ports and software in its plan.
8. **Static Pods.** The kubelet runs a static Pod manifest whatever the result
   of its mirror Pod. Node files are not assessed.

## Host-isolation mappings

The policies (`content/host-isolation/variants/`) derive from the Kubernetes
Pod Security Standards Baseline profile as published by kyverno/policies
(`pod-security-vpol/baseline`). That profile is a recognized common secure
configuration in the sense of the CM-6 guidance.

### H1. `disallow-host-pid` → `ac-6_smt`

- **Fact.** `spec.hostPID` of the Pod or template is unset or `false`
  (expression `object.spec.?hostPID`, `spec.template.spec.?hostPID` or
  `spec.jobTemplate.spec.template.spec.?hostPID`, default `false`).
- **Why it supports the statement.** With `hostPID: true` the container
  processes see every process of the node and can, with enough privilege,
  signal or trace them or read their `/proc` data. That access is wider than
  the task of an ordinary workload needs. A workload that does not request it
  removes one access path, which is one element of least privilege for
  processes (AC-6 guidance).
- **Unassessed.** Whether the access is "authorized" or "necessary" for a
  task (the check denies every request, so a needed host-PID workload fails);
  capabilities, `privileged`, user IDs, service-account RBAC and every other
  privilege path; the PID namespace of the running container; AC-6 for users.

### H2. `disallow-host-ipc` → `ac-6_smt`

- **Fact.** `spec.hostIPC` of the Pod or template is unset or `false`.
- **Why it supports the statement.** With `hostIPC: true` the processes can
  attach to the System V and POSIX IPC objects (for example shared memory) of
  the node. Not requesting this removes one access path to node resources.
- **Unassessed.** As H1. Also the IPC namespace of the running container and
  `emptyDir` with medium `Memory` or other shared-memory paths.

### H3. `disallow-host-path` → `ac-6_smt`

- **Fact.** No volume of the Pod or template has a `hostPath` source,
  whatever its path or type (unless an upstream exception value matches, see
  common scope 6).
- **Why it supports the statement.** A `hostPath` volume gives the processes
  file access to the node filesystem, which can include credentials and the
  runtime socket. Not requesting it removes one access path.
- **Unassessed.** Other volume types (CSI, `local` persistent volumes,
  projected volumes) and the access that their drivers give; the mounts of the
  running container; read-only versus writable paths (no path is allowed).

### H4. `disallow-host-pid`, `disallow-host-ipc`, `disallow-host-path`, `disallow-host-network`, `disallow-host-ports` → `cm-6_smt.b`

- **Fact.** Each check shows that one setting of the Pod Security Standards
  Baseline is in the stored configuration of each workload in scope:
  `hostPID`, `hostIPC` and `hostNetwork` unset or `false`, no `hostPath`
  volume, and each `hostPort` of each regular, init and ephemeral container
  unset or `0`.
- **Why it supports the statement.** `cm-6_smt.b` asks that the established
  settings are implemented. Each check observes the implementation of one
  setting on the workload component. The Baseline values are the most
  restrictive values of these fields (CM-6 `a`).
- **Unassessed.** CM-6 `a` (the organization's documented settings and its
  choice of common secure configuration), `c` (approved deviations, for
  example a needed `hostPath`) and `d` (monitoring and control of changes);
  every other setting of the workload and of the node; settings of Windows
  workloads; enforcement by admission. One check is one setting: five checks
  are not five units of control credit.

### H5. `disallow-host-ports` → `cm-7_smt.b`

- **Fact.** No regular, init or ephemeral container of the Pod or template
  sets a nonzero `ports[*].hostPort`.
- **Why it supports the statement.** A `hostPort` binds a node port to the
  container. When the organization lists node ports for workloads as a
  restricted port use (`cm-7_prm_2`), the check shows that no in-scope
  workload declares such a binding.
- **Unassessed.** Ports that a `hostNetwork` workload opens on the node: such
  a container listens on node ports without a `hostPort` field, and this check
  does not see them; `NodePort` and `LoadBalancer` Services; container ports
  inside the Pod network; protocols; host firewall state; whether the list in
  `cm-7_prm_2` contains node ports; a `pass` with an
  `exceptions.allowedValues` port or an `exceptions.allowedImages` image.

### H6. `disallow-host-network` → `cm-6_smt.b` only

- **Fact.** `spec.hostNetwork` of the Pod or template is unset or `false`, so
  the workload asks for its own network namespace.
- **Why it supports the statement.** As H4: one implemented Baseline setting.
- **Unassessed.** As H4. Also network policy, the CNI, and Services.

## Candidates that the host-isolation bundle does not map

**`disallow-host-network` → `ac-6_smt`.** A rationale of the same kind as H1
and H2 exists. `hostNetwork: true` gives the processes the node network
namespace: they see the node interfaces, can connect to node services that
listen only on the loopback address, and can bind node ports. The source
policy describes all three host namespaces together: "Host namespaces
(Process ID namespace, Inter-Process Communication namespace, and network
namespace) allow access to shared information and can be used to elevate
privileges." Thus the current difference between `hostIPC` (mapped) and
`hostNetwork` (not mapped) has no recorded reason in the content or in
docs/integration/host-isolation.md. An argument against the mapping is that
the main effect of `hostNetwork` is a change of network reachability (an
information-flow concern, AC-4 and SC-7), and that sniffing or changing
traffic needs capabilities that other checks assess. The statement text alone
does not decide between the two views. **Resolved: added by owner decision
(2026-12-20)** with bounded wording: prohibiting the host network namespace
reduces workload access to host networking facilities; no claim of
least-privilege proof, sniffing prevention or network isolation. AC-4 and
SC-7 stay unmapped.

**`disallow-host-network` → `cm-7_smt.b`.** A rationale exists: a
`hostNetwork` workload can use any node port without a `hostPort` field, so
`disallow-host-ports` alone does not restrict node port use (H5). Sharing the
node network namespace can also be listed as a restricted function. The
mapping holds only when the organization lists it in `cm-7_prm_2`.
**Resolved: added by owner decision (2026-12-20)** as support for an
organization-defined prohibition on host-network namespace use under
`cm-7_prm_2`. It does not restrict all node-port exposure and does not verify
the organization's parameter assignment; the rationale and the docs keep that
condition visible.

**SC-7 (`sc-7_smt.a`–`c`, `sc-7.5_smt`).** No supported rationale. SC-7 is
about monitoring and controlling communications at managed interfaces, about
subnetworks and about boundary protection devices. `disallow-host-network` and
`disallow-host-ports` read two fields of a workload. They do not observe
traffic, interfaces, network policies, firewalls or the network architecture.
A host port or host network can bypass a boundary, but the checks do not show
that a boundary exists or works. **Keep unmapped.**

**SC-39 (`sc-39_smt`).** No supported rationale. The statement asks for a
separate execution domain for each process; the guidance names separate
address spaces. Linux keeps a separate address space per process whether or
not a Pod shares the host PID or IPC namespace. Namespace sharing changes
visibility and access, which AC-6 covers. The checks cannot observe the
execution domains of the kernel. **Keep unmapped.**

**SC-4 (`sc-4_smt`).** No supported rationale. The guidance limits SC-4 to
residual information in released shared resources (object reuse). Host IPC
sharing is a concurrent access path, not object reuse. **Keep unmapped.**

**AC-3 and AC-6(10).** No supported rationale. The checks do not enforce
authorizations (AC-3), and they concern workload configuration, not
non-privileged users (AC-6(10)). **Keep unmapped.**

## Image-sources mappings

### I1. `restrict-image-registries` → `cm-6_smt.b`

- **Fact.** For every regular, init and ephemeral container of the Pod or
  template, `isImage(container.image)` is true and
  `parseImageReference(container.image).registry()` equals one entry of the
  administrator-supplied `allowedRegistries` list exactly (port included; an
  image without a registry resolves to `index.docker.io`). The shipped list
  is empty, so an unrendered policy allows no registry.
- **Why it supports the statement.** The allowlist is a configuration setting
  that the organization establishes through the profile parameter. The check
  observes that each workload implements it.
- **Unassessed.** CM-6 `a`, `c`, `d`; the content of the allowed registries;
  registry mirrors or rewrites on the node, which can pull from another host;
  parser differences between the engine and the controller; image pull
  credentials and policies; a `pass` through `exceptions.allowedImages`.

### I2. `restrict-image-registries` → `cm-7_smt.b`

- **Fact.** As I1.
- **Why it supports the statement.** The check restricts the use of software
  by its source: an image whose reference names another registry fails. CM-7
  lists "software" among the items to prohibit or restrict, and the CM-7(5)
  guidance confirms that a limit "from a specific source" is a form of
  software restriction. The mapping holds when the organization lists
  software from unapproved registries in `cm-7_prm_2`.
- **Unassessed.** Which programs the allowed registries contain (every image
  in an allowed registry passes); the software that actually runs (mirrors,
  node caches, static Pods); executables that a container downloads or builds
  at run time; CM-7 `a` (mission-essential capabilities only).

### I3. `require-image-digest` → `cm-6_smt.b`

- **Fact.** Every container image reference of the Pod or template parses and
  carries a digest that matches `^sha256:[0-9a-f]{64}$`. A tag alone fails; a
  tag with a valid digest passes. No registry is queried.
- **Why it supports the statement.** An immutable image reference is a
  configuration setting of the workload. The check observes that each
  workload implements it.
- **Unassessed.** CM-6 `a`, `c`, `d`; that the digest exists, what it
  identifies, and that a tag and a digest in one reference agree; signatures,
  provenance, vulnerabilities and SBOM; that the runtime pulled by the digest.

## Candidates that the image-sources bundle does not map

**`require-image-digest` → `cm-7_smt.b`.** No supported rationale. A digest
fixes which manifest a reference names. It does not restrict which software is
allowed. **Keep unmapped** (agrees with the component definition).

**AC-6 (`ac-6_smt`) for either check.** No supported rationale. Neither the
registry nor the digest of an image changes the privileges or accesses of its
processes. **Keep unmapped.**

**SI-7 (`si-7_smt.a`) and SI-7(1) for `require-image-digest`.** No supported
rationale from the check. A digest reference lets the runtime or registry
client compare the pulled content with the digest, and that comparison would
be an integrity verification tool. The check does not observe that
comparison, and it does not detect any change. It shows only the form of a
reference. A future check with runtime or registry evidence can reconsider
SI-7. **Keep unmapped.**

**SI-7(6), SI-7(15) and CM-14.** Not supported by these checks: they verify
no cryptographic signature or authentication. Separately, these controls are
outside the Moderate baseline that these bundles select, so `ValidateContent`
would reject them in these bundles. That second fact does not prohibit a
mapping under another baseline that an administrator selects. **Keep
unmapped.**

**CM-7(5) (`cm-7.5_smt.b`) for `restrict-image-registries`.** A partial
rationale exists only when the organization keeps nothing but authorized
programs in the allowed registries. The check cannot show that, because it
permits every image of an allowed registry and does not identify programs.
**Keep unmapped.** CM-7(4) is also outside the selected Moderate baseline
(a property of the baseline, not a finding about the check).

**CM-7(2) (`cm-7.2_smt`).** No supported rationale: the check gives no evidence
that program execution follows an organization rule of software use beyond
the registry origin, which I2 already covers. **Keep unmapped.**

**SR-11 (`sr-11_smt.a`).** No supported rationale: a registry allowlist is not
an anti-counterfeit procedure and does not detect counterfeit components.
**Keep unmapped.**

## Dependence on the Linux-only scope (image-sources)

The owner decided that image-sources will also assess Windows workloads.
Another change implements that. The mapping rationale (I1–I3) does not depend
on the operating system: a registry and a digest have the same meaning for a
Windows image. These texts state the Linux scope and must change with that
work (each change of the component definition changes the content digest):

- Component `Kubernetes workloads`, `description`: "Linux workload
  image-source checks: …".
- `Rule_Description` of both checks: "An explicit Windows workload is not
  applicable."
- Outside the component definition: `content/image-sources/variants.json`
  (`convention.windows`, change `windows-out-of-scope`), the policy
  descriptions and the `isWindowsPod` guard, docs/integration/image-sources.md
  ("An explicit Windows workload is not applicable" in the OSCAL mappings
  section), and the release-candidate manifest row "Operating system `linux`"
  and the item "Windows" in docs/policy-bundles.md.

The statement-level descriptions (`cm-6_smt.b`, `cm-7_smt.b`) and
`metadata.remarks` of image-sources do not name an operating system.

## Discrepancies with the current rationale text

These texts are content bytes or published documentation. This review did
not change them. **Applied (2026-12-20):** on the owner's decision items 1–8
are corrected in both component definitions, docs/integration/host-isolation.md,
docs/integration/image-sources.md and docs/policy-bundles.md; item 9 stays
unchanged. The correction changed both content digest pins.

1. **Review status claimed as complete.** `metadata.remarks` of both
   component definitions says "They follow the reviewed text of the pinned NIST
   SP 800-53 Rev 5 catalog". The owner decision of 2026-12-20 shows that the
   final review is pending. After confirmation the sentence is true; until
   then it overstates the status.
2. **"Host namespace" under AC-6.** The host-isolation `ac-6_smt` statement
   description says "host namespace and host filesystem access", but the
   network host namespace is not mapped to AC-6. Precise wording: "host PID
   and IPC namespace and host filesystem access".
3. **Host port wording under CM-7.** The `cm-7_smt.b` statement description
   says "Restricted host port use by workloads". The check restricts the
   `hostPort` field only; a `hostNetwork` workload uses node ports without it
   (H5). Precise wording: "No hostPort binding by workloads".
4. **Missing reason for the host-network exclusion.**
   docs/integration/host-isolation.md explains the exclusion of
   `disallow-host-network` from `ac-6_smt` and `cm-7_smt.b` only with "The
   design names only least privilege, configuration and functionality
   restrictions as candidates". AC-6 and CM-7 are exactly those candidates,
   so the sentence does not explain the exclusion. The content gives no other
   reason.
5. **Registry origin wording.** The `restrict-image-registries`
   `Rule_Description` says "so images come only from approved registries".
   The check reads the registry named in the reference; a node mirror can pull
   from another host (listed in docs/policy-bundles.md, "Image-sources items
   not covered"). Precise wording: "so image references name only approved
   registries".
6. **Exception hooks not stated.** No `Rule_Description` says that a Kyverno
   `PolicyException` can make a violating workload pass through
   `exceptions.allowedValues` or `exceptions.allowedImages`. The
   `disallow-host-path` text "rejects every hostPath volume …, whatever its
   path or type" is true only without such an exception. The integration pages
   state the hook; the component definitions do not.
7. **Scope not stated in the rationale.** The rationales say "Checks workload
   configuration only" but do not state the binding namespace scope, the
   Kyverno `resourceFilters` limit or that the evidence is the background
   report. The integration pages state them. This is an omission, not a
   contradiction.
8. **Organization-defined parameters.** Neither component definition sets
   `cm-06_odp.01` or `cm-7_prm_2`, and no text says that the CM-7 mappings
   depend on the organization listing the restricted ports and software.
9. **Catalog release.** (Unchanged by owner decision.) The texts say "NIST SP 800-53 Rev 5"; the pinned
   catalog is release 5.2.0. This is correct but not precise; no change is
   needed.

No discrepancy changes a mapped statement ID, a check ID or the partial
status of a mapping.

## Recommendation per mapping

| # | Check | Statement | Recommendation | Reason |
| --- | --- | --- | --- | --- |
| H1 | `disallow-host-pid` | `ac-6_smt` | Confirm | Removes a process access path to the node; partial |
| H2 | `disallow-host-ipc` | `ac-6_smt` | Confirm | Removes an IPC access path to the node; partial |
| H3 | `disallow-host-path` | `ac-6_smt` | Confirm | Removes a filesystem access path to the node; partial |
| H4 | `disallow-host-pid`, `-ipc`, `-path`, `-ports` | `cm-6_smt.b` | Confirm | One implemented Baseline setting each |
| H5 | `disallow-host-ports` | `cm-7_smt.b` | Confirm; narrow text (discrepancy 3) | Restricts `hostPort` only, not ports under `hostNetwork` |
| H6 | `disallow-host-network` | `cm-6_smt.b` | Confirm | One implemented Baseline setting |
| — | `disallow-host-network` | `ac-6_smt` | Needs owner (not added) | Rationale exists, same kind as H2; asymmetry has no recorded reason |
| — | `disallow-host-network` | `cm-7_smt.b` | Needs owner (not added) | Rationale exists: node port use without `hostPort` |
| — | host checks | SC-7, SC-39, SC-4, AC-3, AC-6(10) | Keep unmapped | No supported rationale |
| I1 | `restrict-image-registries` | `cm-6_smt.b` | Confirm | Implemented organization allowlist setting |
| I2 | `restrict-image-registries` | `cm-7_smt.b` | Confirm; narrow text (discrepancy 5) | Restricts software by source; depends on `cm-7_prm_2` |
| I3 | `require-image-digest` | `cm-6_smt.b` | Confirm | Implemented immutable-reference setting |
| — | image checks | AC-6, SI-7, SI-7(1), CM-7(2), CM-7(5), SR-11, digest → CM-7 | Keep unmapped | No supported rationale from the check |
| — | image checks | SI-7(6), SI-7(15), CM-14, CM-7(4) | Keep unmapped | Not supported by these checks; also outside the selected Moderate baseline (not a prohibition under another baseline) |
| — | both bundles | `metadata.remarks` "reviewed text" | Needs owner (discrepancy 1) | True only after confirmation |

The owner confirms or changes each row. A confirmed row with a text change
(H5, I2, discrepancies 1–6) needs a content change and a new content digest
before publication. A row with "Needs owner" stays unmapped until the owner
decides.

## Owner decisions (2026-12-20)

The owner answered in three parts on 2026-12-20. The answers are binding.

1. **Host network.** Add `ac-6_smt` and `cm-7_smt.b` to
   `disallow-host-network` and keep `cm-6_smt.b`. AC-6 wording: prohibiting
   the host network namespace reduces workload access to host networking
   facilities; no claim of least-privilege proof, sniffing prevention or
   network isolation. CM-7 wording: the check supports an
   organization-defined prohibition on host-network namespace use under
   `cm-7_prm_2`; no claim that it restricts all node-port exposure or verifies
   the organization's parameter assignment; the condition stays visible in
   the rationale and the docs. AC-4 and SC-7 stay unmapped. Add tests for the
   exact catalog statement references.
2. **Other rows.** Confirm H1–H6, I1–I3 (with the narrow H5 and I2 text), all
   keep-unmapped rows and the partial status of every mapping, with these
   qualifications: CM-6 b is evidence of implementing the selected setting,
   not proof of an adequate organizational baseline; host ports → CM-7 b
   covers the `hostPort` field only; registries → CM-7 b depends on
   `cm-7_prm_2`, and an allowed registry does not establish that every image
   in it is authorized; digest pinning is an immutable reference, not
   signature verification, publisher trust or vulnerability status. Absence
   from Moderate is a property of the selected baseline, not a global
   prohibition (applied in the sections above).
3. **Discrepancies.** Apply 1–8 now with the approved mappings and this
   review date; 9 unchanged. Item 6 distinguishes admission, policy-report
   and Konstapel assessment outcomes and states only observed results. Item
   7 distinguishes background evidence from admission enforcement and
   documents the namespace scope and the `resourceFilters` limits. Update
   both candidate digests, tests, references and freeze records; no
   publication.

| # | Check | Statement | Decision |
| --- | --- | --- | --- |
| H1–H3 | `disallow-host-pid`, `-ipc`, `-path` | `ac-6_smt` | Confirmed, partial |
| H4 | `disallow-host-pid`, `-ipc`, `-path`, `-ports` | `cm-6_smt.b` | Confirmed, partial |
| H5 | `disallow-host-ports` | `cm-7_smt.b` | Confirmed, `hostPort` field only, conditional on `cm-7_prm_2` |
| H6 | `disallow-host-network` | `cm-6_smt.b` | Confirmed, partial |
| H7 | `disallow-host-network` | `ac-6_smt` | Added, bounded wording |
| H8 | `disallow-host-network` | `cm-7_smt.b` | Added, conditional on `cm-7_prm_2` |
| — | host checks | AC-4, SC-7, SC-39, SC-4, AC-3, AC-6(10) | Unmapped |
| I1, I3 | both image checks | `cm-6_smt.b` | Confirmed, partial |
| I2 | `restrict-image-registries` | `cm-7_smt.b` | Confirmed, conditional on `cm-7_prm_2` |
| — | image checks | all other candidates above | Unmapped |
| — | both bundles | `metadata.remarks` | Now states the confirmation date and Rev 5.2.0 |

Applied in: `content/host-isolation/component-definition.json` and
`content/image-sources/component-definition.json` (and their `SHA256SUMS`),
`internal/hostisolation/catalog_test.go` and
`internal/imagesources/catalog_test.go` (each mapped statement ID is the
reviewed part of the pinned catalog, its control is in Moderate, and the
mapping set equals the approved set), the mapping tables of
`internal/hostisolation/bundle_test.go`, `internal/imagesources/bundle_test.go`
and `internal/collector/hostisolation_export_test.go`, and the docs above.
New candidate content digests: host-isolation
`sha256:057ba88d46413ba0c3d3340feaa0effc032d586dd9b357acbef00f04c36d8749`
(was `sha256:0879ce71…`), image-sources
`sha256:6c24f23f1c8cfaf247c423351dc7a8c156a521832a99d1a56113a9eaa7fb5e31`
(was `sha256:a5043497…`). The 2026-12-19 candidate freezes are superseded.
The policies did not change, so the Kyverno permission-matrix evidence (whose
inputs are the policy files) stays valid and was not rerun.
