# Proposal

## Why

Existing bundles cover privilege, identity and seccomp settings but leave host isolation and image-source governance gaps. Issue #362 already has an implemented split-policy fix; independently publishing hardening 0.2.0 makes that fix consumable without waiting for new policy families.

## What Changes

- Prepare and, after separate authorization, publish the existing hardening 0.2.0 bundle and verify its documented migration to resolve #362. Do not redo the archived split-hardening implementation.
- Add an independently versioned Linux host-isolation bundle with separate checks for hostNetwork, hostPID, hostIPC, hostPath volumes and host ports, with strict defaults and explicit binding targeting.
- Add an independently versioned image-source bundle with a required administrator registry allowlist and a separately selectable image-digest requirement.
- Use modern policies.kyverno.io/v1 resources, attributable per-check outcomes, immutable source provenance and bounded partial OSCAL mappings.
- Require Audit/Deny, background report, rendering, export/replay and signed-bundle validation using existing workflows. Preserve existing exception release gates.
- Defer sysctls, procMount and volume-type restrictions, filesystem/identity/resource safeguards, image signature verification, SBOM/vulnerability evidence and network controls to follow-ups.

## Capabilities

### New Capabilities

- `workload-host-isolation`: independently assessed restrictions on direct host namespace, filesystem and port access for selected Linux workloads.
- `image-source-governance`: independent approved-registry and immutable-image-reference checks with explicit configuration and evidence limits.

### Modified Capabilities

None. Existing hardening-policy-migration and bundle-distribution contracts govern the release track unchanged.

## Impact

New content, bundle definitions, provider policy registration/parameter support where needed, OSCAL component definitions, fixtures, live acceptance and operator documentation. No scanner, registry verifier service or new controller CRD. No automatic cluster-wide rollout, namespace exclusions, implicit exception support or updates to existing vendored content. New bundle releases remain independent of controller/chart releases and require explicit publication authorization.
