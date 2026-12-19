# Tasks

## 1. Shared user commands

- [x] 1.1 Extract preview, evidence and replay adapters into shared command code with explicit IO, context and version, retaining standalone behavior. Verify existing command tests and add regression cases for preview/replay exit codes, output errors and signal handling. Document the internal entry-point boundary in development guidance.
  <!-- agent: tier=deep risk=high reason="Preserve caller authorization and evidence handling during command extraction" -->
- [x] 1.2 Add the thin kubectl entry point, root help and matching version output. Verify supported-command parity and rejection of service/prototype/unknown commands without startup side effects, and real kubectl discovery from PATH. Add interactive and standalone CI examples with existing flag meanings.
  <!-- agent: tier=standard risk=medium -->
- [x] 1.3 Verify caller context and credentials, preview read-only requests, offline replay and separate evidence-service authorization through both entry points. Add negative access tests and document that attachment scope and RBAC are unchanged.
  <!-- agent: tier=deep risk=high reason="Authentication and document disclosure boundaries" -->

## 2. Read-only status views

- [x] 2.1 Implement bounded caller-authorized overview and named binding/run reads in the shared command package. Verify least-privilege named gets, Forbidden/NotFound/timeout errors, UID replacement and absence of writes, provider calls or document downloads. Document required get/list permissions and cluster scope.
  <!-- agent: tier=deep risk=high reason="Caller authorization and cross-resource identity boundaries" -->
- [x] 2.2 Implement text and versioned JSON status reports with explicit query completeness and 0/1 exit semantics. Test missing/current/historical evidence, stale generations, elapsed expiry, unavailable counts, independent scan/publication states and output failures. Document both entry points and that query success is not a compliance verdict.
  <!-- agent: tier=standard risk=medium -->
- [ ] 2.3 Verify status through real kubectl and standalone in the existing Linux acceptance workflow with restricted credentials and a recorded assessment. Confirm identical semantics, partial-read errors and current versus historical display without initiating new assessments from status. Add tested overview and detail examples.
  <!-- agent: tier=deep risk=high reason="Installed authorization and evidence presentation acceptance" -->

## 3. Portable installation

- [x] 3.1 Implement packaged content discovery with explicit override precedence and unchanged controller defaults. Test relocated prefixes, symlinks, missing/corrupt content and invalid overrides without unsafe fallback. Document the installation layout and content errors.
  <!-- agent: tier=deep risk=high reason="Bundle content integrity and trusted source resolution" -->
- [x] 3.2 Extend existing build helpers to produce both binaries and four native archives with matching content. Align the existing Nix package. Verify archive contents, version identity and Nix installation layout, and document supported platforms and removal steps without adding redundant Task wrappers.
  <!-- agent: tier=standard risk=medium -->
- [ ] 3.3 Add native installation/help/version and offline replay smoke checks for all four targets, plus representative preview and evidence plugin flows through existing Linux acceptance workflows. Verify standalone execution with kubectl absent and record the commands and runner coverage in development guidance. Validated at b138c51 in PR #712: `native-smoke` run 50383333923 (four native jobs) and `test` run 50383333705 (bundles and assessments live groups) green.
  <!-- agent: tier=standard risk=medium -->
  Initial implementation merged (#712: native smoke on four runners). Kept open: per section 5, this task must validate the amended CLI and packaging (5.1–5.5, incl. completion assets) before it is complete.

## 4. Release integration

- [ ] 4.1 Integrate archives, checksums and authenticated artifact attestations into the existing approved release path. Verify source/version binding, publication gating and verification failure for altered archives in a non-public rehearsal. Document release verification and preserve separate maintainer authorization for actual publication. Integrated as the `cli-archives`, `cli-smoke` (four native runners) and `publish-cli` jobs of `release-please.yml`, gated on `release_created` after a maintainer merges the release PR; `scripts/cli-release.sh` binds tag = VERSION = run commit = Go-recorded revision, attaches write-once and verifies with `gh attestation verify`. Gating, binding and the offline rehearsal (disposable CA/TSA in `internal/clirelease`, altered archive and rewritten checksums fail) are in `scripts/ci/test_cli_release.py`, also run on the real archives by `native-smoke`. No release was made. The path packages whatever `scripts/package-archives.sh` produces, so 5.5 completion assets flow through it; 4.2 re-validates the amended archives.
  <!-- agent: tier=deep risk=high reason="Release integrity, source provenance and publication authority" -->
  Initial implementation merged with this PR (release path, attestation, verification, rehearsal). Kept open: per section 5, this task must validate the amended CLI and packaging (5.1–5.5) before it is complete; the release path already ships whatever package-archives.sh produces.
- [ ] 4.2 Run final `task check`, applicable CLI/live acceptance and four-target native validation through pinned tooling. Verify documentation examples from installed artifacts, existing image content behavior and unchanged package readers. Record results and any remaining blockers before marking the change complete.
  <!-- agent: tier=deep risk=high reason="End-to-end authorization and distribution compatibility acceptance" -->

## 5. Operator UX amendment (required before final acceptance)

Earlier completed tasks record the initial implementation. Tasks 2.3, 3.3, 4.1 and 4.2 must validate the amended CLI and packaging; final task 4.2 depends on every task below.

- [x] 5.1 Separate production service builds from the user CLI command tree before adding Cobra. Preserve deployed controller/download-server commands and any retained image user-command behavior. Add dependency-closure and executable metadata assertions plus image inventory/SBOM checks proving no shipped Cobra, and run existing image build/smoke validation. Document the build boundary.
  <!-- agent: tier=deep risk=high reason="Production artifact dependency boundary and runtime compatibility" -->
  Evidence: `cmd/konstapel-service` is the runtime image entry point; `scripts/build.sh image` (used by `melange.yaml`) builds it as `bin/konstapel` and builds no user CLI program. `internal/servicecmd` holds the controller, download-server and prototype commands (moved from `cmd/konstapel`) and the Cobra-free `Dispatch`, which keeps the image user commands through the `internal/usercmd` flag adapters. The native `cmd/konstapel` keeps every command (decision 1). Owner decision 2026-12-19 (design decision 7): the controller already linked Cobra through controller-runtime's metrics filter, so the requirement now excludes Konstapel's interactive CLI functionality and allows Cobra only through the recorded path `cmd/konstapel-service/testdata/cobra-paths.txt` (20 edges). Tests (`cmd/konstapel-service/boundary_test.go`): `TestServiceBuildCobraPaths` (`go list -deps`, linux/amd64, fails on an unrecorded or a stale edge), `TestServiceBuildHasNoUserCLI` (no `cmd/konstapel`, `cmd/kubectl-konstapel`, `internal/cli` or completion package), `TestBoundaryChecksAreReal` (positive control `testdata/linkscobra`), `TestServiceExecutableMetadata` (`go version -m`: main package, Cobra only at the go.mod version, positive control), `TestChartInvocationsKeepTheirFlags`, `TestImageUserCommands`, `TestServiceCommandsReachTheirStartup`; `TestShippedBinariesCarryNoTestOnlyProvider` includes `./cmd/konstapel-service`; `scripts/image/go-notices.py` attributes the image commands. `scripts/image/test.sh` checks the entrypoint, the `/usr/bin/konstapel` link, version, controller/download-server flags, user command help, the closure tests, the build information of every Go executable (only the service and provider; Cobra only in the service at the go.mod version), the SBOM Cobra version and no completion files. `task image:build` and `task image:test` passed. Docs: [service build boundary](../../../docs/development.md#service-build-boundary), `docs/images.md`.
- [ ] 5.2 Add a shared user command tree with Cobra if useful, preserving credentials, flags, exits, cancellation and machine-readable stdout. Verify standalone/plugin parity and regression tests, and document supported help and completion commands.
  <!-- agent: tier=deep risk=high reason="CLI migration must preserve caller credentials and evidence contracts" -->
- [ ] 5.3 Implement compact status tables/summaries and --verbose diagnostics over the same report. Verify golden outputs for the reported 3899-observation incomplete binding, missing/expired/changed basis, stale generations, denied reads, historical runs and non-TTY output. Assert unchanged JSON schema/content and exit codes; update operator examples.
  <!-- agent: tier=standard risk=medium -->
- [ ] 5.4 Implement Bash/Zsh standalone completion and the real kubectl plugin completion adapter. Test static completion without network and bounded caller-authorized dynamic candidates, including invalid context, denied list, timeout and manual named-get success. Document activation and permission behavior.
  <!-- agent: tier=deep risk=high reason="Completion introduces caller-authorized discovery and credential selection" -->
- [ ] 5.5 Include completion scripts and adapter in native archives and standard Nix shell completion locations. Verify installed Bash/Zsh completion through standalone and real kubectl invocations, symlink paths and NixOS activation instructions; extend platform smoke checks without shipping these assets in controller images.
  <!-- agent: tier=standard risk=medium -->

## Workflow follow-up

- Archive after implementation, review and required validation are complete. This planning PR does not mark implementation tasks complete.
- Publish native assets only through a separately authorized release. Krew and Windows remain follow-up scope.
