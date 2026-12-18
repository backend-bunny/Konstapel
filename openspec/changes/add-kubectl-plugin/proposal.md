# Proposal

## Why

Konstapel's preview, evidence and replay commands serve both automation and interactive operators. A kubectl plugin gives administrators and developers a familiar entry point while preserving a standalone CLI for CI and offline use.

## What Changes

- Add `kubectl-konstapel`, discovered as `kubectl konstapel`, with `preview`, `evidence`, `replay` and read-only `status` commands.
- Add a binding overview, binding detail and run detail from recorded Kubernetes status, with human-readable and versioned JSON output.
- Share command implementations with the standalone CLI, preserving flags, authorization, output semantics and exit codes.
- Make default status text compact and kubectl-like, with `--verbose` diagnostics and unchanged JSON semantics.
- Add Bash/Zsh completion for both entry points, including kubectl plugin completion and caller-authorized resource names. Cobra is permitted in user CLI builds only; controller builds and runtime images must exclude it.
- Supply native release archives for Linux and macOS on amd64 and arm64, including both entry points and the vendored content required by preview.
- Document installation, context selection, separate evidence-service credentials and CI use. Keep the existing Nix package aligned with the two entry points and local content.
- Keep controller, download-server and prototype commands outside the plugin. Windows, Krew, other shells beyond Bash/Zsh, and scan/assessment initiation commands are out of scope.

## Capabilities

### New Capabilities

- `operator-cli`: Shared standalone and kubectl user commands, portable installation and compatible execution semantics.

### Modified Capabilities

None. Existing preview, replay and attachment contracts remain authoritative. This change adds entry points, status presentation and packaging, not new assessment or authorization behavior.

## Impact

Command dispatch in `cmd/konstapel`, a new plugin entry point, a shared internal command package, build and release workflows, the Nix flake and operator documentation. No CRD, controller, RBAC or evidence-package format changes. Cobra may become a direct CLI dependency. Separate the runtime build dependency graph from interactive command construction and completion; verify controller binaries and runtime images exclude Cobra. Planning approval does not authorize a release or publication.
