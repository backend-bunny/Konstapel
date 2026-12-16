// Package c2p is the C2P provider the konstapel-provider plugin serves
// (add-assessment-provider-contract 4.2): the pinned C2P-Go v2
// Configure/Generate/GetResults contract, dispatched on the capture it is
// configured with. The capture is read through the capture boundary
// against the installed providers, and only a capture this build both
// reads and evaluates with its recorded evaluator is converted:
//
//   - no capture (generate, deliver, acceptance) or a version 1 prototype
//     capture: the prototype provider, assessment.Provider, unchanged. It
//     renders the vendored content locally and reconciles the capture.
//   - a Kyverno payload 2 capture, legacy or envelope, or a payload 3
//     envelope, with its package's evaluation file beside it:
//     collector.SnapshotProvider, the conversion continuous export
//     dispatches to in process. It converts the stored closure evaluation;
//     for a payload 3 that evaluation must also be the re-evaluation of the
//     recorded inputs (collector.ReadSnapshot).
//   - an in-tree reporting-only provider's capture, configured as its
//     package's capture.json beside a provider record of version 3
//     (add-trivy-vulnerability-assessment task 3.8): the same
//     collector.SnapshotProvider over the record's host-built scope view
//     and the stored evaluation, the conversion continuous export used.
//     Each subject also names its observation's reasons
//     (Snapshot.EvaluatorReasons), as export does for these packages
//     (task 5.1): for Trivy, the containers that decided it.
//     The package is read as offline replay reads it (ReplayInTree) and
//     must be recomputed by the installed provider's pure evaluator to its
//     stored evaluation. The production registry installs one in-tree
//     reporting-only provider, Trivy, as a package reader only
//     (add-trivy-vulnerability-assessment task 3.14), so production
//     converts supported Trivy packages and refuses every other such
//     capture.
//   - anything else, including another installed provider without a
//     version 3 package: an explicit error. No OSCAL is guessed for it and
//     it is never read as Kyverno's.
//
// Every path reads only local files. None of them reaches a cluster, a
// registry, the content cache or a scanner.
package c2p

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/oscal-compass/compliance-to-policy-go/v2/policy"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
)

// prototypePayload is the payload version of the prototype's capture
// (assessment.Capture, document version 1).
const prototypePayload = 1

// Provider is the dispatching C2P provider.
type Provider struct {
	// Readers is the installed compatibility captures are read against;
	// nil is the production registry. A *provider.Registry reads with its
	// package-reader set (provider.Registry.Readers).
	Readers collector.CaptureReaders
	impl    policy.Provider
}

var _ policy.Provider = (*Provider)(nil)

// Configure selects and configures the provider for the configured
// capture. A failure leaves the provider unconfigured.
func (p *Provider) Configure(ctx context.Context, m map[string]string) error {
	p.impl = nil
	impl, err := p.dispatch(m["capture"])
	if err != nil {
		return err
	}
	if err := impl.Configure(ctx, m); err != nil {
		return err
	}
	p.impl = impl
	return nil
}

func (p *Provider) dispatch(path string) (policy.Provider, error) {
	if path == "" {
		// Policy generation renders the prototype's local content; it
		// reads no capture.
		return &assessment.Provider{}, nil
	}
	readers := p.Readers
	if readers == nil {
		readers = installed.Registry()
	}
	if reg, ok := readers.(*provider.Registry); ok && reg != nil {
		// A registry converts with its package-reader set: its runtime
		// registrations and its reader capabilities (owner decision B,
		// task 3.12).
		readers = reg.Readers()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return nil, err
	}
	if err := doc.CheckEvaluator(readers); err != nil {
		return nil, err
	}
	h := doc.Header
	switch {
	case h.Provider == collector.LegacyProvider && h.PayloadVersion == prototypePayload:
		return &assessment.Provider{}, nil
	case doc.Continuous():
		ev, err := os.ReadFile(filepath.Join(filepath.Dir(path), collector.EvaluationFile))
		if err != nil {
			return nil, fmt.Errorf("a %s capture is converted with its package's %s: %w", h, collector.EvaluationFile, err)
		}
		s, err := collector.ReadSnapshot(doc, readers, ev)
		if err != nil {
			return nil, err
		}
		return &collector.SnapshotProvider{Snapshot: s}, nil
	case inTreeRecord(filepath.Join(filepath.Dir(path), collector.RegisteredRecordFile)):
		return inTreeSnapshot(path, readers)
	default:
		return nil, fmt.Errorf("%w: %s has no C2P conversion in this build; no OSCAL is produced from it", collector.ErrUnsupportedCapture, h)
	}
}

// inTreeSnapshot is the frozen snapshot of the in-tree provider's package
// whose capture.json is path: the record's scope view and the stored
// evaluation, once the installed provider's pure evaluator has reproduced
// that evaluation from the package alone. A package it cannot recompute is
// refused: the plugin converts only what this build evaluates with the
// recorded evaluator, as for every other capture.
func inTreeSnapshot(path string, readers collector.CaptureReaders) (policy.Provider, error) {
	reg, ok := readers.(provider.PackageReaders)
	if !ok || provider.NoReaders(reg) {
		return nil, fmt.Errorf("%w: an in-tree provider's capture is converted only with an installed provider registry", collector.ErrUnsupportedCapture)
	}
	if filepath.Base(path) != collector.CaptureFile {
		return nil, fmt.Errorf("an in-tree provider's capture is converted as its package's %s, not %s", collector.CaptureFile, filepath.Base(path))
	}
	r, err := external.ReplayInTree(filepath.Dir(path), reg)
	if err != nil {
		return nil, err
	}
	p := r.Package
	if r.Recomputed == nil {
		return nil, fmt.Errorf("%w: %s is not converted without a recomputation: %w", collector.ErrUnsupportedCapture, p.Capture.Header, r.Reason)
	}
	return &collector.SnapshotProvider{Snapshot: collector.Snapshot{Capture: p.Record.View, Evaluation: p.Stored, EvaluatorReasons: true}}, nil
}

// Generate generates with the configured provider: the prototype renders
// local policy artifacts, and a frozen snapshot refuses.
func (p *Provider) Generate(ctx context.Context, pl policy.Policy) error {
	if p.impl == nil {
		return errors.New("provider not configured")
	}
	return p.impl.Generate(ctx, pl)
}

// GetResults converts with the configured provider.
func (p *Provider) GetResults(ctx context.Context, pl policy.Policy) (policy.PVPResult, error) {
	if p.impl == nil {
		return policy.PVPResult{}, errors.New("provider not configured")
	}
	return p.impl.GetResults(ctx, pl)
}
