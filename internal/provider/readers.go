package provider

import (
	"fmt"
	"maps"
	"slices"
)

// Package readers (add-trivy-vulnerability-assessment owner decision B,
// task 3.12). An in-tree reporting-only provider can be installed as a
// package reader without its runtime registration. Both are internal
// registrations in code; no flag, bundle, profile, binding or package
// switches either.
//
//   - The runtime registration is the registry itself: a descriptor given
//     to New, with its in-tree implementation given to WithReporting. Only
//     it feeds Select and TargetingSelector, the bundle compatibility
//     contracts (Contracts), provider readiness and watches (Descriptors,
//     with the descriptor's reads), and the in-tree run, the writer
//     (ReportingContracts and Reporting).
//   - A reader capability (WithReaders) is the descriptor's capture
//     compatibility (Capture.Read), its evaluator version and inventory
//     shape, and its ReportingReader: the payload decoder and pure
//     evaluator behind Evaluate, and the namespace extractor. It is seen
//     only through the registry's reader set (Readers), which storage
//     validation, offline replay and C2P conversion read packages with.
//     It reads only the package's frozen inputs and has no Collect.
//
// A runtime registration also reads its own packages, so the reader set
// is the runtime registrations and the reader capabilities together.

// ReaderCapability is one provider's package-reader capability without a
// runtime registration.
type ReaderCapability struct {
	// Descriptor is the provider's descriptor. Its capture compatibility,
	// evaluator version, inventory shape and check kinds decide which
	// packages the reader reads. Nothing selects, watches or reads for it.
	Descriptor Descriptor
	// Reader is the provider's pure evaluator and namespace extractor.
	Reader ReportingReader
}

// WithReaders returns a registry with r's runtime registrations that also
// installs the given package-reader capabilities. Each must have a valid,
// reporting-only descriptor (no check kind delivers) and a reader; its
// provider name must be neither runtime-registered in r nor given twice,
// and its check kinds must be claimed by no other provider. r is not
// changed, and nothing r selects, plans, watches or writes changes: only
// the reader set (Readers) sees a reader capability.
func (r *Registry) WithReaders(caps ...ReaderCapability) (*Registry, error) {
	out := *r
	out.readers = maps.Clone(r.readers)
	if out.readers == nil {
		out.readers = map[string]ReaderCapability{}
	}
	kinds := maps.Clone(r.byKind)
	for _, c := range r.readers {
		for _, k := range c.Descriptor.Checks {
			kinds[k.Kind] = c.Descriptor.Name
		}
	}
	var errs []error
	for _, c := range caps {
		d := c.Descriptor
		if err := d.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("reader capability: %w", err))
			continue
		}
		var problem string
		switch _, runtime := r.byName[d.Name]; {
		case runtime:
			problem = "the provider is runtime-registered, which reads its packages already"
		case out.readers[d.Name].Reader != nil:
			problem = "the provider's reader is installed twice"
		case c.Reader == nil:
			problem = "no reader is set"
		case slices.ContainsFunc(d.Checks, func(k CheckKind) bool { return k.Delivery }):
			problem = "the provider delivers engine resources, so it is not reporting-only"
		}
		for _, k := range d.Checks {
			if owner, taken := kinds[k.Kind]; taken && problem == "" {
				problem = fmt.Sprintf("check kind %s is claimed by %s", k.Kind, owner)
			}
		}
		if problem != "" {
			errs = append(errs, fmt.Errorf("reader capability of %s: %s", d.Contract(), problem))
			continue
		}
		for _, k := range d.Checks {
			kinds[k.Kind] = d.Name
		}
		out.readers[d.Name] = ReaderCapability{Descriptor: clone(d), Reader: c.Reader}
	}
	if len(errs) > 0 {
		return nil, joinErrors("provider registry", errs)
	}
	return &out, nil
}

// PackageReaders is what reads an in-tree provider's packages: its
// descriptor and capture and evaluator compatibility (which also make it a
// collector.CaptureReaders) and its package reader. Both a Registry (its
// runtime registrations only, as the in-tree run reads back what it
// writes) and a ReaderSet (also the reader capabilities, as storage
// validation, offline replay and C2P conversion read) implement it.
// Nothing falls back to another provider or version.
type PackageReaders interface {
	Lookup(contract string) (Descriptor, *SelectionError)
	CheckCapture(contract string, version int) error
	CheckEvaluator(contract string, version int) error
	ReportingOnly(contract string) (bool, error)
	ReportingReader(contract string) (ReportingReader, error)
}

var (
	_ PackageReaders = (*Registry)(nil)
	_ PackageReaders = (*ReaderSet)(nil)
)

// NoReaders reports whether readers is nil or a nil Registry or ReaderSet:
// there are no installed providers to read a package with.
func NoReaders(readers PackageReaders) bool {
	switch r := readers.(type) {
	case nil:
		return true
	case *Registry:
		return r == nil
	case *ReaderSet:
		return r == nil
	}
	return false
}

// ReaderSet is a registry's package-reader set (Registry.Readers): every
// runtime-registered provider, with the in-tree implementations of its
// runtime registration, and every reader capability. It is immutable and
// only reads: it cannot select, plan, watch, collect or write.
type ReaderSet struct {
	byName    map[string]Descriptor
	fallback  string
	reporting map[string]ReportingReader
}

// Readers returns the registry's package-reader set: its runtime
// registrations and its reader capabilities (WithReaders). A registry
// without reader capabilities reads exactly as it does itself. A nil
// registry has a nil reader set, which reads nothing.
func (r *Registry) Readers() *ReaderSet {
	if r == nil {
		return nil
	}
	s := &ReaderSet{byName: maps.Clone(r.byName), fallback: r.fallback, reporting: map[string]ReportingReader{}}
	for c, impl := range r.reporting {
		s.reporting[c] = impl
	}
	for name, c := range r.readers {
		s.byName[name] = c.Descriptor
		s.reporting[c.Descriptor.Contract()] = c.Reader
	}
	return s
}

// Contracts lists the contracts the set reads, sorted.
func (s *ReaderSet) Contracts() []string {
	if s == nil {
		return nil
	}
	return contractsOf(s.byName)
}

// Lookup resolves a contract to the descriptor of the provider that reads
// its packages, as Registry.Lookup does over the runtime registrations.
func (s *ReaderSet) Lookup(contract string) (Descriptor, *SelectionError) {
	if s == nil {
		return Descriptor{}, &SelectionError{Reason: ReasonUnknownProvider, Message: "no installed providers to read it with"}
	}
	return lookupIn(s.byName, s.fallback, contract)
}

// CheckCapture fails unless the provider for contract reads capture
// payloads of the given version, as Registry.CheckCapture does.
func (s *ReaderSet) CheckCapture(contract string, version int) error {
	return checkCapture(s.Lookup, contract, version)
}

// CheckEvaluator fails unless the provider for contract evaluates with the
// given evaluator version, as Registry.CheckEvaluator does.
func (s *ReaderSet) CheckEvaluator(contract string, version int) error {
	return checkEvaluator(s.Lookup, contract, version)
}

// ReportingOnly reports whether every check kind of the provider for
// contract is reporting-only, as Registry.ReportingOnly does.
func (s *ReaderSet) ReportingOnly(contract string) (bool, error) {
	return reportingOnly(s.Lookup, contract)
}

// ReportingReader returns the package reader of contract: its runtime
// registration's in-tree implementation or its reader capability. It
// never falls back to the default, another provider or another version.
func (s *ReaderSet) ReportingReader(contract string) (ReportingReader, error) {
	if contract == "" {
		return nil, &SelectionError{Reason: ReasonInvalidSelection, Message: "no provider contract is named"}
	}
	if _, serr := s.Lookup(contract); serr != nil {
		return nil, serr
	}
	impl := s.reporting[contract]
	if impl == nil {
		return nil, fmt.Errorf("%w for %s", ErrNoReporting, contract)
	}
	return impl, nil
}
