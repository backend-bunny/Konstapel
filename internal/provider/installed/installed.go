// Package installed assembles the production provider registry: the
// providers compiled into Konstapel's shipped binaries. It is a closed list.
// Nothing at runtime, and nothing in bundle content, adds to it; a
// test-only provider is never part of it (see installed_test.go, which
// also checks that no shipped binary links one).
//
// The list has two parts (add-trivy-vulnerability-assessment owner
// decision B). The runtime registrations (Kyverno) are what bindings
// select, bundle content is compatible with, the controller watches and
// runs, and what writes packages. The package-reader capabilities (Trivy,
// since task 3.14: release R) are seen only through Registry().Readers():
// storage validation, offline replay and C2P conversion read their
// packages from frozen inputs, and nothing selects, watches, collects or
// writes for them.
package installed

import (
	"fmt"

	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
	"github.com/backend-bunny/Konstapel/internal/provider/trivy"
)

// Default is the contract a selection without an explicit provider implies:
// every existing binding and profile resolves to the Kyverno provider.
const Default = kyverno.Contract

// Registry returns the production registry: the runtime registrations, and
// the package-reader capabilities that only its reader set (Readers) sees.
// It panics only if the compiled-in descriptors are inconsistent, which the
// package tests rule out.
func Registry() *provider.Registry {
	descriptors := []provider.Descriptor{kyverno.Descriptor()}
	// Readers before writers (owner decision B): Trivy reads packages of
	// payload version 1 and evaluator version 1 and has no runtime
	// registration, so a binding that selects konstapel-trivy/v1 stays
	// UnknownProvider and no production run collects Trivy evidence.
	readers := []provider.ReaderCapability{trivy.ReaderCapability()}
	for _, d := range descriptors {
		if d.TestOnly {
			panic(fmt.Sprintf("installed provider registry: %s is test-only", d.Contract()))
		}
	}
	for _, c := range readers {
		if c.Descriptor.TestOnly {
			panic(fmt.Sprintf("installed provider registry: reader %s is test-only", c.Descriptor.Contract()))
		}
	}
	r, err := provider.New(Default, descriptors...)
	if err == nil {
		r, err = r.WithReaders(readers...)
	}
	if err != nil {
		panic(err)
	}
	return r
}
