package baseline

import "github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"

// The resolver-free reader types and checks live in package baselinecheck,
// which the runtime links without the authoring toolchain (resolver
// adapter and import lock). These aliases keep the build API in terms of
// the same types.
type (
	// Record is a resolution record (baselinecheck.Record).
	Record = baselinecheck.Record
	// Resolver identifies the profile resolver of a record.
	Resolver = baselinecheck.Resolver
	// Source is one source document of a record.
	Source = baselinecheck.Source
	// Catalog identifies the resolved catalog of a record.
	Catalog = baselinecheck.Catalog
	// Control is one control of a resolved catalog with its source.
	Control = baselinecheck.Control
	// Mapping is one validated mapping (baselinecheck.Mapping).
	Mapping = baselinecheck.Mapping
	// MappedBaseline is one baseline for ValidateMappings.
	MappedBaseline = baselinecheck.MappedBaseline
	// MappingInput is the input of ValidateMappings.
	MappingInput = baselinecheck.MappingInput
	// ReadFunc returns the bytes of a closure document by its path.
	ReadFunc = baselinecheck.ReadFunc
)

// Reader functions (package baselinecheck).
var (
	ParseRecord       = baselinecheck.ParseRecord
	NewMappedBaseline = baselinecheck.NewMappedBaseline
	ValidateMappings  = baselinecheck.ValidateMappings
	ProviderName      = baselinecheck.ProviderName
)
