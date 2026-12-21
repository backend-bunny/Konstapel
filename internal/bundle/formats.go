package bundle

import "github.com/backend-bunny/Konstapel/internal/bundle/parameters"

// Format identifiers of independent bundle authoring
// (enable-independent-bundle-authoring task 1.1). The allocation, with the
// owner task of each format and the evidence formats that change with it,
// is the "Format versions" table in docs/policy-bundles.md; a test keeps
// that table and these identifiers equal.
//
// Each format is versioned on its own. A reader names the formats it reads
// and refuses any other version by name, never by an unknown-field error.
// The owner allows the readers and writers of these formats to ship
// together in 0.7.0, once (one-time exception to readers before writers).
// That exception does not remove their versions or their validation.
const (
	// ParameterContractV1 is the generic policy parameter contract: the
	// closed JSON Schema 2020-12 subset and its limits (task 2.1), the
	// defaulting and canonical encoding of effective values (task 2.2) and
	// their injection as variables.params (task 2.3). A format v2
	// descriptor and a source definition name it in parameterContract. It
	// replaces no v1 meaning: a v1 parameterSchema stays a plain JSON
	// Schema that the typed-parameter path reads. Package
	// internal/bundle/parameters implements it.
	ParameterContractV1 = parameters.ContractV1

	// ProjectFormatV1 is the source definition (bundle.yaml) of an
	// independent bundle project (internal/bundle/project).
	ProjectFormatV1 = "konstapel.policy.bundle.project/v1"
	// LockFormatV1 is the dependency lock of remote OSCAL imports
	// (bundle.lock). Package internal/bundle/importlock defines its shape
	// (task 1.4).
	LockFormatV1 = "konstapel.policy.bundle.lock/v1"
	// ResolutionFormatV1 is allocated to a baseline's resolution record
	// (role resolution): resolver identity and source-to-resolved
	// identities. Task 3.1 defines its shape.
	ResolutionFormatV1 = "konstapel.policy.bundle.resolution/v1"
	// TestsFormatV1 is the fixture manifest (tests/<policy>/tests.yaml) of
	// one policy of a bundle project: its named parameter configurations,
	// their expected pass and fail resources and its invalid-parameter
	// fixtures. Package internal/bundle/fixtures defines it (task 5.1).
	TestsFormatV1 = "konstapel.policy.bundle.tests/v1"
	// TestResultFormatV1 is the fixture result (test-result.json) that
	// binds a test run to its inputs, its rendered policies and the
	// Kyverno CLI version. Package internal/bundle/fixtures defines it
	// (task 5.1).
	TestResultFormatV1 = "konstapel.policy.bundle.test-result/v1"
	// BuildFormatV1 is allocated to the build metadata of a built layout.
	// Task 5.2 defines its shape.
	BuildFormatV1 = "konstapel.policy.bundle.build/v1"
)

// ParameterContracts are the parameter contracts this build reads.
var ParameterContracts = []string{ParameterContractV1}
