// Package parameters implements the generic policy parameter contract
// konstapel.policy.parameters/v1 (enable-independent-bundle-authoring).
//
// It defines the closed JSON Schema 2020-12 subset that a bundle uses to
// declare a policy's parameters, the hard resource limits of the contract, a
// strict decoder for parameter documents, the validation of values against a
// compiled schema (task 2.1), and defaults and the canonical encoding of
// effective values (task 2.2, defaults.go and canonical.go). Task 2.3 renders
// them as variables.params.
//
// Both a schema and a parameter document are untrusted input. Every limit
// below is checked before the work that it bounds: the size before decoding,
// nesting and member counts while decoding, the pattern size before regular
// expression compilation, and the expanded schema size while references are
// expanded. Errors are deterministic: every traversal visits object members in
// sorted order, so the same input always gives the same message.
package parameters

// ContractV1 is the parameter contract that this package implements. It is
// the value of parameterContract in a format v2 descriptor and in a source
// definition (bundle.ParameterContractV1).
const ContractV1 = "konstapel.policy.parameters/v1"

// Dialect is the only $schema value that a parameter schema may declare.
const Dialect = "https://json-schema.org/draft/2020-12/schema"

// Hard limits of ContractV1. A schema can narrow a collection or string limit
// with its own keywords; it can never widen one. The limits are part of the
// contract: a change of a limit needs a new contract version.
const (
	// MaxSchemaBytes bounds the bytes of one parameter schema document.
	MaxSchemaBytes = 64 << 10
	// MaxParameterBytes bounds the JSON bytes of one policy's raw parameter
	// document. The same bound applies to the canonical encoding of the
	// effective (defaulted) parameters and of each default.
	MaxParameterBytes = 64 << 10
	// MaxDepth bounds the nesting of objects and arrays in a parameter
	// value. The root object is at depth 1. A schema that permits a deeper
	// value is refused.
	MaxDepth = 8
	// MaxProperties bounds the members of every JSON object: the declared
	// properties of an object schema, the definitions in $defs, and the
	// members of a parameter object.
	MaxProperties = 128
	// MaxItems bounds the elements of every JSON array: a parameter array,
	// maxItems, enum and examples.
	MaxItems = 256
	// MaxStringBytes bounds every JSON string, in UTF-8 bytes, member names
	// included. The schema keywords minLength and maxLength count Unicode
	// code points as JSON Schema defines; this byte limit applies as well.
	MaxStringBytes = 4096
	// MaxSchemaNodes bounds the number of schema nodes after every $ref is
	// expanded in place.
	MaxSchemaNodes = 4096
	// MaxPatternBytes bounds the source of one pattern.
	MaxPatternBytes = 512
	// MaxPatternInstructions bounds the compiled RE2 program of one
	// pattern, so that a match costs at most this factor times the length
	// of the string.
	MaxPatternInstructions = 1024
	// MaxDefinitionName bounds the bytes of a $defs name.
	MaxDefinitionName = 64
	// MaxIssues bounds the problems that one error reports. Validation
	// stops at the first problem after this count.
	MaxIssues = 16

	// maxSchemaDocumentDepth bounds the JSON nesting of a schema document.
	// Each object level of a value takes two JSON levels in its schema
	// (the schema and its properties), and $defs, enum, default and
	// examples add a few more. A valid schema stays far below it; the
	// semantic MaxDepth check applies after expansion.
	maxSchemaDocumentDepth = 32
)
