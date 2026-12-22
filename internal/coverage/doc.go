// Package coverage builds the control-oriented coverage view of
// add-control-coverage-reporting: every control the pinned, resolved OSCAL
// baseline selects, with the authored technical mappings available for it and
// whether the binding's ComplianceProfile selects those checks.
//
// The inventory comes from the selected baseline alone. Mappings, selected
// policies and findings never decide which controls exist; a control without a
// mapping stays in the report with no automated assessment.
//
// Everything is read from one verified content handle (Content): the frozen
// copy of an applied bundle, an integrity-checked cache entry, or the image's
// vendored tree checked against its SHA256SUMS. Only files the handle
// inventories are read, each re-checked against its recorded digest; imports
// never leave that closure and are never fetched.
//
// The reader supports a declared subset of OSCAL profile resolution
// (Semantics); anything else makes the inventory unresolved with coded
// limitations instead of a guessed control list. Nothing here is specific to
// one framework: NIST SP 800-53 Rev. 5 Moderate is the first real fixture, not
// a special case.
//
// For format v2 content with named baselines (named.go) the reader resolves
// no profile: the inventory is the selected baseline's build-resolved
// catalog, verified against its resolution record, and the report is
// coverage v2 (SchemaVersionV2).
//
// Technical evidence is the assessment owner's frozen, evaluated capture
// (Evidence), joined to the controls by exact observation key and logical
// policy. Its states, outcomes and freshness are the owner's, never
// re-evaluated; shared checks are referenced, not counted again.
//
// Supporting documents enter through a separately versioned, documentary
// context (SupportingEvidenceContext) that never changes the technical
// evidence or automation states. Inputs are projected for the report's
// scope before anything reads them, so a namespace report discloses only
// that namespace's evidence and sanitized document context.
//
// This package is pure: it performs no Kubernetes or network access and
// reads no clock.
package coverage
