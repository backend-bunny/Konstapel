// Package baselinecheck is the resolver-free reader of named baselines
// (enable-independent-bundle-authoring tasks 3.1 and 3.2): resolution
// records (Record, ParseRecord, Record.Check), the validation of the
// authored mappings against a resolved catalog (ValidateMappings), and the
// runtime check of format v2 content (CheckContent), which it registers as
// the baseline verifier of bundle.ValidateContent.
//
// It never runs the OSCAL resolver and never fetches an import, so the
// controller and the other runtime programs link it without the authoring
// toolchain. Package baseline (authoring only) resolves the baselines of a
// project at build time and writes the records that this package reads.
package baselinecheck
