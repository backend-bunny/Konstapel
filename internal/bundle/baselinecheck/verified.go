package baselinecheck

import (
	"fmt"
	"maps"
	"slices"

	"github.com/backend-bunny/Konstapel/internal/bundle/internal/verifiedcache"
)

// documentVerifier names and versions the cached verification of one OSCAL
// document of a baseline closure (verifyDocument): decodeJSON, oscalModel
// and, for a catalog, indexCatalog. Its result is a function of the
// document bytes alone. Change the version when one of these functions
// changes what it accepts or returns.
const documentVerifier = "baselinecheck.oscal-document/v1"

// Limits of verifiedDocuments. A baseline of the official content verifies
// a 4 MB resolved catalog and a 10 MB source catalog; the index of a
// catalog is much smaller than its bytes, which the byte limit counts.
const (
	maxVerifiedDocuments     = 64
	maxVerifiedDocumentBytes = 128 << 20
)

// verifiedDocuments caches the successful verification of closure
// documents by verifier, SHA-256 and size (owner decision of 2026-12-24):
// each read of format v2 content verifies its baselines again, and the
// decoding of the catalogs was most of that work. Every lookup hashes the
// bytes and checks the digest of the resolution record first. The record
// checks (sizes, digests, uuid, source-profile link, models, the attribution
// of controls) and the mapping validation run on every read, outside the
// cache, as do bundle trust, signatures, baseline selection and
// authorization in the callers.
var verifiedDocuments = verifiedcache.New(documentVerifier, maxVerifiedDocuments, maxVerifiedDocumentBytes, (*oscalDocument).clone)

// oscalDocument is a verified OSCAL document: its model and, for a
// catalog, its index.
type oscalDocument struct {
	model   string
	catalog *catalogIndex
}

// indexError is an error of indexCatalog: the document is a catalog whose
// identifiers do not index.
type indexError struct{ err error }

func (e *indexError) Error() string { return e.err.Error() }
func (e *indexError) Unwrap() error { return e.err }

// verifyDocument decodes raw (oscalModel) and indexes it when it is a
// catalog (indexCatalog). An error of indexCatalog is an *indexError.
func verifyDocument(raw []byte) (*oscalDocument, error) {
	model, body, err := oscalModel(raw)
	if err != nil {
		return nil, err
	}
	doc := &oscalDocument{model: model}
	if model == "catalog" {
		if doc.catalog, err = indexCatalog(body); err != nil {
			return nil, &indexError{err}
		}
	}
	return doc, nil
}

// verifiedDocument is verifyDocument through verifiedDocuments for raw,
// which must have the SHA-256 sha256 (lowercase hex). The result is a
// private copy.
func verifiedDocument(raw []byte, sha256 string) (*oscalDocument, error) {
	return verifiedDocuments.Verify(raw, sha256, verifyDocument)
}

// verifiedCatalog is parseCatalog through verifiedDocuments for raw, which
// must have the SHA-256 sha256.
func verifiedCatalog(raw []byte, sha256 string) (*catalogIndex, error) {
	doc, err := verifiedDocument(raw, sha256)
	if err != nil {
		return nil, err
	}
	if doc.model != "catalog" {
		return nil, fmt.Errorf("the document is a %s, not a catalog", doc.model)
	}
	return doc.catalog, nil
}

// clone returns a deep copy of d.
func (d *oscalDocument) clone() *oscalDocument {
	out := &oscalDocument{model: d.model}
	if d.catalog != nil {
		out.catalog = d.catalog.clone()
	}
	return out
}

// clone returns a deep copy of ix.
func (ix *catalogIndex) clone() *catalogIndex {
	out := &catalogIndex{uuid: ix.uuid, order: slices.Clone(ix.order)}
	if ix.statements != nil {
		out.statements = make(map[string]map[string]bool, len(ix.statements))
		for id, s := range ix.statements {
			out.statements[id] = maps.Clone(s)
		}
	}
	if ix.links != nil {
		out.links = make([]map[string]any, len(ix.links))
		for i, l := range ix.links {
			out.links[i], _ = cloneJSON(l).(map[string]any)
		}
	}
	return out
}

// cloneJSON returns a deep copy of a value that decodeJSON returned.
func cloneJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		if x == nil {
			return x
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = cloneJSON(e)
		}
		return out
	case []any:
		if x == nil {
			return x
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = cloneJSON(e)
		}
		return out
	default:
		// A string, json.Number, bool or nil: decoded JSON has no other
		// type, and these are immutable.
		return x
	}
}
