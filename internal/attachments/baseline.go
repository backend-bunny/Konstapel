// Package attachments implements supporting-evidence attachments
// (add-supporting-evidence-attachments): platform-registered documents that
// support selected controls of explicitly named bindings without recording
// a control verdict.
//
// This file validates an attachment's catalog/control/statement references
// against the catalog and selected baseline a binding resolves, as the
// coverage owner's baseline reader (coverage.ReadBaseline) resolves them
// from the same verified content the binding's bundle pins: its declared
// baseline profile and the one catalog it resolves to. For format v2
// content it is the named baseline that the profile selects
// (spec.baseline), and the catalog is that baseline's build-resolved
// catalog: an association names the resolved catalog digest, and one of
// another baseline or source catalog never applies by control ID. Content
// that does not resolve is a resolution failure (the association stays
// pending), never a mismatch.
package attachments

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/vendored"
	"github.com/backend-bunny/Konstapel/internal/coverage"
)

// Paths of the vendored catalog and Moderate baseline profile, relative to
// the parent of the image's content/ tree.
const (
	CatalogPath  = assessment.NIST + "NIST_SP-800-53_rev5_catalog.json"
	BaselinePath = assessment.NIST + "NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
)

// Baseline is the control inventory an association is validated against.
type Baseline struct {
	// Name is the selected named baseline of format v2 content; empty for
	// content without named baselines.
	Name string
	// CatalogDigest is "sha256:<hex>" of the catalog file bytes, the
	// identity coverage qualifies controls with: for a named baseline, of
	// its build-resolved catalog.
	CatalogDigest string
	// Controls maps each selected control ID to the IDs of its statement
	// parts (the "statement" part and its nested "item" parts). A control
	// absent from the map is not in the selected baseline.
	Controls map[string]map[string]bool
}

// ErrBaseline marks content whose catalog or baseline cannot be resolved.
// It is a resolution failure (the association stays pending), never a
// mismatch. Errors from an unresolved coverage inventory also match
// coverage.ErrUnresolved.
var ErrBaseline = errors.New("catalog or baseline unavailable")

// ReadBaseline resolves the content's baseline with the coverage owner's
// reader (o carries the controller's trusted OSCAL schemas, for vendored
// content the profile entry point, and for format v2 content the selected
// named baseline).
func ReadBaseline(c coverage.Content, o coverage.Options) (*Baseline, error) {
	b, err := coverage.ReadBaseline(c, o)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBaseline, err)
	}
	out := &Baseline{CatalogDigest: b.Catalog.Digest, Controls: make(map[string]map[string]bool, len(b.Controls))}
	if b.Named != nil {
		out.Name = b.Named.Name
	}
	for _, ctl := range b.Controls {
		s := make(map[string]bool, len(ctl.Statements))
		for _, id := range ctl.Statements {
			s[id] = true
		}
		out.Controls[ctl.ID] = s
	}
	if len(out.Controls) == 0 {
		return nil, fmt.Errorf("%w: baseline selects no controls", ErrBaseline)
	}
	return out, nil
}

// VendoredContent is the coverage handle of the image's vendored content
// tree at root (the parent of content/), served under name, with the
// options that read its baseline against the image's own trusted OSCAL
// schemas (content/schemas). Its digest is the sha256 of
// content/SHA256SUMS. A tree with named baselines (the built-in vendored
// content since enable-independent-bundle-authoring 6.1) is read with the
// shared vendored reader (internal/bundle/vendored): the handle has its
// verified format v2 descriptor, so the selected named baseline's
// resolved catalog is the inventory, as for format v2 content. A
// historical tree without named baselines resolves its Moderate profile.
func VendoredContent(root fs.FS, name string) (coverage.Content, coverage.Options, error) {
	tree, err := vendored.Read(root)
	if err != nil {
		return coverage.Content{}, coverage.Options{}, fmt.Errorf("%w: %v", ErrBaseline, err)
	}
	ref := v1alpha1.BundleReference{Name: name, Digest: tree.Digest}
	var c coverage.Content
	o := coverage.Options{Schemas: map[string][]byte{}}
	if tree.Named() {
		c, err = coverage.FromDescriptor(ref, tree.DescriptorFor(name), tree.Payload)
	} else {
		c, err = coverage.FromVendored(root, ref, []bundle.OSCALDocument{{Path: CatalogPath, Version: "1.2.3"}, {Path: BaselinePath, Version: "1.2.3"}}, nil)
		o.Profile = BaselinePath
	}
	if err != nil {
		return coverage.Content{}, coverage.Options{}, fmt.Errorf("%w: %v", ErrBaseline, err)
	}
	for _, v := range coverage.SupportedOSCAL {
		b, err := fs.ReadFile(root, "content/schemas/oscal-"+v+".json")
		if err != nil {
			return coverage.Content{}, coverage.Options{}, fmt.Errorf("%w: %v", ErrBaseline, err)
		}
		o.Schemas[v] = b
	}
	return c, o, nil
}

// ReadVendoredBaseline resolves the vendored content's baseline: the named
// baseline name of a tree with named baselines, or the Moderate profile of
// a historical tree (name empty).
func ReadVendoredBaseline(root fs.FS, name string) (*Baseline, error) {
	c, o, err := VendoredContent(root, "vendored")
	if err != nil {
		return nil, err
	}
	o.Baseline = name
	return ReadBaseline(c, o)
}

// Mismatch explains why an association does not apply.
type Mismatch struct {
	Reason  string
	Message string
}

func (m *Mismatch) Error() string { return m.Message }

// maxListed bounds the identifiers quoted in a mismatch message.
const maxListed = 8

// Check validates one association's catalog and control references against
// the binding's baseline. It returns nil when every control is selected and
// every statement belongs to its control; otherwise the first failing
// category with the offending identifiers (sorted, bounded).
func (b *Baseline) Check(a v1alpha1.AttachmentAssociation) *Mismatch {
	if a.CatalogDigest != b.CatalogDigest {
		resolves := "the binding resolves catalog " + b.CatalogDigest
		if b.Name != "" {
			resolves = fmt.Sprintf("the binding's baseline %s resolves catalog %s", b.Name, b.CatalogDigest)
		}
		return &Mismatch{Reason: v1alpha1.ReasonCatalogMismatch,
			Message: fmt.Sprintf("registered against catalog %s; %s", a.CatalogDigest, resolves)}
	}
	var missing, foreign []string
	for _, c := range a.Controls {
		stmts, ok := b.Controls[c.ID]
		if !ok {
			missing = append(missing, c.ID)
			continue
		}
		for _, s := range c.Statements {
			if !stmts[s] {
				foreign = append(foreign, c.ID+"/"+s)
			}
		}
	}
	if len(missing) > 0 {
		return &Mismatch{Reason: v1alpha1.ReasonControlNotInBaseline,
			Message: "controls not in the binding's selected baseline: " + list(missing)}
	}
	if len(foreign) > 0 {
		return &Mismatch{Reason: v1alpha1.ReasonStatementNotInControl,
			Message: "statements that are not statement parts of their control: " + list(foreign)}
	}
	return nil
}

func list(ids []string) string {
	slices.Sort(ids)
	if len(ids) > maxListed {
		return strings.Join(ids[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(ids)-maxListed)
	}
	return strings.Join(ids, ", ")
}
