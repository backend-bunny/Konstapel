package baselinecheck

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle"
)

// ClosureRoot is the archive directory of the OSCAL closure of a format v2
// bundle. A closure path (the paths of resolution records, of the
// source-profile link of a resolved catalog and of control-implementation
// sources) is relative to the project root; in the archive the same file
// is at ClosureRoot + that path. For example the project file
// oscal/ccm/profile.json is content/oscal/ccm/profile.json in the archive.
// The bundle build (task 5.2) writes this layout; the runtime reader
// (CheckContent) requires it.
const ClosureRoot = "content/"

func init() {
	bundle.SetBaselineVerifier(func(d *bundle.Descriptor, payload fs.FS) error {
		_, err := CheckContent(d, payload)
		return err
	})
}

// closurePathOf returns the closure path of an archive path in ClosureRoot.
func closurePathOf(archive string) (string, bool) {
	p, ok := strings.CutPrefix(archive, ClosureRoot)
	return p, ok && p != ""
}

// CheckContent verifies the named baselines of format v2 content without
// running the resolver, and returns for each baseline name the logical
// policies that the baseline maps, sorted. It is the runtime reader check
// of design §5 (enable-independent-bundle-authoring): for each baseline the
// resolution record is strict and names the baseline and its profile, the
// resolved catalog and every source document have the recorded bytes
// (Record.Check), and the mappings are valid against the resolved catalog
// (ValidateMappings), so each bundle check is mapped in at least one
// baseline. payload is the unpacked archive; the caller has verified the
// inventory (Descriptor.VerifyPayload or the cache).
//
// A digest proves byte identity only. It does not prove that a mapping is
// correct; publisher trust and the reviewed build remain responsible.
func CheckContent(d *bundle.Descriptor, payload fs.FS) (map[string][]string, error) {
	verified, err := Verify(d, payload)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(verified))
	for _, b := range verified {
		out[b.Name] = b.Policies
	}
	return out, nil
}

// VerifiedBaseline is one named baseline of format v2 content as Verify
// verified it.
type VerifiedBaseline struct {
	Name string
	// Record is the verified resolution record of the baseline.
	Record *Record
	// Mappings are the validated mappings of the baseline, sorted by rule,
	// control and statement. Their Definition is a closure path.
	Mappings []Mapping
	// Policies are the logical policies that the baseline maps, sorted.
	Policies []string
}

// Verify is CheckContent with the verified records and mappings of each
// baseline, in descriptor order.
func Verify(d *bundle.Descriptor, payload fs.FS) ([]VerifiedBaseline, error) {
	if d.Format != bundle.FormatV2 {
		return nil, fmt.Errorf("baselines: format %q declares no named baselines", d.Format)
	}
	in := MappingInput{
		Provider:    ProviderName(d.Compatibility.Provider),
		Checks:      map[string]string{},
		Definitions: map[string][]byte{},
	}
	policyOf := map[string]string{} // Rule_Id -> logical policy
	for _, p := range d.Policies {
		for _, c := range p.Checks {
			in.Checks[c.RuleID] = c.CheckID
			policyOf[c.RuleID] = p.Name
		}
	}
	for _, b := range d.Baselines {
		mb, err := readBaseline(d, payload, b)
		if err != nil {
			return nil, err
		}
		for _, p := range mb.Mappings {
			if _, ok := in.Definitions[p]; ok {
				continue
			}
			raw, err := fs.ReadFile(payload, ClosureRoot+p)
			if err != nil {
				return nil, fmt.Errorf("baseline %s: mapping %s: %w", b.Name, ClosureRoot+p, err)
			}
			in.Definitions[p] = raw
		}
		in.Baselines = append(in.Baselines, mb)
	}
	mapped, err := ValidateMappings(in)
	if err != nil {
		return nil, fmt.Errorf("mapping validation: %w", err)
	}
	out := make([]VerifiedBaseline, 0, len(d.Baselines))
	for i, b := range d.Baselines {
		policies := []string{}
		for _, m := range mapped[b.Name] {
			if p, ok := policyOf[m.Rule]; ok {
				policies = append(policies, p)
			}
		}
		slices.Sort(policies)
		out = append(out, VerifiedBaseline{Name: b.Name, Record: in.Baselines[i].Record,
			Mappings: slices.Clone(mapped[b.Name]), Policies: slices.Compact(policies)})
	}
	return out, nil
}

// CheckBaseline verifies the resolution record of one named baseline
// against its resolved catalog and source documents (Record.Check),
// without the mapping validation, and returns the record. It is the
// inventory check of a reader that reports the mappings separately, such
// as the coverage report: a valid inventory with invalid mappings is
// still an inventory.
func CheckBaseline(d *bundle.Descriptor, payload fs.FS, name string) (*Record, error) {
	if d.Format != bundle.FormatV2 {
		return nil, fmt.Errorf("baselines: format %q declares no named baselines", d.Format)
	}
	for _, b := range d.Baselines {
		if b.Name == name {
			mb, err := readBaseline(d, payload, b)
			if err != nil {
				return nil, err
			}
			return mb.Record, nil
		}
	}
	return nil, fmt.Errorf("baselines: the content declares no baseline %q", name)
}

// readBaseline reads and checks the record of baseline b (Record.Check)
// and returns it with the closure paths of its mappings.
func readBaseline(d *bundle.Descriptor, payload fs.FS, b bundle.Baseline) (MappedBaseline, error) {
	inventory := make(map[string]bool, len(d.Files))
	for _, f := range d.Files {
		inventory[f.Path] = true
	}
	// read reads an inventoried closure document by its closure path.
	read := func(p string) ([]byte, error) {
		archive := ClosureRoot + p
		if !inventory[archive] {
			return nil, fmt.Errorf("%s is not in the file inventory", archive)
		}
		return fs.ReadFile(payload, archive)
	}
	closure := func(what, archive string) (string, error) {
		p, ok := closurePathOf(archive)
		if !ok {
			return "", fmt.Errorf("%s %q is not in %s", what, archive, ClosureRoot)
		}
		return p, nil
	}
	at := "baseline " + b.Name
	profile, err := closure(at+" profile", b.Profile)
	if err != nil {
		return MappedBaseline{}, err
	}
	recordRaw, err := fs.ReadFile(payload, b.Resolution)
	if err != nil {
		return MappedBaseline{}, fmt.Errorf("%s: resolution record: %w", at, err)
	}
	record, err := ParseRecord(recordRaw)
	if err != nil {
		return MappedBaseline{}, fmt.Errorf("%s: resolution record %s: %w", at, b.Resolution, err)
	}
	if record.Baseline != b.Name {
		return MappedBaseline{}, fmt.Errorf("%s: resolution record %s is the record of baseline %q", at, b.Resolution, record.Baseline)
	}
	if record.Profile != profile {
		return MappedBaseline{}, fmt.Errorf("%s: resolution record %s names profile %q, the descriptor names %q", at, b.Resolution, record.Profile, profile)
	}
	catalog, err := fs.ReadFile(payload, b.Catalog)
	if err != nil {
		return MappedBaseline{}, fmt.Errorf("%s: resolved catalog: %w", at, err)
	}
	mappings := make([]string, 0, len(b.Mappings))
	for _, m := range b.Mappings {
		p, err := closure(at+" mapping", m)
		if err != nil {
			return MappedBaseline{}, err
		}
		mappings = append(mappings, p)
	}
	return NewMappedBaseline(record, catalog, read, mappings)
}
