package baselinecheck

import "github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"

// newRecord is the build's record of a resolver result (as package
// baseline builds it) with the index of its resolved catalog.
func newRecord(name, profile string, res oscalresolve.Result, urls map[string]string, read ReadFunc) (*Record, *catalogIndex, error) {
	sources := make([]Source, 0, len(res.Documents))
	for _, d := range res.Documents {
		sources = append(sources, Source{Path: d.Path, Model: d.Model, Size: d.Size, SHA256: d.SHA256, URL: urls[d.Path]})
	}
	r, err := NewRecord(name, profile, res.Catalog, Resolver{Name: res.Toolchain.Name, Version: res.Toolchain.Version, Library: res.Toolchain.Library}, sources, read)
	if err != nil {
		return nil, nil, err
	}
	ix, err := r.Check(res.Catalog, read)
	return r, ix, err
}
