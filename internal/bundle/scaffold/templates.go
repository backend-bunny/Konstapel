package scaffold

import (
	"embed"
	"io/fs"
	"slices"
	"strings"
)

// template holds the example policy, its parameter schema and its
// fixtures: the fixture manifest tests/<policy>/tests.yaml
// (bundle.TestsFormatV1, package internal/bundle/fixtures) with one
// parameter configuration, a pass and a fail resource and an
// invalid-parameter fixture. Their paths below template/ are their project
// paths.
//
//go:embed template
var template embed.FS

// templates returns the files of template/ in path order.
func templates() []File {
	var out []File
	err := fs.WalkDir(template, "template", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := template.ReadFile(p)
		if err != nil {
			return err
		}
		out = append(out, File{Path: strings.TrimPrefix(p, "template/"), Data: data})
		return nil
	})
	if err != nil {
		panic(err) // the embedded tree is always readable
	}
	slices.SortFunc(out, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return out
}
