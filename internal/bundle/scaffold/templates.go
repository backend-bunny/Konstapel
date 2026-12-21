package scaffold

import (
	"embed"
	"io/fs"
	"slices"
	"strings"
)

// template holds the example policy, its parameter schema and the example
// test inputs. Their paths below template/ are their project paths. The
// fixture manifest that binds the inputs to their expected results is
// task 5.1; until then the comments of the inputs state the result.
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
