package usercmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// packagedContentRel is the location of the vendored content in an
// installation prefix, next to the prefix's bin directory.
var packagedContentRel = filepath.Join("share", "konstapel", "content")

// resolveContentRoot selects the directory that holds the vendored content
// and its SHA256SUMS. The order is fixed and never falls back after a source
// is chosen:
//
//  1. An explicit --content-root value, valid or not.
//  2. The content in the installation prefix of the running executable
//     (PREFIX/share/konstapel/content for PREFIX/bin/EXECUTABLE), found after
//     all symbolic links of the executable are resolved, when it is present.
//  3. defaultContentRoot, the location in the container image.
//
// The current working directory is never searched. Only a missing packaged
// directory moves the search to the next source. Any other entry or error at
// the packaged location selects it, so verification of that content decides.
func resolveContentRoot(flagValue string, explicit bool, executable func() (string, error)) (string, error) {
	if explicit {
		return flagValue, nil
	}
	if executable == nil {
		return defaultContentRoot, nil
	}
	exe, err := executable()
	if err != nil {
		return "", fmt.Errorf("cannot locate the running executable to find the packaged content: %v; pass --content-root", err)
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", fmt.Errorf("cannot resolve the running executable %q to find the packaged content: %v; pass --content-root", exe, err)
	}
	dir := filepath.Dir(real)
	if filepath.Base(dir) != "bin" {
		return defaultContentRoot, nil
	}
	candidate := filepath.Join(filepath.Dir(dir), packagedContentRel)
	if _, err := os.Lstat(candidate); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return defaultContentRoot, nil
		}
		return "", fmt.Errorf("cannot check the packaged content %q: %v; pass --content-root", candidate, err)
	}
	return candidate, nil
}
