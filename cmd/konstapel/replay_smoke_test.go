package main

import (
	"os"
	"path/filepath"
	"testing"
)

// scripts/native-smoke.sh package runs this test to write the frozen replay
// package that the native smoke checks replay offline. Without the variable
// the test does nothing.
func TestWriteReplaySmokePackage(t *testing.T) {
	out := os.Getenv("KONSTAPEL_SMOKE_PACKAGE_OUT")
	if out == "" {
		t.Skip("KONSTAPEL_SMOKE_PACKAGE_OUT is not set")
	}
	if !filepath.IsAbs(out) {
		t.Fatalf("KONSTAPEL_SMOKE_PACKAGE_OUT %q must be an absolute path", out)
	}
	if err := os.CopyFS(out, os.DirFS(replayPackage(t, true))); err != nil {
		t.Fatal(err)
	}
}
