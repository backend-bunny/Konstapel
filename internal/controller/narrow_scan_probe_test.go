package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/c2p"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// Package-level reader probes for a scan narrower than the run
// (add-external-assessment-providers task 4.5, design 4K "Can one package
// carry both sources?"). They run this build's package readers, the 0.5.0
// readers unchanged, on the retained registered package with the two
// shapes a combined package could take. They change no behavior.

// probeFile writes name with raw into the package in dir and inventories
// it in the descriptor with role, replacing an existing entry.
func probeFile(t *testing.T, dir, name, role string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, publication.DescriptorFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	entry := map[string]any{"path": name, "role": role, "sha256": hex.EncodeToString(sum[:]), "size": len(raw)}
	files, _ := d["files"].([]any)
	files = slices.DeleteFunc(files, func(f any) bool { return f.(map[string]any)["path"] == name })
	files = append(files, entry)
	slices.SortFunc(files, func(p, q any) int {
		return strings.Compare(p.(map[string]any)["path"].(string), q.(map[string]any)["path"].(string))
	})
	d["files"] = files
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readPackage(dir string) error {
	if _, err := s3store.ValidatePackage(dir); err != nil {
		return err
	}
	_, err := c2p.ReplayPackage(dir)
	return err
}

// A second, inventoried capture beside a version 1 provider record is
// read without error and never looked at: released readers would publish
// and replay such a package as the first capture alone. A combined
// package therefore needs a record version these readers refuse, which
// they do.
func TestRegisteredPackageReadersAndASecondSource(t *testing.T) {
	base := t.TempDir()
	copyTree(t, replayFixture, base)
	if err := readPackage(base); err != nil {
		t.Fatalf("the retained package: %v", err)
	}
	capture, err := os.ReadFile(filepath.Join(base, collector.CaptureFile))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a second capture is ignored", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, base, dir)
		probeFile(t, dir, "existing-capture.json", string(publication.RoleCapture), capture)
		if err := readPackage(dir); err != nil {
			t.Fatalf("refused: %v", err)
		}
		// Not even a second capture that is no capture at all is noticed.
		probeFile(t, dir, "existing-capture.json", string(publication.RoleCapture), []byte(`{"version":3}`))
		if err := readPackage(dir); err != nil {
			t.Fatalf("refused: %v", err)
		}
	})

	t.Run("a later record version is refused", func(t *testing.T) {
		dir := t.TempDir()
		copyTree(t, base, dir)
		raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		rec["version"] = 2
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		probeFile(t, dir, collector.RegisteredRecordFile, string(publication.RoleEvidenceExtract), b)
		if _, err := s3store.ValidatePackage(dir); err == nil {
			t.Fatal("storage validation read a version 2 record")
		}
		if _, err := c2p.ReplayPackage(dir); err == nil {
			t.Fatal("replay read a version 2 record")
		}
	})
}
