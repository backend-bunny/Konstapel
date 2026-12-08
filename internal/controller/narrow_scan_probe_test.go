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
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/publication"
	"github.com/backend-bunny/Konstapel/internal/s3store"
)

// Package-level reader probes for a scan narrower than the run
// (add-external-assessment-providers task 4.5, design 4K "Can one package
// carry both sources?"). They ran the 0.5.0 package readers, then
// unchanged on main, on the retained registered package with the shapes a
// combined package could take. add-narrow-scan-combined-evidence task 2.3
// changed this build's readers: they read provider record version 2 and
// refuse a second capture beside a version 1 record. The 0.5.0 behavior
// they documented is kept where this build can still show it (its record
// reader, external.ReadRecord, is unchanged) and was checked against a
// v0.5.0 worktree for the pull request.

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

// A second, inventoried capture beside a version 1 provider record was
// read without error and never looked at by 0.5.0, which would publish
// and replay such a package as the first capture alone. This build
// refuses it. A combined package therefore binds its captures in provider
// record version 2, which this build reads and 0.5.0 refuses: 0.5.0's
// storage validation and replay read the record with ReadRecord first,
// which refuses every record that is not of version 1 (here the version 2
// member sources).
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

	t.Run("a second capture beside a version 1 record is refused", func(t *testing.T) {
		for name, raw := range map[string][]byte{"a capture": capture, "no capture at all": []byte(`{"version":3}`)} {
			dir := t.TempDir()
			copyTree(t, base, dir)
			probeFile(t, dir, collector.ExistingCaptureFile, string(publication.RoleCapture), raw)
			if _, err := s3store.ValidatePackage(dir); err == nil {
				t.Errorf("%s: storage validation read it", name)
			}
			if _, err := c2p.ReplayPackage(dir); err == nil {
				t.Errorf("%s: replay read it", name)
			}
		}
	})

	t.Run("version 2 is read here and refused by the version 1 reader", func(t *testing.T) {
		if err := readPackage(combinedFixture); err != nil {
			t.Fatalf("this build: %v", err)
		}
		raw, err := os.ReadFile(filepath.Join(combinedFixture, collector.RegisteredRecordFile))
		if err != nil {
			t.Fatal(err)
		}
		// The strict decoder refuses the first member version 1 does not
		// have, before the version check.
		if _, err := external.ReadRecord(raw); err == nil || !strings.Contains(err.Error(), `unknown field "sources"`) {
			t.Fatalf("the 0.5.0 record reader: %v", err)
		}
	})

	t.Run("a version 1 record relabeled version 2 is refused", func(t *testing.T) {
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
			t.Fatal("storage validation read it")
		}
		if _, err := c2p.ReplayPackage(dir); err == nil {
			t.Fatal("replay read it")
		}
	})
}
