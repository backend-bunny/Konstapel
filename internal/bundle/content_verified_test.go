package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func hexSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// The entry check of a format v2 catalog is cached by its bytes; changed
// bytes under the inventoried digest are checked as they are, other roles
// and failures are not cached.
func TestOSCALEntryV2Cache(t *testing.T) {
	verifiedCatalogEntries.Purge()
	t.Cleanup(verifiedCatalogEntries.Purge)
	raw := []byte(`{"catalog": {"metadata": {"oscal-version": "1.1.2"}}}`)
	f := File{Path: "content/oscal/catalog.json", Role: RoleCatalog, Size: int64(len(raw)), SHA256: hexSHA256(raw)}
	for range 2 {
		e, err := oscalEntryV2(raw, f)
		if err != nil || e != (oscalEntry{root: "catalog", version: "1.1.2"}) {
			t.Fatalf("got %+v, %v", e, err)
		}
	}
	if !verifiedCatalogEntries.Contains(verifiedCatalogEntries.KeyOf(raw)) || verifiedCatalogEntries.Len() != 1 {
		t.Fatal("the entry check of the catalog is not cached")
	}

	// The payload changed after the inventory: the bytes are checked as
	// they are, not served from the cache of the inventoried digest.
	changed := []byte(`{"catalog": {"metadata": {"oscal-version": "1.1.3"}}}`)
	if e, err := oscalEntryV2(changed, f); err != nil || e.version != "1.1.3" {
		t.Fatalf("changed bytes: got %+v, %v", e, err)
	}
	dup := []byte(`{"catalog": {"metadata": {"oscal-version": "1.1.2"}}, "catalog": {}}`)
	if _, err := oscalEntryV2(dup, f); err == nil || !strings.Contains(err.Error(), "catalog") {
		t.Fatalf("changed bytes with a repeated key: %v", err)
	}

	// Failures and other roles are not cached.
	for _, tc := range []struct {
		raw  []byte
		role string
	}{
		{dup, RoleResolvedCatalog},
		{[]byte(`{"catalog": {}, "profile": {}}`), RoleCatalog},
		{[]byte(`{"component-definition": {"metadata": {"oscal-version": "1.1.3"}}}`), RoleComponentDefinition},
		{[]byte(`{"profile": {"metadata": {"oscal-version": "1.1.2"}}}`), RoleProfile},
	} {
		_, _ = oscalEntryV2(tc.raw, File{Role: tc.role, SHA256: hexSHA256(tc.raw)})
		if verifiedCatalogEntries.Contains(verifiedCatalogEntries.KeyOf(tc.raw)) {
			t.Errorf("%s with role %s is cached", tc.raw, tc.role)
		}
	}
	if _, err := oscalEntryV2([]byte(`{"catalog": {}, "profile": {}}`), File{Role: RoleCatalog}); err != errNotSingleRoot {
		t.Fatalf("two roots: %v", err)
	}
}
