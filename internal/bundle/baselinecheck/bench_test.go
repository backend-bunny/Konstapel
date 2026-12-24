package baselinecheck_test

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/baselinecheck"
)

// officialContent builds the official image-sources definition, as the
// release workflow does, and returns its unpacked format v2 content.
func officialContent(tb testing.TB) (*bundle.Descriptor, fs.FS) {
	tb.Helper()
	raw, err := os.ReadFile("../../../bundles/konstapel-image-sources/definition.json")
	if err != nil {
		tb.Fatal(err)
	}
	def, err := bundle.LoadDefinition(raw)
	if err != nil {
		tb.Fatal(err)
	}
	def.Source.Revision = strings.Repeat("e", 40)
	a, err := bundle.Build(def, os.DirFS("../../.."), time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC))
	if err != nil {
		tb.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		tb.Fatal(err)
	}
	return d, payload
}

// BenchmarkVerifyOfficial measures baselinecheck.Verify of the official
// content with the cache of verified documents (warm, the case of a
// repeated read) and without it (cold, each verification decodes the
// catalogs).
func BenchmarkVerifyOfficial(b *testing.B) {
	d, payload := officialContent(b)
	for _, cold := range []bool{false, true} {
		b.Run(map[bool]string{false: "warm", true: "cold"}[cold], func(b *testing.B) {
			if _, err := baselinecheck.Verify(d, payload); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if cold {
					baselinecheck.PurgeVerifiedDocuments()
				}
				if _, err := baselinecheck.Verify(d, payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkValidateContentOfficial measures bundle.ValidateContent of the
// official content, which runs the registered baseline verifier, with warm
// caches (package bundle caches the entry check of the catalogs). Without
// the caches it costs what it cost before them.
func BenchmarkValidateContentOfficial(b *testing.B) {
	d, payload := officialContent(b)
	if err := bundle.ValidateContent(d, payload); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := bundle.ValidateContent(d, payload); err != nil {
			b.Fatal(err)
		}
	}
}
