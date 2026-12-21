package baselinecheck

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/bundletest"
)

// checkV2 builds the synthetic v2 bundle with o and returns a function
// that runs CheckContent and then bundle.ValidateContent on it.
func checkV2(t *testing.T, o bundletest.V2Options) func() error {
	t.Helper()
	a, err := bundletest.V2(o)
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPayload(payload); err != nil {
		t.Fatal(err)
	}
	return func() error {
		if _, err := CheckContent(d, payload); err != nil {
			return err
		}
		return bundle.ValidateContent(d, payload)
	}
}

// The runtime reader check of format v2 content returns the policies each
// baseline maps, and bundle.ValidateContent applies it (this package
// registers the verifier).
func TestCheckContent(t *testing.T) {
	a, err := bundletest.V2(bundletest.V2Options{})
	if err != nil {
		t.Fatal(err)
	}
	d, payload, err := bundle.Unpack(a.Layer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CheckContent(d, payload)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		bundletest.V2Custom: {bundletest.V2OwnerPolicy, bundletest.V2TeamPolicy},
		bundletest.V2CCM:    {bundletest.V2TeamPolicy},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mapped policies\n got %v\nwant %v", got, want)
	}
	if err := bundle.ValidateContent(d, payload); err != nil {
		t.Fatalf("ValidateContent: %v", err)
	}

	v1 := *d
	v1.Format = bundle.FormatV1
	if _, err := CheckContent(&v1, payload); err == nil || !strings.Contains(err.Error(), "declares no named baselines") {
		t.Fatalf("format v1: got %v", err)
	}
}

// Content whose baselines do not verify is refused by CheckContent and by
// bundle.ValidateContent: the runtime never selects such a baseline.
func TestCheckContentRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(files map[string][]byte, d *bundle.Descriptor)
		want   string
	}{
		"tampered resolved catalog": {func(files map[string][]byte, _ *bundle.Descriptor) {
			p := "content/baselines/ccm/resolved-catalog.json"
			files[p] = bytes.Replace(files[p], []byte("Control ccm-2"), []byte("Control CCM-2"), 1)
		}, "is not the catalog of its resolution record"},
		"changed source catalog": {func(files map[string][]byte, _ *bundle.Descriptor) {
			p := "content/oscal/custom/catalog.json"
			files[p] = bytes.Replace(files[p], []byte("Custom catalog"), []byte("Other catalog"), 1)
		}, "does not match its resolution record"},
		"record of another baseline": {func(_ map[string][]byte, d *bundle.Descriptor) {
			d.Baselines[0].Resolution, d.Baselines[1].Resolution = d.Baselines[1].Resolution, d.Baselines[0].Resolution
		}, `is the record of baseline`},
		"profile of another baseline": {func(_ map[string][]byte, d *bundle.Descriptor) {
			d.Baselines[1].Profile = d.Baselines[0].Profile
		}, "names profile"},
		"check mapped in no baseline": {func(files map[string][]byte, _ *bundle.Descriptor) {
			p := "content/oscal/component-definition.json"
			files[p] = bytes.Replace(files[p], []byte(`"control-id": "lab-2"`), []byte(`"control-id": "ccm-2"`), 1)
		}, "ccm-2"},
	} {
		t.Run(name, func(t *testing.T) {
			check := checkV2(t, bundletest.V2Options{Mutate: tc.mutate})
			if err := check(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestClosurePathOf(t *testing.T) {
	for in, want := range map[string]string{"content/oscal/p.json": "oscal/p.json", "tests/p.json": "", "content/": "", "oscal/p.json": ""} {
		got, ok := closurePathOf(in)
		if got != want && ok || ok != (want != "") {
			t.Errorf("closurePathOf(%q) = %q, %t; want %q", in, got, ok, want)
		}
	}
}
