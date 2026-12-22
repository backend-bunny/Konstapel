package collector

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// typedFrozenPayload is the image-source fixture's closed capture, whose
// registry contribution records typed parameters, with its frozen inputs as
// payload 4.
func typedFrozenPayload(t *testing.T) CaptureV3 {
	t.Helper()
	x := newImageFixture(t)
	if !x.capture.HasTypedParameters() {
		t.Fatal("the image-source fixture records no typed parameters")
	}
	return CaptureV3{Version: CaptureV4Version, Capture: x.capture, EvaluationInputs: FreezeEvaluationInputs(maxAge, nil)}
}

// envelopeOf is the envelope of a Kyverno payload as given, labelled with
// payloadVersion: it bypasses the writer and its checks.
func envelopeOf(t *testing.T, payloadVersion int, payload any) []byte {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	b, err := EncodeEnvelope(CaptureHeader{Provider: LegacyProvider, PayloadVersion: payloadVersion, EvaluatorVersion: LegacyEvaluatorVersion}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The capture versions with typed parameters (owner decision 2026-12-20):
// every earlier version still reads, payload 4 reads with its parameters,
// and an unknown or inconsistent version is refused with a reason that
// names it.
func TestTypedParameterCaptureVersions(t *testing.T) {
	t.Run("earlier versions still read", func(t *testing.T) {
		for _, path := range []string{prototypeFixture, v2Fixture} {
			raw, err := os.ReadFile(filepath.Join(repo(t), path))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReadCapture(raw, installedReaders); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		p, closure := frozenPayload(t)
		doc, err := ReadCapture(encodeV3(t, p), installedReaders)
		if err != nil || doc.Header.PayloadVersion != CaptureV3Version {
			t.Fatalf("payload 3: %v %v", doc.Header, err)
		}
		if again, err := doc.Reevaluate(installedReaders); err != nil || !SameEvaluation(again, closure) {
			t.Errorf("payload 3 re-evaluation: %v", err)
		}
	})

	t.Run("payload 4 reads with its typed parameters", func(t *testing.T) {
		p := typedFrozenPayload(t)
		raw := envelopeOf(t, CaptureV4Version, p)
		for name, readers := range map[string]CaptureReaders{"installed": installedReaders, "none": nil} {
			if name == "none" {
				if _, err := readKyvernoCapture(raw); err != nil {
					t.Errorf("collector reader: %v", err)
				}
				continue
			}
			doc, err := ReadCapture(raw, readers)
			if err != nil {
				t.Fatal(err)
			}
			if doc.Header.PayloadVersion != CaptureV4Version || !doc.Continuous() || !doc.RecordsFrozenInputs() {
				t.Fatalf("header %s", doc.Header)
			}
			c, err := doc.KyvernoCapture()
			if err != nil || !c.HasTypedParameters() {
				t.Fatalf("payload 4 capture: %v, typed parameters %v", err, c.HasTypedParameters())
			}
			frozen, err := doc.Frozen()
			if err != nil || frozen.Version != CaptureV4Version {
				t.Fatalf("frozen: %v %d", err, frozen.Version)
			}
			if _, err := doc.Reevaluate(readers); err != nil {
				t.Errorf("payload 4 does not re-evaluate: %v", err)
			}
			if _, err := doc.V2(); !errors.Is(err, ErrUnsupportedCapture) {
				t.Errorf("payload 4 read as payload 2: %v", err)
			}
		}
	})

	t.Run("unsupported versions are refused", func(t *testing.T) {
		typed := typedFrozenPayload(t)
		p, _ := frozenPayload(t)
		v2, err := os.ReadFile(filepath.Join(repo(t), v2Fixture))
		if err != nil {
			t.Fatal(err)
		}
		var legacy CaptureV2
		if err := json.Unmarshal(v2, &legacy); err != nil {
			t.Fatal(err)
		}
		legacyTyped := clone(legacy)
		legacyTyped.Contributions = clone(typed.Capture.Contributions)
		legacyDoc, err := json.Marshal(legacyTyped)
		if err != nil {
			t.Fatal(err)
		}
		// The image-source fixture records its named baseline too, which
		// payload 3 refuses first; without it the parameters are refused.
		v3Typed := clone(typed)
		v3Typed.Version = CaptureV3Version
		for i := range v3Typed.Capture.Subjects {
			v3Typed.Capture.Subjects[i].Baseline = ""
		}
		for i := range v3Typed.Capture.Contributions {
			v3Typed.Capture.Contributions[i].Baseline = ""
		}
		v3Baseline := clone(typed)
		v3Baseline.Version = CaptureV3Version
		v4Untyped := p
		v4Untyped.Version = CaptureV4Version
		mislabelled := typed
		mislabelled.Version = CaptureV3Version
		for name, tc := range map[string]struct {
			raw  []byte
			want string
		}{
			"document version 4": {[]byte(`{"version":4}`), "capture version 4 is not supported (this build reads 1, 2 and 3)"},
			"Kyverno payload 5":  {envelopeOf(t, 5, typed), "konstapel-kyverno/v1 reads payloads [1 2 3 4], not 5"},
			"payload 3 with typed parameters": {envelopeOf(t, CaptureV3Version, v3Typed),
				`records typed parameters, which only konstapel-kyverno/v1 payload 4 records, not payload 3`},
			"payload 3 with a named baseline": {envelopeOf(t, CaptureV3Version, v3Baseline),
				`records baseline "nist-800-53-rev5-moderate", which only konstapel-kyverno/v1 payload 4 records, not payload 3`},
			"payload 2 envelope with typed parameters": {envelopeOf(t, CaptureV2Version, legacyTyped),
				"which only konstapel-kyverno/v1 payload 4 records, not payload 2"},
			"payload 4 header over a payload 3": {envelopeOf(t, CaptureV4Version, mislabelled), "the payload records version 3"},
			"payload 4 holding a CaptureV2":     {envelopeOf(t, CaptureV4Version, legacy), "unknown field"},
		} {
			_, err := ReadCapture(tc.raw, installedReaders)
			if !errors.Is(err, ErrUnsupportedCapture) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v, want %q", name, err, tc.want)
			}
		}
		// The collector's own package reader, without installed readers.
		if _, err := readKyvernoCapture(envelopeOf(t, 5, typed)); !errors.Is(err, ErrUnsupportedCapture) ||
			!strings.Contains(err.Error(), "this build reads konstapel-kyverno/v1 payloads 2, 3 and 4 in an envelope, not 5") {
			t.Errorf("collector reader of payload 5: %v", err)
		}
		// A legacy version 2 document: earlier readers would ignore the
		// field, so this build refuses it, never reads it without.
		doc, err := ReadCapture(legacyDoc, installedReaders)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := doc.V2(); !errors.Is(err, ErrUnsupportedCapture) || !strings.Contains(err.Error(), "not payload 2") {
			t.Errorf("legacy version 2 with typed parameters: %v", err)
		}
		// A payload 4 without typed parameters is a valid payload 4: a
		// namespace projection may keep none.
		if _, err := ReadCapture(envelopeOf(t, CaptureV4Version, v4Untyped), installedReaders); err != nil {
			t.Errorf("payload 4 without typed parameters: %v", err)
		}
	})
}

// The writer writes payload 4 exactly when the capture records parameters
// and payload 3 otherwise; it never writes parameters into payload 3 or a
// version 2 document. There is no release gate: the owner allows the readers
// and the writer of payload 4 together in 0.7.0 (typed_payload.go).
func TestTypedParameterCaptureWriter(t *testing.T) {
	typed := typedFrozenPayload(t)
	untyped, _ := frozenPayload(t)
	if FrozenPayloadVersion(typed.Capture) != CaptureV4Version || FrozenPayloadVersion(untyped.Capture) != CaptureV3Version {
		t.Fatal("FrozenPayloadVersion")
	}
	encode := func(p CaptureV3) (CaptureHeader, error) {
		raw, err := EncodeCaptureV3(p, LegacyEvaluatorVersion)
		if err != nil {
			return CaptureHeader{}, err
		}
		doc, err := ReadCapture(raw, installedReaders)
		return doc.Header, err
	}
	if h, err := encode(typed); err != nil || h.PayloadVersion != CaptureV4Version {
		t.Errorf("typed capture: %s %v", h, err)
	}
	if h, err := encode(untyped); err != nil || h.PayloadVersion != CaptureV3Version {
		t.Errorf("untyped capture: %s %v", h, err)
	}
	// The version follows the capture, never the caller: parameters are
	// never written into payload 3.
	for name, tc := range map[string]struct {
		p    CaptureV3
		want string
	}{
		"typed as 3":   {func() CaptureV3 { q := typed; q.Version = CaptureV3Version; return q }(), "only konstapel-kyverno/v1 payload 4 records, not payload 3"},
		"untyped as 4": {func() CaptureV3 { q := untyped; q.Version = CaptureV4Version; return q }(), "a capture is written as payload 3"},
	} {
		if _, err := EncodeCaptureV3(tc.p, LegacyEvaluatorVersion); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}

	t.Run("package writer", func(t *testing.T) {
		x := newImageFixture(t)
		ev, err := typed.Reevaluate()
		if err != nil {
			t.Fatal(err)
		}
		req := exportReq(t, x.capture, ev, repo(t))
		req.Inputs = nil // exportReq freezes inputs for a payload 4 capture
		if err := os.MkdirAll(req.Out, 0o755); err != nil {
			t.Fatal(err)
		}
		// Without frozen inputs a typed capture is never a version 2
		// document, and nothing is written.
		if err := writeSnapshot(req); err == nil || !strings.Contains(err.Error(), "the run froze none") {
			t.Errorf("writeSnapshot without inputs: %v", err)
		}
		if _, err := os.Stat(filepath.Join(req.Out, CaptureFile)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a capture was written without inputs: %v", err)
		}
		// With them it is payload 4, and it reads back with its parameters.
		req.Inputs = &typed.EvaluationInputs
		if err := writeSnapshot(req); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(req.Out, CaptureFile))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := ReadCapture(raw, installedReaders)
		if err != nil || doc.Header.PayloadVersion != CaptureV4Version {
			t.Fatalf("written capture: %s %v", doc.Header, err)
		}
		if c, err := doc.KyvernoCapture(); err != nil || !c.HasTypedParameters() {
			t.Errorf("written payload 4: %v, typed parameters %v", err, c.HasTypedParameters())
		}
	})
}

// A contribution that records a named baseline (targeting contract 2) is
// payload 4 only, like recorded parameters: the writer chooses payload 4,
// it refuses to write it as payload 3, and readers refuse a payload 2 or 3
// that records one (task 4.3 finalizes the payload 4 shape).
func TestBaselineCaptureVersions(t *testing.T) {
	p, _ := frozenPayload(t)
	if p.Capture.RecordsPayload4() || FrozenPayloadVersion(p.Capture) != CaptureV3Version {
		t.Fatal("the payload 3 fixture records payload 4 fields")
	}
	withBaseline := p
	withBaseline.Capture = clone(p.Capture)
	withBaseline.Capture.Contributions = clone(p.Capture.Contributions)
	if len(withBaseline.Capture.Contributions) == 0 {
		t.Fatal("fixture has no contributions")
	}
	withBaseline.Capture.Contributions[0].Baseline = "custom"
	if !withBaseline.Capture.HasBaselines() || withBaseline.Capture.HasTypedParameters() || FrozenPayloadVersion(withBaseline.Capture) != CaptureV4Version {
		t.Fatal("a recorded baseline does not select payload 4")
	}
	if _, err := EncodeCaptureV3(withBaseline, LegacyEvaluatorVersion); err == nil || !strings.Contains(err.Error(), `records baseline "custom"`) {
		t.Fatalf("payload 3 with a baseline written: %v", err)
	}
	for _, v := range []int{CaptureV2Version, CaptureV3Version} {
		labelled := withBaseline
		labelled.Version = v
		var payload any = labelled
		if v == CaptureV2Version {
			payload = withBaseline.Capture
		}
		_, err := ReadCapture(envelopeOf(t, v, payload), installedReaders)
		if !errors.Is(err, ErrUnsupportedCapture) || !strings.Contains(err.Error(), `records baseline "custom", which only konstapel-kyverno/v1 payload 4 records`) {
			t.Errorf("payload %d with a baseline: %v", v, err)
		}
	}
}

// The final payload 4 shape (task 4.3): a subject records the baseline of
// its contribution, which only payload 4 records; a baseline is a DNS
// label, recorded parameters are a JSON object, and one contribution has
// one baseline. A payload 4 with these joins round-trips through the
// writer and the reader.
func TestPayload4Joins(t *testing.T) {
	p, _ := frozenPayload(t)
	if len(p.Capture.Contributions) == 0 || len(p.Capture.Subjects) == 0 {
		t.Fatal("fixture has no contributions or subjects")
	}
	named := func(edit func(c *CaptureV2)) CaptureV3 {
		out := p
		out.Version = CaptureV4Version
		out.Capture = clone(p.Capture)
		for i := range out.Capture.Contributions {
			out.Capture.Contributions[i].Baseline = "custom"
		}
		for i := range out.Capture.Subjects {
			out.Capture.Subjects[i].Baseline = "custom"
		}
		if edit != nil {
			edit(&out.Capture)
		}
		return out
	}
	good := named(nil)
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeCaptureV3(good, LegacyEvaluatorVersion)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ReadCapture(raw, installedReaders)
	if err != nil || doc.Header.PayloadVersion != CaptureV4Version {
		t.Fatalf("written capture: %s %v", doc.Header, err)
	}
	if c, err := doc.KyvernoCapture(); err != nil || c.Subjects[0].Baseline != "custom" || c.Contributions[0].Baseline != "custom" {
		t.Fatalf("read back: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(c *CaptureV2)
		want string
	}{
		"subject of another baseline": {func(c *CaptureV2) { c.Subjects[0].Baseline = "ccm" }, `records baseline "ccm", but its contribution records "custom"`},
		"subject without a baseline":  {func(c *CaptureV2) { c.Subjects[0].Baseline = "" }, `records baseline "", but its contribution records "custom"`},
		"baseline not a DNS label":    {func(c *CaptureV2) { c.Contributions[0].Baseline = "Custom_1" }, "is not a DNS label"},
		"subject not a DNS label":     {func(c *CaptureV2) { c.Subjects[0].Baseline = "-x" }, "is not a DNS label"},
		"parameters not an object":    {func(c *CaptureV2) { c.Contributions[0].Parameters = json.RawMessage(`["x"]`) }, "not a JSON object"},
		"one contribution, two baselines": {func(c *CaptureV2) {
			again := c.Contributions[0]
			again.Baseline = "ccm"
			c.Contributions = append(c.Contributions, again)
		}, "is recorded with baselines"},
	} {
		bad := named(tc.edit)
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := EncodeCaptureV3(bad, LegacyEvaluatorVersion); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	// A subject baseline alone is a payload 4 field too.
	subjectOnly := p
	subjectOnly.Capture = clone(p.Capture)
	subjectOnly.Capture.Subjects[0].Baseline = "custom"
	if !subjectOnly.Capture.HasBaselines() || FrozenPayloadVersion(subjectOnly.Capture) != CaptureV4Version {
		t.Fatal("a subject baseline does not select payload 4")
	}
	if _, err := ReadCapture(envelopeOf(t, CaptureV3Version, subjectOnly), installedReaders); !errors.Is(err, ErrUnsupportedCapture) ||
		!strings.Contains(err.Error(), `records baseline "custom", which only konstapel-kyverno/v1 payload 4 records, not payload 3`) {
		t.Fatalf("payload 3 with a subject baseline: %v", err)
	}
}
