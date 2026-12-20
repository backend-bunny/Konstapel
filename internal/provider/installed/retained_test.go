package installed_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/kyverno"
)

// The maximum evidence age of the chart's defaults.
const retainedMaxEvidenceAge = 2 * time.Hour

// retainedInterpretation is how this build interprets one saved capture.
type retainedInterpretation struct {
	Capture  string `json:"capture"`
	SHA256   string `json:"sha256"`
	Evidence any    `json:"evidence"`
	Outcomes any    `json:"outcomes"`
}

// retainedInterpretations reads every saved legacy capture through the
// capture boundary with the production registry and evaluates it with the
// evaluator its version implies, as replay and package validation do: the
// prototype capture with assessment.Reconcile, the controller capture with
// CaptureV2.Evaluate. Neither file is rewritten.
func retainedInterpretations(t *testing.T) []retainedInterpretation {
	t.Helper()
	r := installed.Registry()
	var out []retainedInterpretation
	for _, path := range []string{"testdata/capture.json", "testdata/assessments/kyverno-1.19.2-background/capture.json"} {
		file := filepath.Join(repoRoot(t), path)
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := collector.ReadCapture(raw, r)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if err := doc.CheckEvaluator(r); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		h := sha256.Sum256(raw)
		got := retainedInterpretation{Capture: path, SHA256: hex.EncodeToString(h[:])}
		switch doc.Header.PayloadVersion {
		case 1:
			var c assessment.Capture
			if err := json.Unmarshal(doc.Payload, &c); err != nil {
				t.Fatal(err)
			}
			ev, _, err := assessment.Reconcile(c)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			outcomes := map[string]int{}
			for _, e := range ev.Evaluations {
				outcomes[e.Normalized]++
			}
			got.Evidence = map[string]any{"complete": ev.Complete, "missing": len(ev.Missing), "rejected": len(ev.Rejected)}
			got.Outcomes = outcomes
		case 2:
			c, err := doc.V2()
			if err != nil {
				t.Fatal(err)
			}
			ev, err := c.Evaluate(nil, retainedMaxEvidenceAge)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			got.Evidence, got.Outcomes = ev.Evidence, ev.Outcomes
		default:
			t.Fatalf("%s: payload %d", path, doc.Header.PayloadVersion)
		}
		if after, err := os.ReadFile(file); err != nil || string(after) != string(raw) {
			t.Fatalf("%s was rewritten by reading it", path)
		}
		out = append(out, got)
	}
	return out
}

// earlierReader is what one reader of the earlier releases does with an
// envelope.
type earlierReader struct {
	Reader string `json:"reader"`
	Error  string `json:"error"`
}

// earlierReaders hands a Kyverno envelope of the saved CaptureV2 to every
// capture reader of the earlier releases (up to 0.3.0). They are the
// legacy functions this build keeps unchanged, so each refusal is what a
// rolled-back controller, storage backend or prototype reports. Every one
// must refuse: none reads the envelope as an empty Kyverno capture.
func earlierReaders(t *testing.T) []earlierReader {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "testdata/assessments/kyverno-1.19.2-background/capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(collector.CaptureEnvelope{Version: collector.CaptureEnvelopeVersion, Provider: kyverno.Contract, PayloadVersion: 2, EvaluatorVersion: 1, Payload: raw})
	if err != nil {
		t.Fatal(err)
	}
	refused := func(reader string, err error) earlierReader {
		if err == nil {
			t.Errorf("%s accepts the envelope", reader)
			return earlierReader{Reader: reader}
		}
		return earlierReader{Reader: reader, Error: err.Error()}
	}
	var v2 collector.CaptureV2
	if err := json.Unmarshal(env, &v2); err != nil {
		t.Fatal(err)
	}
	var v1 assessment.Capture
	if err := json.Unmarshal(env, &v1); err != nil {
		t.Fatal(err)
	}
	_, versionErr := collector.CaptureVersion(env)
	_, evaluateErr := v2.Evaluate(nil, retainedMaxEvidenceAge)
	_, _, reconcileErr := assessment.Reconcile(v1)
	return []earlierReader{
		refused("collector.CaptureVersion", versionErr),
		refused("CaptureV2.Validate", v2.Validate()),
		refused("CaptureV2.Evaluate", evaluateErr),
		refused("assessment.Reconcile", reconcileErr),
	}
}

// earlierReadersOfPayload3 is what every reader before payload 3 does with
// one: the readers of 0.3.0 and earlier, the envelope readers of the
// unreleased builds before it (the Kyverno descriptor read payloads 1 and
// 2), and this build's own payload 2 reader. Each refuses it; none reads
// it as payload 2 and ignores the inputs.
func earlierReadersOfPayload3(t *testing.T) []earlierReader {
	t.Helper()
	raw := payload3(t)
	refused := func(reader string, err error) earlierReader {
		if err == nil {
			t.Errorf("%s accepts a payload 3", reader)
			return earlierReader{Reader: reader}
		}
		return earlierReader{Reader: reader, Error: err.Error()}
	}
	var v2 collector.CaptureV2
	if err := json.Unmarshal(raw, &v2); err != nil {
		t.Fatal(err)
	}
	_, versionErr := collector.CaptureVersion(raw)
	d := kyverno.Descriptor()
	d.Capture = provider.CaptureCompatibility{Write: collector.CaptureV2Version, Read: []int{1, collector.CaptureV2Version}}
	earlier, err := provider.New(kyverno.Contract, d)
	if err != nil {
		t.Fatal(err)
	}
	_, envelopeErr := collector.ReadCapture(raw, earlier)
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil {
		t.Fatal(err)
	}
	_, v2Err := doc.V2()
	return []earlierReader{
		refused("collector.CaptureVersion (0.3.0)", versionErr),
		refused("CaptureV2.Validate (0.3.0)", v2.Validate()),
		refused("collector.ReadCapture with Kyverno capture.read [1 2] (builds before payload 3)", envelopeErr),
		refused("CaptureDocument.V2 (this build)", v2Err),
	}
}

// A reader set with 0.3.0's Kyverno read list (payloads 1 and 2) refuses a
// payload 3 explicitly, naming the version; rolling back to 0.3.0 never
// reads one silently.
func TestVersion030ReadersRefusePayload3(t *testing.T) {
	d := kyverno.Descriptor()
	d.Capture = provider.CaptureCompatibility{Write: collector.CaptureV2Version, Read: []int{1, collector.CaptureV2Version}}
	v030, err := provider.New(kyverno.Contract, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collector.ReadCapture(payload3(t), v030); !errors.Is(err, collector.ErrUnsupportedCapture) || !strings.Contains(err.Error(), "not 3") {
		t.Fatalf("0.3.0 read list: %v", err)
	}
	if got := kyverno.Descriptor().Capture; got.Write != collector.CaptureV3Version {
		t.Fatalf("installed writes %d", got.Write)
	}
}

// payload4 is the version 3 envelope of a Kyverno payload 4: payload3's
// capture with typed parameters recorded on its first contribution, as a
// writer of this build writes it (collector.FrozenPayloadVersion). It is
// encoded here directly, so that it does not depend on the export path.
func payload4(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "testdata/assessments/kyverno-1.19.2-background/capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c collector.CaptureV2
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Contributions[0].Parameters = json.RawMessage(`{"allowedRegistries":["registry.example.com"]}`)
	p := collector.CaptureV3{Version: collector.CaptureV4Version, Capture: c,
		EvaluationInputs: collector.FreezeEvaluationInputs(retainedMaxEvidenceAge, []collector.Boundary{})}
	payload, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := collector.EncodeEnvelope(collector.CaptureHeader{Provider: kyverno.Contract, PayloadVersion: collector.CaptureV4Version,
		EvaluatorVersion: kyverno.EvaluatorVersion}, payload)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// releasedEnvelopeReaders is the Kyverno read list of the released
// controllers that read envelopes, 0.4.0 to 0.6.0: payloads 1, 2 and 3.
// Their envelope reader is this build's boundary with that read list.
var releasedEnvelopeReaders = []int{1, collector.CaptureV2Version, collector.CaptureV3Version}

// earlierReadersOfTypedParameters is what the readers before payload 4 do
// with captures that record typed parameters (owner decision 2026-12-20):
// 0.3.0 and earlier refuse the envelope, 0.4.0 to 0.6.0 refuse payload 4 as
// a payload version they do not read, and this build refuses a payload 3 or
// a version 2 document with typed parameters, which no release wrote. None
// reads typed parameters as absent.
func earlierReadersOfTypedParameters(t *testing.T) []earlierReader {
	t.Helper()
	refused := func(reader string, err error, unsupported bool) earlierReader {
		if err == nil {
			t.Errorf("%s accepts a capture with typed parameters", reader)
			return earlierReader{Reader: reader}
		}
		if unsupported && !errors.Is(err, collector.ErrUnsupportedCapture) {
			t.Errorf("%s: %v, want an unsupported capture", reader, err)
		}
		return earlierReader{Reader: reader, Error: err.Error()}
	}
	var out []earlierReader
	// 0.3.0 and earlier dispatch on the document version.
	_, err := collector.CaptureVersion(payload4(t))
	out = append(out, refused("collector.CaptureVersion (0.3.0 and earlier), payload 4", err, false))
	d := kyverno.Descriptor()
	d.Capture = provider.CaptureCompatibility{Write: collector.CaptureV3Version, Read: releasedEnvelopeReaders}
	reg, err := provider.New(kyverno.Contract, d)
	if err != nil {
		t.Fatal(err)
	}
	_, err = collector.ReadCapture(payload4(t), reg)
	out = append(out, refused(fmt.Sprintf("collector.ReadCapture with Kyverno capture.read %v (0.4.0 to 0.6.0), payload 4", releasedEnvelopeReaders), err, true))
	// The same capture as a payload 3 and as a version 2 document, through
	// this build's readers.
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "testdata/assessments/kyverno-1.19.2-background/capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c collector.CaptureV2
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	c.Contributions[0].Parameters = json.RawMessage(`{"allowedRegistries":["registry.example.com"]}`)
	p3, err := json.Marshal(collector.CaptureV3{Version: collector.CaptureV3Version, Capture: c,
		EvaluationInputs: collector.FreezeEvaluationInputs(retainedMaxEvidenceAge, []collector.Boundary{})})
	if err != nil {
		t.Fatal(err)
	}
	env, err := collector.EncodeEnvelope(collector.CaptureHeader{Provider: kyverno.Contract, PayloadVersion: collector.CaptureV3Version,
		EvaluatorVersion: kyverno.EvaluatorVersion}, p3)
	if err != nil {
		t.Fatal(err)
	}
	_, err = collector.ReadCapture(env, installed.Registry())
	out = append(out, refused("collector.ReadCapture (this build), payload 3 with typed parameters", err, true))
	v2, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collector.ReadCapture(v2, installed.Registry())
	if err == nil {
		_, err = doc.V2()
	}
	out = append(out, refused("CaptureDocument.V2 (this build), version 2 document with typed parameters", err, true))
	return out
}

// Every released reader refuses a payload 4 as a payload version it does
// not read, and the production registry of this build reads it (owner
// decision 2026-12-20: explicit versions; readers and writer ship together
// in 0.7.0 under a one-time exception).
func TestReleasedReadersRefusePayload4(t *testing.T) {
	readers := earlierReadersOfTypedParameters(t)
	if r := readers[0]; r.Error != "unsupported capture version 3" {
		t.Errorf("%s: %s, want a refusal of the envelope by version", r.Reader, r.Error)
	}
	if r := readers[1]; !strings.Contains(r.Error, "reads capture versions [1 2 3], not 4") {
		t.Errorf("%s: %s, want a refusal of payload 4 by version", r.Reader, r.Error)
	}
	reg := installed.Registry()
	doc, err := collector.ReadCapture(payload4(t), reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.CheckEvaluator(reg); err != nil {
		t.Fatal(err)
	}
	c, err := doc.KyvernoCapture()
	if err != nil || !c.HasTypedParameters() || doc.Header.PayloadVersion != collector.CaptureV4Version {
		t.Fatalf("payload 4: %s %v", doc.Header, err)
	}
}
