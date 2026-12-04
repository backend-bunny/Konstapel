package provider

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// workloadSource is a source with one labeled workload.
type workloadSource struct{ Synthetic }

func (workloadSource) Workload(_ context.Context, resource, namespace, name string) (Object, bool, error) {
	if resource == "apps/v1/deployments" && namespace == "team-a" && name == "web" {
		return Object{UID: "7a000000-0000-4000-8000-0000000000a1", Labels: map[string]string{"owner": "alice"}}, true, nil
	}
	return Object{}, false, nil
}

func scanInput(t *testing.T, mutate ...func(*providerkit.ScanInput)) string {
	t.Helper()
	ns := "6f1c7a52-0000-4000-8000-00000000000a"
	in := &providerkit.ScanInput{Version: 1, Provider: providerkit.ScanContract{Name: Name, Version: ContractVersion},
		Content: []string{providerkit.Digest([]byte("bundle"))}, Checks: []string{"owner"}, Cluster: "cluster-1",
		Subjects: []providerkit.ScanSubject{
			{UID: ns, NamespaceUID: ns, Resource: providerkit.NamespaceResource, Name: "team-a", Revision: "r1", Checks: []string{}},
			{UID: "7a000000-0000-4000-8000-0000000000a1", NamespaceUID: ns, Resource: "apps/v1/deployments", Name: "web", Revision: "s", Checks: []string{"owner"}},
			{UID: "7a000000-0000-4000-8000-0000000000a2", NamespaceUID: ns, Resource: "apps/v1/deployments", Name: "gone", Revision: "s", Checks: []string{"owner"}},
		},
		Limits: providerkit.ScanLimits{MaxAttempts: 1, TimeoutSeconds: 60}}
	for _, m := range mutate {
		m(in)
	}
	b, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// One scan attempt reads only the input's expected pairs and writes only
// the CollectionResult: the workload it found is evidence, the one it did
// not is a limitation, and a namespace without namespace-level checks is
// scope only.
func TestRunScanJob(t *testing.T) {
	var out bytes.Buffer
	if err := RunScanJob(context.Background(), workloadSource{Source()}, scanInput(t), &out); err != nil {
		t.Fatal(err)
	}
	data := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	res, err := providerkit.ParseCollectionResult(data, nil)
	if err != nil {
		t.Fatalf("output %s: %v", out.String(), err)
	}
	if len(res.GetEvidence()) != 1 || res.GetEvidence()[0].GetAttributions()[0].GetSubject() != "7a000000-0000-4000-8000-0000000000a1" ||
		len(res.GetLimitations()) != 1 || res.GetLimitations()[0].GetSubject() != "7a000000-0000-4000-8000-0000000000a2" {
		t.Fatalf("result %s", data)
	}

	for name, path := range map[string]string{
		"other contract": scanInput(t, func(in *providerkit.ScanInput) { in.Provider.Name = "other" }),
		"missing input":  filepath.Join(t.TempDir(), "none.json"),
	} {
		out.Reset()
		if err := RunScanJob(context.Background(), Source(), path, &out); err == nil || out.Len() != 0 {
			t.Errorf("%s: err %v, output %q", name, err, out.String())
		}
	}
	bad := filepath.Join(t.TempDir(), "input.json")
	raw, _ := os.ReadFile(scanInput(t))
	if err := os.WriteFile(bad, []byte(strings.Replace(string(raw), `"version":1}`, `"image":"x","version":1}`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := RunScanJob(context.Background(), Source(), bad, &out); err == nil || out.Len() != 0 {
		t.Errorf("an input with an image member ran: %v", err)
	}
}
