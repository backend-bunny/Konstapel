package charttest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// grafanaOperatorCRDDir holds the GrafanaDashboard CRD of the Grafana Operator
// release pinned by KONSTAPEL_GRAFANA_OPERATOR_VERSION in scripts/runtime.env
// (task deps:check verifies its checksum).
const grafanaOperatorCRDDir = "../../testdata/charts/grafana-operator"

// TestGrafanaDashboardSchemaSupportsDelivery pins what the dashboard delivery
// design needs from the operator's v1beta1 GrafanaDashboard: inline JSON,
// datasource input mapping, a required instance selector and UID and folder
// fields. A Renovate bump that drops or changes one fails here, before the
// chart relies on it.
func TestGrafanaDashboardSchemaSupportsDelivery(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(grafanaOperatorCRDDir, "grafana.integreatly.org_grafanadashboards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(raw, &crd); err != nil {
		t.Fatal(err)
	}
	if crd.Spec.Group != "grafana.integreatly.org" || crd.Spec.Names.Kind != "GrafanaDashboard" {
		t.Fatalf("CRD defines %s.%s", crd.Spec.Group, crd.Spec.Names.Kind)
	}
	var spec *apiextensionsv1.JSONSchemaProps
	for _, v := range crd.Spec.Versions {
		if v.Name == "v1beta1" {
			if !v.Served || !v.Storage {
				t.Fatalf("v1beta1 served=%t storage=%t", v.Served, v.Storage)
			}
			s := v.Schema.OpenAPIV3Schema.Properties["spec"]
			spec = &s
		}
	}
	if spec == nil {
		t.Fatal("no v1beta1 version")
	}
	if len(spec.Required) != 1 || spec.Required[0] != "instanceSelector" {
		t.Errorf("required spec fields = %v, want only instanceSelector", spec.Required)
	}
	if p := spec.Properties["json"]; p.Type != "string" {
		t.Errorf("spec.json type = %q, want string (inline JSON)", p.Type)
	}
	ds := spec.Properties["datasources"]
	if ds.Type != "array" || ds.Items == nil || ds.Items.Schema == nil {
		t.Fatalf("spec.datasources is not an array of objects: %+v", ds)
	}
	item := ds.Items.Schema
	for _, name := range []string{"inputName", "datasourceName"} {
		if item.Properties[name].Type != "string" || !contains(item.Required, name) {
			t.Errorf("spec.datasources[].%s is not a required string", name)
		}
	}
	sel := spec.Properties["instanceSelector"]
	if sel.Properties["matchLabels"].Type != "object" || sel.Properties["matchExpressions"].Type != "array" {
		t.Error("spec.instanceSelector is not a label selector")
	}
	if !hasRule(sel, "spec.instanceSelector is immutable") {
		t.Error("spec.instanceSelector is no longer documented as immutable; review the upgrade design")
	}
	uid := spec.Properties["uid"]
	if uid.Type != "string" || uid.MaxLength == nil || *uid.MaxLength != 40 || uid.Pattern != "^[a-zA-Z0-9-_]+$" {
		t.Errorf("spec.uid = %+v, want string, maximum length 40, pattern ^[a-zA-Z0-9-_]+$", uid)
	}
	if !hasRule(uid, "spec.uid is immutable") {
		t.Error("spec.uid is no longer documented as immutable; review the upgrade design")
	}
	for _, name := range []string{"folder", "folderUID", "folderRef"} {
		if spec.Properties[name].Type != "string" {
			t.Errorf("spec.%s is not a string", name)
		}
	}
	if !specRule(spec, "Only one of folderUID or folderRef") {
		t.Error("the folderUID and folderRef exclusion rule is missing")
	}
	// allowCrossNamespaceImport must default to false: the design keeps release-namespace scope.
	if d := spec.Properties["allowCrossNamespaceImport"].Default; d == nil || string(d.Raw) != "false" {
		t.Errorf("allowCrossNamespaceImport default = %v, want false", d)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func hasRule(p apiextensionsv1.JSONSchemaProps, message string) bool {
	for _, r := range p.XValidations {
		if r.Message == message {
			return true
		}
	}
	return false
}

func specRule(p *apiextensionsv1.JSONSchemaProps, fragment string) bool {
	for _, r := range p.XValidations {
		if strings.Contains(r.Message, fragment) {
			return true
		}
	}
	return false
}
