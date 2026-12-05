package scan

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type apiCall struct {
	method, path, query, contentType string
	body                             map[string]any
}

// fakeAPI answers each request with the handler's status and body and
// records the request.
func fakeAPI(t *testing.T, handler func(c apiCall) (int, string)) (*REST, *[]apiCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []apiCall
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-1" {
			t.Errorf("request without the ServiceAccount token")
		}
		c := apiCall{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, contentType: r.Header.Get("Content-Type")}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			if err := json.Unmarshal(b, &c.body); err != nil {
				t.Errorf("body %s: %v", b, err)
			}
		}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		code, body := handler(c)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewREST(srv.URL, filepath.Join(dir, "token"), filepath.Join(dir, "ca.crt"), "providers")
	if err != nil {
		t.Fatal(err)
	}
	return r, &calls
}

func path(m map[string]any, keys ...string) any {
	var v any = m
	for _, k := range keys {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[k]
	}
	return v
}

func TestRESTJobRequests(t *testing.T) {
	r, calls := fakeAPI(t, func(c apiCall) (int, string) {
		switch {
		case c.method == http.MethodPost:
			return 201, `{"metadata":{"name":"scan-1","uid":"job-uid","resourceVersion":"7","ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"scan-1","uid":"rec-uid","controller":true}]},"spec":{"suspend":true,"backoffLimit":2,"activeDeadlineSeconds":60}}`
		case c.method == http.MethodPatch:
			return 200, `{"metadata":{"name":"scan-1","uid":"job-uid","resourceVersion":"8"},"spec":{"suspend":false},"status":{"active":1,"failed":1,"conditions":[{"type":"Failed","status":"True","reason":"DeadlineExceeded"},{"type":"Complete","status":"False"}]}}`
		case c.method == http.MethodGet && strings.HasSuffix(c.path, "/pods"):
			return 200, `{"items":[{"metadata":{"name":"scan-1-abcde"}}]}`
		case c.method == http.MethodGet && strings.HasSuffix(c.path, "/log"):
			return 200, `{"evidence":[]}` + "\n"
		}
		return 200, `{}`
	})
	ctx := context.Background()
	job, err := r.CreateJob(ctx, &Job{Name: "scan-1", Labels: map[string]string{LabelOperation: "scan-1"}, Owner: Owner{Name: "scan-1", UID: "rec-uid"},
		Suspend: true, ActiveDeadlineSeconds: 60, BackoffLimit: 2,
		Pod: PodTemplate{Image: "img@sha256:x", Args: JobArgs, ServiceAccount: "scan-sa", InputConfigMap: "scan-1", Labels: map[string]string{"a": "b"}}})
	if err != nil || job.UID != "job-uid" || job.Owner.UID != "rec-uid" || !job.Suspend {
		t.Fatalf("create %+v %v", job, err)
	}
	b := (*calls)[0].body
	for want, got := range map[string]any{
		"/apis/batch/v1/namespaces/providers/jobs": (*calls)[0].path,
		"true":    path(b, "spec", "suspend"),
		"Failed":  path(b, "spec", "podReplacementPolicy"),
		"1":       path(b, "spec", "parallelism"),
		"2":       path(b, "spec", "backoffLimit"),
		"60":      path(b, "spec", "activeDeadlineSeconds"),
		"Never":   path(b, "spec", "template", "spec", "restartPolicy"),
		"scan-sa": path(b, "spec", "template", "spec", "serviceAccountName"),
		"false":   path(b, "spec", "template", "spec", "enableServiceLinks"),
		"b":       path(b, "spec", "template", "metadata", "labels", "a"),
	} {
		if s, _ := json.Marshal(got); strings.Trim(string(s), `"`) != want {
			t.Errorf("job body: got %s, want %s", s, want)
		}
	}
	containers := path(b, "spec", "template", "spec", "containers").([]any)
	ctr := containers[0].(map[string]any)
	if len(containers) != 1 || ctr["image"] != "img@sha256:x" || ctr["name"] != ContainerName || ctr["command"] != nil {
		t.Errorf("container %v", ctr)
	}
	if a, _ := json.Marshal(ctr["args"]); string(a) != `["-role=scan-job","-scan-input=/etc/example-reporting/scan/input.json"]` {
		t.Errorf("args %s", a)
	}
	vol, _ := json.Marshal(path(b, "spec", "template", "spec", "volumes"))
	if string(vol) != `[{"configMap":{"items":[{"key":"input.json","path":"input.json"}],"name":"scan-1"},"name":"input"}]` {
		t.Errorf("volumes %s", vol)
	}
	owner, _ := json.Marshal(path(b, "metadata", "ownerReferences"))
	if string(owner) != `[{"apiVersion":"v1","controller":true,"kind":"ConfigMap","name":"scan-1","uid":"rec-uid"}]` {
		t.Errorf("owner %s", owner)
	}

	job, err = r.ResumeJob(ctx, "scan-1", "7", 42)
	if err != nil || job.Suspend || !job.Status.FailedCond || job.Status.FailedReason != "DeadlineExceeded" || job.Status.Complete || job.Status.Failed != 1 {
		t.Fatalf("resume %+v %v", job, err)
	}
	p := (*calls)[1]
	if p.contentType != "application/merge-patch+json" || path(p.body, "metadata", "resourceVersion") != "7" || path(p.body, "spec", "suspend") != false || path(p.body, "spec", "activeDeadlineSeconds") != float64(42) {
		t.Errorf("resume patch %+v", p)
	}

	if err := r.DeleteJob(ctx, "scan-1", "job-uid"); err != nil {
		t.Fatal(err)
	}
	d := (*calls)[2]
	if d.method != http.MethodDelete || path(d.body, "propagationPolicy") != "Foreground" || path(d.body, "preconditions", "uid") != "job-uid" {
		t.Errorf("delete %+v", d)
	}

	out, err := r.SucceededOutput(ctx, "scan-1", "job-uid", 100)
	if err != nil || string(out) != `{"evidence":[]}`+"\n" {
		t.Fatalf("output %q %v", out, err)
	}
	if q := (*calls)[3].query; !strings.Contains(q, "controller-uid%3Djob-uid") || !strings.Contains(q, "status.phase%3DSucceeded") {
		t.Errorf("pod query %s", q)
	}
	if q := (*calls)[4]; q.path != "/api/v1/namespaces/providers/pods/scan-1-abcde/log" || !strings.Contains(q.query, "container=scan") || !strings.Contains(q.query, "limitBytes=100") {
		t.Errorf("log request %+v", q)
	}
}

func TestRESTConfigMapsAndErrors(t *testing.T) {
	status := map[string][2]any{
		"POST":   {409, `{"reason":"AlreadyExists"}`},
		"PUT":    {409, `{"reason":"Conflict","message":"the object has been modified"}`},
		"GET":    {404, `{"reason":"NotFound"}`},
		"DELETE": {409, `{"reason":"Conflict","message":"Precondition failed: UID in precondition"}`},
	}
	r, calls := fakeAPI(t, func(c apiCall) (int, string) {
		s := status[c.method]
		return s[0].(int), s[1].(string)
	})
	ctx := context.Background()
	cm := &ConfigMap{Name: "scan-1", ResourceVersion: "3", Labels: map[string]string{LabelKind: "record"}, Data: map[string]string{"a": "b"}}
	if _, err := r.CreateConfigMap(ctx, cm); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("create: %v", err)
	}
	if _, err := r.UpdateConfigMap(ctx, cm); !errors.Is(err, ErrConflict) {
		t.Errorf("update: %v", err)
	}
	if _, err := r.GetConfigMap(ctx, "scan-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if err := r.DeleteConfigMap(ctx, "scan-1", "uid"); !errors.Is(err, ErrConflict) {
		t.Errorf("delete: %v", err)
	}
	if u := (*calls)[1]; u.method != http.MethodPut || path(u.body, "metadata", "resourceVersion") != "3" || path(u.body, "data", "a") != "b" {
		t.Errorf("update %+v", u)
	}
	if _, err := r.UpdateConfigMap(ctx, &ConfigMap{Name: "x"}); err == nil {
		t.Error("an update without a resourceVersion was sent")
	}
	res := &ConfigMap{Name: "scan-1-result", Immutable: true, BinaryData: map[string][]byte{"result.json": []byte("{}")}, Owner: Owner{Name: "scan-1", UID: "u"}}
	_, _ = r.CreateConfigMap(ctx, res)
	last := (*calls)[len(*calls)-1]
	if path(last.body, "immutable") != true || path(last.body, "binaryData", "result.json") != "e30=" {
		t.Errorf("result %+v", last.body)
	}
}

// TestRESTShortenJobDeadline keys its responses by method and path, so it
// does not depend on the order of requests.
func TestRESTShortenJobDeadline(t *testing.T) {
	const jobPath = "/apis/batch/v1/namespaces/providers/jobs/scan-1"
	r, calls := fakeAPI(t, func(c apiCall) (int, string) {
		switch c.method + " " + c.path {
		case "PATCH " + jobPath:
			if path(c.body, "metadata", "resourceVersion") == "stale" {
				return 409, `{"reason":"Conflict","message":"the object has been modified"}`
			}
			return 200, `{"metadata":{"name":"scan-1","uid":"job-uid","resourceVersion":"9"},"spec":{"suspend":false,"activeDeadlineSeconds":5}}`
		}
		return 500, `{}`
	})
	ctx := context.Background()
	job, err := r.ShortenJobDeadline(ctx, "scan-1", "8", 5)
	if err != nil || job.ResourceVersion != "9" || job.ActiveDeadlineSeconds != 5 {
		t.Fatalf("shorten %+v %v", job, err)
	}
	p := (*calls)[0]
	if p.method != http.MethodPatch || p.path != jobPath || p.contentType != "application/merge-patch+json" ||
		path(p.body, "metadata", "resourceVersion") != "8" || path(p.body, "spec", "activeDeadlineSeconds") != float64(5) {
		t.Errorf("shorten patch %+v", p)
	}
	if _, has := p.body["spec"].(map[string]any)["suspend"]; has {
		t.Errorf("shorten patch touches suspend: %+v", p.body)
	}
	if _, err := r.ShortenJobDeadline(ctx, "scan-1", "stale", 5); !errors.Is(err, ErrConflict) {
		t.Errorf("stale resourceVersion: got %v, want ErrConflict", err)
	}
}
