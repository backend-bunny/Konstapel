package scan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ServiceAccountDir is where the kubelet mounts a Pod's ServiceAccount
// token and the cluster CA.
const ServiceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// ContainerName is the scan Pod's container.
const ContainerName = "scan"

// maxResponseBytes bounds one API response other than a Pod's output: a
// ConfigMap holds at most 1 MiB of data, base64 grows it by a third.
const maxResponseBytes = 4 << 20

// REST is the Cluster of one namespace over the Kubernetes API, with the
// Pod's own ServiceAccount. Like the example's source, it talks plain
// HTTPS rather than client-go, so the module stays small. The token is
// re-read for every request, because the kubelet rotates it.
type REST struct {
	Server    string
	TokenFile string
	Namespace string
	client    *http.Client
}

// InCluster returns the Cluster of namespace for the Pod's own API server
// and ServiceAccount.
func InCluster(namespace string) (*REST, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set; not running in a Pod")
	}
	return NewREST("https://"+net.JoinHostPort(host, port), filepath.Join(ServiceAccountDir, "token"), filepath.Join(ServiceAccountDir, "ca.crt"), namespace)
}

// NewREST returns the Cluster of namespace at server, authenticating with
// the token in tokenFile and trusting only the CA certificates in caFile.
func NewREST(server, tokenFile, caFile, namespace string) (*REST, error) {
	if _, err := url.Parse(server); err != nil || !strings.HasPrefix(server, "https://") {
		return nil, fmt.Errorf("API server %q must be an https URL", server)
	}
	if namespace == "" {
		return nil, errors.New("the scan namespace is required")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read the API server CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no CA certificate", caFile)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Proxy: nil,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxIdleConnsPerHost: 4}
	return &REST{Server: strings.TrimSuffix(server, "/"), TokenFile: tokenFile, Namespace: namespace,
		client: &http.Client{Transport: transport, Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type ownerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller"`
}

type objectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	OwnerReferences   []ownerReference  `json:"ownerReferences,omitempty"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp,omitempty"`
}

func (m objectMeta) owner() Owner {
	for _, o := range m.OwnerReferences {
		if o.Controller && o.Kind == "ConfigMap" && o.APIVersion == "v1" {
			return Owner{Name: o.Name, UID: o.UID}
		}
	}
	return Owner{}
}

func ownerRefs(o Owner) []ownerReference {
	if o.UID == "" {
		return nil
	}
	// No blockOwnerDeletion: records are deleted in the background, and
	// setting it would need update on configmaps/finalizers where owner
	// reference permissions are enforced.
	return []ownerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: o.Name, UID: o.UID, Controller: true}}
}

type configMapJSON struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   objectMeta        `json:"metadata"`
	Immutable  *bool             `json:"immutable,omitempty"`
	Data       map[string]string `json:"data,omitempty"`
	BinaryData map[string][]byte `json:"binaryData,omitempty"`
}

func (r *REST) configMapJSON(cm *ConfigMap) configMapJSON {
	out := configMapJSON{APIVersion: "v1", Kind: "ConfigMap", Data: cm.Data, BinaryData: cm.BinaryData,
		Metadata: objectMeta{Name: cm.Name, Namespace: r.Namespace, UID: cm.UID, ResourceVersion: cm.ResourceVersion, Labels: cm.Labels, OwnerReferences: ownerRefs(cm.Owner)}}
	if cm.Immutable {
		t := true
		out.Immutable = &t
	}
	return out
}

func (j configMapJSON) configMap() *ConfigMap {
	return &ConfigMap{Name: j.Metadata.Name, UID: j.Metadata.UID, ResourceVersion: j.Metadata.ResourceVersion, Labels: j.Metadata.Labels,
		Data: j.Data, BinaryData: j.BinaryData, Immutable: j.Immutable != nil && *j.Immutable, Owner: j.Metadata.owner()}
}

func (r *REST) path(group, resource, name string) string {
	base := "/api/v1"
	if group != "" {
		base = "/apis/" + group
	}
	p := base + "/namespaces/" + url.PathEscape(r.Namespace) + "/" + resource
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

// CreateConfigMap creates cm.
func (r *REST) CreateConfigMap(ctx context.Context, cm *ConfigMap) (*ConfigMap, error) {
	var out configMapJSON
	err := r.do(ctx, http.MethodPost, r.path("", "configmaps", ""), "", r.configMapJSON(cm), &out)
	return out.configMap(), err
}

// GetConfigMap reads name.
func (r *REST) GetConfigMap(ctx context.Context, name string) (*ConfigMap, error) {
	var out configMapJSON
	err := r.do(ctx, http.MethodGet, r.path("", "configmaps", name), "", nil, &out)
	return out.configMap(), err
}

// UpdateConfigMap replaces cm under its resourceVersion.
func (r *REST) UpdateConfigMap(ctx context.Context, cm *ConfigMap) (*ConfigMap, error) {
	if cm.ResourceVersion == "" {
		return nil, errors.New("update without a resourceVersion")
	}
	var out configMapJSON
	err := r.do(ctx, http.MethodPut, r.path("", "configmaps", cm.Name), "", r.configMapJSON(cm), &out)
	return out.configMap(), err
}

type deleteOptions struct {
	APIVersion        string `json:"apiVersion"`
	Kind              string `json:"kind"`
	PropagationPolicy string `json:"propagationPolicy"`
	Preconditions     struct {
		UID string `json:"uid"`
	} `json:"preconditions"`
}

func deleteBody(uid, propagation string) deleteOptions {
	d := deleteOptions{APIVersion: "v1", Kind: "DeleteOptions", PropagationPolicy: propagation}
	d.Preconditions.UID = uid
	return d
}

// DeleteConfigMap deletes name if it still has uid.
func (r *REST) DeleteConfigMap(ctx context.Context, name, uid string) error {
	return r.do(ctx, http.MethodDelete, r.path("", "configmaps", name), "", deleteBody(uid, "Background"), nil)
}

// ListConfigMaps lists the namespace's ConfigMaps matching labelSelector.
func (r *REST) ListConfigMaps(ctx context.Context, labelSelector string) ([]*ConfigMap, error) {
	var out struct {
		Items []configMapJSON `json:"items"`
	}
	if err := r.do(ctx, http.MethodGet, r.path("", "configmaps", "")+"?labelSelector="+url.QueryEscape(labelSelector), "", nil, &out); err != nil {
		return nil, err
	}
	cms := make([]*ConfigMap, 0, len(out.Items))
	for _, i := range out.Items {
		cms = append(cms, i.configMap())
	}
	return cms, nil
}

type jobJSON struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Metadata   objectMeta `json:"metadata"`
	Spec       struct {
		Suspend               bool   `json:"suspend"`
		Parallelism           int32  `json:"parallelism"`
		Completions           int32  `json:"completions"`
		BackoffLimit          int32  `json:"backoffLimit"`
		ActiveDeadlineSeconds int64  `json:"activeDeadlineSeconds"`
		PodReplacementPolicy  string `json:"podReplacementPolicy,omitempty"`
		Template              *any   `json:"template,omitempty"`
	} `json:"spec"`
	Status struct {
		Active     int32 `json:"active"`
		Succeeded  int32 `json:"succeeded"`
		Failed     int32 `json:"failed"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"conditions"`
	} `json:"status"`
}

func (j jobJSON) job() *Job {
	out := &Job{Name: j.Metadata.Name, UID: j.Metadata.UID, ResourceVersion: j.Metadata.ResourceVersion, Labels: j.Metadata.Labels,
		Owner: j.Metadata.owner(), Deleting: j.Metadata.DeletionTimestamp != nil, Suspend: j.Spec.Suspend,
		ActiveDeadlineSeconds: j.Spec.ActiveDeadlineSeconds, BackoffLimit: j.Spec.BackoffLimit,
		Status: JobStatus{Active: j.Status.Active, Succeeded: j.Status.Succeeded, Failed: j.Status.Failed}}
	for _, c := range j.Status.Conditions {
		if c.Status != "True" {
			continue
		}
		switch c.Type {
		case "Complete":
			out.Status.Complete = true
		case "Failed":
			out.Status.FailedCond, out.Status.FailedReason = true, c.Reason
		}
	}
	return out
}

// podSpec renders a scan attempt's Pod: restricted security, no service
// links, the input mounted read-only from the record.
func (r *REST) podSpec(p PodTemplate) any {
	resources := map[string]any{}
	req, lim := map[string]string{}, map[string]string{}
	if p.Resources.CPURequest != "" {
		req["cpu"] = p.Resources.CPURequest
	}
	if p.Resources.MemoryRequest != "" {
		req["memory"] = p.Resources.MemoryRequest
	}
	if p.Resources.MemoryLimit != "" {
		lim["memory"] = p.Resources.MemoryLimit
	}
	if len(req) > 0 {
		resources["requests"] = req
	}
	if len(lim) > 0 {
		resources["limits"] = lim
	}
	return map[string]any{
		"metadata": map[string]any{"labels": p.Labels},
		"spec": map[string]any{
			"restartPolicy":                "Never",
			"serviceAccountName":           p.ServiceAccount,
			"automountServiceAccountToken": true,
			"enableServiceLinks":           false,
			"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"}},
			"containers": []any{map[string]any{
				"name": ContainerName, "image": p.Image, "imagePullPolicy": "IfNotPresent", "args": p.Args,
				"resources": resources,
				"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
					"capabilities": map[string]any{"drop": []string{"ALL"}}},
				"volumeMounts": []any{map[string]any{"name": "input", "mountPath": filepath.Dir(InputPath), "readOnly": true}},
			}},
			"volumes": []any{map[string]any{"name": "input", "configMap": map[string]any{"name": p.InputConfigMap,
				"items": []any{map[string]any{"key": keyInput, "path": filepath.Base(InputPath)}}}}},
		},
	}
}

// CreateJob creates job: one Pod at a time, a replacement only once the
// failed Pod is gone.
func (r *REST) CreateJob(ctx context.Context, job *Job) (*Job, error) {
	in := jobJSON{APIVersion: "batch/v1", Kind: "Job",
		Metadata: objectMeta{Name: job.Name, Namespace: r.Namespace, Labels: job.Labels, OwnerReferences: ownerRefs(job.Owner)}}
	in.Spec.Suspend, in.Spec.Parallelism, in.Spec.Completions = job.Suspend, 1, 1
	in.Spec.BackoffLimit, in.Spec.ActiveDeadlineSeconds, in.Spec.PodReplacementPolicy = job.BackoffLimit, job.ActiveDeadlineSeconds, "Failed"
	tpl := r.podSpec(job.Pod)
	in.Spec.Template = &tpl
	var out jobJSON
	err := r.do(ctx, http.MethodPost, r.path("batch/v1", "jobs", ""), "", in, &out)
	return out.job(), err
}

// GetJob reads name.
func (r *REST) GetJob(ctx context.Context, name string) (*Job, error) {
	var out jobJSON
	err := r.do(ctx, http.MethodGet, r.path("batch/v1", "jobs", name), "", nil, &out)
	return out.job(), err
}

// ResumeJob unsuspends name under resourceVersion: a merge patch carrying
// the resourceVersion is refused when the Job changed.
func (r *REST) ResumeJob(ctx context.Context, name, resourceVersion string, activeDeadlineSeconds int64) (*Job, error) {
	patch := map[string]any{"metadata": map[string]any{"resourceVersion": resourceVersion},
		"spec": map[string]any{"suspend": false, "activeDeadlineSeconds": activeDeadlineSeconds}}
	var out jobJSON
	err := r.do(ctx, http.MethodPatch, r.path("batch/v1", "jobs", name), "application/merge-patch+json", patch, &out)
	return out.job(), err
}

// ShortenJobDeadline sets activeDeadlineSeconds under resourceVersion: a
// merge patch carrying the resourceVersion is refused (ErrConflict) when
// the Job changed. It is a second API call after ResumeJob, so between the
// two the Pods are bounded by the pre-resume value.
func (r *REST) ShortenJobDeadline(ctx context.Context, name, resourceVersion string, activeDeadlineSeconds int64) (*Job, error) {
	patch := map[string]any{"metadata": map[string]any{"resourceVersion": resourceVersion},
		"spec": map[string]any{"activeDeadlineSeconds": activeDeadlineSeconds}}
	var out jobJSON
	err := r.do(ctx, http.MethodPatch, r.path("batch/v1", "jobs", name), "application/merge-patch+json", patch, &out)
	return out.job(), err
}

// DeleteJob deletes name in the foreground if it still has uid.
func (r *REST) DeleteJob(ctx context.Context, name, uid string) error {
	return r.do(ctx, http.MethodDelete, r.path("batch/v1", "jobs", name), "", deleteBody(uid, "Foreground"), nil)
}

// SucceededOutput reads the log of the Job's succeeded Pod: the scan
// container writes only its result to standard output and nothing to
// standard error.
func (r *REST) SucceededOutput(ctx context.Context, jobName, jobUID string, limit int64) ([]byte, error) {
	var pods struct {
		Items []struct {
			Metadata objectMeta `json:"metadata"`
		} `json:"items"`
	}
	q := url.Values{"labelSelector": {"batch.kubernetes.io/controller-uid=" + jobUID}, "fieldSelector": {"status.phase=Succeeded"}}
	if err := r.do(ctx, http.MethodGet, r.path("", "pods", "")+"?"+q.Encode(), "", nil, &pods); err != nil {
		return nil, err
	}
	if len(pods.Items) != 1 {
		return nil, fmt.Errorf("job %s has %d succeeded pods: %w", jobName, len(pods.Items), ErrNotFound)
	}
	q = url.Values{"container": {ContainerName}, "limitBytes": {fmt.Sprint(limit)}}
	body, status, err := r.raw(ctx, http.MethodGet, r.path("", "pods", pods.Items[0].Metadata.Name)+"/log?"+q.Encode(), "", nil, limit)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError(status, body, "read the scan output")
	}
	return body, nil
}

func (r *REST) raw(ctx context.Context, method, path, contentType string, in any, limit int64) ([]byte, int, error) {
	token, err := os.ReadFile(r.TokenFile)
	if err != nil {
		return nil, 0, fmt.Errorf("read the ServiceAccount token: %w", err)
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.Server+path, body)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	if in != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(out)) > limit {
		return nil, 0, fmt.Errorf("%s %s: the response is larger than %d bytes", method, path, limit)
	}
	return out, resp.StatusCode, nil
}

func (r *REST) do(ctx context.Context, method, path, contentType string, in, out any) error {
	body, status, err := r.raw(ctx, method, path, contentType, in, maxResponseBytes)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		return statusError(status, body, method+" "+path)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return nil
}

// statusError maps an API status to the Cluster errors.
func statusError(code int, body []byte, what string) error {
	var st struct {
		Reason  string `json:"reason"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &st)
	msg := st.Message
	if len(msg) > 256 {
		msg = msg[:256]
	}
	switch {
	case code == http.StatusNotFound:
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	case code == http.StatusConflict && st.Reason == "AlreadyExists":
		return fmt.Errorf("%s: %w", what, ErrAlreadyExists)
	case code == http.StatusConflict:
		return fmt.Errorf("%s: %s: %w", what, msg, ErrConflict)
	}
	return fmt.Errorf("%s: HTTP %d %s: %s", what, code, st.Reason, msg)
}
