package scan_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"example.com/konstapel-reporting/host"
	"example.com/konstapel-reporting/provider"
	"example.com/konstapel-reporting/scan"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
	"github.com/backend-bunny/Konstapel/pkg/providerkit/conformance"
)

// jobWork is the conformance suite's view of the scan worker's Jobs in a
// fake cluster: it plays the Job controller and kubelet as the worker's
// own tests do, and runs each succeeding attempt as the scan Pod would,
// with provider.RunScanJob over the synthetic source and the input the
// operation's record holds.
type jobWork struct {
	f   *fakeCluster
	dir string

	mu      sync.Mutex
	bounds  map[string]time.Time
	resumed map[string]time.Time
}

// boundingCluster records, as the Job controller sets it on resume, the
// latest time each Job may run: the resume plus its
// activeDeadlineSeconds.
type boundingCluster struct {
	*fakeCluster
	w *jobWork
}

func (b boundingCluster) ResumeJob(ctx context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	job, err := b.fakeCluster.ResumeJob(ctx, name, rv, deadline)
	if err == nil {
		b.w.setBound(name, deadline)
	}
	return job, err
}

// ShortenJobDeadline moves the bound: the Job controller counts the new
// activeDeadlineSeconds from the resume, which is already behind.
func (b boundingCluster) ShortenJobDeadline(ctx context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	job, err := b.fakeCluster.ShortenJobDeadline(ctx, name, rv, deadline)
	if err == nil {
		b.w.mu.Lock()
		b.w.bounds[name] = b.w.resumed[name].Add(time.Duration(deadline) * time.Second)
		b.w.mu.Unlock()
	}
	return job, err
}

// setBound notes the resume (when its request was applied, taken as the
// moment it returned) and the bound it set.
func (w *jobWork) setBound(name string, deadline int64) {
	at := time.Now()
	w.mu.Lock()
	w.resumed[name] = at
	w.bounds[name] = at.Add(time.Duration(deadline) * time.Second)
	w.mu.Unlock()
}

func (w *jobWork) Scans(context.Context) (int, error) { return w.f.totalCreated(), nil }

func (w *jobWork) Running(_ context.Context, id string) (bool, error) {
	job := w.f.job(id)
	return job != nil && job.Status.Active > 0, nil
}

func (w *jobWork) Bound(_ context.Context, id string) (time.Time, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.bounds[id], nil
}

func (w *jobWork) active(id string) error {
	if job := w.f.job(id); job == nil || job.Status.Active == 0 {
		return fmt.Errorf("operation %s has no running attempt", id)
	}
	return nil
}

// Succeed runs the attempt as the scan Pod does and completes the Job
// with the Pod's output.
func (w *jobWork) Succeed(ctx context.Context, id string) error {
	if err := w.active(id); err != nil {
		return err
	}
	w.f.mu.Lock()
	cm, ok := w.f.cms[id]
	var input string
	if ok {
		input = cm.Data["input.json"]
	}
	w.f.mu.Unlock()
	if !ok {
		return errors.New("no record of operation " + id)
	}
	path := filepath.Join(w.dir, id+".json")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		return err
	}
	var out bytes.Buffer
	if err := provider.RunScanJob(ctx, provider.Source(), path, &out); err != nil {
		return err
	}
	w.f.succeed(id, out.Bytes())
	return nil
}

func (w *jobWork) FailAttempt(_ context.Context, id string) error {
	if err := w.active(id); err != nil {
		return err
	}
	w.f.failAttempt(id)
	return nil
}

func (w *jobWork) Stop(_ context.Context, id string) error {
	w.f.podsGone(id)
	return nil
}

// scanCase is the reference scan worker's conformance case: the source
// worker serving scans through package scan over a fake cluster, scanning
// team-a (labeled) and team-c (absent from the source). team-b is in the
// source but outside the input, so nothing about it may reach a result.
func scanCase(t *testing.T) conformance.Scan {
	t.Helper()
	desc := provider.ScanWorkerService(release, provider.New(provider.Source()), nil).Description
	in := &providerkit.ScanInput{Version: providerkit.ScanInputVersion, Provider: providerkit.ScanContract{Name: provider.Name, Version: provider.ContractVersion},
		Content: []string{providerkit.Digest([]byte("quickstart"))}, Checks: []string{host.Check}, Cluster: host.Scope().GetCluster(),
		Limits: providerkit.ScanLimits{MaxAttempts: 3, TimeoutSeconds: 3600}}
	var outside []*providerv1.InventorySubject
	for _, s := range host.Inventory().GetSubjects() {
		if s.GetName() == "team-b" {
			outside = append(outside, s)
			continue
		}
		in.Subjects = append(in.Subjects, providerkit.ScanSubject{UID: s.GetUid(), NamespaceUID: s.GetNamespaceUid(), Resource: s.GetResource(),
			Name: s.GetName(), Revision: s.GetRevision(), Checks: s.GetChecks()})
	}
	return conformance.Scan{
		Expect: providerkit.Compatibility{Provider: provider.Name, ContractVersion: provider.ContractVersion,
			PayloadVersion: provider.PayloadVersion, EvaluatorVersion: provider.EvaluatorVersion,
			Capabilities: []providerv1.Capability{providerv1.Capability_CAPABILITY_COLLECT, providerv1.Capability_CAPABILITY_SCAN}},
		Target: conformance.KitScan(desc, func() (providerkit.Handlers, conformance.Work) {
			w := &jobWork{f: newFakeCluster(), dir: t.TempDir(), bounds: map[string]time.Time{}, resumed: map[string]time.Time{}}
			cfg := provider.ScanConfig(boundingCluster{fakeCluster: w.f, w: w},
				scan.PodTemplate{Image: scanImage, ServiceAccount: "ref-scan", Labels: map[string]string{"app.kubernetes.io/component": "scan"}})
			sc, err := scan.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			return provider.ScanWorkerService(release, provider.New(provider.Source()), sc).Handlers, w
		}),
		Input:   in,
		Outside: outside,
		Timeout: 5 * time.Second,
	}
}

// TestReferenceScanWorkerConforms runs the scan section of the reusable
// conformance suite against the reference scan worker, as a provider
// author runs it against theirs.
func TestReferenceScanWorkerConforms(t *testing.T) {
	conformance.RunScan(t, scanCase(t))
}

// TestScanConformanceCatchesBrokenReferenceWorkers breaks the reference
// scan worker once per mutation of the scan catalogue and requires the
// suite to report each break.
func TestScanConformanceCatchesBrokenReferenceWorkers(t *testing.T) {
	conformance.RunScanMutations(t, scanCase(t))
}
