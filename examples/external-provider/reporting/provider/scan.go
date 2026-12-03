package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"example.com/konstapel-reporting/scan"
	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// maxScanInputBytes bounds the scan input a scan Job reads: the record
// holding it is a ConfigMap of at most 1 MiB.
const maxScanInputBytes = 1 << 20

// ScanWorkerService is the source worker serving scans as well: collection
// from p, and CAPABILITY_SCAN through scanner, which runs each logical
// scan as a Job (package scan). Staged collection results and scan
// results are served side by side.
func ScanWorkerService(implementation string, p *Provider, scanner *scan.Scanner) Service {
	d := Describe(RoleWorker, implementation)
	d.Capabilities = append(d.Capabilities, providerv1.Capability_CAPABILITY_SCAN)
	return Service{Description: d, Handlers: providerkit.Handlers{Collector: p, Scanner: scanner, Results: results{p: p, scan: scanner}}}
}

// ScanConfig is the scanner configuration of this provider: its contract,
// payload version and limits, and the scan Pod the administrator
// configured. Nothing in it comes from a scan input.
func ScanConfig(cluster scan.Cluster, pod scan.PodTemplate) scan.Config {
	d := Describe(RoleWorker, "")
	return scan.Config{Cluster: cluster, Contract: d.GetProvider(), PayloadVersion: PayloadVersion, Limits: d.GetLimits(), Pod: pod,
		Handoff: Handoff, Retention: ScanRetention}
}

// ScanRetention is how long a finished scan's record outlives its deadline
// and handoff window.
const ScanRetention = 24 * time.Hour

type results struct {
	p    *Provider
	scan *scan.Scanner
}

func (r results) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	if scan.IsResult(id) {
		return r.scan.Result(ctx, id)
	}
	return r.p.Result(ctx, id)
}

func (r results) Release(ctx context.Context, id string) error {
	if scan.IsResult(id) {
		return r.scan.Release(ctx, id)
	}
	return r.p.Release(ctx, id)
}

// RunScanJob is one scan attempt, the scan Job's Pod: it reads the scan
// input at inputPath, checks it as scan input version 1, reads source for
// the input's expected subject-check pairs as Collect does, and writes the
// CollectionResult to out. It writes nothing else to out; a failure is an
// error and a non-zero exit, which the Job retries within its attempt
// bound.
func RunScanJob(ctx context.Context, source ObjectSource, inputPath string, out io.Writer) error {
	f, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("read the scan input: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxScanInputBytes+1))
	if err != nil {
		return fmt.Errorf("read the scan input: %w", err)
	}
	if len(data) > maxScanInputBytes {
		return errors.New("the scan input is larger than its record can hold")
	}
	in, err := providerkit.ParseScanInput(data, Describe(RoleWorker, "").GetLimits().GetMaxSubjects())
	if err != nil {
		return err
	}
	if in.Provider.Name != Name || in.Provider.Version != ContractVersion {
		return fmt.Errorf("the scan input is for %s/v%d, not %s/v%d", in.Provider.Name, in.Provider.Version, Name, ContractVersion)
	}
	result, err := New(source).CollectResult(ctx, in.Scope(), in.Inventory())
	if err != nil {
		return err
	}
	_, err = out.Write(append(result, '\n'))
	return err
}
