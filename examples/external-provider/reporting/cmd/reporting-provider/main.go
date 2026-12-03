// Command reporting-provider serves the synthetic example-reporting
// provider over mutual TLS until interrupted.
//
// By default it is the quickstart's single process over the in-memory
// source. The reference chart runs it twice, with separate identities:
// -role worker reads Namespaces from the Kubernetes API (-source
// kubernetes) and only collects, and -role evaluator only evaluates. The
// host calls each at its own registered endpoint. Both report the release
// digest the chart passes as -implementation.
//
// With -scan the worker also serves scans: each logical scan runs as a
// Job in -scan-namespace, of the image -scan-image under the ServiceAccount
// -scan-service-account, all from the deployment's configuration. That
// Job's Pod runs this binary as -role scan-job.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"

	"example.com/konstapel-reporting/certs"
	"example.com/konstapel-reporting/provider"
	"example.com/konstapel-reporting/scan"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// scanImagePattern is an image pinned by digest.
var scanImagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*[a-z0-9]@sha256:[0-9a-f]{64}$`)

func main() {
	listen := flag.String("listen", "127.0.0.1:18443", "protocol (mutual TLS) address")
	health := flag.String("health-listen", "127.0.0.1:18444", "plain-HTTP probe address; empty disables probes")
	tlsDir := flag.String("tls-dir", "", "directory holding tls.crt, tls.key and ca.crt")
	hosts := flag.String("authorized-hosts", certs.HostName, "comma-separated client identities (exact DNS SANs) allowed to call")
	roleName := flag.String("role", string(provider.RoleCombined), "combined (the quickstart), worker or evaluator")
	sourceName := flag.String("source", "synthetic", "combined and worker: synthetic (in memory) or kubernetes (Namespaces, with the Pod's ServiceAccount)")
	implementation := flag.String("implementation", "", "worker and evaluator: the release digest (sha256:...) to report, the one the registration expects")
	scanJobs := flag.Bool("scan", false, "worker: also serve scans, one Job per logical scan (needs -scan-namespace, -scan-image and -scan-service-account)")
	scanNamespace := flag.String("scan-namespace", "", "worker with -scan: the provider namespace holding operation records and scan Jobs")
	scanImage := flag.String("scan-image", "", "worker with -scan: the scan Pods' image, by digest (repository@sha256:...)")
	scanAccount := flag.String("scan-service-account", "", "worker with -scan: the scan Pods' ServiceAccount, the only identity that reads the source for a scan")
	scanLabels := flag.String("scan-pod-labels", "", "worker with -scan: comma-separated key=value labels of scan Pods, for the deployment's NetworkPolicy")
	scanInput := flag.String("scan-input", scan.InputPath, "scan-job: the mounted scan input")
	flag.Parse()
	logger := log.New(os.Stderr, "reporting-provider: ", log.LstdFlags)
	usage := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "reporting-provider: "+format+"\n", args...)
		os.Exit(2)
	}
	role, err := provider.ParseRole(*roleName)
	if err != nil {
		usage("%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if role == provider.RoleScanJob {
		// One scan attempt: the result goes to standard output, and only
		// the result.
		source, err := provider.InCluster()
		if err != nil {
			logger.Fatal(err)
		}
		if err := provider.RunScanJob(ctx, source, *scanInput, os.Stdout); err != nil {
			logger.Fatal(err)
		}
		return
	}
	if *tlsDir == "" {
		usage("-tls-dir is required")
	}
	if *scanJobs && role != provider.RoleWorker {
		usage("-scan is for -role worker")
	}
	if role != provider.RoleCombined && !provider.ValidRelease(*implementation) {
		usage("-role %s needs -implementation sha256:<64 lowercase hex>, the release digest", role)
	}
	if role == provider.RoleCombined && *implementation != "" {
		usage("-implementation is for -role worker and evaluator")
	}
	if role == provider.RoleEvaluator && *sourceName != "synthetic" {
		usage("the evaluator reads no source; -source is for -role combined and worker")
	}

	cfg := provider.Config{TLS: providerkit.SecretFiles(*tlsDir), AuthorizedHosts: strings.Split(*hosts, ","), Log: logger.Printf}

	var service provider.Service
	switch role {
	case provider.RoleEvaluator:
		service = provider.EvaluatorService(*implementation)
	default:
		var source provider.ObjectSource
		switch *sourceName {
		case "synthetic":
			source = provider.Source()
		case "kubernetes":
			if source, err = provider.InCluster(); err != nil {
				logger.Fatal(err)
			}
		default:
			usage("-source %q is not synthetic or kubernetes", *sourceName)
		}
		p := provider.New(source)
		if role == provider.RoleCombined {
			service = provider.CombinedService(p)
			break
		}
		if !*scanJobs {
			service = provider.WorkerService(*implementation, p)
			break
		}
		if !scanImagePattern.MatchString(*scanImage) || *scanNamespace == "" || *scanAccount == "" {
			usage("-scan needs -scan-namespace, -scan-service-account and -scan-image repository@sha256:<64 lowercase hex>")
		}
		labels := map[string]string{}
		for _, kv := range strings.Split(*scanLabels, ",") {
			if kv == "" {
				continue
			}
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				usage("-scan-pod-labels %q is not key=value[,key=value]", *scanLabels)
			}
			labels[k] = v
		}
		cluster, err := scan.InCluster(*scanNamespace)
		if err != nil {
			logger.Fatal(err)
		}
		scanner, err := scan.New(provider.ScanConfig(cluster, scan.PodTemplate{Image: *scanImage, ServiceAccount: *scanAccount, Labels: labels,
			Resources: scan.Resources{CPURequest: "10m", MemoryRequest: "32Mi", MemoryLimit: "128Mi"}}))
		if err != nil {
			logger.Fatal(err)
		}
		service = provider.ScanWorkerService(*implementation, p, scanner)
	}

	if cfg.Listener, err = net.Listen("tcp", *listen); err != nil {
		logger.Fatal(err)
	}
	if *health != "" {
		if cfg.Health, err = net.Listen("tcp", *health); err != nil {
			logger.Fatal(err)
		}
	}
	if err := provider.Serve(ctx, service, cfg); err != nil {
		logger.Fatal(err)
	}
}
