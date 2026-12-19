package usercmd

// `konstapel status` (add-kubectl-plugin 2.1): bounded, read-only views of
// recorded Kubernetes status with the caller's credentials.
//
//	konstapel status [--kubeconfig F] [--context C] [--request-timeout D]
//	konstapel status binding NAME [flags]
//	konstapel status run NAME [flags]
//
// The overview lists ComplianceBindings (one paged list, nothing else). The
// binding view gets the named binding and only the runs its status
// references (status.assessment.latestRun and
// status.assessment.current.basis.run), each by name, and verifies the run
// UID and binding identity. The run view gets only the named run. Every
// request is a get or a list of a cluster-scoped Konstapel resource: no
// discovery, no write, no Secret, no provider, scanner or download service
// and no assessment request.
//
// read returns a StatusObservation: the objects as read, the read time and
// every read error. It does not interpret evidence. status_report.go builds
// the text and JSON report from it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/backend-bunny/Konstapel/internal/preview"
	"net"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

const statusUsage = `usage: konstapel status [binding NAME | run NAME] [flags]

Views:
  status               list the ComplianceBindings and their recorded status
  status binding NAME  read one ComplianceBinding and the runs that its
                       status references (latest run, current basis run)
  status run NAME      read one AssessmentRun

Flags: --kubeconfig, --context, --request-timeout, --format text|json,
--verbose (text only).

Status reads recorded status with the caller's credentials. It sends only get
and list requests for cluster-scoped resources: list compliancebindings
(overview), get compliancebindings and get assessmentruns (named views). It
never writes, starts an assessment, contacts a provider or downloads
evidence. The compact text report is the default. --verbose writes the full
diagnostic text. --format json writes the versioned report (kind
KonstapelStatusReport) and nothing else on standard output. --verbose does not
change the JSON.
Exit status 0 means that every required read succeeded; it is not a
compliance verdict. Exit status 1 means invalid input, a failed read or a
failed write of the report.`

// statusListChunk is the page size of the overview list.
const statusListChunk = 500

// StatusView is the query a status command runs.
type StatusView string

const (
	// StatusOverview lists the ComplianceBindings.
	StatusOverview StatusView = "overview"
	// StatusBinding reads one binding and the runs its status references.
	StatusBinding StatusView = "binding"
	// StatusRun reads one AssessmentRun.
	StatusRun StatusView = "run"
)

// RunRole is the binding status field that references a run.
type RunRole string

const (
	// RoleLatestRun is status.assessment.latestRun.
	RoleLatestRun RunRole = "latestRun"
	// RoleCurrentBasis is status.assessment.current.basis.run.
	RoleCurrentBasis RunRole = "currentBasis"
)

// ReadErrorReason classifies a failed or unverified read.
type ReadErrorReason string

const (
	ReadForbidden    ReadErrorReason = "Forbidden"
	ReadNotFound     ReadErrorReason = "NotFound"
	ReadUnauthorized ReadErrorReason = "Unauthorized"
	ReadTimeout      ReadErrorReason = "Timeout"
	// ReadReplaced: the run name resolves to a UID other than the
	// recorded reference (the run was deleted and created again).
	ReadReplaced ReadErrorReason = "Replaced"
	// ReadOtherBinding: the referenced run records another binding (name,
	// or UID of an earlier binding of the same name).
	ReadOtherBinding ReadErrorReason = "OtherBinding"
	// ReadUnverifiable: the recorded reference has no name or no UID, so
	// it is not followed.
	ReadUnverifiable ReadErrorReason = "Unverifiable"
	ReadFailed       ReadErrorReason = "Failed"
)

// ReadError is one required read that failed or that the command could not
// verify. It is never an empty or healthy state.
type ReadError struct {
	Reason ReadErrorReason
	// Kind is ComplianceBinding or AssessmentRun.
	Kind string
	// Name is the requested object; empty for the overview list.
	Name string
	// Verb is the request, get or list; empty when no request was sent.
	Verb string
	// Roles are the binding status fields of a referenced run.
	Roles   []RunRole
	Message string
}

func (e ReadError) Error() string {
	what := e.Kind
	if e.Name != "" {
		what += " " + e.Name
	}
	if e.Verb != "" {
		what = e.Verb + " " + what
	}
	if len(e.Roles) > 0 {
		what += " (" + joinRoles(e.Roles) + ")"
	}
	return fmt.Sprintf("%s: %s: %s", e.Reason, what, e.Message)
}

func joinRoles(roles []RunRole) string {
	parts := make([]string, len(roles))
	for i, role := range roles {
		parts[i] = string(role)
	}
	return strings.Join(parts, ", ")
}

// RunObservation is one run of a status view.
type RunObservation struct {
	// Roles are the binding status fields that reference the run, in
	// field order; empty in the run view.
	Roles []RunRole
	// Ref is the recorded reference (binding view) or the requested name
	// (run view, without a UID).
	Ref v1alpha1.RunReference
	// Run is the object as read. It is nil when the read failed or the
	// name resolves to another run or binding: a replacement is never
	// shown as the referenced run.
	Run *v1alpha1.AssessmentRun
}

// StatusObservation is the bounded result of one status query. It is not
// an atomic snapshot: each object is as the API server returned it at its
// own read.
type StatusObservation struct {
	View StatusView
	// Name is the requested binding or run; empty for the overview.
	Name string
	// ReadAt is the query clock when the reads started.
	ReadAt time.Time
	// Bindings are the listed bindings in name order (overview) or the
	// named binding (binding view).
	Bindings []v1alpha1.ComplianceBinding
	// Runs are the referenced runs (binding view) or the named run (run
	// view).
	Runs   []RunObservation
	Errors []ReadError
}

// Complete is true when every required read succeeded and verified.
func (o *StatusObservation) Complete() bool { return len(o.Errors) == 0 }

// statusCmd holds the parsed flags of one status command.
type statusCmd struct {
	kubeconfig, context string
	requestTimeout      time.Duration
	format              string
	verbose             bool
	now                 func() time.Time
	// newReader gives a reader only: the command has no write path.
	newReader func() (client.Reader, error)
}

// Status runs `konstapel status` and returns its exit status: 0 when every
// required read succeeded, 1 for invalid input, a failed or unverified
// read, or an output error.
func Status(ctx context.Context, env Env, args []string) int {
	name := env.invocation()
	if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(env.Stderr, named(statusUsage, name, "status"))
		return 0
	}
	s := &statusCmd{now: env.Now}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	s.defineFlags(fs)
	fs.Usage = func() { fmt.Fprintln(env.Stderr, named(statusUsage, name, "status")) }
	pos, err := positionals(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return 1
	}
	view, target, err := statusQuery(pos)
	if err == nil && s.requestTimeout <= 0 {
		err = errors.New("--request-timeout must be positive")
	}
	if err == nil && s.format != "text" && s.format != "json" {
		err = fmt.Errorf("--format must be text or json, not %q", s.format)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "%v\n%s\n", err, named(statusUsage, name, "status"))
		return 1
	}
	return s.run(ctx, env, view, target)
}

// defineFlags defines the status flags on fs.
func (s *statusCmd) defineFlags(fs *flag.FlagSet) {
	fs.StringVar(&s.kubeconfig, "kubeconfig", "", "kubeconfig file (default: KUBECONFIG or ~/.kube/config)")
	fs.StringVar(&s.context, "context", "", "kubeconfig context (default: the current context)")
	fs.DurationVar(&s.requestTimeout, "request-timeout", 30*time.Second, "timeout of each Kubernetes API request")
	fs.StringVar(&s.format, "format", "text", "output format: text or json")
	fs.BoolVar(&s.verbose, "verbose", false, "text only: show identities, generations, times and full diagnostics")
}

// statusQuery selects the view from the positional arguments.
func statusQuery(pos []string) (StatusView, string, error) {
	switch {
	case len(pos) == 0:
		return StatusOverview, "", nil
	case len(pos) == 2 && (pos[0] == string(StatusBinding) || pos[0] == string(StatusRun)) && pos[1] != "":
		return StatusView(pos[0]), pos[1], nil
	case len(pos) == 1 && (pos[0] == string(StatusBinding) || pos[0] == string(StatusRun)):
		return "", "", fmt.Errorf("status %s needs a NAME", pos[0])
	}
	return "", "", fmt.Errorf("unexpected arguments %q", pos)
}

func (s *statusCmd) run(ctx context.Context, env Env, view StatusView, target string) int {
	if s.newReader == nil {
		s.newReader = s.kubeReader
	}
	r, err := s.newReader()
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return 1
	}
	return report(env, s.read(ctx, r, view, target), s.format, s.verbose)
}

// report writes the observation and returns the exit status.
func report(env Env, o *StatusObservation, format string, verbose bool) int {
	rep := buildStatusReport(o)
	var err error
	if format == "json" {
		err = writeStatusJSON(env.Stdout, rep)
	} else {
		err = writeStatusText(env.Stdout, rep, verbose)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "writing the status: %v\n", err)
		return 1
	}
	if !o.Complete() {
		fmt.Fprintf(env.Stderr, "status is incomplete: %d required reads failed or were not verified\n", len(o.Errors))
		return 1
	}
	return 0
}

// kubeReader is the caller's client for the two status resources. See
// NewStatusReader.
func (s *statusCmd) kubeReader() (client.Reader, error) {
	return NewStatusReader(s.kubeconfig, s.context, s.requestTimeout, "konstapel-status")
}

// NewStatusReader is the client of the status command for the two status
// resources, ComplianceBindings and AssessmentRuns, with the caller's
// kubeconfig (path, else KUBECONFIG, else ~/.kube/config) and context
// (empty: the current context). timeout bounds each request. Its fixed REST
// mapping sends no discovery request. Like preview, it reads only a
// kubeconfig the caller selects and never falls back to in-cluster
// ServiceAccount credentials (design decision 2); evidence keeps its
// existing client-go loading (decision 6). The completion of status names
// in internal/cli uses the same client, so it selects the same identity as
// the command.
func NewStatusReader(kubeconfig, kubeContext string, timeout time.Duration, userAgent string) (client.Reader, error) {
	cfg, _, err := preview.RESTConfig(kubeconfig, kubeContext)
	if err != nil {
		return nil, fmt.Errorf("%w (select one with --kubeconfig or KUBECONFIG, and a context with --context)", err)
	}
	cfg.Timeout, cfg.UserAgent = timeout, userAgent
	sch := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(sch); err != nil {
		return nil, err
	}
	mapper := meta.NewDefaultRESTMapper(nil)
	for _, kind := range []string{"ComplianceBinding", "AssessmentRun"} {
		mapper.Add(v1alpha1.GroupVersion.WithKind(kind), meta.RESTScopeRoot)
	}
	return client.New(cfg, client.Options{Scheme: sch, Mapper: mapper})
}

// read runs one bounded query. Each request has its own deadline of
// --request-timeout. A failed read is recorded and the available
// authorized information is kept.
func (s *statusCmd) read(ctx context.Context, r client.Reader, view StatusView, target string) *StatusObservation {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	o := &StatusObservation{View: view, Name: target, ReadAt: now().UTC()}
	switch view {
	case StatusOverview:
		s.listBindings(ctx, r, o)
	case StatusBinding:
		b := &v1alpha1.ComplianceBinding{}
		if err := s.get(ctx, r, target, b); err != nil {
			o.Errors = append(o.Errors, readError("ComplianceBinding", target, "get", nil, err))
			return o
		}
		b.ManagedFields = nil
		o.Bindings = []v1alpha1.ComplianceBinding{*b}
		s.referencedRuns(ctx, r, b, o)
	case StatusRun:
		run := &v1alpha1.AssessmentRun{}
		ob := RunObservation{Ref: v1alpha1.RunReference{Name: target}}
		if err := s.get(ctx, r, target, run); err != nil {
			o.Errors = append(o.Errors, readError("AssessmentRun", target, "get", nil, err))
		} else {
			run.ManagedFields = nil
			ob.Run = run
		}
		o.Runs = []RunObservation{ob}
	}
	return o
}

func (s *statusCmd) get(ctx context.Context, r client.Reader, name string, obj client.Object) error {
	ctx, cancel := context.WithTimeout(ctx, s.requestTimeout)
	defer cancel()
	return r.Get(ctx, client.ObjectKey{Name: name}, obj)
}

// listBindings lists every binding in pages of statusListChunk. A failed
// page keeps the bindings already listed and records the error, so the
// observation is incomplete and never a shorter healthy list.
func (s *statusCmd) listBindings(ctx context.Context, r client.Reader, o *StatusObservation) {
	cont := ""
	for {
		list := &v1alpha1.ComplianceBindingList{}
		rctx, cancel := context.WithTimeout(ctx, s.requestTimeout)
		err := r.List(rctx, list, client.Limit(statusListChunk), client.Continue(cont))
		cancel()
		if err != nil {
			o.Errors = append(o.Errors, readError("ComplianceBinding", "", "list", nil, err))
			break
		}
		for i := range list.Items {
			list.Items[i].ManagedFields = nil
		}
		o.Bindings = append(o.Bindings, list.Items...)
		if cont = list.Continue; cont == "" {
			break
		}
	}
	slices.SortFunc(o.Bindings, func(a, b v1alpha1.ComplianceBinding) int { return strings.Compare(a.Name, b.Name) })
}

// referencedRuns gets the latest run and the current basis run that the
// binding's status records, deduplicated: identical references are read and
// shown once; references to one name with different UIDs share one get and
// are verified separately. No other run is read, and no reference is
// inferred from run names or creation order.
func (s *statusCmd) referencedRuns(ctx context.Context, r client.Reader, b *v1alpha1.ComplianceBinding, o *StatusObservation) {
	a := b.Status.Assessment
	if a == nil {
		return
	}
	var refs []RunObservation
	add := func(ref *v1alpha1.RunReference, role RunRole) {
		if ref == nil {
			return
		}
		for i := range refs {
			if refs[i].Ref == *ref {
				refs[i].Roles = append(refs[i].Roles, role)
				return
			}
		}
		refs = append(refs, RunObservation{Roles: []RunRole{role}, Ref: *ref})
	}
	add(a.LatestRun, RoleLatestRun)
	if a.Current != nil && a.Current.Basis != nil {
		add(a.Current.Basis.Run, RoleCurrentBasis)
	}
	type got struct {
		run *v1alpha1.AssessmentRun
		err error
	}
	reads := map[string]got{}
	for i := range refs {
		ref := &refs[i]
		if ref.Ref.Name == "" || ref.Ref.UID == "" {
			o.Errors = append(o.Errors, ReadError{Reason: ReadUnverifiable, Kind: "AssessmentRun", Name: ref.Ref.Name, Roles: ref.Roles,
				Message: "the binding status records a run reference without a name or a UID; it is not followed"})
			continue
		}
		g, ok := reads[ref.Ref.Name]
		if !ok {
			run := &v1alpha1.AssessmentRun{}
			if err := s.get(ctx, r, ref.Ref.Name, run); err != nil {
				g = got{err: err}
			} else {
				run.ManagedFields = nil
				g = got{run: run}
			}
			reads[ref.Ref.Name] = g
		}
		if g.err != nil {
			o.Errors = append(o.Errors, readError("AssessmentRun", ref.Ref.Name, "get", ref.Roles, g.err))
			continue
		}
		if e := verifyRun(b, ref, g.run); e != nil {
			o.Errors = append(o.Errors, *e)
			continue
		}
		ref.Run = g.run
	}
	o.Runs = refs
}

// verifyRun checks that the run read under a recorded reference is that
// run (same UID) and belongs to this binding object.
func verifyRun(b *v1alpha1.ComplianceBinding, ref *RunObservation, run *v1alpha1.AssessmentRun) *ReadError {
	e := &ReadError{Kind: "AssessmentRun", Name: ref.Ref.Name, Verb: "get", Roles: ref.Roles}
	switch {
	case string(run.UID) != ref.Ref.UID:
		e.Reason = ReadReplaced
		e.Message = fmt.Sprintf("the name resolves to UID %s, not the recorded UID %s: the referenced run was deleted and this is another run", run.UID, ref.Ref.UID)
	case run.Spec.BindingRef.Name != b.Name:
		e.Reason = ReadOtherBinding
		e.Message = fmt.Sprintf("the run assesses binding %q, not %q", run.Spec.BindingRef.Name, b.Name)
	case run.Status.Binding != nil && (run.Status.Binding.Name != b.Name || run.Status.Binding.UID != string(b.UID)):
		e.Reason = ReadOtherBinding
		e.Message = fmt.Sprintf("the run resolved binding %s (UID %s), not this binding (UID %s): it belongs to an earlier binding of the same name", run.Status.Binding.Name, run.Status.Binding.UID, b.UID)
	default:
		return nil
	}
	return e
}

// readError classifies a Kubernetes API error. Forbidden, NotFound and
// timeouts stay explicit; the command never retries with other credentials.
func readError(kind, name, verb string, roles []RunRole, err error) ReadError {
	e := ReadError{Reason: ReadFailed, Kind: kind, Name: name, Verb: verb, Roles: roles, Message: err.Error()}
	resource := strings.ToLower(kind) + "s"
	switch {
	case apierrors.IsForbidden(err):
		e.Reason = ReadForbidden
		e.Message = fmt.Sprintf("this needs %s on %s (group %s, cluster scope): %v", verb, resource, v1alpha1.GroupVersion.Group, err)
	case apierrors.IsNotFound(err):
		e.Reason = ReadNotFound
		e.Message = fmt.Sprintf("not found in this cluster (check --context): %v", err)
	case apierrors.IsUnauthorized(err):
		e.Reason = ReadUnauthorized
		e.Message = fmt.Sprintf("the kubeconfig credentials were not accepted: %v", err)
	case isTimeout(err):
		e.Reason = ReadTimeout
		e.Message = fmt.Sprintf("no answer within --request-timeout: %v", err)
	}
	return e
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) ||
		(errors.As(err, &ne) && ne.Timeout())
}
