// Package scan is the example provider's synthetic scan worker
// (add-external-assessment-providers design Decision 4 and 7): it serves
// CAPABILITY_SCAN by running one disposable Kubernetes Job per logical
// scan, and keeps every operation's state durably in the provider's own
// namespace, so neither a lost Start response, a concurrent retry nor a
// change of the provider replica or the host's leader starts a second
// logical scan.
//
// # Durable state
//
// A logical scan is the ScanKey without its input digest: run UID,
// registration UID and registration revision. Its operation ID is derived
// from those (OperationID), and its record is a ConfigMap of that name in
// the provider namespace, holding the key, the input bytes, the frozen
// deadline and attempt bound, and the operation's state and result
// reference. A ConfigMap, rather than a custom resource or a Lease: it
// needs no CRD and no cluster-scoped installation, its create is atomic
// (the first Start wins, every other gets the same record), its updates
// carry a resourceVersion precondition, the Job mounts the input from it
// without any API permission, and deleting it deletes the Job and staged
// result it owns. The scanner holds no state in memory and elects no
// leader: every replica reconciles the record against the Job on each
// Start, Get and Cancel, and a lost update is re-read and re-applied.
//
// A repeated key with the same input digest returns the recorded
// operation, whatever deadline it carries: the recorded deadline is never
// extended. A key with another input digest is OPERATION_CONFLICT.
//
// # The Job
//
// Every attempt runs the provider's own image with fixed arguments under
// the scan ServiceAccount the provider is configured with; nothing about
// the Pod comes from the input, which only reaches it as a mounted file.
// The Job's backoffLimit is the input's maxAttempts minus one and its
// activeDeadlineSeconds the time left until the frozen deadline (at most
// the input's timeout from Start), so the timeout is the total budget of every
// attempt. A replacement Pod starts only once the failed one is gone.
//
// The Job controller counts activeDeadlineSeconds from the resume, so the
// scanner measures the time left again once the resume returned and
// shortens the bound to it (or fails the operation if less than one whole
// second is left, since activeDeadlineSeconds cannot express less): the
// Job never runs past the frozen deadline, whatever the resume took.
//
// Two windows remain, both inherent to the Kubernetes API. Shortening is a
// second API call, so between the resume and the shorten the Pod is bounded
// only by the pre-resume value. And the deadline-passed path deletes the
// Job in the foreground, so its Pod keeps running until the deletion
// completes; the operation is recorded failed before that.
//
// The Job is created suspended. Only a replica that then moves the record
// from Pending to Running resumes it, and Cancel moves the record to
// Canceling first, so a Start racing a Cancel never leaves a Pod running
// behind an operation reported canceled. A Job found suspended under a
// Running record (its creator stopped in between) is resumed by whichever
// replica sees it. A Job that disappears without the provider deleting it
// leaves the operation Uncertain; it is never recreated.
//
// # Results and cancellation
//
// The Job writes its CollectionResult to standard output. When the Job
// completes, the scanner reads the succeeded Pod's output, checks it, and
// stages it as an immutable ConfigMap owned by the record. Acknowledge
// releases it and deletes the Job; an unacknowledged result expires after
// the handoff window. Cancel is idempotent: it deletes the Job in the
// foreground and reports Canceled only once the Job and its Pods are gone;
// a terminal operation is returned unchanged. The scanner cannot know
// whether the host's registration is disabled, and it does not need to:
// Get and Cancel serve every recorded operation.
package scan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	providerv1 "github.com/backend-bunny/Konstapel/pkg/providerapi/v1"
	"github.com/backend-bunny/Konstapel/pkg/providerkit"
)

// InputPath is where a scan Pod finds its input.
const InputPath = "/etc/example-reporting/scan/input.json"

// JobArgs are the arguments of every scan Pod: the provider binary's scan
// job role reading the mounted input. They are fixed.
var JobArgs = []string{"-role=scan-job", "-scan-input=" + InputPath}

// Labels of the objects the scanner creates.
const (
	// LabelManaged marks records, results, Jobs and Pods of the scanner.
	LabelManaged = "scan.reporting.example.test/managed"
	// LabelOperation names the operation an object belongs to.
	LabelOperation = "scan.reporting.example.test/operation"
	// LabelKind is "record" or "result" on ConfigMaps.
	LabelKind = "scan.reporting.example.test/kind"
)

// Data keys of a record.
const (
	keyOperation = "operation.json"
	keyInput     = "input.json"
	keyResult    = "result.json"
)

// States of a record, the protocol's operation states.
const (
	statePending   = "Pending"
	stateRunning   = "Running"
	stateCanceling = "Canceling"
	stateSucceeded = "Succeeded"
	stateFailed    = "Failed"
	stateCanceled  = "Canceled"
	stateUncertain = "Uncertain"
)

var protoState = map[string]providerv1.OperationState{
	statePending:   providerv1.OperationState_OPERATION_STATE_PENDING,
	stateRunning:   providerv1.OperationState_OPERATION_STATE_RUNNING,
	stateCanceling: providerv1.OperationState_OPERATION_STATE_CANCELING,
	stateSucceeded: providerv1.OperationState_OPERATION_STATE_SUCCEEDED,
	stateFailed:    providerv1.OperationState_OPERATION_STATE_FAILED,
	stateCanceled:  providerv1.OperationState_OPERATION_STATE_CANCELED,
	stateUncertain: providerv1.OperationState_OPERATION_STATE_UNCERTAIN,
}

func terminal(state string) bool {
	switch state {
	case stateSucceeded, stateFailed, stateCanceled, stateUncertain:
		return true
	}
	return false
}

// Config configures a Scanner. It is the provider administrator's
// deployment configuration; no scan input changes it.
type Config struct {
	// Cluster is the provider namespace.
	Cluster Cluster
	// Contract and PayloadVersion are what results are written as.
	Contract       *providerv1.ProviderContract
	PayloadVersion uint32
	// Limits bound inputs (max_subjects) and results (max_result_bytes,
	// max_evidence); nil uses the kit defaults.
	Limits *providerv1.Limits
	// Pod is every scan attempt's Pod: Image, ServiceAccount, Resources
	// and Labels. Args and InputConfigMap are set by the scanner.
	Pod PodTemplate
	// Handoff is how long a staged result waits for acknowledgement.
	Handoff time.Duration
	// Retention is how long a terminal record outlives its deadline and
	// handoff window before it is deleted.
	Retention time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Scanner implements providerkit.Scanner, and providerkit.Results for scan
// results, over Config.Cluster.
type Scanner struct {
	c Config
}

// New returns a Scanner.
func New(c Config) (*Scanner, error) {
	switch {
	case c.Cluster == nil:
		return nil, errors.New("scan: no cluster")
	case c.Contract.GetName() == "" || c.Contract.GetVersion() < 1 || c.PayloadVersion < 1:
		return nil, errors.New("scan: contract and payload version are required")
	case c.Pod.Image == "" || c.Pod.ServiceAccount == "":
		return nil, errors.New("scan: the scan Pod needs an image and a ServiceAccount")
	case c.Handoff <= 0 || c.Retention <= 0:
		return nil, errors.New("scan: handoff and retention must be positive")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	c.Limits = providerkit.NegotiateLimits(nil, c.Limits)
	return &Scanner{c: c}, nil
}

// OperationID is the operation ID, record name and Job name of the logical
// scan of key: its run and registration, without the input digest.
func OperationID(key *providerv1.ScanKey) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\n%s\n%d", key.GetRunUid(), key.GetRegistrationUid(), key.GetRegistrationRevision())))
	return "scan-" + hex.EncodeToString(sum[:])[:40]
}

// ResultID is the ID of an operation's staged result.
func ResultID(operationID string) string { return operationID + "-result" }

type scanKey struct {
	RunUID               string `json:"runUID"`
	RegistrationUID      string `json:"registrationUID"`
	RegistrationRevision int64  `json:"registrationRevision"`
	InputDigest          string `json:"inputDigest"`
}

type resultRef struct {
	ID        string    `json:"id"`
	Size      uint64    `json:"size"`
	SHA256    string    `json:"sha256"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// record is an operation's durable state: the immutable key, deadline and
// attempt bound, and the mutable state.
type record struct {
	Key         scanKey    `json:"key"`
	Deadline    time.Time  `json:"deadline"`
	MaxAttempts uint32     `json:"maxAttempts"`
	CreatedAt   time.Time  `json:"createdAt"`
	UpdatedAt   time.Time  `json:"updatedAt"`
	State       string     `json:"state"`
	Attempt     uint32     `json:"attempt"`
	Message     string     `json:"message,omitempty"`
	Result      *resultRef `json:"result,omitempty"`
	Released    bool       `json:"released,omitempty"`

	cm *ConfigMap
}

func unavailable(what string, err error) error {
	return providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "%s: %v", what, err)
}

func (s *Scanner) now() time.Time { return s.c.Now().UTC() }

func decode(cm *ConfigMap) (*record, error) {
	var r record
	if err := json.Unmarshal([]byte(cm.Data[keyOperation]), &r); err != nil {
		return nil, fmt.Errorf("record %s is unreadable: %w", cm.Name, err)
	}
	if _, ok := protoState[r.State]; !ok || r.MaxAttempts < 1 || r.Attempt < 1 || r.Attempt > r.MaxAttempts {
		return nil, fmt.Errorf("record %s has state %q, attempt %d of %d", cm.Name, r.State, r.Attempt, r.MaxAttempts)
	}
	r.cm = cm
	return &r, nil
}

func (r *record) encode() *ConfigMap {
	b, _ := json.Marshal(r)
	cm := *r.cm
	cm.Data = map[string]string{keyOperation: string(b), keyInput: r.cm.Data[keyInput]}
	return &cm
}

func (r *record) key() *providerv1.ScanKey {
	return &providerv1.ScanKey{RunUid: r.Key.RunUID, RegistrationUid: r.Key.RegistrationUID,
		RegistrationRevision: r.Key.RegistrationRevision, InputDigest: r.Key.InputDigest}
}

func (s *Scanner) operation(r *record) *providerv1.Operation {
	op := &providerv1.Operation{OperationId: r.cm.Name, Key: r.key(), State: protoState[r.State], Attempt: r.Attempt,
		MaxAttempts: r.MaxAttempts, Message: r.Message, CreatedAt: timestamppb.New(r.CreatedAt), UpdatedAt: timestamppb.New(r.UpdatedAt)}
	if r.State == stateSucceeded && r.Result != nil {
		op.Result = s.reference(r.Result)
	}
	return op
}

func (s *Scanner) reference(ref *resultRef) *providerv1.ResultReference {
	return &providerv1.ResultReference{ResultId: ref.ID, Provider: &providerv1.ProviderContract{Name: s.c.Contract.GetName(), Version: s.c.Contract.GetVersion()},
		PayloadVersion: s.c.PayloadVersion, SizeBytes: ref.Size, Sha256: ref.SHA256, ExpiresAt: timestamppb.New(ref.ExpiresAt)}
}

// Start records the logical scan of req's key before any work, or finds
// its record, and reconciles it. The kit has checked the request's header,
// key, scope, deadline and that the input matches the key's digest.
func (s *Scanner) Start(ctx context.Context, req *providerv1.StartRequest) (*providerv1.Operation, error) {
	in, err := providerkit.ParseScanInput(req.GetInput(), s.c.Limits.GetMaxSubjects())
	if err != nil {
		return nil, err
	}
	if err := providerkit.CheckScanStart(req, in, s.c.Contract); err != nil {
		return nil, err
	}
	s.collect(ctx)
	key := req.GetKey()
	id := OperationID(key)
	cm, err := s.c.Cluster.GetConfigMap(ctx, id)
	if errors.Is(err, ErrNotFound) {
		now := s.now()
		deadline := req.GetDeadline().AsTime().UTC()
		if !now.Before(deadline) {
			return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_INVALID_REQUEST, "the scan deadline %s has passed", deadline.Format(time.RFC3339))
		}
		r := &record{Key: scanKey{RunUID: key.GetRunUid(), RegistrationUID: key.GetRegistrationUid(), RegistrationRevision: key.GetRegistrationRevision(),
			InputDigest: key.GetInputDigest()}, Deadline: deadline, MaxAttempts: in.Limits.MaxAttempts, CreatedAt: now, UpdatedAt: now,
			State: statePending, Attempt: 1,
			cm: &ConfigMap{Name: id, Labels: map[string]string{LabelManaged: "true", LabelOperation: id, LabelKind: "record"},
				Data: map[string]string{keyInput: string(req.GetInput())}}}
		cm, err = s.c.Cluster.CreateConfigMap(ctx, r.encode())
		if errors.Is(err, ErrAlreadyExists) {
			// Another replica recorded it first: the same logical scan.
			cm, err = s.c.Cluster.GetConfigMap(ctx, id)
		}
	}
	if err != nil {
		return nil, unavailable("read the operation record", err)
	}
	r, err := decode(cm)
	if err != nil {
		return nil, unavailable("read the operation record", err)
	}
	switch {
	case r.Key.RunUID != key.GetRunUid() || r.Key.RegistrationUID != key.GetRegistrationUid() || r.Key.RegistrationRevision != key.GetRegistrationRevision():
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT, "operation %s records another scan key", id)
	case r.Key.InputDigest != key.GetInputDigest() || providerkit.Digest([]byte(r.cm.Data[keyInput])) != key.GetInputDigest():
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_OPERATION_CONFLICT,
			"the scan of run %s is recorded as operation %s with input %s, not %s", key.GetRunUid(), id, r.Key.InputDigest, key.GetInputDigest())
	}
	if r, err = s.reconcile(ctx, r); err != nil {
		return nil, err
	}
	return s.operation(r), nil
}

// Get reconciles and returns a recorded operation.
func (s *Scanner) Get(ctx context.Context, id string) (*providerv1.Operation, error) {
	r, err := s.load(ctx, id)
	if err != nil {
		return nil, err
	}
	if r, err = s.reconcile(ctx, r); err != nil {
		return nil, err
	}
	return s.operation(r), nil
}

// Cancel requests cancellation: a Pending or Running operation becomes
// Canceling, its Job is deleted in the foreground, and it is Canceled once
// the Job and its Pods are gone. A terminal operation is returned as it is.
func (s *Scanner) Cancel(ctx context.Context, id string) (*providerv1.Operation, error) {
	r, err := s.load(ctx, id)
	if err != nil {
		return nil, err
	}
	for range maxRetries {
		if r, err = s.observe(ctx, r); err != nil {
			return nil, err
		}
		if r.State != statePending && r.State != stateRunning {
			return s.operation(r), nil
		}
		r.State, r.Message = stateCanceling, "cancellation requested"
		next, err := s.save(ctx, r)
		if errors.Is(err, ErrConflict) {
			if r, err = s.load(ctx, id); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if r, err = s.reconcile(ctx, next); err != nil {
			return nil, err
		}
		return s.operation(r), nil
	}
	return nil, unavailable("cancel operation "+id, ErrConflict)
}

// observe brings r up to date for a Cancel without advancing a scan: an
// operation whose Job finished, failed or disappeared is reconciled to its
// end, which a Cancel then returns unchanged, while a Pending operation is
// never given a Job and a suspended Job is never resumed.
func (s *Scanner) observe(ctx context.Context, r *record) (*record, error) {
	switch r.State {
	case statePending:
		return r, nil
	case stateRunning:
		job, err := s.job(ctx, r)
		switch {
		case errors.Is(err, ErrNotFound):
		case err != nil:
			return nil, err
		case !job.Deleting && !job.Status.Complete && !job.Status.FailedCond:
			return r, nil
		}
	}
	return s.reconcile(ctx, r)
}

func (s *Scanner) load(ctx context.Context, id string) (*record, error) {
	if !strings.HasPrefix(id, "scan-") || strings.HasSuffix(id, "-result") {
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "operation %s is unknown", id)
	}
	cm, err := s.c.Cluster.GetConfigMap(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "operation %s is unknown", id)
	case err != nil:
		return nil, unavailable("read operation "+id, err)
	case cm.Labels[LabelKind] != "record":
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "operation %s is unknown", id)
	}
	r, err := decode(cm)
	if err != nil {
		return nil, unavailable("read operation "+id, err)
	}
	return r, nil
}

// save writes r if its record is unchanged since it was read.
func (s *Scanner) save(ctx context.Context, r *record) (*record, error) {
	r.UpdatedAt = s.now()
	cm, err := s.c.Cluster.UpdateConfigMap(ctx, r.encode())
	if errors.Is(err, ErrConflict) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, unavailable("write operation "+r.cm.Name, err)
	}
	return decode(cm)
}

// maxStagedBytes bounds a staged result: a ConfigMap holds at most 1 MiB,
// its key included.
const maxStagedBytes = 1<<20 - 1024

// maxRetries bounds the re-reads after concurrent updates in one call.
const maxRetries = 16

// reconcile advances r against its Job until nothing changes, re-reading
// the record whenever another replica updated it first.
func (s *Scanner) reconcile(ctx context.Context, r *record) (*record, error) {
	for range maxRetries {
		next, err := s.step(ctx, r)
		if errors.Is(err, ErrConflict) {
			if r, err = s.load(ctx, r.cm.Name); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if next == nil {
			return r, nil
		}
		r = next
	}
	return nil, unavailable("reconcile operation "+r.cm.Name, ErrConflict)
}

// step makes one change to r and returns the saved record, or nil when r
// is settled. ErrConflict means the record or Job changed under it.
func (s *Scanner) step(ctx context.Context, r *record) (*record, error) {
	switch r.State {
	case statePending:
		return s.stepPending(ctx, r)
	case stateRunning:
		return s.stepRunning(ctx, r)
	case stateCanceling:
		job, err := s.job(ctx, r)
		switch {
		case errors.Is(err, ErrNotFound):
			r.State, r.Message = stateCanceled, "canceled; the scan Job and its Pods are gone"
			return s.save(ctx, r)
		case err != nil:
			return nil, err
		case !job.Deleting:
			if err := s.deleteJob(ctx, job); err != nil {
				return nil, err
			}
			// Look again: a Job without Pods is gone at once.
			return r, nil
		}
		return nil, nil
	case stateCanceled, stateFailed:
		// A Job created by a Start that lost the race to a Cancel, or
		// left behind a failure, is removed. It is suspended or finished,
		// so it runs nothing either way.
		if job, err := s.job(ctx, r); err == nil && !job.Deleting {
			if err := s.deleteJob(ctx, job); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	return nil, nil
}

func (s *Scanner) stepPending(ctx context.Context, r *record) (*record, error) {
	remaining := budget(r, s.now())
	if remaining <= 0 {
		r.State, r.Message = stateFailed, "the deadline passed before the scan started"
		return s.save(ctx, r)
	}
	if _, err := s.job(ctx, r); errors.Is(err, ErrNotFound) {
		_, err = s.c.Cluster.CreateJob(ctx, s.newJob(r, remaining))
		if err != nil && !errors.Is(err, ErrAlreadyExists) {
			return nil, unavailable("create the scan Job", err)
		}
		if _, err := s.job(ctx, r); errors.Is(err, ErrNotFound) {
			// Deleted at once by a Cancel on another replica: re-read.
			return nil, ErrConflict
		} else if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	// The Job exists, suspended. Only the replica that records Running
	// may resume it.
	r.State, r.Message = stateRunning, "scan Job created"
	return s.save(ctx, r)
}

func (s *Scanner) stepRunning(ctx context.Context, r *record) (*record, error) {
	job, err := s.job(ctx, r)
	switch {
	case errors.Is(err, ErrNotFound):
		r.State, r.Message = stateUncertain, "the scan Job was removed outside the provider; whether its Pod still runs is unknown"
		return s.save(ctx, r)
	case err != nil:
		return nil, err
	case job.Deleting:
		r.State, r.Message = stateUncertain, "the scan Job is being deleted outside the provider"
		return s.save(ctx, r)
	case job.Suspend:
		remaining := budget(r, s.now())
		if remaining <= 0 {
			r.State, r.Message = stateFailed, "the deadline passed before the scan started"
			return s.save(ctx, r)
		}
		resumed, err := s.c.Cluster.ResumeJob(ctx, job.Name, job.ResourceVersion, deadlineSeconds(remaining, r))
		if err != nil {
			if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
				return nil, ErrConflict
			}
			return nil, unavailable("resume the scan Job", err)
		}
		// The Job controller counts activeDeadlineSeconds from the
		// resume, which happened after the budget was read: the time
		// the request took would otherwise extend the bound past the
		// frozen deadline. Measure again and shorten the bound to what
		// is left now. activeDeadlineSeconds is whole seconds with a
		// floor of one, so a Job with less than a whole second left
		// is not allowed to run: its bound would pass the deadline.
		// The foreground delete leaves the Pod running until it
		// completes. Shortening is a second call: until it lands the
		// Pod is bounded by the pre-resume value.
		left := budget(r, s.now())
		if left < time.Second {
			if err := s.deleteJob(ctx, resumed); err != nil {
				return nil, err
			}
			r.State, r.Message = stateFailed, "the deadline passed before the scan started"
			return s.save(ctx, r)
		}
		if secs := deadlineSeconds(left, r); secs < resumed.ActiveDeadlineSeconds {
			if _, err := s.c.Cluster.ShortenJobDeadline(ctx, resumed.Name, resumed.ResourceVersion, secs); err != nil {
				if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
					return nil, ErrConflict
				}
				return nil, unavailable("shorten the scan Job's deadline", err)
			}
		}
		return r, nil
	case job.Status.Complete:
		return s.stage(ctx, r, job)
	case job.Status.FailedCond:
		r.State, r.Attempt = stateFailed, clamp(uint32(job.Status.Failed), r.MaxAttempts)
		switch job.Status.FailedReason {
		case "DeadlineExceeded":
			r.Message = "the scan did not finish before its deadline"
		case "BackoffLimitExceeded":
			r.Message = fmt.Sprintf("every attempt failed (%d of %d)", r.Attempt, r.MaxAttempts)
		default:
			r.Message = "the scan Job failed: " + bound(job.Status.FailedReason)
		}
		return s.save(ctx, r)
	}
	if a := clamp(uint32(job.Status.Failed)+1, r.MaxAttempts); a != r.Attempt {
		r.Attempt, r.Message = a, fmt.Sprintf("attempt %d of %d running", a, r.MaxAttempts)
		return s.save(ctx, r)
	}
	return nil, nil
}

// stage reads a completed Job's output and stages it as the operation's
// immutable result.
func (s *Scanner) stage(ctx context.Context, r *record, job *Job) (*record, error) {
	r.Attempt = clamp(uint32(job.Status.Failed)+1, r.MaxAttempts)
	name := ResultID(r.cm.Name)
	existing, err := s.c.Cluster.GetConfigMap(ctx, name)
	var data []byte
	switch {
	case err == nil:
		// Another replica staged it: the same bytes, never restaged.
		data = existing.BinaryData[keyResult]
	case !errors.Is(err, ErrNotFound):
		return nil, unavailable("read the staged result", err)
	default:
		max := min(s.c.Limits.GetMaxResultBytes(), maxStagedBytes)
		out, err := s.c.Cluster.SucceededOutput(ctx, job.Name, job.UID, int64(max)+2)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				r.State, r.Message = stateFailed, "the scan completed but its output is gone"
				return s.save(ctx, r)
			}
			return nil, unavailable("read the scan output", err)
		}
		out = []byte(strings.TrimSuffix(string(out), "\n"))
		if uint64(len(out)) > max {
			r.State, r.Message = stateFailed, fmt.Sprintf("the scan output is more than %d bytes", max)
			return s.save(ctx, r)
		}
		if _, err := providerkit.ParseCollectionResult(out, s.c.Limits); err != nil {
			r.State, r.Message = stateFailed, "the scan output is not a CollectionResult: "+bound(err.Error())
			return s.save(ctx, r)
		}
		cm, err := s.c.Cluster.CreateConfigMap(ctx, &ConfigMap{Name: name, Immutable: true, Owner: Owner{Name: r.cm.Name, UID: r.cm.UID},
			Labels:     map[string]string{LabelManaged: "true", LabelOperation: r.cm.Name, LabelKind: "result"},
			BinaryData: map[string][]byte{keyResult: out}})
		if errors.Is(err, ErrAlreadyExists) {
			cm, err = s.c.Cluster.GetConfigMap(ctx, name)
		}
		if err != nil {
			return nil, unavailable("stage the result", err)
		}
		data = cm.BinaryData[keyResult]
	}
	r.State, r.Message = stateSucceeded, "scan completed"
	r.Result = &resultRef{ID: name, Size: uint64(len(data)), SHA256: providerkit.Digest(data), ExpiresAt: s.now().Add(s.c.Handoff).Truncate(time.Second)}
	return s.save(ctx, r)
}

// job returns r's Job, ErrNotFound when there is none of r's record.
func (s *Scanner) job(ctx context.Context, r *record) (*Job, error) {
	job, err := s.c.Cluster.GetJob(ctx, r.cm.Name)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, unavailable("read the scan Job", err)
	case job.Owner.UID != r.cm.UID:
		// Not this record's: an earlier record's of the same name. It is
		// never adopted.
		return nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_UNAVAILABLE, "scan Job %s belongs to another record", job.Name)
	}
	return job, nil
}

func (s *Scanner) deleteJob(ctx context.Context, job *Job) error {
	err := s.c.Cluster.DeleteJob(ctx, job.Name, job.UID)
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
		return unavailable("delete the scan Job", err)
	}
	return nil
}

func (s *Scanner) newJob(r *record, remaining time.Duration) *Job {
	pod := s.c.Pod
	pod.Args = append([]string(nil), JobArgs...)
	pod.InputConfigMap = r.cm.Name
	pod.Labels = map[string]string{}
	for k, v := range s.c.Pod.Labels {
		pod.Labels[k] = v
	}
	pod.Labels[LabelManaged], pod.Labels[LabelOperation] = "true", r.cm.Name
	return &Job{Name: r.cm.Name, Labels: map[string]string{LabelManaged: "true", LabelOperation: r.cm.Name},
		Owner: Owner{Name: r.cm.Name, UID: r.cm.UID}, Suspend: true, ActiveDeadlineSeconds: deadlineSeconds(remaining, r),
		BackoffLimit: int32(r.MaxAttempts) - 1, Pod: pod}
}

// budget is the time a Job started now may still run: until the frozen
// deadline and never beyond the input's timeout counted from the record's
// creation.
func budget(r *record, now time.Time) time.Duration {
	remaining := r.Deadline.Sub(now)
	var in struct {
		Limits struct {
			TimeoutSeconds int64 `json:"timeoutSeconds"`
		} `json:"limits"`
	}
	if json.Unmarshal([]byte(r.cm.Data[keyInput]), &in) == nil && in.Limits.TimeoutSeconds > 0 {
		remaining = min(remaining, r.CreatedAt.Add(time.Duration(in.Limits.TimeoutSeconds)*time.Second).Sub(now))
	}
	return remaining
}

// deadlineSeconds is the Job's activeDeadlineSeconds: the time left until
// the frozen deadline, at least one second, and never more than the
// input's timeout.
func deadlineSeconds(remaining time.Duration, r *record) int64 {
	secs := int64(remaining / time.Second)
	var in struct {
		Limits struct {
			TimeoutSeconds int64 `json:"timeoutSeconds"`
		} `json:"limits"`
	}
	if json.Unmarshal([]byte(r.cm.Data[keyInput]), &in) == nil && in.Limits.TimeoutSeconds > 0 {
		secs = min(secs, in.Limits.TimeoutSeconds)
	}
	return max(secs, 1)
}

func clamp(attempt, maxAttempts uint32) uint32 { return max(1, min(attempt, maxAttempts)) }

func bound(s string) string {
	if len(s) > 256 {
		return s[:256] + "..."
	}
	return s
}

// collect deletes terminal records whose deadline, handoff window and
// retention have passed, with what they own. It is best effort.
func (s *Scanner) collect(ctx context.Context) {
	cms, err := s.c.Cluster.ListConfigMaps(ctx, LabelManaged+"=true,"+LabelKind+"=record")
	if err != nil {
		return
	}
	now := s.now()
	for _, cm := range cms {
		r, err := decode(cm)
		if err != nil || !terminal(r.State) {
			continue
		}
		if r.Result != nil && !r.Released && !now.Before(r.Result.ExpiresAt) {
			// An expired result is dropped with its Job: the host reads
			// it as lost evidence, never as an empty result.
			if res, err := s.c.Cluster.GetConfigMap(ctx, r.Result.ID); err == nil {
				_ = s.c.Cluster.DeleteConfigMap(ctx, res.Name, res.UID)
			}
			if job, err := s.job(ctx, r); err == nil && !job.Deleting {
				_ = s.deleteJob(ctx, job)
			}
		}
		until := r.Deadline
		if r.Result != nil && r.Result.ExpiresAt.After(until) {
			until = r.Result.ExpiresAt
		}
		if now.After(until.Add(s.c.Retention)) {
			_ = s.c.Cluster.DeleteConfigMap(ctx, cm.Name, cm.UID)
		}
	}
}

// IsResult reports whether id is a scan result's ID.
func IsResult(id string) bool {
	return strings.HasPrefix(id, "scan-") && strings.HasSuffix(id, "-result")
}

// Result returns a staged scan result's reference and bytes.
func (s *Scanner) Result(ctx context.Context, id string) (*providerv1.ResultReference, []byte, error) {
	notFound := providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_NOT_FOUND, "result %s is unknown", id)
	if !IsResult(id) {
		return nil, nil, notFound
	}
	r, err := s.load(ctx, strings.TrimSuffix(id, "-result"))
	if err != nil {
		if providerkit.ReasonOf(err) == providerv1.ErrorReason_ERROR_REASON_NOT_FOUND {
			return nil, nil, notFound
		}
		return nil, nil, err
	}
	switch {
	case r.State != stateSucceeded || r.Result == nil || r.Result.ID != id || r.Released:
		return nil, nil, notFound
	case !s.now().Before(r.Result.ExpiresAt):
		return nil, nil, providerkit.Errorf(providerv1.ErrorReason_ERROR_REASON_RESULT_EXPIRED, "result %s expired unacknowledged", id)
	}
	cm, err := s.c.Cluster.GetConfigMap(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, nil, notFound
	case err != nil:
		return nil, nil, unavailable("read result "+id, err)
	}
	return s.reference(r.Result), cm.BinaryData[keyResult], nil
}

// Release drops an acknowledged result and deletes its Job: the Job is
// cleaned only after the host captured the result.
func (s *Scanner) Release(ctx context.Context, id string) error {
	r, err := s.load(ctx, strings.TrimSuffix(id, "-result"))
	if err != nil {
		return err
	}
	for range maxRetries {
		if !r.Released {
			r.Released = true
			next, err := s.save(ctx, r)
			if errors.Is(err, ErrConflict) {
				if r, err = s.load(ctx, r.cm.Name); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			r = next
		}
		if cm, err := s.c.Cluster.GetConfigMap(ctx, id); err == nil {
			if err := s.c.Cluster.DeleteConfigMap(ctx, id, cm.UID); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
				return unavailable("release result "+id, err)
			}
		}
		if job, err := s.job(ctx, r); err == nil && !job.Deleting {
			return s.deleteJob(ctx, job)
		}
		return nil
	}
	return unavailable("release result "+id, ErrConflict)
}
