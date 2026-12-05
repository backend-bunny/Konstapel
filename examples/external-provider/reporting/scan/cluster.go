package scan

import (
	"context"
	"errors"
)

// Errors a Cluster returns, so the scanner can tell them apart. Any other
// error is the API being unavailable.
var (
	// ErrNotFound: the object does not exist.
	ErrNotFound = errors.New("not found")
	// ErrAlreadyExists: a create found an object of that name.
	ErrAlreadyExists = errors.New("already exists")
	// ErrConflict: an update's resourceVersion or a delete's UID
	// precondition no longer holds.
	ErrConflict = errors.New("conflict")
)

// ConfigMap is the part of a ConfigMap the scanner reads and writes: its
// operation records and staged results.
type ConfigMap struct {
	Name            string
	UID             string
	ResourceVersion string
	Labels          map[string]string
	Data            map[string]string
	BinaryData      map[string][]byte
	// Immutable is set on staged results: their bytes never change.
	Immutable bool
	// Owner is the operation record the object belongs to (name and UID),
	// so deleting the record deletes it. Empty for a record.
	Owner Owner
}

// Owner is a controlling owner reference to an operation record, a
// ConfigMap in the same namespace.
type Owner struct {
	Name string
	UID  string
}

// Job is the part of a scan Job the scanner sets and reads.
type Job struct {
	Name            string
	UID             string
	ResourceVersion string
	Labels          map[string]string
	Owner           Owner
	// Deleting is set once the Job has a deletionTimestamp.
	Deleting bool
	// Suspend: a suspended Job runs no Pod.
	Suspend bool
	// ActiveDeadlineSeconds bounds the Job's total running time, across
	// every attempt.
	ActiveDeadlineSeconds int64
	// BackoffLimit is the number of failed attempts retried.
	BackoffLimit int32
	// Pod is what every attempt runs. It comes from the provider's
	// deployment configuration only, never from a scan input.
	Pod    PodTemplate
	Status JobStatus
}

// PodTemplate is a scan attempt's Pod: one container of the provider's own
// image, under the scan ServiceAccount, with the operation's input mounted
// read-only from its record.
type PodTemplate struct {
	Labels         map[string]string
	Image          string
	Args           []string
	ServiceAccount string
	// InputConfigMap is the record whose input.json is mounted at
	// InputPath.
	InputConfigMap string
	Resources      Resources
}

// Resources are the scan container's requests and limits.
type Resources struct {
	CPURequest, MemoryRequest, MemoryLimit string
}

// JobStatus is the Job controller's report.
type JobStatus struct {
	Active, Succeeded, Failed int32
	// Complete and Failed conditions; FailedReason is the Failed
	// condition's reason (BackoffLimitExceeded, DeadlineExceeded, ...).
	Complete     bool
	FailedCond   bool
	FailedReason string
}

// Cluster is the scanner's access to its own namespace: operation records
// and staged results (ConfigMaps), scan Jobs, and the output of a Job's
// succeeded Pod. It is the only state the scanner has: every provider
// replica reads and writes the same objects, with optimistic concurrency.
type Cluster interface {
	CreateConfigMap(ctx context.Context, cm *ConfigMap) (*ConfigMap, error)
	GetConfigMap(ctx context.Context, name string) (*ConfigMap, error)
	// UpdateConfigMap replaces cm if its ResourceVersion is current, else
	// ErrConflict.
	UpdateConfigMap(ctx context.Context, cm *ConfigMap) (*ConfigMap, error)
	// DeleteConfigMap deletes name if it still has uid; its dependents are
	// deleted in the background.
	DeleteConfigMap(ctx context.Context, name, uid string) error
	ListConfigMaps(ctx context.Context, labelSelector string) ([]*ConfigMap, error)

	CreateJob(ctx context.Context, job *Job) (*Job, error)
	GetJob(ctx context.Context, name string) (*Job, error)
	// ResumeJob unsuspends name with a new activeDeadlineSeconds if its
	// resourceVersion is still resourceVersion, else ErrConflict.
	ResumeJob(ctx context.Context, name, resourceVersion string, activeDeadlineSeconds int64) (*Job, error)
	// ShortenJobDeadline lowers the activeDeadlineSeconds of the running
	// name if its resourceVersion is still resourceVersion, else
	// ErrConflict. It is a call of its own after ResumeJob: until it
	// lands, the Job's Pods are bounded by the value ResumeJob set.
	ShortenJobDeadline(ctx context.Context, name, resourceVersion string, activeDeadlineSeconds int64) (*Job, error)
	// DeleteJob deletes name if it still has uid, in the foreground: the
	// Job is gone only after its Pods are.
	DeleteJob(ctx context.Context, name, uid string) error
	// SucceededOutput is the standard output of the succeeded Pod of the
	// Job with uid, at most limit bytes.
	SucceededOutput(ctx context.Context, jobName, jobUID string, limit int64) ([]byte, error)
}
