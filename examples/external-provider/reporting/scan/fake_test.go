package scan_test

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"sync"

	"example.com/konstapel-reporting/scan"
)

// fakeCluster is an in-memory namespace with the API semantics the scanner
// relies on: atomic create (AlreadyExists), resourceVersion preconditions
// on update and resume (Conflict), UID preconditions on delete, owner
// garbage collection, and foreground Job deletion that completes only once
// the Job's Pods are gone. Tests play the Job controller through its
// helpers.
type fakeCluster struct {
	mu      sync.Mutex
	rv, uid int
	cms     map[string]*scan.ConfigMap
	jobs    map[string]*scan.Job
	output  map[string][]byte // job UID -> succeeded Pod output
	// created counts every Job ever created, by name.
	created map[string]int
	// resumed counts every resume, by Job name.
	resumed map[string]int
	// hook, when set, runs before each call with its name; returning an
	// error fails that call without effect.
	hook func(call, name string) error
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{cms: map[string]*scan.ConfigMap{}, jobs: map[string]*scan.Job{}, output: map[string][]byte{},
		created: map[string]int{}, resumed: map[string]int{}}
}

func (f *fakeCluster) call(call, name string) error {
	f.mu.Lock()
	h := f.hook
	f.mu.Unlock()
	if h != nil {
		return h(call, name)
	}
	return nil
}

func (f *fakeCluster) next() string { f.rv++; return fmt.Sprint(f.rv) }

func cloneCM(cm *scan.ConfigMap) *scan.ConfigMap {
	c := *cm
	c.Labels, c.Data, c.BinaryData = maps.Clone(cm.Labels), maps.Clone(cm.Data), maps.Clone(cm.BinaryData)
	return &c
}

func cloneJob(j *scan.Job) *scan.Job {
	c := *j
	c.Labels = maps.Clone(j.Labels)
	c.Pod.Labels = maps.Clone(j.Pod.Labels)
	c.Pod.Args = append([]string(nil), j.Pod.Args...)
	return &c
}

func (f *fakeCluster) CreateConfigMap(_ context.Context, cm *scan.ConfigMap) (*scan.ConfigMap, error) {
	if err := f.call("CreateConfigMap", cm.Name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.cms[cm.Name]; ok {
		return nil, scan.ErrAlreadyExists
	}
	if cm.Owner.UID != "" && (f.cms[cm.Owner.Name] == nil || f.cms[cm.Owner.Name].UID != cm.Owner.UID) {
		return nil, fmt.Errorf("owner %s is gone", cm.Owner.Name)
	}
	c := cloneCM(cm)
	f.uid++
	c.UID, c.ResourceVersion = fmt.Sprintf("uid-%d", f.uid), f.next()
	f.cms[c.Name] = c
	return cloneCM(c), nil
}

func (f *fakeCluster) GetConfigMap(_ context.Context, name string) (*scan.ConfigMap, error) {
	if err := f.call("GetConfigMap", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cm, ok := f.cms[name]
	if !ok {
		return nil, scan.ErrNotFound
	}
	return cloneCM(cm), nil
}

func (f *fakeCluster) UpdateConfigMap(_ context.Context, cm *scan.ConfigMap) (*scan.ConfigMap, error) {
	if err := f.call("UpdateConfigMap", cm.Name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.cms[cm.Name]
	switch {
	case !ok:
		return nil, scan.ErrNotFound
	case cur.Immutable:
		return nil, fmt.Errorf("configmap %s is immutable", cm.Name)
	case cur.ResourceVersion != cm.ResourceVersion || cur.UID != cm.UID:
		return nil, scan.ErrConflict
	}
	c := cloneCM(cm)
	c.ResourceVersion = f.next()
	f.cms[c.Name] = c
	return cloneCM(c), nil
}

func (f *fakeCluster) DeleteConfigMap(_ context.Context, name, uid string) error {
	if err := f.call("DeleteConfigMap", name); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cm, ok := f.cms[name]
	switch {
	case !ok:
		return scan.ErrNotFound
	case cm.UID != uid:
		return scan.ErrConflict
	}
	delete(f.cms, name)
	// Background garbage collection of what the record owns.
	for n, c := range f.cms {
		if c.Owner.UID == uid {
			delete(f.cms, n)
		}
	}
	for n, j := range f.jobs {
		if j.Owner.UID == uid {
			delete(f.jobs, n)
		}
	}
	return nil
}

func (f *fakeCluster) ListConfigMaps(_ context.Context, selector string) ([]*scan.ConfigMap, error) {
	if err := f.call("ListConfigMaps", selector); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*scan.ConfigMap
	for _, cm := range f.cms {
		match := true
		for _, kv := range strings.Split(selector, ",") {
			k, v, _ := strings.Cut(kv, "=")
			if cm.Labels[k] != v {
				match = false
			}
		}
		if match {
			out = append(out, cloneCM(cm))
		}
	}
	return out, nil
}

func (f *fakeCluster) CreateJob(_ context.Context, job *scan.Job) (*scan.Job, error) {
	if err := f.call("CreateJob", job.Name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.jobs[job.Name]; ok {
		return nil, scan.ErrAlreadyExists
	}
	if owner := f.cms[job.Owner.Name]; owner == nil || owner.UID != job.Owner.UID {
		return nil, fmt.Errorf("owner %s is gone", job.Owner.Name)
	}
	c := cloneJob(job)
	f.uid++
	c.UID, c.ResourceVersion = fmt.Sprintf("job-uid-%d", f.uid), f.next()
	c.Status = scan.JobStatus{}
	f.jobs[c.Name] = c
	f.created[c.Name]++
	return cloneJob(c), nil
}

func (f *fakeCluster) GetJob(_ context.Context, name string) (*scan.Job, error) {
	if err := f.call("GetJob", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	if !ok {
		return nil, scan.ErrNotFound
	}
	return cloneJob(j), nil
}

func (f *fakeCluster) ResumeJob(_ context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	if err := f.call("ResumeJob", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	switch {
	case !ok:
		return nil, scan.ErrNotFound
	case j.ResourceVersion != rv:
		return nil, scan.ErrConflict
	}
	j.Suspend, j.ActiveDeadlineSeconds, j.ResourceVersion = false, deadline, f.next()
	// The Job controller starts the first attempt.
	j.Status.Active = 1
	f.resumed[name]++
	return cloneJob(j), nil
}

func (f *fakeCluster) ShortenJobDeadline(_ context.Context, name, rv string, deadline int64) (*scan.Job, error) {
	if err := f.call("ShortenJobDeadline", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	switch {
	case !ok:
		return nil, scan.ErrNotFound
	case j.ResourceVersion != rv:
		return nil, scan.ErrConflict
	}
	j.ActiveDeadlineSeconds, j.ResourceVersion = deadline, f.next()
	return cloneJob(j), nil
}

func (f *fakeCluster) DeleteJob(_ context.Context, name, uid string) error {
	if err := f.call("DeleteJob", name); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	switch {
	case !ok:
		return scan.ErrNotFound
	case j.UID != uid:
		return scan.ErrConflict
	}
	if j.Status.Active == 0 {
		delete(f.jobs, name)
		return nil
	}
	// Foreground: the Job stays, deleting, until its Pods are gone.
	j.Deleting, j.ResourceVersion = true, f.next()
	return nil
}

func (f *fakeCluster) SucceededOutput(_ context.Context, name, uid string, limit int64) ([]byte, error) {
	if err := f.call("SucceededOutput", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out, ok := f.output[uid]
	if !ok {
		return nil, scan.ErrNotFound
	}
	if int64(len(out)) > limit {
		out = out[:limit]
	}
	return append([]byte(nil), out...), nil
}

// Job controller and kubelet, played by the tests.

func (f *fakeCluster) job(name string) *scan.Job {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j, ok := f.jobs[name]; ok {
		return cloneJob(j)
	}
	return nil
}

func (f *fakeCluster) update(name string, fn func(j *scan.Job)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j := f.jobs[name]
	fn(j)
	j.ResourceVersion = f.next()
}

// failAttempt fails the running attempt; the controller retries within
// the backoff limit and fails the Job beyond it.
func (f *fakeCluster) failAttempt(name string) {
	f.update(name, func(j *scan.Job) {
		j.Status.Failed++
		if j.Status.Failed > j.BackoffLimit {
			j.Status.Active, j.Status.FailedCond, j.Status.FailedReason = 0, true, "BackoffLimitExceeded"
		}
	})
}

func (f *fakeCluster) deadlineExceeded(name string) {
	f.update(name, func(j *scan.Job) {
		j.Status.Active, j.Status.Failed, j.Status.FailedCond, j.Status.FailedReason = 0, j.Status.Failed+1, true, "DeadlineExceeded"
	})
}

func (f *fakeCluster) succeed(name string, output []byte) {
	f.mu.Lock()
	f.output[f.jobs[name].UID] = output
	f.mu.Unlock()
	f.update(name, func(j *scan.Job) { j.Status.Active, j.Status.Succeeded, j.Status.Complete = 0, 1, true })
}

// podsGone completes a foreground deletion.
func (f *fakeCluster) podsGone(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j, ok := f.jobs[name]; ok && j.Deleting {
		delete(f.jobs, name)
	}
}

// removeJob deletes a Job behind the provider's back.
func (f *fakeCluster) removeJob(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.jobs, name)
}

func (f *fakeCluster) records() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, cm := range f.cms {
		if cm.Labels[scan.LabelKind] == "record" {
			n++
		}
	}
	return n
}

func (f *fakeCluster) totalCreated() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.created {
		n += c
	}
	return n
}

func (f *fakeCluster) setHook(h func(call, name string) error) {
	f.mu.Lock()
	f.hook = h
	f.mu.Unlock()
}
