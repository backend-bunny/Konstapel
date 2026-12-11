package s3store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/internal/assessment"
	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/coverage"
	"github.com/backend-bunny/Konstapel/internal/provider"
	"github.com/backend-bunny/Konstapel/internal/provider/external"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
	"github.com/backend-bunny/Konstapel/internal/provider/projection"
	"github.com/backend-bunny/Konstapel/internal/publication"
)

// MaxArchiveBytes bounds an uploaded package archive. Archives are uploaded
// in a single request, so their checksum is a true content hash, never a
// multipart ETag.
const MaxArchiveBytes = 512 << 20

// Publisher stores packages in an S3 destination. It implements
// publication.Publisher.
type Publisher struct {
	Client *s3.Client
	Dest   Destination
	// Now is the controller clock, used only for expiry comparisons;
	// publication times always come from the storage server.
	Now func() time.Time
}

var _ publication.Publisher = (*Publisher)(nil)

func (p *Publisher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// runPrefix is the opaque, UID-based key prefix that owns a run's objects.
// It contains no names, reasons, or workload identities.
func (p *Publisher) runPrefix(run publication.RunRef) string { return RunPrefix(p.Dest, run) }

// RunPrefix is the key prefix that owns all of a run's objects at d: every
// attempt, archive version, commit, and incomplete upload is below it.
func RunPrefix(d Destination, run publication.RunRef) string {
	cluster := strings.TrimPrefix(run.ClusterID, "kube-system:")
	return d.KeyPrefix() + "evidence/" + safeSegment(cluster) + "/" + safeSegment(run.BindingUID) + "/" + safeSegment(run.RunUID) + "/"
}

func safeSegment(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, s)
}

// Ready probes the destination's required semantics. Publication must not
// proceed, or fall back to local storage, while it reports an error.
func (p *Publisher) Ready(ctx context.Context) (Compatibility, error) {
	r, err := Probe(ctx, p.Client, p.Dest)
	if err != nil {
		return r, fmt.Errorf("%w: %v", publication.ErrUnavailable, err)
	}
	if !r.Ready {
		return r, fmt.Errorf("%w: destination %s lacks required semantics: %s", publication.ErrUnavailable, p.Dest.ID, strings.Join(r.Problems, "; "))
	}
	return r, nil
}

// attempt is the durable staging intent written beside an uploaded archive.
type attempt struct {
	Run              publication.RunRef `json:"run"`
	DescriptorSHA256 string             `json:"descriptorSha256"`
	ArchiveKey       string             `json:"archiveKey"`
	ArchiveVersionID string             `json:"archiveVersionID,omitempty"`
	PackageSHA256    string             `json:"packageSha256"`
	PackageSize      int64              `json:"packageSize"`
	Created          time.Time          `json:"created"`
}

// manifest is the commit object. Its successful conditional creation is the
// publication commit; its server LastModified time is publishedAt.
type manifest struct {
	APIVersion       string                `json:"apiVersion"`
	Kind             string                `json:"kind"`
	PublicationID    string                `json:"publicationID"`
	Run              publication.RunRef    `json:"run"`
	DescriptorSHA256 string                `json:"descriptorSha256"`
	ArchiveKey       string                `json:"archiveKey"`
	ArchiveVersionID string                `json:"archiveVersionID,omitempty"`
	PackageSHA256    string                `json:"packageSha256"`
	PackageSize      int64                 `json:"packageSize"`
	Retention        publication.Retention `json:"retention"`
}

// Stage validates the package directory, builds its deterministic archive,
// uploads it under a new attempt key with an explicit SHA-256, verifies the
// stored content, and records the attempt.
func (p *Publisher) Stage(ctx context.Context, req publication.StageRequest) (publication.Staged, error) {
	d, err := ValidatePackage(req.Dir)
	if err != nil {
		return publication.Staged{}, err
	}
	if d.Run != req.Run {
		return publication.Staged{}, fmt.Errorf("descriptor run does not match the request: %w", publication.ErrConflict)
	}
	archive, err := Archive(req.Dir)
	if err != nil {
		return publication.Staged{}, err
	}
	sum := sha256.Sum256(archive)
	staged := publication.Staged{Run: req.Run, PublicationID: req.Run.PublicationID(), DescriptorSHA256: d.Digest(),
		PackageSHA256: hex.EncodeToString(sum[:]), PackageSize: int64(len(archive))}
	// A committed publication for this run with other content is a conflict;
	// with the same content (a lost response or a failed receipt update) it
	// is already staged and nothing is uploaded again.
	if m, _, err := p.readManifest(ctx, req.Run); err == nil {
		if m.PackageSHA256 != staged.PackageSHA256 || m.DescriptorSHA256 != staged.DescriptorSHA256 {
			return publication.Staged{}, fmt.Errorf("run already committed different content: %w", publication.ErrConflict)
		}
		return staged, nil
	} else if !errors.Is(err, publication.ErrNotFound) {
		return publication.Staged{}, err
	}
	// An earlier attempt that uploaded the same bytes and still verifies is
	// reused, so a retry after an upload never uploads a second copy.
	if prior, err := p.Recover(ctx, req.Run); err == nil && prior.PackageSHA256 == staged.PackageSHA256 && prior.DescriptorSHA256 == staged.DescriptorSHA256 {
		return staged, nil
	} else if err != nil && !errors.Is(err, publication.ErrCaptureLost) {
		return publication.Staged{}, err
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	at := p.runPrefix(req.Run) + "attempts/" + hex.EncodeToString(id) + "/"
	// Record the attempt's owner before any bytes, so an interrupted upload
	// can always be identified and cleaned up.
	intent, _ := json.Marshal(attemptIntent{Run: req.Run, Created: p.now().UTC()})
	if _, err := p.putVerified(ctx, at+intentFile, intent); err != nil {
		return publication.Staged{}, err
	}
	vid, err := p.putVerified(ctx, at+"package.tar.gz", archive)
	if err != nil {
		return publication.Staged{}, err
	}
	rec, _ := json.Marshal(attempt{Run: req.Run, DescriptorSHA256: staged.DescriptorSHA256, ArchiveKey: at + "package.tar.gz", ArchiveVersionID: vid,
		PackageSHA256: staged.PackageSHA256, PackageSize: staged.PackageSize, Created: p.now().UTC()})
	if _, err := p.putVerified(ctx, at+"attempt.json", rec); err != nil {
		return publication.Staged{}, err
	}
	return staged, nil
}

// putVerified uploads body with an explicit SHA-256 in a single request and
// verifies the stored content from the server checksum or by reading it
// back. ETags are never used as content hashes.
func (p *Publisher) putVerified(ctx context.Context, key string, body []byte) (string, error) {
	if len(body) > MaxArchiveBytes {
		return "", fmt.Errorf("object %s exceeds %d bytes", key, MaxArchiveBytes)
	}
	sum := sha256.Sum256(body)
	want := base64.StdEncoding.EncodeToString(sum[:])
	put, err := p.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(key), Body: bytes.NewReader(body),
		ChecksumSHA256: aws.String(want), ContentLength: aws.Int64(int64(len(body)))})
	if err != nil {
		return "", fmt.Errorf("%w: upload %s: %v", publication.ErrUnavailable, key, sanitize(err))
	}
	vid := versionID(put.VersionId)
	if err := p.verify(ctx, key, vid, sum); err != nil {
		return "", err
	}
	return vid, nil
}

func (p *Publisher) verify(ctx context.Context, key, vid string, sum [32]byte) error {
	in := &s3.HeadObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(key), ChecksumMode: types.ChecksumModeEnabled}
	if vid != "" {
		in.VersionId = aws.String(vid)
	}
	head, err := p.Client.HeadObject(ctx, in)
	if err != nil {
		return fmt.Errorf("%w: verify %s: %v", publication.ErrUnavailable, key, sanitize(err))
	}
	if c := aws.ToString(head.ChecksumSHA256); c != "" {
		if c != base64.StdEncoding.EncodeToString(sum[:]) {
			return fmt.Errorf("stored %s has a different SHA-256", key)
		}
		return nil
	}
	b, err := p.read(ctx, key, vid)
	if err != nil {
		return err
	}
	if sha256.Sum256(b) != sum {
		return fmt.Errorf("read-back of %s does not match the uploaded content", key)
	}
	return nil
}

func (p *Publisher) read(ctx context.Context, key, vid string) ([]byte, error) {
	in := &s3.GetObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(key)}
	if vid != "" {
		in.VersionId = aws.String(vid)
	}
	got, err := p.Client.GetObject(ctx, in)
	if err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("%s: %w", key, publication.ErrNotFound)
		}
		return nil, fmt.Errorf("%w: read %s: %v", publication.ErrUnavailable, key, sanitize(err))
	}
	defer got.Body.Close()
	b, err := io.ReadAll(io.LimitReader(got.Body, MaxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", publication.ErrUnavailable, key, err)
	}
	if len(b) > MaxArchiveBytes {
		return nil, fmt.Errorf("object %s exceeds %d bytes", key, MaxArchiveBytes)
	}
	return b, nil
}

// Recover returns the newest durably staged attempt whose archive still
// verifies, or ErrCaptureLost.
func (p *Publisher) Recover(ctx context.Context, run publication.RunRef) (publication.Staged, error) {
	prefix := p.runPrefix(run) + "attempts/"
	list, err := p.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(p.Dest.Bucket), Prefix: aws.String(prefix)})
	if err != nil {
		return publication.Staged{}, fmt.Errorf("%w: list attempts: %v", publication.ErrUnavailable, sanitize(err))
	}
	var attempts []attempt
	for _, o := range list.Contents {
		if !strings.HasSuffix(aws.ToString(o.Key), "/attempt.json") {
			continue
		}
		b, err := p.read(ctx, aws.ToString(o.Key), "")
		var a attempt
		if err != nil || json.Unmarshal(b, &a) != nil || a.Run != run {
			continue
		}
		attempts = append(attempts, a)
	}
	slices.SortFunc(attempts, func(a, b attempt) int { return b.Created.Compare(a.Created) })
	for _, a := range attempts {
		sum, err := hex.DecodeString(a.PackageSHA256)
		if err != nil || len(sum) != 32 {
			continue
		}
		if p.verify(ctx, a.ArchiveKey, a.ArchiveVersionID, [32]byte(sum)) == nil {
			return publication.Staged{Run: run, PublicationID: run.PublicationID(), DescriptorSHA256: a.DescriptorSHA256, PackageSHA256: a.PackageSHA256, PackageSize: a.PackageSize}, nil
		}
	}
	return publication.Staged{}, publication.ErrCaptureLost
}

// Publish commits staged content once. The run's single fixed commit key is
// created with If-None-Match: *, so concurrent or retried attempts reconcile
// one publication; an existing commit for the same content returns its
// original receipt, and different content is a conflict.
func (p *Publisher) Publish(ctx context.Context, req publication.PublishRequest) (publication.Receipt, error) {
	s := req.Staged
	if s.PublicationID != s.Run.PublicationID() {
		return publication.Receipt{}, publication.ErrConflict
	}
	if m, sig, head, err := p.readCommit(ctx, s.Run); err == nil {
		if err := checkCommitSigning(sig, req.Signing); err != nil {
			return publication.Receipt{}, err
		}
		return p.receipt(m, sig, head, s)
	} else if !errors.Is(err, publication.ErrNotFound) {
		return publication.Receipt{}, err
	}
	if _, err := req.Retention.ParseDuration(); err != nil {
		return publication.Receipt{}, err
	}
	if sg := req.Signing; sg != nil && sg.Mode != publication.SigningRequired && sg.Mode != publication.SigningDisabled {
		return publication.Receipt{}, fmt.Errorf("%w: signing mode %q", publication.ErrUnsupportedRecord, sg.Mode)
	}
	if err := checkNotAfter(req, p.now()); err != nil {
		return publication.Receipt{}, err
	}
	if na := req.Retention.NotAfter; na != nil {
		u := na.UTC()
		req.Retention.NotAfter = &u
	}
	a, err := p.stagedAttempt(ctx, s)
	if err != nil {
		return publication.Receipt{}, err
	}
	m := manifest{APIVersion: publication.APIVersion, Kind: kindCommit, PublicationID: s.PublicationID, Run: s.Run,
		DescriptorSHA256: s.DescriptorSHA256, ArchiveKey: a.ArchiveKey, ArchiveVersionID: a.ArchiveVersionID,
		PackageSHA256: s.PackageSHA256, PackageSize: s.PackageSize, Retention: req.Retention}
	body, _ := json.Marshal(m)
	// Commit gate: a Required intent commits only a stored signature that
	// verifies for this archive under the pinned key. There is no unsigned
	// fallback.
	if sg := req.Signing; sg != nil && sg.Mode == publication.SigningRequired {
		sig, err := p.requireSignature(ctx, s, sg)
		if err != nil {
			return publication.Receipt{}, err
		}
		body, _ = json.Marshal(signedManifest{APIVersion: publication.APIVersion, Kind: kindSignedCommit, PublicationID: s.PublicationID,
			Subject: commitSubject{Run: s.Run, DescriptorSHA256: s.DescriptorSHA256, ArchiveKey: a.ArchiveKey, ArchiveVersionID: a.ArchiveVersionID,
				PackageSHA256: s.PackageSHA256, PackageSize: s.PackageSize}, Retention: req.Retention, Signature: sig})
	}
	sum := sha256.Sum256(body)
	_, err = p.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(p.commitKey(s.Run)), Body: bytes.NewReader(body),
		ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(sum[:])), ContentLength: aws.Int64(int64(len(body))), IfNoneMatch: aws.String("*")})
	if err != nil && !isPreconditionFailed(err) {
		return publication.Receipt{}, fmt.Errorf("%w: commit: %v", publication.ErrUnavailable, sanitize(err))
	}
	// Whether this attempt won or another did, the stored commit decides.
	m, sig, head, err := p.readCommit(ctx, s.Run)
	if err != nil {
		return publication.Receipt{}, err
	}
	if err := checkCommitSigning(sig, req.Signing); err != nil {
		return publication.Receipt{}, err
	}
	return p.receipt(m, sig, head, s)
}

// stagedAttempt finds the verified attempt holding the staged content.
func (p *Publisher) stagedAttempt(ctx context.Context, s publication.Staged) (attempt, error) {
	got, err := p.Recover(ctx, s.Run)
	if err != nil {
		return attempt{}, err
	}
	if got.PackageSHA256 != s.PackageSHA256 || got.DescriptorSHA256 != s.DescriptorSHA256 {
		return attempt{}, fmt.Errorf("newest staged attempt differs from the content to publish: %w", publication.ErrConflict)
	}
	prefix := p.runPrefix(s.Run) + "attempts/"
	list, err := p.Client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(p.Dest.Bucket), Prefix: aws.String(prefix)})
	if err != nil {
		return attempt{}, fmt.Errorf("%w: list attempts: %v", publication.ErrUnavailable, sanitize(err))
	}
	var newest attempt
	for _, o := range list.Contents {
		if !strings.HasSuffix(aws.ToString(o.Key), "/attempt.json") {
			continue
		}
		b, err := p.read(ctx, aws.ToString(o.Key), "")
		var a attempt
		if err == nil && json.Unmarshal(b, &a) == nil && a.PackageSHA256 == s.PackageSHA256 && a.Created.After(newest.Created) {
			newest = a
		}
	}
	if newest.ArchiveKey == "" {
		return attempt{}, publication.ErrCaptureLost
	}
	return newest, nil
}

func (p *Publisher) commitKey(run publication.RunRef) string { return p.runPrefix(run) + "commit.json" }

// readManifest returns the run's commit with the fields both kinds share.
func (p *Publisher) readManifest(ctx context.Context, run publication.RunRef) (manifest, *s3.HeadObjectOutput, error) {
	m, _, head, err := p.readCommit(ctx, run)
	return m, head, err
}

// readCommit reads and strictly decodes the run's commit of either kind.
func (p *Publisher) readCommit(ctx context.Context, run publication.RunRef) (manifest, *commitSignature, *s3.HeadObjectOutput, error) {
	key := p.commitKey(run)
	b, err := p.read(ctx, key, "")
	if err != nil {
		return manifest{}, nil, nil, err
	}
	m, sig, err := decodeCommit(b)
	if err != nil {
		return manifest{}, nil, nil, fmt.Errorf("commit %s: %w", key, err)
	}
	if m.Run != run {
		return manifest{}, nil, nil, fmt.Errorf("commit %s is not this run's publication: %w", key, publication.ErrConflict)
	}
	head, err := p.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(key)})
	if err != nil {
		return manifest{}, nil, nil, fmt.Errorf("%w: head commit: %v", publication.ErrUnavailable, sanitize(err))
	}
	return m, sig, head, nil
}

// receipt derives the receipt from the stored commit: publishedAt is the
// commit object's immutable server time, and expiry uses the retention
// recorded at the first commit, never the retry's clock or retention.
func (p *Publisher) receipt(m manifest, sig *commitSignature, head *s3.HeadObjectOutput, s publication.Staged) (publication.Receipt, error) {
	if m.PackageSHA256 != s.PackageSHA256 || m.DescriptorSHA256 != s.DescriptorSHA256 {
		return publication.Receipt{}, fmt.Errorf("run committed different content: %w", publication.ErrConflict)
	}
	if head.LastModified == nil {
		return publication.Receipt{}, fmt.Errorf("%w: commit has no server time", publication.ErrUnavailable)
	}
	at := head.LastModified.UTC()
	expires, err := m.Retention.Expiry(at)
	if err != nil {
		return publication.Receipt{}, fmt.Errorf("%w: commit retention: %v", publication.ErrUnsupportedRecord, err)
	}
	r := publication.Receipt{PublicationID: m.PublicationID,
		Destination:      publication.Destination{ID: p.Dest.ID, Endpoint: p.Dest.Endpoint, Bucket: p.Dest.Bucket, Prefix: p.Dest.Prefix},
		Commit:           publication.Commit{ManifestKey: p.commitKey(m.Run), ManifestVersionID: versionID(head.VersionId), ArchiveKey: m.ArchiveKey, ArchiveVersionID: m.ArchiveVersionID},
		DescriptorSHA256: m.DescriptorSHA256, PackageSHA256: m.PackageSHA256, PackageSize: m.PackageSize,
		PublishedAt: at, Retention: m.Retention, ExpiresAt: expires}
	if p.Dest.CredentialSecret != nil {
		r.Destination.CredentialRef = &publication.SecretRef{Name: p.Dest.CredentialSecret.Name}
	}
	if sig != nil {
		r.Signature = sig.ref()
	}
	return r, r.Validate()
}

// Inspect reports publication state from storage.
func (p *Publisher) Inspect(ctx context.Context, run publication.RunRef) (publication.Status, error) {
	m, sig, head, err := p.readCommit(ctx, run)
	if errors.Is(err, publication.ErrNotFound) {
		if _, rerr := p.Recover(ctx, run); rerr == nil {
			return publication.Status{Phase: publication.PhaseUploading, PublicationID: run.PublicationID(), Availability: publication.AvailabilityUnavailable,
				Cleanup: publication.Cleanup{State: publication.CleanupNotDue}}, nil
		}
		return publication.Status{}, publication.ErrNotFound
	}
	if err != nil {
		return publication.Status{}, err
	}
	r, err := p.receipt(m, sig, head, publication.Staged{PackageSHA256: m.PackageSHA256, DescriptorSHA256: m.DescriptorSHA256})
	if err != nil {
		return publication.Status{}, err
	}
	st := publication.Committed(r)
	if r.ExpiredAt(p.now()) {
		st.Phase, st.Availability, st.Cleanup.State = publication.PhaseExpired, publication.AvailabilityExpired, publication.CleanupPending
		return st, nil
	}
	if f, err := p.archiveHealth(ctx, r); err != nil {
		return publication.Status{}, err
	} else if f != nil {
		st.Availability, st.Failure = publication.AvailabilityUnavailable, f
	}
	return st, nil
}

// archiveHealth checks that a committed archive still exists with its
// committed size and, where the service returns it, its SHA-256. It reads
// only object metadata. A nil failure means the archive looks intact; an
// error means the backend could not be asked.
func (p *Publisher) archiveHealth(ctx context.Context, r publication.Receipt) (*publication.Failure, error) {
	in := &s3.HeadObjectInput{Bucket: aws.String(p.Dest.Bucket), Key: aws.String(r.Commit.ArchiveKey), ChecksumMode: types.ChecksumModeEnabled}
	if r.Commit.ArchiveVersionID != "" {
		in.VersionId = aws.String(r.Commit.ArchiveVersionID)
	}
	head, err := p.Client.HeadObject(ctx, in)
	now := p.now().UTC()
	if err != nil {
		if isNotFound(err) {
			return &publication.Failure{Reason: publication.FailureObjectMissing, Message: "the committed archive is missing before its expiry", At: now}, nil
		}
		return nil, fmt.Errorf("%w: inspect archive: %v", publication.ErrUnavailable, sanitize(err))
	}
	if aws.ToInt64(head.ContentLength) != r.PackageSize {
		return &publication.Failure{Reason: publication.FailureIntegrityFailed, Message: "the committed archive has a different size", At: now}, nil
	}
	if c := aws.ToString(head.ChecksumSHA256); c != "" {
		sum, err := hex.DecodeString(r.PackageSHA256)
		if err != nil || c != base64.StdEncoding.EncodeToString(sum) {
			return &publication.Failure{Reason: publication.FailureIntegrityFailed, Message: "the committed archive has a different SHA-256", At: now}, nil
		}
	}
	if g := r.Signature; g != nil {
		return p.signatureHealth(ctx, g, now)
	}
	return nil, nil
}

// signatureHealth checks a signed publication's committed signature object:
// it must exist before expiry and its bytes (small and bounded, so read in
// full rather than trusting optional checksum metadata) must have the
// committed size and SHA-256. Damaged signature material makes the package
// unavailable; it is never served as unsigned.
func (p *Publisher) signatureHealth(ctx context.Context, g *publication.Signature, now time.Time) (*publication.Failure, error) {
	b, err := p.read(ctx, g.Key, g.VersionID)
	switch {
	case errors.Is(err, publication.ErrNotFound):
		return &publication.Failure{Reason: publication.FailureObjectMissing, Message: "the committed signature is missing before its expiry", At: now}, nil
	case err != nil:
		return nil, fmt.Errorf("%w: inspect signature: %v", publication.ErrUnavailable, sanitize(err))
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != g.Size || hex.EncodeToString(sum[:]) != g.SHA256 {
		return &publication.Failure{Reason: publication.FailureIntegrityFailed, Message: "the committed signature has different bytes", At: now}, nil
	}
	return nil, nil
}

// Delete removes every owned object version under the run's prefix after
// expiry. Full retention reconciliation (finalizers, partial-failure states,
// locks) is add-s3-evidence-publishing group 5.
func (p *Publisher) Delete(ctx context.Context, run publication.RunRef) (publication.Cleanup, error) {
	st, err := p.Inspect(ctx, run)
	if err != nil && !errors.Is(err, publication.ErrNotFound) {
		return publication.Cleanup{}, err
	}
	if err == nil && st.Phase == publication.PhaseCommitted {
		return st.Cleanup, publication.ErrRetentionActive
	}
	now := p.now().UTC()
	problems := cleanup(ctx, p.Client, p.Dest.Bucket, p.runPrefix(run))
	// Deletion is confirmed only when no owned version or marker remains.
	if left, err := p.listVersions(ctx, p.runPrefix(run)); err != nil {
		problems = append(problems, fmt.Sprintf("verify deletion: %v", sanitize(err)))
	} else if len(left) > 0 {
		problems = append(problems, fmt.Sprintf("%d owned object versions remain", len(left)))
	}
	if len(problems) > 0 {
		msg := truncateMsg(strings.Join(problems, "; "))
		if blocked(msg) {
			return publication.Cleanup{State: publication.CleanupRetentionBlocked, LastAttempt: &now, Message: msg},
				fmt.Errorf("%w: %s", publication.ErrRetentionBlocked, problems[0])
		}
		return publication.Cleanup{State: publication.CleanupDeletionFailed, LastAttempt: &now, Message: msg},
			fmt.Errorf("%w: %s", publication.ErrUnavailable, problems[0])
	}
	return publication.Cleanup{State: publication.CleanupDeleted, LastAttempt: &now}, nil
}

// blocked recognizes refusals an administrator must resolve: object locks,
// legal holds, and missing delete permission.
func blocked(msg string) bool {
	for _, code := range []string{"AccessDenied", "ObjectLocked", "InvalidRetentionPeriod", "legal hold", "object lock", "Object is WORM protected"} {
		if strings.Contains(strings.ToLower(msg), strings.ToLower(code)) {
			return true
		}
	}
	return false
}

func truncateMsg(s string) string {
	if len(s) > publication.MaxMessageLength {
		return s[:publication.MaxMessageLength-3] + "..."
	}
	return s
}

func versionID(v *string) string {
	if s := aws.ToString(v); s != "null" {
		return s
	}
	return ""
}

func isNotFound(err error) bool {
	var api smithy.APIError
	return (errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound")) || httpStatus(err) == 404
}

func isPreconditionFailed(err error) bool {
	var api smithy.APIError
	return (errors.As(err, &api) && api.ErrorCode() == "PreconditionFailed") || httpStatus(err) == 412
}

// ValidatePackage checks a package directory before it is archived: the
// descriptor and exact file inventory (no traversal, symlinks, or extra
// files), a capture this build's installed providers read
// (collector.ReadCapture), OSCAL schemas and reference closure for
// assessment packages, engine-policy verification for controller (payload
// 2 and 3) captures, re-evaluation of a payload 3's frozen inputs to its
// stored evaluation, every packaged bundle against the descriptor's content record,
// a known, scope-valid scan disposition in summary.json when it has one,
// and namespace projection for namespace-scope packages. A package with a
// provider record is checked by record validation (validateRecord). The
// installed providers are the production registry (installed.Registry).
func ValidatePackage(dir string) (publication.Descriptor, error) {
	return ValidatePackageWith(dir, installed.Registry())
}

// ValidatePackageWith is ValidatePackage with the given installed
// providers, for tests with a test registry (one that installs the
// test-only reporting provider). Production validates with
// installed.Registry() only.
func ValidatePackageWith(dir string, readers *provider.Registry) (publication.Descriptor, error) {
	d, err := publication.LoadDescriptor(dir)
	if err != nil {
		return d, err
	}
	if err := publication.VerifyDir(dir, d); err != nil {
		return d, err
	}
	// Protected supporting evidence: only in platform packages, its context
	// the contract, every included copy inventoried with its registered
	// digest, and no copy that the context does not include.
	if err := coverage.VerifySupportingPackage(dir, d); err != nil {
		return d, err
	}
	// Coverage summaries: known version, references to packaged files with
	// matching checksums, and a text that is the JSON's rendering.
	if err := collector.VerifyCoverage(dir, d); err != nil {
		return d, err
	}
	if slices.ContainsFunc(d.Files, func(f publication.File) bool { return f.Role == publication.RoleCoverage }) {
		var f coverage.Files
		if f.JSON, err = os.ReadFile(filepath.Join(dir, publication.CoverageFile)); err != nil {
			return d, err
		}
		if f.Text, err = os.ReadFile(filepath.Join(dir, publication.CoverageTextFile)); err != nil {
			return d, err
		}
		if err := coverage.VerifyFiles(f); err != nil {
			return d, err
		}
	}
	// The informational scan disposition in summary.json: a known version
	// valid for the package's scope, or none (packages of bindings without
	// a scan block, and every earlier package).
	if _, err := publication.ReadScanDisposition(dir, d); err != nil {
		return d, err
	}
	if _, err := os.Stat(filepath.Join(dir, collector.RegisteredRecordFile)); err == nil {
		return d, validateRecord(dir, d, readers)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "capture.json"))
	hasCapture := err == nil
	v2 := false
	var capture collector.CaptureDocument
	if hasCapture {
		if capture, err = packageCapture(raw, readers); err != nil {
			return d, err
		}
		v2 = capture.Continuous()
	}
	if v2 && capture.Header.PayloadVersion == collector.CaptureV3Version {
		// A package that records its evaluation inputs must re-evaluate,
		// from them alone, to its stored evaluation. Earlier packages
		// record none and are validated exactly as before.
		ev, err := os.ReadFile(filepath.Join(dir, collector.EvaluationFile))
		if err != nil {
			return d, err
		}
		if _, err := collector.ReadSnapshot(capture, readers, ev); err != nil {
			return d, err
		}
	}
	if d.PackageKind == publication.KindAssessment {
		schema := filepath.Join(dir, "content/schemas/oscal-1.1.3.json")
		for _, name := range []string{"assessment-plan", "assessment-results", "system-security-plan"} {
			if err := assessment.Schema(filepath.Join(dir, name+".json"), schema); err != nil {
				return d, fmt.Errorf("%s: %w", name, err)
			}
		}
		if err := assessment.ValidateReferences(dir); err != nil {
			return d, err
		}
		if v2 {
			if err := collector.VerifyPackage(dir); err != nil {
				return d, err
			}
		}
		// Every packaged bundle is the one the descriptor records.
		if err := collector.VerifyContent(dir, d.Revisions.Content); err != nil {
			return d, err
		}
	}
	if d.Scope.Kind == publication.ScopeNamespace {
		if !v2 || d.Scope.Request == nil {
			return d, errors.New("a namespace package requires a projected controller capture")
		}
		// The shared projection check, then the evaluation the descriptor
		// summarizes. No other provider's payload has an installed
		// extractor, so only a Kyverno projection is a namespace package.
		ns := projection.Scope{Name: d.Scope.Request.Namespace, UID: d.Scope.Request.NamespaceUID}
		if err := capture.ValidateNamespace(ns, nil); err != nil {
			return d, fmt.Errorf("namespace scope: %w", err)
		}
		c, err := capture.KyvernoCapture()
		if err != nil {
			return d, err
		}
		var ev collector.Evaluation
		raw, err := os.ReadFile(filepath.Join(dir, "evaluation.json"))
		if err == nil {
			err = json.Unmarshal(raw, &ev)
		}
		if err != nil {
			return d, fmt.Errorf("namespace scope: evaluation: %w", err)
		}
		if err := collector.ValidateProjectedEvaluation(c, ev); err != nil {
			return d, fmt.Errorf("namespace scope: %w", err)
		}
		// A namespace diagnostic is the fixed text of its stable reason,
		// in the descriptor and in diagnostic.json alike.
		if err := collector.ValidateNamespaceDiagnostic(d.Diagnostic); err != nil {
			return d, fmt.Errorf("namespace scope: %w", err)
		}
		if d.PackageKind == publication.KindDiagnostic {
			var file publication.Diagnostic
			raw, err := os.ReadFile(filepath.Join(dir, "diagnostic.json"))
			if err == nil {
				err = json.Unmarshal(raw, &file)
			}
			if err != nil {
				return d, fmt.Errorf("namespace scope: diagnostic: %w", err)
			}
			if err := collector.ValidateNamespaceDiagnostic(&file); err != nil {
				return d, fmt.Errorf("namespace scope: diagnostic.json: %w", err)
			}
		}
	}
	return d, nil
}

// packageCapture reads a package's capture through the collector's
// compatibility boundary. A package is archived only when this build can
// read its payload and evaluate it with the recorded evaluator, so a later
// reader of the same build can replay what it published. Package
// verification is provider-specific and exists only for the Kyverno
// provider's captures (a legacy version 1 or 2 document, or a Kyverno
// envelope of payload 2 or 3): any other installed provider's capture is refused
// rather than archived unverified.
func packageCapture(raw []byte, readers collector.CaptureReaders) (collector.CaptureDocument, error) {
	c, err := collector.ReadCapture(raw, readers)
	if err != nil {
		return collector.CaptureDocument{}, err
	}
	if err := c.CheckEvaluator(readers); err != nil {
		return collector.CaptureDocument{}, err
	}
	if c.Header.Provider != collector.LegacyProvider {
		return collector.CaptureDocument{}, fmt.Errorf("%w: %s: this build cannot verify a %s package", collector.ErrUnsupportedCapture, c.Header, c.Header.Provider)
	}
	return c, nil
}

// Archive builds the package archive of a validated package directory
// (publication.Archive), bounded by MaxArchiveBytes.
func Archive(dir string) ([]byte, error) {
	b, err := publication.Archive(dir)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxArchiveBytes {
		return nil, fmt.Errorf("package archive exceeds %d bytes", MaxArchiveBytes)
	}
	return b, nil
}

// LoadCredentials reads static credentials from a Secret in the controller's
// own namespace. It is called for each client build, so rotated Secret data
// is picked up. Errors name the Secret and key but never contain values.
func LoadCredentials(ctx context.Context, r client.Reader, namespace string, ref *SecretRef) (*StaticCredentials, error) {
	if ref == nil {
		return nil, nil
	}
	sec := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, sec); err != nil {
		return nil, fmt.Errorf("%w: secret %s/%s: %v", ErrCredentials, namespace, ref.Name, err)
	}
	idKey, secretKey := ref.AccessKeyIDKey, ref.SecretAccessKeyKey
	if idKey == "" {
		idKey = "accessKeyID"
	}
	if secretKey == "" {
		secretKey = "secretAccessKey"
	}
	id, secret := strings.TrimSpace(string(sec.Data[idKey])), strings.TrimSpace(string(sec.Data[secretKey]))
	var missing []string
	if id == "" {
		missing = append(missing, idKey)
	}
	if secret == "" {
		missing = append(missing, secretKey)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: secret %s/%s lacks %s", ErrCredentials, namespace, ref.Name, strings.Join(missing, ", "))
	}
	return &StaticCredentials{AccessKeyID: id, SecretAccessKey: secret}, nil
}

// validateRecord is record validation (add-trivy-vulnerability-assessment
// task 3.7, design Decision 5): the validation of a package that retains a
// provider record, dispatched on the record's version. Every version
// shares the invariants of the record path: the exact file inventory
// (checked before), strict decoding, a stored evaluation that is one
// evaluation of the record's view and the derivation of what the record
// records, the uncaptured rules, an assessment's OSCAL and packaged
// content (validateAssessmentFiles), and a namespace package's projected
// view, inventory and fixed diagnostic. Each provider type adds its own
// identity and authorization checks:
//
//   - versions 1 and 2, a registered external provider's package
//     (validateRegistered, unchanged): the capture is read under the
//     record's complete registration, and disclosures come from
//     external.Disclosures;
//   - version 3, an in-tree reporting-only provider's package
//     (validateInTree): no registration anywhere, the capture header is
//     the record's provider identity, the installed providers read it,
//     the installed pure evaluator recomputes the stored evaluation, and
//     disclosures come from the provider's namespace extractor.
//
// Every other version is refused, never read as another type's package or
// as a Kyverno one.
func validateRecord(dir string, d publication.Descriptor, readers *provider.Registry) error {
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		return err
	}
	switch version, err := external.RecordVersionOf(raw); {
	case err != nil:
		return err
	case version == external.RecordVersion || version == external.RecordVersionCombined:
		return validateRegistered(dir, d)
	case version == external.RecordVersionInTree:
		return validateInTree(dir, d, readers)
	default:
		return fmt.Errorf("%s version %d is not %d, %d or %d", collector.RegisteredRecordFile, version,
			external.RecordVersion, external.RecordVersionCombined, external.RecordVersionInTree)
	}
}

// validateAssessmentFiles checks an assessment package's OSCAL documents
// against the packaged schema, their reference closure, and every
// packaged bundle against the descriptor's content record. A Diagnostic
// has none to check.
func validateAssessmentFiles(dir string, d publication.Descriptor) error {
	if d.PackageKind != publication.KindAssessment {
		return nil
	}
	schema := filepath.Join(dir, "content/schemas/oscal-1.1.3.json")
	for _, name := range []string{"assessment-plan", "assessment-results", "system-security-plan"} {
		if err := assessment.Schema(filepath.Join(dir, name+".json"), schema); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := assessment.ValidateReferences(dir); err != nil {
		return err
	}
	return collector.VerifyContent(dir, d.Revisions.Content)
}

// namespaceRecordScope checks the namespace part every single-source
// provider record shares: the record's view is the projection to the
// package's namespace, and the record counts or locates no withheld
// item. It returns the namespace the package may disclose.
func namespaceRecordScope(d publication.Descriptor, view collector.CaptureV2, withheld int, diagnostics []external.Diagnostic) (projection.Scope, error) {
	q := d.Scope.Request
	switch p := view.Projection; {
	case q == nil || p == nil || p.NamespaceUID != q.NamespaceUID || p.Namespace != q.Namespace:
		return projection.Scope{}, errors.New("namespace scope: the provider record's view is not this namespace's projection")
	case withheld != 0 || len(diagnostics) > 0:
		return projection.Scope{}, errors.New("namespace scope: the provider record counts or locates withheld items")
	}
	if err := collector.ValidateProjection(view); err != nil {
		return projection.Scope{}, fmt.Errorf("namespace scope: %w", err)
	}
	return projection.Scope{Name: q.Namespace, UID: q.NamespaceUID}, nil
}

// namespaceRecordInventory checks that a single-source record's inventory
// names only the package's namespace, and that its diagnostic, if any, is
// a namespace diagnostic's fixed text.
func namespaceRecordInventory(d publication.Descriptor, ns projection.Scope, inv external.Inventory) error {
	for _, s := range inv.Subjects {
		if s.NamespaceUID != ns.UID {
			return errors.New("namespace scope: the inventory names another namespace")
		}
	}
	if err := collector.ValidateNamespaceDiagnostic(d.Diagnostic); err != nil {
		return fmt.Errorf("namespace scope: %w", err)
	}
	return nil
}

// validateInTree is record validation of provider record version 3, an
// in-tree reporting-only provider's package (design Decision 5): the
// package reads through its record with the installed providers
// (external.ReadInTreePackage: the record is strict and carries no
// registration or remote identity, its provider is installed as
// recorded, reads the payload and evaluator versions and is
// reporting-only with the recorded inventory shape, the capture records
// no registration and its header is the record's provider identity, and
// the stored evaluation is the derivation of the recorded results); an
// assessment's OSCAL and content verify; a namespace package discloses
// only its namespace, checked through the provider's namespace extractor;
// and the installed pure evaluator recomputes the stored evaluation from
// the package alone. A package is archived only when this build can
// recompute what it publishes, so a test-only or uninstalled provider's
// package is refused.
func validateInTree(dir string, d publication.Descriptor, readers *provider.Registry) error {
	p, err := external.ReadInTreePackage(dir, readers)
	if err != nil {
		return err
	}
	if err := validateAssessmentFiles(dir, d); err != nil {
		return err
	}
	if d.Scope.Kind == publication.ScopeNamespace {
		// Disclosure is checked before anything evaluates the payload.
		if err := validateInTreeNamespace(d, p, readers); err != nil {
			return err
		}
	}
	if p.Record.Uncaptured != nil {
		return nil
	}
	_, err = p.Recompute(readers)
	return err
}

// validateInTreeNamespace is the namespace check of a version 3 package:
// the shared checks of the view, withheld items, inventory and diagnostic;
// a frozen scope and container inventory of this namespace only; and a
// retained capture that discloses only this namespace, read back by the
// provider's namespace extractor and checked by projection.Check. A
// provider without an extractor for the payload has no namespace
// packages.
func validateInTreeNamespace(d publication.Descriptor, p external.InTreePackage, readers *provider.Registry) error {
	rec := p.Record
	ns, err := namespaceRecordScope(d, rec.View, rec.Withheld, rec.Diagnostics)
	if err != nil {
		return err
	}
	for _, n := range rec.Inventory.Scope.Namespaces {
		if n.UID != ns.UID {
			return errors.New("namespace scope: the inventory's scope names another namespace")
		}
	}
	if len(rec.Containers) > 0 {
		ci, err := collector.ReadContainerInventory(rec.Containers)
		if err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
		for _, u := range ci.Uses {
			if u.Workload.NamespaceUID != ns.UID {
				return errors.New("namespace scope: the container inventory names another namespace")
			}
		}
		for _, u := range ci.Unattributed {
			if u.NamespaceUID != ns.UID {
				return errors.New("namespace scope: the container inventory names another namespace")
			}
		}
	}
	if rec.Uncaptured == nil {
		impl, err := readers.Reporting(rec.Provider.Contract)
		if err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
		h := p.Capture.Header
		extractors := collector.NamespaceExtractors{}
		if x := impl.Extractor(h.PayloadVersion); x != nil {
			extractors[collector.PayloadRef{Provider: h.Provider, Version: h.PayloadVersion}] = x
		}
		if err := p.Capture.ValidateNamespace(ns, extractors); err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
	}
	return namespaceRecordInventory(d, ns, rec.Inventory)
}

// validateRegistered validates a registered external provider's package
// (add-external-assessment-providers 3.3): its capture reads back under
// the registration its provider record names, its stored evaluation is
// one evaluation of the record's frozen scope view and exactly the host's
// assessment of the recorded observations (external.ReplayPackage without
// an evaluator), an assessment's OSCAL and packaged content verify, and a
// namespace package discloses only its namespace: a projected view, a
// payload whose every item belongs to the namespace instance, no withheld
// counts and a namespace diagnostic's fixed text. A combined package
// (provider record version 2) is read with both captures and checked for
// both sources (validateCombinedNamespace).
func validateRegistered(dir string, d publication.Descriptor) error {
	if _, err := external.ReplayPackage(context.Background(), dir, nil); err != nil {
		return err
	}
	if err := validateAssessmentFiles(dir, d); err != nil {
		return err
	}
	if d.Scope.Kind != publication.ScopeNamespace {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, collector.RegisteredRecordFile))
	if err != nil {
		return err
	}
	if v, err := external.RecordVersionOf(raw); err == nil && v == external.RecordVersionCombined {
		return validateCombinedNamespace(dir, d, raw)
	}
	rec, err := external.ReadRecord(raw)
	if err != nil {
		return err
	}
	ns, err := namespaceRecordScope(d, rec.View, rec.Withheld, rec.Diagnostics)
	if err != nil {
		return err
	}
	if rec.Uncaptured == nil {
		// A package without a capture (ReplayPackage checked it retains
		// none) discloses no payload.
		capture, err := os.ReadFile(filepath.Join(dir, collector.CaptureFile))
		if err != nil {
			return err
		}
		doc, err := collector.ReadCapture(capture, rec.Registration.CaptureReaders())
		if err != nil {
			return err
		}
		items, err := external.Disclosures(rec.Inventory, doc.Payload)
		if err == nil {
			err = projection.Check(ns, items)
		}
		if err != nil {
			return fmt.Errorf("namespace scope: %w", err)
		}
	}
	return namespaceRecordInventory(d, ns, rec.Inventory)
}

// validateCombinedNamespace is validateRegistered's namespace check of a
// combined package (provider record version 2,
// add-narrow-scan-combined-evidence design Decision 6), which
// external.ReplayPackage already read: the view is this namespace's
// projection; no source counts or locates withheld items or names the
// scan's operation identity; the run's inventory and both partitions name
// only this namespace; each captured payload discloses only it; and the
// diagnostic is the namespace's fixed text.
func validateCombinedNamespace(dir string, d publication.Descriptor, raw []byte) error {
	rec, err := external.ReadCombinedRecord(raw)
	if err != nil {
		return err
	}
	q := d.Scope.Request
	if p := rec.View.Projection; q == nil || p == nil || p.NamespaceUID != q.NamespaceUID || p.Namespace != q.Namespace {
		return errors.New("namespace scope: the provider record's view is not this namespace's projection")
	}
	if err := collector.ValidateProjection(rec.View); err != nil {
		return fmt.Errorf("namespace scope: %w", err)
	}
	inventories := []external.Inventory{rec.Inventory}
	for _, s := range rec.Sources {
		switch {
		case s.Withheld != 0 || len(s.Diagnostics) > 0:
			return fmt.Errorf("namespace scope: the %s source counts or locates withheld items", s.Source)
		case s.OperationID != "":
			return fmt.Errorf("namespace scope: the %s source names an operation identity", s.Source)
		}
		inventories = append(inventories, s.Inventory)
		if s.Uncaptured != nil {
			continue
		}
		capture, err := os.ReadFile(filepath.Join(dir, s.CaptureFile))
		if err != nil {
			return err
		}
		doc, err := collector.ReadCapture(capture, rec.Registration.CaptureReaders())
		if err != nil {
			return err
		}
		items, err := external.Disclosures(s.Inventory, doc.Payload)
		if err == nil {
			err = projection.Check(projection.Scope{Name: q.Namespace, UID: q.NamespaceUID}, items)
		}
		if err != nil {
			return fmt.Errorf("namespace scope: the %s capture: %w", s.Source, err)
		}
	}
	for _, inv := range inventories {
		for _, s := range inv.Subjects {
			if s.NamespaceUID != q.NamespaceUID {
				return errors.New("namespace scope: an inventory names another namespace")
			}
		}
	}
	if err := collector.ValidateNamespaceDiagnostic(d.Diagnostic); err != nil {
		return fmt.Errorf("namespace scope: %w", err)
	}
	return nil
}
