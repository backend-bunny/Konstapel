package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/registry"
)

// Push is the explicit push of a built bundle (konstapel bundle push,
// enable-independent-bundle-authoring task 5.3). It writes the exact bytes
// of an already verified OCI image layout write-once to REPOSITORY:VERSION
// through the same registry session as Publish (registry.Client.Open: TLS,
// credential preflight and scope, redirect rules, redaction) and reads the
// subject back by digest through the consumer's adapter.
//
// Push writes only the empty config blob, the layer blob, the manifest by
// digest and, last, the version tag. It writes no publication record, no
// signature, no attestation and no other referrer, and it never deletes or
// moves a tag. A version tag that names other bytes is a conflict and
// nothing is written. The same bytes under the tag are idempotent: only
// missing pieces are pushed.

// PushTarget is where and how Push writes.
type PushTarget struct {
	// Repository is host[:port]/path. The tag is the bundle version.
	Repository string
	// Client writes and reads back. It must carry a CredentialProvider that
	// answers for the registry host: the write session always demands a
	// credential (PublisherCredential), and the read-back uses the same
	// credential, because a private registry may refuse anonymous reads.
	Client *registry.Client
	// Attempts bounds the runs of the whole idempotent sequence (write, then
	// read back) after a temporary failure (default 3). Delay is the wait
	// before the second run (default 2s); it doubles up to 30s.
	Attempts int
	Delay    time.Duration
}

// PushResult describes a push. It contains no credentials.
type PushResult struct {
	Repository string  `json:"repository"`
	Tag        string  `json:"tag"`
	Digest     string  `json:"digest"`
	Outcome    Outcome `json:"outcome,omitempty"`
	// Actions are the pieces in push order, over all attempts.
	Actions  []Action `json:"actions"`
	Attempts int      `json:"attempts"`
	// ReadBack: the tag named Digest and registry.Client.Fetch by Digest
	// returned the pushed manifest and layer bytes.
	ReadBack bool `json:"readBack"`
}

// Push pushes the built archive a (its Manifest and Layer bytes, not
// rebuilt) to t. It returns a PushResult (also on error, describing what
// was done) and nil or an error wrapping ErrConflict, ErrIncompleteRemote,
// ErrReadBack or ErrFrozenInputs, or a registry configuration error such as
// registry.ErrCredentials or registry.ErrUnauthorized.
func Push(ctx context.Context, a *bundle.Archive, t PushTarget) (*PushResult, error) {
	if a == nil || a.Descriptor == nil {
		return nil, fmt.Errorf("%w: no built bundle", ErrFrozenInputs)
	}
	if err := checkPushable(a); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFrozenInputs, err)
	}
	if t.Client == nil {
		return nil, fmt.Errorf("%w: push target needs a client", registry.ErrInvalidRequest)
	}
	if err := bundle.ValidateRepository(t.Repository); err != nil {
		return nil, fmt.Errorf("%w: %w", registry.ErrInvalidRequest, err)
	}
	tag := a.Descriptor.Version
	if !tagPattern.MatchString(tag) {
		return nil, fmt.Errorf("%w: version %q is not a valid OCI tag", ErrFrozenInputs, tag)
	}
	attempts, delay := t.Attempts, t.Delay
	if attempts <= 0 {
		attempts = 3
	}
	if delay <= 0 {
		delay = 2 * time.Second
	}
	mu := lockFor(t.Repository + ":" + tag)
	mu.Lock()
	defer mu.Unlock()

	res := &PushResult{Repository: t.Repository, Tag: tag, Digest: a.ManifestDigest, Actions: []Action{}}
	p := &pusher{a: a, t: t, res: res,
		src: bundle.BundleSource{Name: a.Descriptor.Name, Repository: t.Repository, CredentialSecret: &PublisherCredential}}
	var err error
	for i := 0; i < attempts; i++ {
		res.Attempts = i + 1
		if err = p.once(ctx); err == nil {
			break
		}
		if !retryablePush(err) || ctx.Err() != nil || i == attempts-1 {
			break
		}
		select {
		case <-time.After(delay):
		case <-ctx.Done():
		}
		delay = min(2*delay, 30*time.Second)
	}
	res.Outcome = pushOutcome(res.Actions)
	if err != nil {
		if retryablePush(err) && !errors.Is(err, ErrIncompleteRemote) && !errors.Is(err, ErrReadBack) {
			err = incomplete(fmt.Sprintf("after %d attempt(s)", res.Attempts), err)
		}
		return res, err
	}
	return res, nil
}

// checkPushable checks that the bytes are one bundle manifest and its
// layer, with the digests that the archive states.
func checkPushable(a *bundle.Archive) error {
	if digestOf(a.Manifest) != a.ManifestDigest {
		return errors.New("the manifest bytes do not match the manifest digest")
	}
	layerDigest, layerSize, err := bundle.ValidateManifest(a.Manifest)
	if err != nil {
		return err
	}
	if layerDigest != a.LayerDigest || digestOf(a.Layer) != layerDigest || int64(len(a.Layer)) != layerSize {
		return errors.New("the layer bytes do not match the layer that the manifest names")
	}
	if err := bundle.CheckManifestFormat(a.Manifest, a.Descriptor); err != nil {
		return err
	}
	return nil
}

// retryablePush: a temporary registry failure. A conflict, a mismatch, a
// refused or missing credential, a trust or scope error, cancellation and
// permanent content errors are never retried.
func retryablePush(err error) bool {
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrReadBack) || errors.Is(err, ErrFrozenInputs) {
		return false
	}
	return retryableReadBack(err)
}

func pushOutcome(actions []Action) Outcome {
	wrote := false
	for _, a := range actions {
		if a.Piece == "tag" && a.State == StatePushed {
			return Created
		}
		wrote = wrote || a.State != StateExisting
	}
	if wrote {
		return Completed
	}
	return AlreadyPublished
}

type pusher struct {
	a   *bundle.Archive
	t   PushTarget
	src bundle.BundleSource
	res *PushResult
}

func (p *pusher) act(piece, d, state string) {
	p.res.Actions = append(p.res.Actions, Action{Piece: piece, Digest: d, State: state})
}

// once runs the whole sequence one time. Every step checks before it
// writes, so a repeated run writes only what is missing.
func (p *pusher) once(ctx context.Context) error {
	w, err := p.t.Client.Open(ctx, p.src)
	if err != nil {
		return err
	}
	limit := p.t.Client.Limits().MaxManifestBytes
	tag := p.res.Tag
	cur, _, err := getTag(ctx, w, tag, limit)
	if err != nil {
		return incomplete("read tag "+tag, err)
	}
	if cur != "" && cur != p.a.ManifestDigest {
		return fmt.Errorf("%w: tag %s of %s names %s, not the built %s; a pushed version is never replaced, and nothing was written",
			ErrConflict, tag, p.t.Repository, cur, p.a.ManifestDigest)
	}
	empty := []byte("{}")
	if err := pushBlob(ctx, w, p.act, "config", ocispec.Descriptor{MediaType: bundle.EmptyConfigMediaType, Digest: bundle.EmptyConfigDigest, Size: 2}, empty); err != nil {
		return err
	}
	if err := pushBlob(ctx, w, p.act, "layer", ocispec.Descriptor{MediaType: bundle.LayerMediaType, Digest: digest.Digest(p.a.LayerDigest), Size: int64(len(p.a.Layer))}, p.a.Layer); err != nil {
		return err
	}
	if err := pushManifest(ctx, w, p.act, "manifest", p.a.Manifest, false); err != nil {
		return err
	}
	if cur == "" {
		if err := p.bindTag(ctx, w, limit); err != nil {
			return err
		}
	} else {
		p.act("tag", cur, StateExisting)
	}
	// Whoever wrote it, the tag must now name the built subject.
	now, _, err := getTag(ctx, w, tag, limit)
	if err != nil {
		return incomplete("re-read tag "+tag, err)
	}
	if now != p.a.ManifestDigest {
		return fmt.Errorf("%w: tag %s now names %s, not %s; another client wrote it concurrently. Nothing was changed back; resolve by hand",
			ErrConflict, tag, now, p.a.ManifestDigest)
	}
	return p.readBack(ctx)
}

// bindTag pushes the version tag last. It re-reads the tag first: a tag
// created meanwhile for the same subject is accepted, for other bytes it
// is a conflict and nothing is written.
func (p *pusher) bindTag(ctx context.Context, w *registry.Session, limit int64) error {
	tag := p.res.Tag
	cur, _, err := getTag(ctx, w, tag, limit)
	switch {
	case err != nil:
		return incomplete("re-check tag "+tag, err)
	case cur == p.a.ManifestDigest:
		p.act("tag", cur, StateExisting)
		return nil
	case cur != "":
		return fmt.Errorf("%w: tag %s was created concurrently for %s, not the built %s; it is not replaced",
			ErrConflict, tag, cur, p.a.ManifestDigest)
	}
	desc := manifestDesc(p.a.Manifest)
	if err := w.Repository.Manifests().PushReference(ctx, desc, bytes.NewReader(p.a.Manifest), tag); err != nil {
		return incomplete("push tag "+tag, w.Err("push tag "+tag, err))
	}
	p.act("tag", desc.Digest.String(), StatePushed)
	return nil
}

// readBack fetches the subject by digest through the consumer's adapter,
// with the push credential, and compares the bytes. A registry that does
// not show the subject yet is retried by Push; other bytes are not.
func (p *pusher) readBack(ctx context.Context) error {
	r, err := p.t.Client.Fetch(ctx, p.src, p.a.ManifestDigest)
	if err != nil {
		if errors.Is(err, registry.ErrIntegrity) || errors.Is(err, registry.ErrUnexpectedDescriptor) {
			return fmt.Errorf("%w: %s@%s: %w", ErrReadBack, p.t.Repository, p.a.ManifestDigest, err)
		}
		return err
	}
	if !bytes.Equal(r.Manifest, p.a.Manifest) || !bytes.Equal(r.Layer, p.a.Layer) {
		return fmt.Errorf("%w: %s@%s: the manifest or layer bytes differ from the built bundle", ErrReadBack, p.t.Repository, p.a.ManifestDigest)
	}
	p.res.ReadBack = true
	return nil
}
