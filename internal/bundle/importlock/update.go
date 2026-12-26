package importlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/oscalresolve"
)

// Options select the lock operation.
type Options struct {
	// Refresh fetches every remote import again and adopts changed bytes.
	// Without it, Update keeps each pin: it fetches only imports that the
	// lock does not list, and restores a missing copy only with its locked
	// bytes.
	Refresh bool
	// Fetcher fetches remote documents. Nil refuses every fetch, so an
	// Update without a Fetcher only checks and prunes the lock.
	Fetcher *Fetcher
}

// Action is what Update did with one import.
type Action string

const (
	// Added: a new import, fetched and pinned.
	Added Action = "added"
	// Updated: a refresh fetched other bytes and pinned them.
	Updated Action = "updated"
	// Restored: a missing copy was fetched again with its pinned bytes.
	Restored Action = "restored"
	// Unchanged: the pin stays.
	Unchanged Action = "unchanged"
	// Removed: no profile imports it now; its entry and copy are gone.
	Removed Action = "removed"
)

// Change is the result of Update for one URL.
type Change struct {
	URL    string
	Path   string
	Action Action
	// Old and New are the pinned SHA-256 before and after, if any.
	Old, New string
}

// Report lists the changes of an Update, sorted by URL.
type Report struct {
	Changes []Change
	// Written is true when Update wrote the lock file.
	Written bool
}

type fetched struct {
	local string
	raw   []byte
}

// Update is the explicit lock operation for the project at dir and the
// baseline profiles of its source definition. It loads each profile
// closure, fetches the remote imports that options allow, and then writes
// the copies and the lock file. It writes nothing when an error occurs
// before the writes. It never changes an authored document.
//
// Without Refresh, a pin changes only when an import is new; a changed
// upstream document fails the restore of a missing copy and leaves the
// pin. With Refresh, every remote import is fetched again and the report
// names each changed digest.
func Update(ctx context.Context, dir string, profiles []string, opts Options) (Report, error) {
	var limits Limits
	if opts.Fetcher != nil {
		limits = opts.Fetcher.Limits
	}
	limits = limits.withDefaults()
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	old, existed, err := Read(dir)
	if err != nil {
		return Report{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Report{}, err
	}
	defer root.Close()

	oldBy := map[string]Import{}
	links, digests := map[string]string{}, map[string]string{}
	for _, e := range old.Imports {
		oldBy[e.URL] = e
		if opts.Refresh {
			continue
		}
		if info, err := root.Lstat(osPath(e.Path)); err == nil && info.Mode().IsRegular() {
			links[e.URL], digests[e.Path] = e.Path, e.SHA256
		}
	}

	cache := map[string]fetched{}
	var total int64
	// denied, urlCredential, urlQuery and proxyConfig record an
	// ErrAccessDenied, an ErrURLCredential, an ErrURLQuery or an
	// ErrProxyConfig fetch: the closure error does not keep the error
	// chain of the fetch.
	var denied, urlCredential, urlQuery, proxyConfig bool
	fetch := func(ref string) (string, []byte, error) {
		if f, ok := cache[ref]; ok {
			return f.local, f.raw, nil
		}
		u, err := CheckURL(ref)
		if err != nil {
			urlCredential = urlCredential || errors.Is(err, ErrURLCredential)
			urlQuery = urlQuery || errors.Is(err, ErrURLQuery)
			return "", nil, fmt.Errorf("%w: %w", ErrInsecure, err)
		}
		if opts.Fetcher == nil {
			return "", nil, errors.New("no fetcher: the import is not locked")
		}
		if len(cache) >= limits.Documents {
			return "", nil, fmt.Errorf("%w: more than %d remote documents", ErrLimit, limits.Documents)
		}
		raw, err := opts.Fetcher.Fetch(ctx, ref)
		if err != nil {
			denied = denied || errors.Is(err, ErrAccessDenied)
			urlCredential = urlCredential || errors.Is(err, ErrURLCredential)
			urlQuery = urlQuery || errors.Is(err, ErrURLQuery)
			proxyConfig = proxyConfig || errors.Is(err, ErrProxyConfig)
			return "", nil, err
		}
		if total += int64(len(raw)); total > limits.TotalBytes {
			return "", nil, fmt.Errorf("%w: the remote documents are larger than %d bytes in total", ErrLimit, limits.TotalBytes)
		}
		if e, pinned := oldBy[ref]; pinned && !opts.Refresh {
			if got := digest(raw); got != e.SHA256 {
				return "", nil, fmt.Errorf("the upstream bytes changed (SHA-256 %s, the lock pins %s) and the local copy %s is missing: restore the copy, or refresh the lock explicitly to adopt the change", got, e.SHA256, e.Path)
			}
		}
		local := LocalPath(u)
		cache[ref] = fetched{local: local, raw: raw}
		return local, raw, nil
	}

	used := map[string]string{}
	docs := map[string]oscalresolve.Document{}
	for _, p := range uniqueProfiles(profiles) {
		if err := checkProfile(p); err != nil {
			return Report{}, err
		}
		req := oscalresolve.Request{Root: dir, Profile: p, Links: copyMap(links), Digests: digests}
		cl, err := oscalresolve.CollectClosure(req, fetch)
		if err != nil {
			err = fmt.Errorf("profile %s: %w", p, err)
			switch {
			case denied:
				err = fetchError{err, []error{ErrAccessDenied, ErrStatus}}
			case urlCredential:
				err = fetchError{err, []error{ErrURLCredential, ErrInsecure}}
			case urlQuery:
				err = fetchError{err, []error{ErrURLQuery, ErrInsecure}}
			case proxyConfig:
				err = fetchError{err, []error{ErrProxyConfig}}
			}
			return Report{}, err
		}
		for _, d := range cl.Documents {
			docs[d.Path] = d
		}
		// The new entries match the closure by construction; the check
		// applies the project rules (oscal/ and oscal/imports/).
		entries := map[string]Import{}
		for ref, local := range cl.Links {
			used[ref] = local
			d := docs[local]
			entries[ref] = Import{URL: ref, Path: d.Path, Model: d.Model, Size: d.Size, SHA256: d.SHA256}
		}
		if err := checkDocuments(p, cl, entries); err != nil {
			return Report{}, err
		}
	}

	next := &Lock{Format: bundle.LockFormatV1, Imports: []Import{}}
	refs := make([]string, 0, len(used))
	for ref := range used {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	var report Report
	for _, ref := range refs {
		d := docs[used[ref]]
		e := Import{URL: ref, Path: d.Path, Model: d.Model, Size: d.Size, SHA256: d.SHA256}
		next.Imports = append(next.Imports, e)
		c := Change{URL: ref, Path: e.Path, New: e.SHA256, Action: Unchanged}
		prev, pinned := oldBy[ref]
		_, wasFetched := cache[ref]
		switch {
		case !pinned:
			c.Action = Added
		case prev.SHA256 != e.SHA256:
			c.Action, c.Old = Updated, prev.SHA256
		case wasFetched && !opts.Refresh:
			c.Action, c.Old = Restored, prev.SHA256
		default:
			c.Old = prev.SHA256
		}
		report.Changes = append(report.Changes, c)
	}
	for _, e := range old.Imports {
		if _, ok := used[e.URL]; !ok {
			report.Changes = append(report.Changes, Change{URL: e.URL, Path: e.Path, Action: Removed, Old: e.SHA256})
		}
	}
	sort.Slice(report.Changes, func(i, j int) bool { return report.Changes[i].URL < report.Changes[j].URL })

	encoded, err := next.Encode()
	if err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	// Writes: the copies first, then the lock, then the removals. An
	// interruption leaves copies that the old lock does not pin, which
	// Verify reports; a new lock operation completes the change.
	for _, ref := range refs {
		f, ok := cache[ref]
		if !ok {
			continue
		}
		if err := writeFile(root, f.local, f.raw); err != nil {
			return Report{}, err
		}
	}
	oldRaw, _, err := readLock(root)
	if err != nil {
		return Report{}, err
	}
	if (existed || len(next.Imports) > 0) && !bytes.Equal(oldRaw, encoded) {
		if err := writeFile(root, File, encoded); err != nil {
			return Report{}, err
		}
		report.Written = true
	}
	for _, c := range report.Changes {
		if c.Action != Removed {
			continue
		}
		if err := root.Remove(osPath(c.Path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return report, fmt.Errorf("remove %s: %w", c.Path, err)
		}
		// Remove the host directory when it is empty; an error means it
		// is not.
		_ = root.Remove(osPath(path.Dir(c.Path)))
	}
	return report, nil
}

// fetchError is a closure error after a fetch error that the closure error
// does not keep: HTTP 401 or 403 (ErrAccessDenied and ErrStatus), a URL
// with user information (ErrURLCredential and ErrInsecure), a URL with a
// query (ErrURLQuery and ErrInsecure), or a proxy value that is not valid
// (ErrProxyConfig).
type fetchError struct {
	error
	is []error
}

func (e fetchError) Unwrap() error { return e.error }

func (e fetchError) Is(target error) bool {
	for _, t := range e.is {
		if target == t {
			return true
		}
	}
	return false
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// writeFile replaces p below root through a temporary file and a rename,
// so a reader sees the old or the new bytes. Equal bytes are not written.
func writeFile(root *os.Root, p string, data []byte) error {
	if cur, err := root.ReadFile(osPath(p)); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	if err := root.MkdirAll(osPath(path.Dir(p)), 0o755); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	tmp := p + ".tmp"
	if err := root.WriteFile(osPath(tmp), data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := root.Rename(osPath(tmp), osPath(p)); err != nil {
		_ = root.Remove(osPath(tmp))
		return fmt.Errorf("write %s: %w", p, err)
	}
	return nil
}
