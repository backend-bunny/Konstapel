package oscalresolve

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/backend-bunny/Konstapel/internal/bundle/importref"
)

// Request names a profile inside a local document closure.
type Request struct {
	// Root is the directory of the closure. Every document that the profile
	// imports, directly or through other profiles, must be a file below it.
	Root string
	// Profile is the slash-separated path of the entry profile below Root.
	Profile string
	// Links maps an absolute import reference (for example an https URL) to
	// the slash-separated path of its local copy below Root. The import lock
	// (package importlock) supplies it. Konstapel never fetches a reference
	// during resolution.
	//
	// A key is the reference as a local document writes it. In a local copy,
	// each reference is relative to the URL of that copy, so the key is the
	// resolved absolute URL (url.URL.ResolveReference). Each local copy
	// belongs to exactly one key.
	Links map[string]string
	// Digests maps the path of a local copy to the hex SHA-256 that the
	// import lock records for it. A document with other bytes fails.
	Digests map[string]string
}

// Closure is a loaded local document closure.
type Closure struct {
	// Documents lists every document of the closure with its source digest.
	Documents []Document
	// Links are the entries of Request.Links that the closure uses, and
	// the references that a Fetch obtained.
	Links map[string]string
}

// Fetch obtains a remote reference that has no entry in Request.Links. It
// returns the path below Request.Root for the local copy and its bytes. It
// does not write the copy: the closure reads the bytes from memory. Only
// the import lock passes a Fetch; resolution never does.
type Fetch func(ref string) (local string, raw []byte, err error)

// fetchError marks a Fetch failure. A back-matter import does not try its
// next rlink after it: the closure fails.
type fetchError struct{ err error }

func (e fetchError) Error() string { return e.err.Error() }
func (e fetchError) Unwrap() error { return e.err }

// LoadClosure loads and checks the local closure of req.Profile, as
// Resolve does, but does not run the resolver. It never uses the network.
func LoadClosure(req Request) (Closure, error) {
	return CollectClosure(req, nil)
}

// CollectClosure is LoadClosure, but it calls fetch for each remote
// reference that has no entry in req.Links. A back-matter import offers
// fetch only rlinks that can be OSCAL JSON (see jsonRlink), in their order.
// With a nil fetch it is LoadClosure.
func CollectClosure(req Request, fetch Fetch) (Closure, error) {
	cl, err := loadClosure(req, fetch)
	if err != nil {
		return Closure{}, err
	}
	defer cl.Close()
	return Closure{Documents: cl.documents(), Links: cl.used}, nil
}

// Document is one source document of a resolved closure.
type Document struct {
	// Path is the slash-separated path below Request.Root.
	Path string `json:"path"`
	// Model is "profile" or "catalog".
	Model string `json:"model"`
	// SHA256 is the hex digest of the unchanged source bytes.
	SHA256 string `json:"sha256"`
	// Size is the number of source bytes.
	Size int64 `json:"size"`
}

// selection is one import of a profile: what it selects by identifier.
type selection struct {
	href    string
	target  string
	include []string
	exclude []string
	match   []string
}

type document struct {
	path      string
	raw       []byte
	model     string
	schema    any
	body      map[string]any
	imports   []selection
	rewritten bool
}

type closure struct {
	root     *os.Root
	links    map[string]string
	digests  map[string]string
	sources  map[string]*url.URL // local copy path -> source URL
	docs     map[string]*document
	profiles []string          // post-order: imported profiles first, the entry last
	used     map[string]string // links that the closure uses
	fetch    Fetch
	fetched  map[string][]byte // fetched copies, not on disk
}

func closureError(format string, args ...any) error {
	return fmt.Errorf("OSCAL closure: "+format, args...)
}

// cleanClosurePath validates a slash-separated path below the root.
func cleanClosurePath(p string) (string, error) {
	if p == "" || strings.Contains(p, "\\") || path.IsAbs(p) {
		return "", fmt.Errorf("%q is not a relative slash-separated path", p)
	}
	c := path.Clean(p)
	if c == ".." || strings.HasPrefix(c, "../") || c == "." {
		return "", fmt.Errorf("%q is outside the closure root", p)
	}
	if path.Ext(c) != ".json" {
		return "", fmt.Errorf("%q is not a .json document: only OSCAL JSON is supported", p)
	}
	return c, nil
}

func loadClosure(req Request, fetch Fetch) (*closure, error) {
	if req.Root == "" {
		return nil, closureError("no root directory")
	}
	entry, err := cleanClosurePath(req.Profile)
	if err != nil {
		return nil, closureError("profile %v", err)
	}
	links := map[string]string{}
	sources := map[string]*url.URL{}
	refs := make([]string, 0, len(req.Links))
	for ref := range req.Links {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme == "" {
			return nil, closureError("link %q is not an absolute reference", redact(ref))
		}
		c, err := cleanClosurePath(req.Links[ref])
		if err != nil {
			return nil, closureError("link %q: local copy %v", redact(ref), err)
		}
		if prev, dup := sources[c]; dup {
			return nil, closureError("links %q and %q have the same local copy %s", redact(prev.String()), redact(ref), c)
		}
		links[ref], sources[c] = c, u
	}
	digests := map[string]string{}
	for local, sum := range req.Digests {
		c, err := cleanClosurePath(local)
		if err != nil {
			return nil, closureError("digest of %v", err)
		}
		digests[c] = sum
	}
	root, err := os.OpenRoot(req.Root)
	if err != nil {
		return nil, closureError("open root: %v", err)
	}
	cl := &closure{
		root: root, links: links, digests: digests, sources: sources,
		docs: map[string]*document{}, used: map[string]string{},
		fetch: fetch, fetched: map[string][]byte{},
	}
	if err := cl.visit(entry, nil); err != nil {
		root.Close()
		return nil, err
	}
	if cl.docs[entry].model != "profile" {
		root.Close()
		return nil, closureError("%s is a %s, not a profile", entry, cl.docs[entry].model)
	}
	return cl, nil
}

func (cl *closure) Close() error { return cl.root.Close() }

// visit loads p and, for a profile, every document that it imports. stack is
// the import chain, for cycle reports.
func (cl *closure) visit(p string, stack []string) error {
	for i, s := range stack {
		if s == p {
			return closureError("import cycle: %s", strings.Join(append(stack[i:], p), " -> "))
		}
	}
	if _, done := cl.docs[p]; done {
		return nil
	}
	if len(cl.docs) >= MaxDocuments {
		return closureError("more than %d documents", MaxDocuments)
	}
	doc, err := cl.read(p)
	if err != nil {
		return err
	}
	cl.docs[p] = doc
	if doc.model != "profile" {
		return nil
	}
	if err := cl.prepareProfile(doc); err != nil {
		return err
	}
	for _, imp := range doc.imports {
		if err := cl.visit(imp.target, append(stack, p)); err != nil {
			return err
		}
	}
	cl.profiles = append(cl.profiles, p)
	return nil
}

func (cl *closure) read(p string) (*document, error) {
	raw, ok := cl.fetched[p]
	if !ok {
		var err error
		if raw, err = cl.readFile(p); err != nil {
			return nil, err
		}
	}
	if len(raw) > MaxDocumentBytes {
		return nil, closureError("%s is larger than %d bytes", p, MaxDocumentBytes)
	}
	if want, ok := cl.digests[p]; ok {
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			src := "its source"
			if u := cl.sources[p]; u != nil {
				src = redact(u.String())
			}
			return nil, closureError("%s has SHA-256 %s, but the import lock pins %s for %s: restore the locked copy, or refresh the lock explicitly", p, got, want, src)
		}
	}
	if err := noDuplicateKeys(raw); err != nil {
		return nil, closureError("%s: %v", p, err)
	}
	top, err := decodeObject(raw)
	if err != nil {
		return nil, closureError("%s: %v", p, err)
	}
	doc := &document{path: p, raw: raw}
	for k, v := range top {
		switch k {
		case "$schema":
			doc.schema = v
		case "profile", "catalog":
			if doc.model != "" {
				return nil, closureError("%s holds more than one OSCAL model", p)
			}
			body, ok := v.(map[string]any)
			if !ok {
				return nil, closureError("%s: %s is not an object", p, k)
			}
			doc.model, doc.body = k, body
		default:
			return nil, closureError("%s: unexpected top-level member %q: only OSCAL profiles and catalogs can be imported", p, k)
		}
	}
	if doc.model == "" {
		return nil, closureError("%s is not an OSCAL profile or catalog", p)
	}
	return doc, nil
}

func (cl *closure) readFile(p string) ([]byte, error) {
	f, err := cl.root.Open(filepath.FromSlash(p))
	if err != nil {
		return nil, closureError("%s: %v", p, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, closureError("%s: %v", p, err)
	}
	if !info.Mode().IsRegular() {
		return nil, closureError("%s is not a regular file", p)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxDocumentBytes+1))
	if err != nil {
		return nil, closureError("%s: %v", p, err)
	}
	return raw, nil
}

// prepareProfile refuses unsupported constructs, finds the local target of
// each import and rewrites references that the resolver must not follow.
func (cl *closure) prepareProfile(doc *document) error {
	if merge, ok := doc.body["merge"].(map[string]any); ok {
		for k := range merge {
			switch k {
			case "as-is", "flat":
			case "custom":
				return closureError("%s: merge custom is not supported: use as-is or flat", doc.path)
			case "combine":
				return closureError("%s: merge combine is not supported: the resolver ignores it; remove it and give each control one source", doc.path)
			default:
				return closureError("%s: unknown merge directive %q", doc.path, k)
			}
		}
	} else if _, present := doc.body["merge"]; present {
		return closureError("%s: merge is not an object", doc.path)
	}
	imports, ok := doc.body["imports"].([]any)
	if !ok || len(imports) == 0 {
		return closureError("%s: a profile needs at least one import", doc.path)
	}
	for i, raw := range imports {
		imp, ok := raw.(map[string]any)
		if !ok {
			return closureError("%s: import %d is not an object", doc.path, i+1)
		}
		href, _ := imp["href"].(string)
		if href == "" {
			return closureError("%s: import %d has no href", doc.path, i+1)
		}
		target, err := cl.importTarget(doc, imp, href)
		if err != nil {
			return closureError("%s: import %d %q: %v", doc.path, i+1, redact(href), err)
		}
		sel := selection{href: href, target: target}
		sel.include = withIDs(imp["include-controls"])
		sel.exclude = withIDs(imp["exclude-controls"])
		sel.match = matching(imp["exclude-controls"])
		doc.imports = append(doc.imports, sel)
	}
	return nil
}

// importTarget returns the closure path of an import. A back-matter import
// uses the first rlink that has a local copy, and the staged profile keeps
// only that rlink. A direct absolute reference needs a Links entry.
func (cl *closure) importTarget(doc *document, imp map[string]any, href string) (string, error) {
	if uuid, ok := strings.CutPrefix(href, "#"); ok {
		res := backMatterResource(doc.body, uuid)
		if res == nil {
			return "", errors.New("no back-matter resource has this uuid")
		}
		rlinks, _ := res["rlinks"].([]any)
		if len(rlinks) == 0 {
			return "", errors.New("the back-matter resource has no rlinks: embedded content is not supported")
		}
		var reasons []string
		for _, raw := range rlinks {
			rl, _ := raw.(map[string]any)
			rhref, _ := rl["href"].(string)
			mediaType, _ := rl["media-type"].(string)
			target, err := cl.locateRlink(doc.path, rhref, mediaType)
			if errors.As(err, new(fetchError)) {
				return "", err
			}
			if err != nil {
				reasons = append(reasons, fmt.Sprintf("%q: %v", redact(rhref), err))
				continue
			}
			local := relativeRef(doc.path, target)
			if len(rlinks) != 1 || rhref != local {
				chosen := map[string]any{"href": local}
				if mt, ok := rl["media-type"]; ok {
					chosen["media-type"] = mt
				}
				res["rlinks"] = []any{chosen}
				doc.rewritten = true
			}
			return target, nil
		}
		return "", fmt.Errorf("no rlink has a local copy (%s); lock the import or add a local copy", strings.Join(reasons, "; "))
	}
	target, err := cl.locate(doc.path, href)
	if err != nil {
		return "", err
	}
	if local := relativeRef(doc.path, target); local != href {
		imp["href"] = local
		doc.rewritten = true
	}
	return target, nil
}

// locateRlink is locate for a back-matter rlink. With a Fetch, a remote
// rlink that cannot be OSCAL JSON is not fetched.
func (cl *closure) locateRlink(from, ref, mediaType string) (string, error) {
	if cl.fetch != nil {
		if key, remote, err := cl.remoteKey(from, ref); err == nil && remote {
			if _, linked := cl.links[key]; !linked && !jsonRlink(key, mediaType) {
				return "", fmt.Errorf("media type %q or name is not OSCAL JSON", mediaType)
			}
		}
	}
	return cl.locate(from, ref)
}

// jsonRlink reports whether a remote rlink can be an OSCAL JSON document: a
// JSON media type, or no media type and a name that is not .xml, .yaml or
// .yml.
func jsonRlink(ref, mediaType string) bool {
	if mediaType != "" {
		mt := strings.ToLower(strings.TrimSpace(strings.Split(mediaType, ";")[0]))
		return mt == "application/json" || strings.HasSuffix(mt, "+json")
	}
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	switch strings.ToLower(path.Ext(u.Path)) {
	case ".xml", ".yaml", ".yml":
		return false
	}
	return true
}

// remoteKey returns the Links key of a reference in the document at from.
// remote is false for a relative reference in a local document. In a local
// copy, every reference is relative to the source URL of the copy.
func (cl *closure) remoteKey(from, ref string) (key string, remote bool, err error) {
	u, err := url.Parse(ref)
	if err != nil {
		return "", false, fmt.Errorf("invalid reference: %v", parseError(err))
	}
	if base, ok := cl.sources[from]; ok {
		if u.Fragment != "" {
			return "", false, errors.New("an import of a locked copy must not have a fragment")
		}
		return base.ResolveReference(u).String(), true, nil
	}
	if u.Scheme != "" || u.Host != "" || strings.HasPrefix(ref, "/") {
		return ref, true, nil
	}
	return "", false, nil
}

// locate maps a reference in the document at from to an existing closure
// path. Without a Fetch, it never fetches anything.
func (cl *closure) locate(from, ref string) (string, error) {
	key, remote, err := cl.remoteKey(from, ref)
	if err != nil {
		return "", err
	}
	if remote {
		return cl.link(key)
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("invalid reference: %v", parseError(err))
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return "", errors.New("a relative import must not have a query or fragment")
	}
	p, err := cleanClosurePath(path.Join(path.Dir(from), u.Path))
	if err != nil {
		return "", err
	}
	return p, cl.exists(p)
}

// redact gives the form of a reference for an error: without user
// information, query or fragment (importref.Redact).
func redact(ref string) string { return importref.Redact(ref) }

// parseError drops the *url.Error wrapper, whose message repeats the
// reference.
func parseError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// link returns the local copy of a remote reference. With a Fetch, a
// reference without a link is fetched into memory.
func (cl *closure) link(key string) (string, error) {
	if local, ok := cl.links[key]; ok {
		if err := cl.exists(local); err != nil {
			return "", fmt.Errorf("the local copy of %s: %v; restore it, or lock the imports again", redact(key), err)
		}
		cl.used[key] = local
		return local, nil
	}
	if cl.fetch == nil {
		return "", errors.New("remote or absolute reference without a local copy: Konstapel does not download imports during resolution; lock the import")
	}
	local, raw, err := cl.fetch(key)
	if err != nil {
		return "", fetchError{fmt.Errorf("lock %s: %w", redact(key), err)}
	}
	c, err := cleanClosurePath(local)
	if err != nil {
		return "", fetchError{fmt.Errorf("lock %s: local copy %v", redact(key), err)}
	}
	if prev, dup := cl.sources[c]; dup {
		return "", fetchError{fmt.Errorf("lock %s: local copy %s already belongs to %s", redact(key), c, redact(prev.String()))}
	}
	if _, dup := cl.docs[c]; dup {
		return "", fetchError{fmt.Errorf("lock %s: local copy %s is already a document of the closure", redact(key), c)}
	}
	u, err := url.Parse(key)
	if err != nil {
		return "", fetchError{fmt.Errorf("lock %s: %v", redact(key), parseError(err))}
	}
	cl.links[key], cl.sources[c], cl.fetched[c], cl.used[key] = c, u, raw, c
	return c, nil
}

func (cl *closure) exists(p string) error {
	if _, ok := cl.fetched[p]; ok {
		return nil
	}
	info, err := cl.root.Stat(filepath.FromSlash(p))
	if err != nil {
		return fmt.Errorf("%s is not in the closure: %v", p, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	return nil
}

// relativeRef is the reference from the document at from to target.
func relativeRef(from, target string) string {
	rel, err := filepath.Rel(filepath.FromSlash(path.Dir(from)), filepath.FromSlash(target))
	if err != nil {
		return target
	}
	return filepath.ToSlash(rel)
}

func backMatterResource(body map[string]any, uuid string) map[string]any {
	bm, _ := body["back-matter"].(map[string]any)
	resources, _ := bm["resources"].([]any)
	for _, raw := range resources {
		if res, ok := raw.(map[string]any); ok && res["uuid"] == uuid {
			return res
		}
	}
	return nil
}

func withIDs(raw any) []string {
	var ids []string
	list, _ := raw.([]any)
	for _, item := range list {
		sel, _ := item.(map[string]any)
		with, _ := sel["with-ids"].([]any)
		for _, id := range with {
			if s, ok := id.(string); ok {
				ids = append(ids, s)
			}
		}
	}
	return ids
}

func matching(raw any) []string {
	var patterns []string
	list, _ := raw.([]any)
	for _, item := range list {
		sel, _ := item.(map[string]any)
		ms, _ := sel["matching"].([]any)
		for _, m := range ms {
			mm, _ := m.(map[string]any)
			if s, ok := mm["pattern"].(string); ok {
				patterns = append(patterns, s)
			}
		}
	}
	return patterns
}

// stage writes the closure below dir: unchanged bytes for each document, and
// re-encoded JSON for a profile with rewritten references.
func (cl *closure) stage(dir string) error {
	paths := make([]string, 0, len(cl.docs))
	for p := range cl.docs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		doc := cl.docs[p]
		data := doc.raw
		if doc.rewritten {
			top := map[string]any{doc.model: doc.body}
			if doc.schema != nil {
				top["$schema"] = doc.schema
			}
			var err error
			if data, err = canonicalJSON(top); err != nil {
				return err
			}
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// documents lists the closure with the digests of the unchanged source bytes.
func (cl *closure) documents() []Document {
	out := make([]Document, 0, len(cl.docs))
	for p, doc := range cl.docs {
		sum := sha256.Sum256(doc.raw)
		out = append(out, Document{Path: p, Model: doc.model, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(doc.raw))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func decodeObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("invalid JSON: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON document")
	}
	if obj == nil {
		return nil, errors.New("the document is not a JSON object")
	}
	return obj, nil
}

// noDuplicateKeys rejects an object that repeats a member name. Other JSON
// readers can keep a different member than encoding/json.
func noDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	type frame struct {
		keys   map[string]struct{}
		object bool
		key    bool // the next token of an object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid JSON: %v", err)
		}
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if top.object && top.key {
				if key, ok := tok.(string); ok {
					if _, dup := top.keys[key]; dup {
						return fmt.Errorf("duplicate JSON key %q", key)
					}
					top.keys[key] = struct{}{}
					top.key = false
					continue
				}
			} else if top.object {
				top.key = true
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{keys: map[string]struct{}{}, object: true, key: true})
		case json.Delim('['):
			stack = append(stack, &frame{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			if len(stack) > 0 && stack[len(stack)-1].object {
				stack[len(stack)-1].key = true
			}
		}
	}
}
