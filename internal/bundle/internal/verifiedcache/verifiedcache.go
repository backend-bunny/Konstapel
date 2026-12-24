// Package verifiedcache keeps the results of successful, context-free
// verification of document bytes, such as the decoded index of an OSCAL
// catalog, so that a program that reads the same bytes again does not
// decode them again.
//
// A result is keyed by the verifier (its name and version), the SHA-256 of
// the bytes and their size. Every lookup hashes the bytes that the caller
// presents and refuses them unless they have the digest that the caller
// expects, so a cached result is never returned for other bytes. On a miss
// the cache verifies a private copy of the bytes whose digest it checked,
// so the stored result is always derived from the bytes that its key
// names. Only successes are stored: a failed verification runs again on
// the next lookup. The cache hands out deep copies (the clone function of
// the cache), so a caller cannot change a stored result.
//
// The cache holds only checks whose result is a function of the bytes
// alone. Contextual checks (bundle trust, signatures, baseline selection,
// mappings and authorization) stay outside it and run on every read.
package verifiedcache

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

// ErrDigestMismatch is wrapped by the error of Verify when the bytes do not
// have the expected SHA-256.
var ErrDigestMismatch = errors.New("the bytes do not have the expected SHA-256")

// Key identifies one cached result.
type Key struct {
	// Verifier is the name and version of the verification, for example
	// "baselinecheck.oscal-document/v1". A change of what the verification
	// accepts or returns needs a new version.
	Verifier string
	// SHA256 is the lowercase hex SHA-256 of the verified bytes.
	SHA256 string
	// Size is the length of the verified bytes.
	Size int64
}

type entry[V any] struct {
	key   Key
	value V
}

// Cache is a bounded, concurrency-safe cache of the successful results of
// one verifier. It evicts the least recently used results when it holds
// more than its entry limit or more than its byte limit, counted as the
// sum of the sizes of the verified bytes. The zero value is not usable;
// use New.
type Cache[V any] struct {
	verifier   string
	maxEntries int
	maxBytes   int64
	clone      func(V) V

	mu    sync.Mutex
	lru   *list.List // of *entry[V], the most recently used first
	items map[Key]*list.Element
	bytes int64
}

// New returns an empty cache for the results of verifier. It keeps at most
// maxEntries results and at most maxBytes of verified bytes; it never
// stores the result of bytes larger than maxBytes. clone returns a deep
// copy of a result: the cache stores one copy and returns another on every
// lookup.
func New[V any](verifier string, maxEntries int, maxBytes int64, clone func(V) V) *Cache[V] {
	if verifier == "" || maxEntries <= 0 || maxBytes <= 0 || clone == nil {
		panic("verifiedcache: New needs a verifier, positive limits and a clone function")
	}
	return &Cache[V]{verifier: verifier, maxEntries: maxEntries, maxBytes: maxBytes, clone: clone,
		lru: list.New(), items: map[Key]*list.Element{}}
}

// Verify returns the result of verify for raw. It first hashes raw and
// returns an error that wraps ErrDigestMismatch when the SHA-256 is not
// want (lowercase hex). It then returns a copy of the cached result of
// these bytes, or, on a miss, runs verify on a private copy of raw, stores
// a successful result and returns a copy of it. An error of verify is
// returned as it is and is not stored. verify must depend only on the
// bytes it is given.
func (c *Cache[V]) Verify(raw []byte, want string, verify func([]byte) (V, error)) (V, error) {
	var zero V
	sum := hexSHA256(raw)
	if sum != want {
		return zero, fmt.Errorf("%w: sha256 %s, want %s", ErrDigestMismatch, sum, want)
	}
	key := Key{Verifier: c.verifier, SHA256: sum, Size: int64(len(raw))}
	if v, ok := c.get(key); ok {
		return v, nil
	}
	// Verify a private copy, and check that the copy still has the digest
	// of the key, so the stored result is derived from exactly those bytes
	// even if the caller changes raw later.
	own := bytes.Clone(raw)
	if got := hexSHA256(own); got != sum {
		return zero, fmt.Errorf("%w: the bytes changed during the verification (sha256 %s, want %s)", ErrDigestMismatch, got, want)
	}
	v, err := verify(own)
	if err != nil {
		return zero, err
	}
	c.put(key, v)
	return c.clone(v), nil
}

// get returns a copy of the result of key and marks it as recently used.
func (c *Cache[V]) get(key Key) (V, bool) {
	c.mu.Lock()
	el, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		var zero V
		return zero, false
	}
	c.lru.MoveToFront(el)
	stored := el.Value.(*entry[V]).value
	c.mu.Unlock()
	// The stored value is never handed out and never written after put,
	// so concurrent copies of it read consistent data without the lock.
	return c.clone(stored), true
}

// put stores v, which the caller must not keep, as the result of key and
// evicts the least recently used results beyond the limits. A result that
// another lookup stored first is kept.
func (c *Cache[V]) put(key Key, v V) {
	if key.Size > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.lru.MoveToFront(el)
		return
	}
	c.items[key] = c.lru.PushFront(&entry[V]{key: key, value: v})
	c.bytes += key.Size
	for c.lru.Len() > c.maxEntries || c.bytes > c.maxBytes {
		oldest := c.lru.Back()
		e := oldest.Value.(*entry[V])
		c.lru.Remove(oldest)
		delete(c.items, e.key)
		c.bytes -= e.key.Size
	}
}

// Len returns the number of cached results.
func (c *Cache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// Contains reports whether the result of key is cached, without marking
// it as recently used.
func (c *Cache[V]) Contains(key Key) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.items[key]
	return ok
}

// Purge removes every cached result.
func (c *Cache[V]) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lru.Init()
	clear(c.items)
	c.bytes = 0
}

// KeyOf returns the key of raw for this cache.
func (c *Cache[V]) KeyOf(raw []byte) Key {
	return Key{Verifier: c.verifier, SHA256: hexSHA256(raw), Size: int64(len(raw))}
}

func hexSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
