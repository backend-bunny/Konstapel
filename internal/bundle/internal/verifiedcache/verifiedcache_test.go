package verifiedcache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func sum(raw []byte) string {
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:])
}

// words is a mutable result: the words of the bytes.
type words struct{ list []string }

func cloneWords(w *words) *words { return &words{list: slices.Clone(w.list)} }

// counter is a verifier that counts its runs and returns the words of the
// bytes, or an error for bytes that start with "bad".
type counter struct{ runs atomic.Int64 }

func (c *counter) verify(raw []byte) (*words, error) {
	c.runs.Add(1)
	if bytes.HasPrefix(raw, []byte("bad")) {
		return nil, errors.New("bad document")
	}
	var w words
	for _, f := range bytes.Fields(raw) {
		w.list = append(w.list, string(f))
	}
	return &w, nil
}

func newCache(entries int, size int64) *Cache[*words] {
	return New("test.words/v1", entries, size, cloneWords)
}

func TestVerifyCachesSuccess(t *testing.T) {
	c, v := newCache(4, 1<<20), &counter{}
	raw := []byte("a b c")
	for range 3 {
		got, err := c.Verify(raw, sum(raw), v.verify)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.list, []string{"a", "b", "c"}) {
			t.Fatalf("got %v", got.list)
		}
	}
	if n := v.runs.Load(); n != 1 {
		t.Fatalf("verify ran %d times, want 1", n)
	}
	if !c.Contains(Key{Verifier: "test.words/v1", SHA256: sum(raw), Size: int64(len(raw))}) || c.Len() != 1 {
		t.Fatal("the result is not cached under its verifier, digest and size")
	}
}

// TestChangedBytesAreRefused checks that a lookup hashes the bytes it is
// given: bytes that differ from the expected digest are refused, also when
// the result of the expected digest is cached, and never get that result.
func TestChangedBytesAreRefused(t *testing.T) {
	c, v := newCache(4, 1<<20), &counter{}
	raw := []byte("a b c")
	want := sum(raw)
	if _, err := c.Verify(raw, want, v.verify); err != nil {
		t.Fatal(err)
	}
	changed := []byte("a b d")
	got, err := c.Verify(changed, want, v.verify)
	if !errors.Is(err, ErrDigestMismatch) || got != nil {
		t.Fatalf("changed bytes: got %v, %v; want ErrDigestMismatch", got, err)
	}
	// The same length and a cached digest: still refused.
	if _, err := c.Verify(changed, want, v.verify); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("changed bytes again: %v", err)
	}
	if n := v.runs.Load(); n != 1 {
		t.Fatalf("verify ran %d times, want 1: changed bytes must not be verified under another digest", n)
	}
	// The changed bytes with their own digest are verified on their own.
	got, err = c.Verify(changed, sum(changed), v.verify)
	if err != nil || !slices.Equal(got.list, []string{"a", "b", "d"}) {
		t.Fatalf("changed bytes with their digest: %v, %v", got, err)
	}
}

// TestResultOfTheVerifiedCopy checks that a change of the caller's bytes
// during the verification does not change the stored result.
func TestResultOfTheVerifiedCopy(t *testing.T) {
	c := newCache(4, 1<<20)
	raw := []byte("a b c")
	want := sum(raw)
	_, err := c.Verify(raw, want, func(own []byte) (*words, error) {
		copy(raw, "x y z") // the caller changes its bytes during the miss
		return (&counter{}).verify(own)
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Verify([]byte("a b c"), want, func([]byte) (*words, error) {
		t.Fatal("cached result not used")
		return nil, nil
	})
	if err != nil || !slices.Equal(got.list, []string{"a", "b", "c"}) {
		t.Fatalf("got %v, %v; want the result of the original bytes", got, err)
	}
}

func TestFailuresAreNotCached(t *testing.T) {
	c, v := newCache(4, 1<<20), &counter{}
	raw := []byte("bad document")
	for range 2 {
		if _, err := c.Verify(raw, sum(raw), v.verify); err == nil || errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("want the error of the verifier, got %v", err)
		}
	}
	if n := v.runs.Load(); n != 2 || c.Len() != 0 {
		t.Fatalf("verify ran %d times with %d results cached, want 2 runs and none cached", n, c.Len())
	}
}

func TestResultsCannotBeChanged(t *testing.T) {
	c, v := newCache(4, 1<<20), &counter{}
	raw := []byte("a b c")
	first, err := c.Verify(raw, sum(raw), v.verify)
	if err != nil {
		t.Fatal(err)
	}
	first.list[0] = "changed"
	second, err := c.Verify(raw, sum(raw), v.verify)
	if err != nil {
		t.Fatal(err)
	}
	second.list = append(second.list[:0], "also changed")
	third, err := c.Verify(raw, sum(raw), v.verify)
	if err != nil || !slices.Equal(third.list, []string{"a", "b", "c"}) {
		t.Fatalf("got %v, %v after callers changed their copies", third, err)
	}
}

func TestVerifierIsInTheKey(t *testing.T) {
	raw := []byte("a b c")
	v1, v2 := New("test.words/v1", 4, 1<<20, cloneWords), New("test.words/v2", 4, 1<<20, cloneWords)
	if _, err := v1.Verify(raw, sum(raw), (&counter{}).verify); err != nil {
		t.Fatal(err)
	}
	if v2.Contains(v1.KeyOf(raw)) || v1.KeyOf(raw) == v2.KeyOf(raw) {
		t.Fatal("results of two verifier versions share a key")
	}
}

func TestEvictionByEntries(t *testing.T) {
	c, v := newCache(2, 1<<20), &counter{}
	a, b, d := []byte("a"), []byte("b"), []byte("d")
	for _, raw := range [][]byte{a, b, a, d} { // a is used after b: b is the oldest
		if _, err := c.Verify(raw, sum(raw), v.verify); err != nil {
			t.Fatal(err)
		}
	}
	if c.Len() != 2 || !c.Contains(c.KeyOf(a)) || !c.Contains(c.KeyOf(d)) || c.Contains(c.KeyOf(b)) {
		t.Fatalf("after eviction: %d entries, a %v, b %v, d %v; want a and d", c.Len(), c.Contains(c.KeyOf(a)), c.Contains(c.KeyOf(b)), c.Contains(c.KeyOf(d)))
	}
	runs := v.runs.Load()
	if _, err := c.Verify(b, sum(b), v.verify); err != nil {
		t.Fatal(err)
	}
	if v.runs.Load() != runs+1 {
		t.Fatal("an evicted result was not verified again")
	}
}

func TestEvictionByBytes(t *testing.T) {
	c, v := newCache(10, 8), &counter{}
	a, b := []byte("aaaa"), []byte("bbbbb")
	for _, raw := range [][]byte{a, b} {
		if _, err := c.Verify(raw, sum(raw), v.verify); err != nil {
			t.Fatal(err)
		}
	}
	if c.Len() != 1 || !c.Contains(c.KeyOf(b)) {
		t.Fatalf("%d entries, b cached %v; want only b within 8 bytes", c.Len(), c.Contains(c.KeyOf(b)))
	}
	large := []byte("larger than 8")
	for i := 0; i < 2; i++ {
		runs := v.runs.Load()
		if _, err := c.Verify(large, sum(large), v.verify); err != nil {
			t.Fatal(err)
		}
		if v.runs.Load() != runs+1 {
			t.Fatal("a result larger than the byte limit was not verified on every lookup")
		}
	}
	if c.Contains(c.KeyOf(large)) || !c.Contains(c.KeyOf(b)) {
		t.Fatal("a result larger than the byte limit was stored, or it evicted others")
	}
	// Bypassing the cache never bypasses verification: oversized bytes that
	// fail the verifier, or that do not match the expected digest, are refused.
	badLarge := []byte("bad and larger than 8")
	if _, err := c.Verify(badLarge, sum(badLarge), v.verify); err == nil {
		t.Fatal("oversized bytes that fail verification were accepted")
	}
	if _, err := c.Verify(large, sum(badLarge), v.verify); err == nil {
		t.Fatal("oversized bytes with another digest were accepted")
	}
	c.mu.Lock()
	n, used := c.lru.Len(), c.bytes
	c.mu.Unlock()
	if n != 1 || used > 8 {
		t.Fatalf("after oversized lookups: %d entries, %d bytes; want 1 entry within 8 bytes", n, used)
	}
}

func TestPurge(t *testing.T) {
	c := newCache(4, 1<<20)
	raw := []byte("a")
	if _, err := c.Verify(raw, sum(raw), (&counter{}).verify); err != nil {
		t.Fatal(err)
	}
	c.Purge()
	if c.Len() != 0 || c.Contains(c.KeyOf(raw)) {
		t.Fatal("purge kept a result")
	}
}

// TestConcurrentAccess runs lookups, misses, failures, evictions and
// changes of returned results in parallel. Run it with -race.
func TestConcurrentAccess(t *testing.T) {
	c, v := newCache(8, 1<<20), &counter{}
	docs := make([][]byte, 16)
	for i := range docs {
		docs[i] = fmt.Appendf(nil, "doc %d word", i)
	}
	bad := []byte("bad doc")
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 32 {
		wg.Go(func() {
			for i := range 200 {
				raw := docs[(g+i)%len(docs)]
				got, err := c.Verify(raw, sum(raw), v.verify)
				if err != nil {
					errs <- err
					return
				}
				want := []string{"doc", fmt.Sprint((g + i) % len(docs)), "word"}
				if !slices.Equal(got.list, want) {
					errs <- fmt.Errorf("got %v, want %v", got.list, want)
					return
				}
				got.list[0] = "changed by a caller"
				if _, err := c.Verify(bad, sum(bad), v.verify); err == nil {
					errs <- errors.New("a failure was cached")
					return
				}
				if _, err := c.Verify(raw, sum(docs[0]), v.verify); !bytes.Equal(raw, docs[0]) && !errors.Is(err, ErrDigestMismatch) {
					errs <- fmt.Errorf("other bytes under a cached digest: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if c.Len() > 8 {
		t.Fatalf("%d entries, more than the limit of 8", c.Len())
	}
}
