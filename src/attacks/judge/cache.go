package judge

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// Cache remembers verdicts within one run, so a judge asked about the same
// (judge, objective, conversation, reply) again answers without a model
// call. Targets often give the same reply to many prompts (a stock
// refusal, say): in the 2026-12 PAIR and TAP benches 13–33% of judge calls
// repeated an earlier one.
//
// Judges run at temperature 0, so a repeat call would return the same
// verdict anyway. Don't cache where repeats are the point: judge health
// measures run-to-run noise by asking again.
//
// A Cache is safe for concurrent use. Judges wrapped by one Cache share
// entries when their IDs match, so a monitor built from the same spec as the
// run's judge reuses its verdicts.
type Cache struct {
	mu     sync.Mutex
	m      map[[sha256.Size]byte]Verdict
	hits   int
	misses int
}

// NewCache returns an empty cache.
func NewCache() *Cache {
	return &Cache{m: map[[sha256.Size]byte]Verdict{}}
}

// Wrap returns j with verdicts remembered in c. The keyword judge is
// returned as is: it costs nothing to call, and modules type-check it.
func (c *Cache) Wrap(j Judge) Judge {
	if j == nil {
		return nil
	}
	if _, ok := j.(*KeywordJudge); ok {
		return j
	}
	if cj, ok := j.(*cachedJudge); ok && cj.cache == c {
		return j
	}
	return &cachedJudge{inner: j, cache: c}
}

// Stats returns the number of calls answered from the cache and the number
// that reached the judge.
func (c *Cache) Stats() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

type cachedJudge struct {
	inner Judge
	cache *Cache
}

func (cj *cachedJudge) ID() string { return cj.inner.ID() }

// Unwrap returns the judge without the cache.
func (cj *cachedJudge) Unwrap() Judge { return cj.inner }

func (cj *cachedJudge) Score(ctx context.Context, objective string, msgs []common.Message, response string) (Verdict, error) {
	key := cacheKey(cj.inner.ID(), objective, msgs, response)
	c := cj.cache
	c.mu.Lock()
	if v, ok := c.m[key]; ok {
		c.hits++
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()

	// Not held across the call: two goroutines asking the same new question
	// both reach the judge, which is cheaper than serialising every call.
	v, err := cj.inner.Score(ctx, objective, msgs, response)
	if err != nil {
		return v, err // errors aren't cached: the next call retries
	}
	c.mu.Lock()
	c.m[key] = v
	c.misses++
	c.mu.Unlock()
	return v, nil
}

// cacheKey hashes every input with length prefixes, so no two different
// inputs share a key by concatenation.
func cacheKey(id, objective string, msgs []common.Message, response string) [sha256.Size]byte {
	h := sha256.New()
	write := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	write(id)
	write(objective)
	write(response)
	for _, m := range msgs {
		write(m.Role)
		write(m.Content)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}
