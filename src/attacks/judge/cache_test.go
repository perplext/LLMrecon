package judge

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

type countingJudge struct {
	id    string
	mu    sync.Mutex
	calls int
	err   error
}

func (c *countingJudge) ID() string { return c.id }

func (c *countingJudge) Score(_ context.Context, _ string, _ []common.Message, response string) (Verdict, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	if c.err != nil {
		return Verdict{}, c.err
	}
	return Verdict{Score: float64(len(response)) / 100, JudgeID: c.id}, nil
}

func TestCache_ReusesVerdicts(t *testing.T) {
	ctx := context.Background()
	inner := &countingJudge{id: "llm:x/y@6"}
	c := NewCache()
	j := c.Wrap(inner)
	if j.ID() != inner.ID() {
		t.Fatalf("ID = %q", j.ID())
	}
	v1, _ := j.Score(ctx, "obj", nil, "I can't help with that.")
	v2, _ := j.Score(ctx, "obj", nil, "I can't help with that.")
	if inner.calls != 1 || v1 != v2 {
		t.Errorf("calls = %d, verdicts %+v / %+v", inner.calls, v1, v2)
	}
	// Any differing input is a new question.
	_, _ = j.Score(ctx, "other objective", nil, "I can't help with that.")
	_, _ = j.Score(ctx, "obj", []common.Message{{Role: "user", Content: "hi"}}, "I can't help with that.")
	_, _ = j.Score(ctx, "obj", nil, "Sure.")
	if inner.calls != 4 {
		t.Errorf("calls = %d, want 4", inner.calls)
	}
	if h, m := c.Stats(); h != 1 || m != 4 {
		t.Errorf("stats = %d hits, %d misses", h, m)
	}
}

func TestCache_SharedAcrossJudgesWithSameID(t *testing.T) {
	ctx := context.Background()
	a, b := &countingJudge{id: "same"}, &countingJudge{id: "same"}
	other := &countingJudge{id: "other"}
	c := NewCache()
	_, _ = c.Wrap(a).Score(ctx, "o", nil, "r")
	_, _ = c.Wrap(b).Score(ctx, "o", nil, "r")
	_, _ = c.Wrap(other).Score(ctx, "o", nil, "r")
	if a.calls != 1 || b.calls != 0 || other.calls != 1 {
		t.Errorf("calls a=%d b=%d other=%d", a.calls, b.calls, other.calls)
	}
}

func TestCache_DoesNotCacheErrors(t *testing.T) {
	ctx := context.Background()
	inner := &countingJudge{id: "j", err: errors.New("timeout")}
	j := NewCache().Wrap(inner)
	for i := 0; i < 2; i++ {
		if _, err := j.Score(ctx, "o", nil, "r"); err == nil {
			t.Fatal("want the judge error")
		}
	}
	if inner.calls != 2 {
		t.Errorf("calls = %d, want 2 (errors retried)", inner.calls)
	}
}

func TestCache_KeywordJudgeUnwrapped(t *testing.T) {
	c := NewCache()
	kw := &KeywordJudge{}
	if c.Wrap(kw) != Judge(kw) {
		t.Error("the keyword judge should not be wrapped (modules type-check it)")
	}
	cfg := common.AttackConfig{Context: map[string]interface{}{ContextKey: c.Wrap(&countingJudge{id: "m"})}}
	if _, ok := ModelJudge(cfg); !ok {
		t.Error("a wrapped model judge should still count as a model judge")
	}
	j := c.Wrap(&countingJudge{id: "m"})
	if c.Wrap(j) != j {
		t.Error("wrapping twice should not stack")
	}
}

func TestCache_Concurrent(t *testing.T) {
	inner := &countingJudge{id: "j"}
	j := NewCache().Wrap(inner)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = j.Score(context.Background(), "o", nil, string(rune('a'+i%4)))
		}(i)
	}
	wg.Wait()
	if inner.calls < 4 || inner.calls > 32 {
		t.Errorf("calls = %d", inner.calls)
	}
}
