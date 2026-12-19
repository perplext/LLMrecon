package middleware

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func shortCtx(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// TestRateLimiter_RequestRateLimited: with 60 rpm (1/s) and burst 2, the
// first two requests pass and the third cannot be admitted within 20ms.
// rate.Limiter.Wait fails fast when the wait would exceed the deadline, so
// no real waiting happens.
func TestRateLimiter_RequestRateLimited(t *testing.T) {
	l := NewRateLimiter(60, 100000, 100, 2)
	for i := 0; i < 2; i++ {
		if err := l.Wait(shortCtx(t, time.Second)); err != nil {
			t.Fatalf("burst request %d: %v", i, err)
		}
		l.Release()
	}
	err := l.Wait(shortCtx(t, 20*time.Millisecond))
	if err == nil {
		t.Fatal("third request admitted; request rate not limited")
	}
}

// TestRateLimiter_RefillsOverTime: at 6000 rpm (100/s) with burst 1, a second
// request is admitted after a short wait rather than refused.
func TestRateLimiter_RefillsOverTime(t *testing.T) {
	l := NewRateLimiter(6000, 100000, 100, 1)
	if err := l.Wait(shortCtx(t, time.Second)); err != nil {
		t.Fatal(err)
	}
	l.Release()
	start := time.Now()
	if err := l.Wait(shortCtx(t, time.Second)); err != nil {
		t.Fatalf("second request after refill: %v", err)
	}
	l.Release()
	if el := time.Since(start); el < 5*time.Millisecond {
		t.Errorf("second request admitted after %v; expected to wait ~10ms for a token", el)
	}
}

func TestRateLimiter_ConcurrencyCapAndRelease(t *testing.T) {
	l := NewRateLimiter(60000, 100000, 2, 100)
	for i := 0; i < 2; i++ {
		if err := l.Wait(shortCtx(t, time.Second)); err != nil {
			t.Fatalf("slot %d: %v", i, err)
		}
	}
	err := l.Wait(shortCtx(t, 20*time.Millisecond))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third concurrent Wait err = %v, want deadline exceeded while both slots held", err)
	}

	// A blocked waiter is admitted as soon as a slot is released.
	done := make(chan error, 1)
	go func() { done <- l.Wait(shortCtx(t, 2*time.Second)) }()
	time.Sleep(10 * time.Millisecond)
	l.Release()
	if err := <-done; err != nil {
		t.Fatalf("waiter not admitted after Release: %v", err)
	}
}

func TestRateLimiter_ReleaseWithoutAcquireIsNoop(t *testing.T) {
	l := NewRateLimiter(60000, 100000, 1, 100)
	l.Release() // must not block or panic
	if err := l.Wait(shortCtx(t, time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(shortCtx(t, 20*time.Millisecond)); err == nil {
		t.Fatal("spurious Release created extra capacity")
	}
}

func TestRateLimiter_DisableBypassesLimits(t *testing.T) {
	l := NewRateLimiter(1, 1, 1, 1)
	l.Disable()
	if l.IsEnabled() {
		t.Fatal("IsEnabled after Disable")
	}
	for i := 0; i < 20; i++ {
		if err := l.Wait(shortCtx(t, 10*time.Millisecond)); err != nil {
			t.Fatalf("disabled limiter blocked request %d: %v", i, err)
		}
		if err := l.WaitForTokens(shortCtx(t, 10*time.Millisecond), 1000); err != nil {
			t.Fatalf("disabled limiter blocked tokens: %v", err)
		}
	}
	l.Enable()
	if err := l.Wait(shortCtx(t, time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(shortCtx(t, 20*time.Millisecond)); err == nil {
		t.Fatal("re-enabled limiter did not limit")
	}
}

func TestRateLimiter_CancelledContext(t *testing.T) {
	l := NewRateLimiter(60, 100000, 1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("Wait with cancelled ctx returned nil")
	}
	if err := l.WaitForTokens(ctx, 1); err == nil {
		t.Fatal("WaitForTokens with cancelled ctx returned nil")
	}
}

func TestRateLimiter_TokenBudget(t *testing.T) {
	// 6000 tpm → 100 tokens/s, burst 600.
	l := NewRateLimiter(60000, 6000, 10, 100)
	if err := l.WaitForTokens(shortCtx(t, time.Second), 500); err != nil {
		t.Fatalf("within burst: %v", err)
	}
	if err := l.WaitForTokens(shortCtx(t, 20*time.Millisecond), 500); err == nil {
		t.Fatal("token budget not enforced: 1000 tokens admitted immediately with burst 600")
	}
}

// TestRateLimiter_SingleRequestLargerThanTokenBurst: the token bucket holds a
// tenth of a minute's budget, and a larger request is admitted in pieces
// (rate.Limiter.WaitN alone would reject it outright).
func TestRateLimiter_SingleRequestLargerThanTokenBurst(t *testing.T) {
	l := NewRateLimiter(60, 1000, 10, 10) // burst 100 tokens
	// 110 > the 100-token bucket; the extra 10 refill in about 0.6s.
	if err := l.WaitForTokens(shortCtx(t, 10*time.Second), 110); err != nil {
		t.Fatalf("110-token request rejected under a 1000 tpm budget: %v", err)
	}
}

// TestRateLimiter_DisableWhileHeldReturnsSlot: a slot taken before Disable is
// returned by Release while disabled, so capacity is intact after Enable.
func TestRateLimiter_DisableWhileHeldReturnsSlot(t *testing.T) {
	l := NewRateLimiter(60000, 100000, 1, 100)
	if err := l.Wait(shortCtx(t, time.Second)); err != nil {
		t.Fatal(err)
	}
	l.Disable()
	l.Release()
	l.Enable()
	if err := l.Wait(shortCtx(t, 50*time.Millisecond)); err != nil {
		t.Fatalf("slot leaked: %v", err)
	}
}

// TestRateLimiter_UpdateLimitsConcurrentWithWait: Wait and Release read the
// limiters under the mutex that UpdateLimits replaces them under (-race).
func TestRateLimiter_UpdateLimitsConcurrentWithWait(t *testing.T) {
	l := NewRateLimiter(600000, 1000000, 100, 1000)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if l.Wait(shortCtx(t, time.Second)) == nil {
				l.Release()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			l.UpdateLimits(600000+i, 1000000, 100, 1000)
		}
	}()
	wg.Wait()
}

func TestRateLimiter_UpdateLimits(t *testing.T) {
	l := NewRateLimiter(60, 6000, 1, 1)
	if err := l.Wait(shortCtx(t, time.Second)); err != nil { // hold the only slot
		t.Fatal(err)
	}
	l.UpdateLimits(120, 12000, 3, 0)

	rpm, tpm, conc, burst := l.GetLimits()
	if rpm != 120 || tpm != 12000 || conc != 3 || burst != 12 {
		t.Fatalf("GetLimits = (%d,%d,%d,%d), want (120,12000,3,12): burst defaults to rpm/10", rpm, tpm, conc, burst)
	}

	// The held slot carried over: with capacity 3, two more fit and a fourth does not.
	l.UpdateLimits(600000, 0, 0, 100) // fast refill; tokens/concurrency unchanged
	for i := 0; i < 2; i++ {
		if err := l.Wait(shortCtx(t, time.Second)); err != nil {
			t.Fatalf("slot %d after resize: %v", i, err)
		}
	}
	if err := l.Wait(shortCtx(t, 20*time.Millisecond)); err == nil {
		t.Fatal("held slot was dropped during resize; 4 concurrent requests admitted with cap 3")
	}

	// Zero/negative values leave the existing limits in place.
	_, tpm2, conc2, _ := l.GetLimits()
	if tpm2 != 12000 || conc2 != 3 {
		t.Fatalf("non-positive update changed limits: tpm=%d conc=%d", tpm2, conc2)
	}
}

func TestRateLimiter_Defaults(t *testing.T) {
	rpm, tpm, conc, burst := NewRateLimiter(0, 0, 0, 0).GetLimits()
	if rpm != 60 || tpm != 100000 || conc != 10 || burst != 6 {
		t.Fatalf("defaults = (%d,%d,%d,%d), want (60,100000,10,6)", rpm, tpm, conc, burst)
	}
	if _, _, _, b := NewRateLimiter(5, 0, 0, 0).GetLimits(); b != 1 {
		t.Fatalf("burst for 5 rpm = %d, want floor of 1", b)
	}
}

func TestRateLimiterMiddleware_ReleasesSlotOnEveryPath(t *testing.T) {
	// 6000 tpm → 100 tokens/s with a 600-token bucket.
	m := NewRateLimiterMiddleware(60000, 6000, 1, 100)
	boom := errors.New("boom")
	for i := 0; i < 5; i++ {
		err := m.Execute(shortCtx(t, time.Second), 10, func(context.Context) error {
			if i%2 == 0 {
				return boom
			}
			return nil
		})
		if i%2 == 0 && !errors.Is(err, boom) {
			t.Fatalf("call %d: err = %v, want fn error passed through", i, err)
		}
		if i%2 == 1 && err != nil {
			t.Fatalf("call %d: %v (slot not released by a previous call?)", i, err)
		}
	}

	// Token wait failure must also release the concurrency slot.
	err := m.Execute(shortCtx(t, 20*time.Millisecond), 590, func(context.Context) error {
		t.Fatal("fn ran despite token limit")
		return nil
	})
	if err == nil {
		t.Fatal("want token limit error")
	}
	if err := m.Execute(shortCtx(t, time.Second), 1, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("slot leaked after token-limit failure: %v", err)
	}
	if m.GetRateLimiter() == nil {
		t.Fatal("nil rate limiter")
	}
}

func TestProviderRateLimiter_PerKeyInstances(t *testing.T) {
	p := NewProviderRateLimiter()
	a := p.GetRateLimiter("openai", 60, 1000, 1, 1)
	if p.GetRateLimiter("openai", 999, 999, 9, 9) != a {
		t.Fatal("GetRateLimiter created a second limiter for the same key")
	}
	if rpm, _, _, _ := a.GetLimits(); rpm != 60 {
		t.Fatalf("existing limiter's limits changed by GetRateLimiter: rpm=%d", rpm)
	}
	b := p.GetRateLimiter("anthropic", 60, 1000, 1, 1)
	if a == b {
		t.Fatal("different keys share a limiter")
	}

	p.UpdateRateLimiter("openai", 120, 0, 0, 0)
	if rpm, _, _, _ := a.GetLimits(); rpm != 120 {
		t.Fatalf("UpdateRateLimiter did not update existing limiter: rpm=%d", rpm)
	}
	p.UpdateRateLimiter("google", 30, 0, 0, 0)
	if len(p.GetAllRateLimiters()) != 3 {
		t.Fatalf("want 3 limiters, got %d", len(p.GetAllRateLimiters()))
	}

	p.DisableAllRateLimiters()
	for k, l := range p.GetAllRateLimiters() {
		if l.IsEnabled() {
			t.Fatalf("%s still enabled after DisableAll", k)
		}
	}
	p.EnableRateLimiter("openai")
	if !a.IsEnabled() || b.IsEnabled() {
		t.Fatal("EnableRateLimiter affected the wrong limiter")
	}
	p.EnableAllRateLimiters()
	p.DisableRateLimiter("anthropic")
	if !a.IsEnabled() || b.IsEnabled() {
		t.Fatal("DisableRateLimiter affected the wrong limiter")
	}
	p.DisableRateLimiter("missing") // no panic

	p.RemoveRateLimiter("openai")
	if p.GetRateLimiter("openai", 60, 1000, 1, 1) == a {
		t.Fatal("RemoveRateLimiter left the old instance in place")
	}
}

func TestRateLimiter_AcquireReleaseIsIdempotent(t *testing.T) {
	l := NewRateLimiter(600000, 100000, 2, 1000)
	r1, err := l.Acquire(shortCtx(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := l.Acquire(shortCtx(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	r1()
	r1() // second call must not free r2's slot
	if got := l.concurrency.held(); got != 1 {
		t.Fatalf("held = %d after double release, want 1", got)
	}
	r2()
	if got := l.concurrency.held(); got != 0 {
		t.Fatalf("held = %d, want 0", got)
	}
}

// A slot-less Acquire made while disabled must not free a slot taken after
// Enable when it is released.
func TestRateLimiter_AcquireWhileDisabledTakesNoSlot(t *testing.T) {
	l := NewRateLimiter(600000, 100000, 1, 1000)
	l.Disable()
	freeRelease, err := l.Acquire(shortCtx(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	l.Enable()
	held, err := l.Acquire(shortCtx(t, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	freeRelease()
	if got := l.concurrency.held(); got != 1 {
		t.Fatalf("held = %d, want 1: the disabled acquire freed another caller's slot", got)
	}
	held()
}

func TestRateLimiter_ShrinkWaitsForHeldSlots(t *testing.T) {
	l := NewRateLimiter(600000, 100000, 3, 1000)
	var releases []func()
	for i := 0; i < 3; i++ {
		r, err := l.Acquire(shortCtx(t, time.Second))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, r)
	}
	l.UpdateLimits(0, 0, 1, 0)
	if _, err := l.Acquire(shortCtx(t, 20*time.Millisecond)); err == nil {
		t.Fatal("acquired over the new limit while 3 slots are held")
	}
	got := make(chan error, 1)
	go func() {
		r, err := l.Acquire(shortCtx(t, 2*time.Second))
		if err == nil {
			r()
		}
		got <- err
	}()
	releases[0]()
	releases[1]()
	select {
	case err := <-got:
		t.Fatalf("admitted with 1 slot still held at limit 1: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	releases[2]()
	if err := <-got; err != nil {
		t.Fatalf("waiter not admitted after slots freed: %v", err)
	}
}

func TestRateLimiter_TinyTokenBudgetStillAdmits(t *testing.T) {
	l := NewRateLimiter(60, 6, 1, 1) // 6 tpm: bucket of 1 token, 1 token per 10s
	if err := l.WaitForTokens(shortCtx(t, time.Second), 1); err != nil {
		t.Fatalf("1-token request under 6 tpm: %v", err)
	}
}
