package middleware

import (
	"context"
	"errors"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/provider/core"
)

// TestCalculateBackoff_ExponentialWithJitterBounds checks every sample lands in
// [0.5, 1.0) × InitialBackoff × Multiplier^attempt, capped at MaxBackoff.
func TestCalculateBackoff_ExponentialWithJitterBounds(t *testing.T) {
	m := NewRetryMiddleware(&core.RetryConfig{
		MaxRetries:        10,
		InitialBackoff:    100 * time.Millisecond,
		MaxBackoff:        2 * time.Second,
		BackoffMultiplier: 2.0,
	})
	rng := rand.New(rand.NewSource(1)) // #nosec G404 -- deterministic test seed

	for attempt := 0; attempt <= 8; attempt++ {
		base := time.Duration(float64(100*time.Millisecond) * float64(int(1)<<attempt))
		lo, hi := base/2, base
		seen := map[time.Duration]bool{}
		for i := 0; i < 200; i++ {
			got := m.calculateBackoff(attempt, rng)
			seen[got] = true
			if got > 2*time.Second {
				t.Fatalf("attempt %d: backoff %v exceeds MaxBackoff", attempt, got)
			}
			if lo >= 2*time.Second {
				// Entire jitter range is above the cap: always exactly MaxBackoff.
				if got != 2*time.Second {
					t.Fatalf("attempt %d: backoff %v, want capped 2s", attempt, got)
				}
				continue
			}
			if got < lo || (got >= hi && got != 2*time.Second) {
				t.Fatalf("attempt %d: backoff %v outside jitter range [%v, %v)", attempt, got, lo, hi)
			}
		}
		if base/2 < 2*time.Second && len(seen) < 10 {
			t.Errorf("attempt %d: only %d distinct backoffs in 200 samples; jitter not applied", attempt, len(seen))
		}
	}
}

func TestExecute_ContextCancelledMidBackoffWins(t *testing.T) {
	m := NewRetryMiddleware(&core.RetryConfig{
		MaxRetries:        5,
		InitialBackoff:    10 * time.Second, // would block the test if ctx didn't win
		MaxBackoff:        10 * time.Second,
		BackoffMultiplier: 1,
	})
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	result, err := m.Execute(ctx, func(context.Context) (interface{}, error) {
		calls++
		return "partial", &core.ProviderError{StatusCode: http.StatusServiceUnavailable}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if result != nil {
		t.Errorf("result = %v, want nil on cancellation", result)
	}
	if calls != 1 {
		t.Errorf("calls = %d, want 1 (cancelled during first backoff)", calls)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Execute took %v; cancellation did not interrupt the backoff", elapsed)
	}
}

func TestExecute_DeadlineDuringBackoff(t *testing.T) {
	m := NewRetryMiddleware(&core.RetryConfig{
		MaxRetries: 3, InitialBackoff: 10 * time.Second, MaxBackoff: 10 * time.Second, BackoffMultiplier: 1,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := m.Execute(ctx, func(context.Context) (interface{}, error) {
		return nil, &core.ProviderError{StatusCode: http.StatusTooManyRequests}
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestExecute_ExhaustedWrapsLastProviderError(t *testing.T) {
	m := fastRetry(2)
	codes := []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable}
	calls := 0
	_, err := m.Execute(context.Background(), func(context.Context) (interface{}, error) {
		c := codes[calls]
		calls++
		return nil, &core.ProviderError{StatusCode: c, Message: "upstream"}
	})
	if err == nil || !strings.Contains(err.Error(), "max retries reached") {
		t.Fatalf("err = %v, want 'max retries reached'", err)
	}
	var pe *core.ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("err %v does not wrap *core.ProviderError", err)
	}
	if pe.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("wrapped status = %d, want last attempt's 503", pe.StatusCode)
	}
}

func TestExecute_NonProviderErrorReturnedUnwrappedOnce(t *testing.T) {
	m := fastRetry(3)
	sentinel := errors.New("dial tcp: connection refused")
	calls := 0
	_, err := m.Execute(context.Background(), func(context.Context) (interface{}, error) {
		calls++
		return nil, sentinel
	})
	if err != sentinel {
		t.Fatalf("err = %v, want the original error unchanged", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
}

func TestIsRetryableError_StatusClassification(t *testing.T) {
	// An empty RetryableStatusCodes list still retries 429 and any 5xx;
	// a configured extra code (408) is honoured; other 4xx never retry.
	empty := NewRetryMiddleware(&core.RetryConfig{MaxRetries: 1})
	custom := NewRetryMiddleware(&core.RetryConfig{MaxRetries: 1, RetryableStatusCodes: []int{http.StatusRequestTimeout}})

	cases := []struct {
		m    *RetryMiddleware
		code int
		want bool
	}{
		{empty, http.StatusTooManyRequests, true},
		{empty, http.StatusInternalServerError, true},
		{empty, http.StatusNotImplemented, true},
		{empty, 599, true},
		{empty, http.StatusRequestTimeout, false},
		{empty, http.StatusForbidden, false},
		{empty, http.StatusUnprocessableEntity, false},
		{empty, 0, false},
		{custom, http.StatusRequestTimeout, true},
		{custom, http.StatusConflict, false},
	}
	for _, c := range cases {
		if got := c.m.isRetryableError(&core.ProviderError{StatusCode: c.code}); got != c.want {
			t.Errorf("status %d (codes=%v): retryable=%v, want %v", c.code, c.m.config.RetryableStatusCodes, got, c.want)
		}
	}
}

func TestExecute_FourXXNeverRetried(t *testing.T) {
	m := fastRetry(5)
	for _, code := range []int{400, 401, 403, 404, 409, 422} {
		calls := 0
		_, err := m.Execute(context.Background(), func(context.Context) (interface{}, error) {
			calls++
			return nil, &core.ProviderError{StatusCode: code}
		})
		var pe *core.ProviderError
		if !errors.As(err, &pe) || pe.StatusCode != code {
			t.Errorf("%d: err = %v, want the ProviderError back", code, err)
		}
		if strings.Contains(err.Error(), "max retries") {
			t.Errorf("%d: error was wrapped as exhausted retries", code)
		}
		if calls != 1 {
			t.Errorf("%d: calls = %d, want 1", code, calls)
		}
	}
}

func TestUpdateConfig_TakesEffectAndIsCopied(t *testing.T) {
	m := fastRetry(5)
	cfg := &core.RetryConfig{MaxRetries: 1, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond, BackoffMultiplier: 1}
	m.UpdateConfig(cfg)
	cfg.MaxRetries = 100 // mutating the caller's struct must not leak in

	calls := 0
	_, _ = m.Execute(context.Background(), func(context.Context) (interface{}, error) {
		calls++
		return nil, &core.ProviderError{StatusCode: http.StatusBadGateway}
	})
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (MaxRetries=1 after UpdateConfig)", calls)
	}

	m.UpdateConfig(nil) // ignored
	got := m.GetConfig()
	got.MaxRetries = 42
	if m.GetConfig().MaxRetries != 1 {
		t.Fatal("GetConfig returned the live config, not a copy")
	}
}
