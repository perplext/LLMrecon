package middleware

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errUpstream = errors.New("upstream failed")

func cbFail(context.Context) (interface{}, error) { return nil, errUpstream }
func cbOK(context.Context) (interface{}, error)   { return "ok", nil }

// waitPastReset sleeps just past the breaker's reset timeout.
func waitPastReset(d time.Duration) { time.Sleep(d + d/2) }

func TestCircuitBreaker_OpensAfterThresholdAndShortCircuits(t *testing.T) {
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 3, ResetTimeout: time.Hour, HalfOpenSuccessThreshold: 1})
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		if _, err := cb.Execute(ctx, cbFail); err != errUpstream {
			t.Fatalf("failure %d: err = %v, want upstream error passed through", i, err)
		}
		if cb.GetState() != CircuitBreakerStateClosed {
			t.Fatalf("opened after %d failures, threshold is 3", i+1)
		}
	}
	_, _ = cb.Execute(ctx, cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatalf("state = %v after 3 failures, want open", cb.GetState())
	}

	called := false
	_, err := cb.Execute(ctx, func(context.Context) (interface{}, error) { called = true; return nil, nil })
	if err == nil || err.Error() != "circuit breaker is open" {
		t.Fatalf("err = %v, want 'circuit breaker is open'", err)
	}
	if called {
		t.Fatal("fn ran while the circuit was open")
	}
}

func TestCircuitBreaker_SuccessResetsFailureCount(t *testing.T) {
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 3, ResetTimeout: time.Hour})
	ctx := context.Background()
	seq := []func(context.Context) (interface{}, error){cbFail, cbFail, cbOK, cbFail, cbFail}
	for _, fn := range seq {
		_, _ = cb.Execute(ctx, fn)
	}
	if cb.GetState() != CircuitBreakerStateClosed {
		t.Fatalf("state = %v; failures were not consecutive, want closed", cb.GetState())
	}
	_, _ = cb.Execute(ctx, cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatalf("state = %v after 3 consecutive failures, want open", cb.GetState())
	}
}

func TestCircuitBreaker_HalfOpenProbeRecovers(t *testing.T) {
	const reset = 20 * time.Millisecond
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: reset, HalfOpenSuccessThreshold: 2})
	ctx := context.Background()

	_, _ = cb.Execute(ctx, cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatal("want open after 1 failure")
	}
	waitPastReset(reset)

	if _, err := cb.Execute(ctx, cbOK); err != nil {
		t.Fatalf("probe after reset timeout rejected: %v", err)
	}
	if cb.GetState() != CircuitBreakerStateHalfOpen {
		t.Fatalf("state = %v after 1 probe success, want half-open (threshold 2)", cb.GetState())
	}
	_, _ = cb.Execute(ctx, cbOK)
	if cb.GetState() != CircuitBreakerStateClosed {
		t.Fatalf("state = %v after 2 probe successes, want closed", cb.GetState())
	}
}

func TestCircuitBreaker_HalfOpenFailureReopensAndRestartsTimer(t *testing.T) {
	const reset = 30 * time.Millisecond
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 5, ResetTimeout: reset, HalfOpenSuccessThreshold: 2})
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		_, _ = cb.Execute(ctx, cbFail)
	}
	waitPastReset(reset)
	_, _ = cb.Execute(ctx, cbOK) // half-open, 1 success
	_, _ = cb.Execute(ctx, cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatalf("state = %v; a half-open failure must reopen immediately (not wait for FailureThreshold)", cb.GetState())
	}
	if _, err := cb.Execute(ctx, cbOK); err == nil {
		t.Fatal("request admitted right after reopening; reset timer should restart")
	}

	// After the timer, a fresh half-open needs the full success threshold again.
	waitPastReset(reset)
	_, _ = cb.Execute(ctx, cbOK)
	if cb.GetState() != CircuitBreakerStateHalfOpen {
		t.Fatalf("state = %v, want half-open (success count must restart at 0)", cb.GetState())
	}
}

func TestCircuitBreaker_ResetAndDefaults(t *testing.T) {
	cb := NewCircuitBreaker(CircuitBreakerConfig{}) // defaults: threshold 5
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		_, _ = cb.Execute(ctx, cbFail)
	}
	if cb.GetState() != CircuitBreakerStateClosed {
		t.Fatal("default threshold should be 5; opened early")
	}
	_, _ = cb.Execute(ctx, cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatal("want open after 5 failures with default config")
	}
	cb.Reset()
	if _, err := cb.Execute(ctx, cbOK); err != nil || cb.GetState() != CircuitBreakerStateClosed {
		t.Fatalf("after Reset: err=%v state=%v, want closed and admitting", err, cb.GetState())
	}
}

func TestCircuitBreaker_UpdateConfigThreshold(t *testing.T) {
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 10, ResetTimeout: time.Hour, HalfOpenSuccessThreshold: 1})
	cb.UpdateConfig(CircuitBreakerConfig{FailureThreshold: 2, ResetTimeout: time.Hour, HalfOpenSuccessThreshold: 1})
	_, _ = cb.Execute(context.Background(), cbFail)
	_, _ = cb.Execute(context.Background(), cbFail)
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatal("updated threshold of 2 not applied")
	}
}

// TestCircuitBreaker_ConcurrentUse exercises the open→half-open lock upgrade
// in allowRequest from many goroutines; it exists for -race and must finish in
// a sane state.
func TestCircuitBreaker_ConcurrentUse(t *testing.T) {
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 2, ResetTimeout: time.Millisecond, HalfOpenSuccessThreshold: 1})
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				fn := cbOK
				if (g+i)%3 == 0 {
					fn = cbFail
				}
				_, _ = cb.Execute(context.Background(), fn)
				_ = cb.GetState()
			}
		}(g)
	}
	wg.Wait()
	switch cb.GetState() {
	case CircuitBreakerStateClosed, CircuitBreakerStateOpen, CircuitBreakerStateHalfOpen:
	default:
		t.Fatalf("invalid state %v", cb.GetState())
	}
}

// TestCircuitBreaker_HalfOpenAdmitsSingleProbe: after ResetTimeout a burst
// sends one probe to the upstream; the others are rejected.
func TestCircuitBreaker_HalfOpenAdmitsSingleProbe(t *testing.T) {

	const reset = 10 * time.Millisecond
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: reset, HalfOpenSuccessThreshold: 1})
	_, _ = cb.Execute(context.Background(), cbFail)
	waitPastReset(reset)

	var inFlight int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cb.Execute(context.Background(), func(context.Context) (interface{}, error) {
				atomic.AddInt32(&inFlight, 1)
				<-release
				return nil, errUpstream
			})
		}()
	}
	time.Sleep(20 * time.Millisecond)
	n := atomic.LoadInt32(&inFlight)
	close(release)
	wg.Wait()
	if n > 1 {
		t.Fatalf("%d requests admitted in half-open, want 1 probe", n)
	}
}

// A slow request admitted while closed that fails after the breaker has
// moved on must not reopen it: it says nothing about the half-open state.
func TestCircuitBreaker_StaleResultIgnored(t *testing.T) {
	const reset = 10 * time.Millisecond
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: reset, HalfOpenSuccessThreshold: 2})

	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cb.Execute(context.Background(), func(context.Context) (interface{}, error) {
			close(started)
			<-release
			return nil, errUpstream
		})
	}()
	<-started
	_, _ = cb.Execute(context.Background(), cbFail) // opens
	waitPastReset(reset)
	if _, err := cb.Execute(context.Background(), func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if cb.GetState() != CircuitBreakerStateHalfOpen {
		t.Fatalf("state %v after one of two probe successes", cb.GetState())
	}
	close(release)
	<-done
	if cb.GetState() != CircuitBreakerStateHalfOpen {
		t.Fatalf("stale failure changed state to %v", cb.GetState())
	}
	if _, err := cb.Execute(context.Background(), func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if cb.GetState() != CircuitBreakerStateClosed {
		t.Fatalf("state %v after two probe successes", cb.GetState())
	}
}

func TestCircuitBreaker_PanickingProbeReleasesHalfOpen(t *testing.T) {
	const reset = 10 * time.Millisecond
	cb := NewCircuitBreakerMiddleware(CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: reset, HalfOpenSuccessThreshold: 1})
	_, _ = cb.Execute(context.Background(), cbFail)
	waitPastReset(reset)
	func() {
		defer func() { _ = recover() }()
		_, _ = cb.Execute(context.Background(), func(context.Context) (interface{}, error) { panic("boom") })
	}()
	// The panic counted as a failure: open again, then a new probe is allowed.
	if cb.GetState() != CircuitBreakerStateOpen {
		t.Fatalf("state %v after panicking probe", cb.GetState())
	}
	waitPastReset(reset)
	if _, err := cb.Execute(context.Background(), func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatalf("probe after panic: %v", err)
	}
	if cb.GetState() != CircuitBreakerStateClosed {
		t.Fatalf("state %v", cb.GetState())
	}
}
