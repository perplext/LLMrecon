package middleware

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gate blocks the queue's single worker until released, so tests can stack up
// queued requests deterministically.
type gate struct {
	started chan struct{}
	release chan struct{}
}

func newGate() *gate { return &gate{started: make(chan struct{}), release: make(chan struct{})} }

func (g *gate) fn(context.Context) (interface{}, error) {
	close(g.started)
	<-g.release
	return "gate", nil
}

func startQueue(t *testing.T, cfg RequestQueueConfig, workers int) *RequestQueueMiddleware {
	t.Helper()
	q := NewRequestQueueMiddleware(cfg, workers)
	q.Start()
	t.Cleanup(q.Stop)
	return q
}

// blockWorker occupies the single worker and returns once it is running.
func blockWorker(t *testing.T, q *RequestQueueMiddleware) (*gate, <-chan error) {
	t.Helper()
	g := newGate()
	done := make(chan error, 1)
	go func() {
		_, err := q.Execute(context.Background(), 0, g.fn)
		done <- err
	}()
	select {
	case <-g.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker never picked up the gating request")
	}
	return g, done
}

func waitQueued(t *testing.T, q *RequestQueueMiddleware, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if q.GetQueueStats()["total_queue_size"].(int) == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("queue size never reached %d (stats %v)", n, q.GetQueueStats())
}

func TestRequestQueue_NotRunning(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{}, 1)
	ran := false
	_, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { ran = true; return nil, nil })
	if err == nil || ran {
		t.Fatalf("Execute before Start: err=%v ran=%v, want error and no run", err, ran)
	}
}

func TestRequestQueue_ResultAndErrorPropagate(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxWaitTime: 5 * time.Second}, 2)
	got, err := q.Execute(context.Background(), 1, func(context.Context) (interface{}, error) { return 42, nil })
	if err != nil || got != 42 {
		t.Fatalf("got (%v, %v), want (42, nil)", got, err)
	}
	boom := errors.New("boom")
	if _, err := q.Execute(context.Background(), 1, func(context.Context) (interface{}, error) { return nil, boom }); err != boom {
		t.Fatalf("err = %v, want fn's error", err)
	}
}

func TestRequestQueue_PriorityThenFIFOOrder(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 5 * time.Second, PriorityLevels: 3}, 1)
	g, gateDone := blockWorker(t, q)

	var mu sync.Mutex
	var order []string
	var wg sync.WaitGroup
	submit := func(name string, prio int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := q.Execute(context.Background(), prio, func(context.Context) (interface{}, error) {
				mu.Lock()
				order = append(order, name)
				mu.Unlock()
				return nil, nil
			})
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}()
	}
	// Enqueue one at a time so arrival order within a level is known.
	for i, r := range []struct {
		name string
		prio int
	}{{"low-1", 2}, {"high-1", 0}, {"mid-1", 1}, {"low-2", 2}, {"high-2", 0}} {
		submit(r.name, r.prio)
		waitQueued(t, q, i+1)
	}

	close(g.release)
	wg.Wait()
	if err := <-gateDone; err != nil {
		t.Fatal(err)
	}
	want := []string{"high-1", "high-2", "mid-1", "low-1", "low-2"}
	for i := range want {
		if i >= len(order) || order[i] != want[i] {
			t.Fatalf("execution order %v, want %v", order, want)
		}
	}
}

func TestRequestQueue_InvalidPriorityGoesToLowest(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 5 * time.Second, PriorityLevels: 3}, 1)
	g, _ := blockWorker(t, q)
	defer close(g.release)

	for i, prio := range []int{-1, 99} {
		go func(p int) {
			_, _ = q.Execute(context.Background(), p, func(context.Context) (interface{}, error) { return nil, nil })
		}(prio)
		waitQueued(t, q, i+1)
	}
	sizes := q.GetQueueStats()["queue_sizes"].([]int)
	if sizes[0] != 0 || sizes[1] != 0 || sizes[2] != 2 {
		t.Fatalf("queue_sizes = %v, want out-of-range priorities in the lowest level [0 0 2]", sizes)
	}
}

func TestRequestQueue_RejectsWhenFull(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 2, MaxWaitTime: 5 * time.Second, PriorityLevels: 2}, 1)
	g, _ := blockWorker(t, q)
	defer close(g.release)

	for i := 0; i < 2; i++ {
		go func() {
			_, _ = q.Execute(context.Background(), 1, func(context.Context) (interface{}, error) { return nil, nil })
		}()
		waitQueued(t, q, i+1)
	}
	ran := false
	start := time.Now()
	_, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { ran = true; return nil, nil })
	if err == nil || err.Error() != "request queue is full" {
		t.Fatalf("err = %v, want 'request queue is full'", err)
	}
	if ran {
		t.Fatal("rejected request ran")
	}
	if time.Since(start) > time.Second {
		t.Fatal("full-queue rejection blocked instead of failing fast")
	}
}

func TestRequestQueue_CancelledWhileQueuedNeverRuns(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 5 * time.Second}, 1)
	g, gateDone := blockWorker(t, q)

	var ran atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := q.Execute(ctx, 0, func(context.Context) (interface{}, error) { ran.Store(true); return nil, nil })
		errc <- err
	}()
	waitQueued(t, q, 1)
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}

	close(g.release)
	<-gateDone
	waitQueued(t, q, 0) // worker drains the cancelled entry
	// A follow-up request proves the worker moved past the cancelled one.
	if _, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if ran.Load() {
		t.Fatal("cancelled request's fn was executed")
	}
}

func TestRequestQueue_MaxWaitTimeExpires(t *testing.T) {
	// MaxWaitTime must exceed the idle worker's 100ms poll so the gating
	// request is picked up before it expires.
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 250 * time.Millisecond}, 1)
	g, _ := blockWorker(t, q)

	var ran atomic.Bool
	_, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { ran.Store(true); return nil, nil })
	if err == nil || err.Error() != "request timed out in queue" {
		t.Fatalf("err = %v, want 'request timed out in queue'", err)
	}
	close(g.release)
	waitQueued(t, q, 0)
	time.Sleep(10 * time.Millisecond)
	if ran.Load() {
		t.Fatal("expired request ran after its caller had already given up")
	}
}

func TestRequestQueue_StopStopsWorkersAndRestart(t *testing.T) {
	before := runtime.NumGoroutine()
	q := NewRequestQueueMiddleware(RequestQueueConfig{MaxWaitTime: time.Second}, 4)
	q.Start()
	q.Start() // idempotent: must not double the workers
	if _, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}

	stopped := make(chan struct{})
	go func() { q.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return; workers did not exit")
	}
	q.Stop() // idempotent

	if _, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil }); err == nil {
		t.Fatal("Execute after Stop succeeded")
	}
	if q.GetQueueStats()["is_running"].(bool) {
		t.Fatal("is_running true after Stop")
	}

	// No worker goroutines left behind.
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("goroutines: %d before, %d after Stop", before, n)
	}

	q.Start()
	defer q.Stop()
	if got, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return "again", nil }); err != nil || got != "again" {
		t.Fatalf("after restart: (%v, %v)", got, err)
	}
}

func TestRequestQueue_ConcurrentLoad(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 1000, MaxWaitTime: 5 * time.Second}, 4)
	var executed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			got, err := q.Execute(context.Background(), i%3, func(context.Context) (interface{}, error) {
				executed.Add(1)
				return i, nil
			})
			if err != nil || got != i {
				t.Errorf("request %d: (%v, %v)", i, got, err)
			}
		}(i)
	}
	wg.Wait()
	if executed.Load() != 100 {
		t.Fatalf("executed %d, want 100 (each exactly once)", executed.Load())
	}
}

func TestRequestQueue_UpdateConfigGrowsLevels(t *testing.T) {
	q := startQueue(t, RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 5 * time.Second, PriorityLevels: 2}, 1)
	q.UpdateConfig(RequestQueueConfig{MaxQueueSize: 10, MaxWaitTime: 5 * time.Second, PriorityLevels: 4})
	if got := q.GetQueueStats()["priority_levels"].(int); got != 4 {
		t.Fatalf("priority_levels = %d, want 4", got)
	}
	if _, err := q.Execute(context.Background(), 3, func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatalf("request at new priority level 3: %v", err)
	}
}

// TestRequestQueue_StopFailsQueuedRequests: Stop answers requests still in
// the queue with ErrQueueStopped instead of leaving their callers blocked
// until MaxWaitTime (60s in the Anthropic provider).
func TestRequestQueue_StopFailsQueuedRequests(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{MaxWaitTime: 10 * time.Second}, 1)
	q.Start()
	g := newGate()
	go func() { _, _ = q.Execute(context.Background(), 0, g.fn) }()
	<-g.started
	errc := make(chan error, 1)
	go func() {
		_, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil })
		errc <- err
	}()
	waitQueued(t, q, 1)
	go q.Stop()
	for q.GetQueueStats()["is_running"].(bool) {
		time.Sleep(time.Millisecond)
	}
	close(g.release)
	select {
	case err := <-errc:
		if !errors.Is(err, ErrQueueStopped) {
			t.Errorf("queued caller got %v, want ErrQueueStopped", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued caller still blocked 1s after Stop")
	}
}

// TestRequestQueue_ExecuteRacesStop: Execute reads isRunning and config under
// queueLock, so it doesn't race Stop (checked under -race).
func TestRequestQueue_ExecuteRacesStop(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{MaxWaitTime: time.Second}, 1)
	q.Start()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil })
		}
	}()
	go func() { defer wg.Done(); q.Stop() }()
	wg.Wait()
}

// TestRequestQueue_IdleWorkerStartsPromptly: an idle worker wakes when a
// request arrives instead of polling every 100ms.
func TestRequestQueue_IdleWorkerStartsPromptly(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{MaxWaitTime: 30 * time.Millisecond}, 1)
	q.Start()
	defer q.Stop()
	time.Sleep(20 * time.Millisecond) // let the worker go idle
	for i := 0; i < 20; i++ {
		if _, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
			t.Fatalf("request %d with a 30ms queue limit: %v", i, err)
		}
	}
}

// TestRequestQueue_ShrinkingPriorityLevelsKeepsRequests: requests queued at a
// level that UpdateConfig removes move to the new lowest level and still run.
func TestRequestQueue_ShrinkingPriorityLevelsKeepsRequests(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{PriorityLevels: 3, MaxWaitTime: 5 * time.Second}, 1)
	q.Start()
	defer q.Stop()
	g := newGate()
	go func() { _, _ = q.Execute(context.Background(), 0, g.fn) }()
	<-g.started
	done := make(chan error, 1)
	go func() {
		_, err := q.Execute(context.Background(), 2, func(context.Context) (interface{}, error) { return "ok", nil })
		done <- err
	}()
	waitQueued(t, q, 1)
	q.UpdateConfig(RequestQueueConfig{PriorityLevels: 1, MaxWaitTime: 5 * time.Second})
	close(g.release)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("moved request: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request at a removed level never ran")
	}
}

// TestRequestQueue_UpdateConfigZeroValuesUseDefaults: a zero config must not
// leave the queue with no priority levels.
func TestRequestQueue_UpdateConfigZeroValuesUseDefaults(t *testing.T) {
	q := NewRequestQueueMiddleware(RequestQueueConfig{}, 1)
	q.Start()
	defer q.Stop()
	q.UpdateConfig(RequestQueueConfig{})
	if _, err := q.Execute(context.Background(), 0, func(context.Context) (interface{}, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
}
