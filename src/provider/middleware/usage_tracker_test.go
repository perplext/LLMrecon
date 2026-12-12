package middleware

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestUsageTracker_ConcurrentAccounting(t *testing.T) {
	ut := NewUsageTracker(0) // no periodic reset
	const goroutines, perG = 32, 200
	boom := errors.New("boom")

	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			model := "model-a"
			if g%2 == 1 {
				model = "model-b"
			}
			for i := 0; i < perG; i++ {
				var err error
				if i%10 == 0 {
					err = boom
				}
				ut.TrackRequest(model, 3, time.Millisecond, err)
				// Readers run alongside writers; snapshots must be safe to read.
				m := ut.GetMetrics(model)
				_ = m.Requests + m.Tokens
				_ = ut.GetAllMetrics()
			}
		}(g)
	}
	wg.Wait()

	all := ut.GetAllMetrics()
	if len(all) != 2 {
		t.Fatalf("models tracked = %d, want 2", len(all))
	}
	perModel := int64(goroutines / 2 * perG)
	for _, id := range []string{"model-a", "model-b"} {
		m := all[id]
		if m.Requests != perModel || m.Tokens != 3*perModel || m.Errors != perModel/10 {
			t.Errorf("%s: requests=%d tokens=%d errors=%d, want %d/%d/%d",
				id, m.Requests, m.Tokens, m.Errors, perModel, 3*perModel, perModel/10)
		}
		if m.TotalRequestDuration != time.Duration(perModel)*time.Millisecond {
			t.Errorf("%s: duration=%v, want %v", id, m.TotalRequestDuration, time.Duration(perModel)*time.Millisecond)
		}
		if m.LastRequestTime.IsZero() {
			t.Errorf("%s: LastRequestTime not set", id)
		}
	}
}

func TestUsageTracker_SnapshotsAreCopies(t *testing.T) {
	ut := NewUsageTracker(0)
	ut.TrackRequest("m", 10, time.Second, nil)

	one := ut.GetMetrics("m")
	all := ut.GetAllMetrics()
	one.Requests = 999
	all["m"].Tokens = 999
	ut.TrackRequest("m", 5, time.Second, nil)

	got := ut.GetMetrics("m")
	if got.Requests != 2 || got.Tokens != 15 {
		t.Fatalf("got requests=%d tokens=%d, want 2/15; snapshots must not alias tracker state", got.Requests, got.Tokens)
	}
	if one.Requests != 999 {
		t.Fatal("earlier snapshot changed after a later TrackRequest")
	}
}

func TestUsageTracker_UnknownModelIsZeroNotNil(t *testing.T) {
	m := NewUsageTracker(0).GetMetrics("nope")
	if m == nil || m.Requests != 0 {
		t.Fatalf("GetMetrics(unknown) = %+v, want zero-value metrics", m)
	}
}

func TestUsageTracker_ResetIntervalAndManualReset(t *testing.T) {
	ut := NewUsageTracker(20 * time.Millisecond)
	ut.TrackRequest("m", 1, 0, nil)
	if ut.GetMetrics("m").Requests != 1 {
		t.Fatal("tracked request not visible")
	}
	time.Sleep(30 * time.Millisecond)
	if n := len(ut.GetAllMetrics()); n != 0 {
		t.Fatalf("metrics survived the reset interval: %d models", n)
	}
	ut.TrackRequest("m", 1, 0, nil)
	if ut.GetMetrics("m").Requests != 1 {
		t.Fatal("tracking after interval reset should start from zero")
	}

	ut.SetResetInterval(0)
	time.Sleep(30 * time.Millisecond)
	if ut.GetMetrics("m").Requests != 1 {
		t.Fatal("SetResetInterval(0) should disable periodic reset")
	}
	ut.ResetMetrics()
	if n := len(ut.GetAllMetrics()); n != 0 {
		t.Fatalf("ResetMetrics left %d models", n)
	}
}
