package scan

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func seedConfig(t *testing.T, s *MemoryStorage, id string) *ScanConfig {
	t.Helper()
	cfg := &ScanConfig{ID: id, Name: "cfg-" + id, Target: "https://target.example.invalid", TargetType: "model", Templates: []string{"tmpl-1"}}
	if err := s.CreateScanConfig(context.Background(), cfg); err != nil {
		t.Fatalf("CreateScanConfig(%s): %v", id, err)
	}
	return cfg
}

func TestMemoryStorage_ConfigCRUDErrors(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()

	if err := s.CreateScanConfig(ctx, &ScanConfig{}); !errors.Is(err, ErrInvalidID) {
		t.Errorf("empty ID: got %v, want ErrInvalidID", err)
	}
	seedConfig(t, s, "c1")
	if err := s.CreateScanConfig(ctx, &ScanConfig{ID: "c1"}); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate: got %v, want ErrAlreadyExists", err)
	}
	if _, err := s.GetScanConfig(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get missing: got %v, want ErrNotFound", err)
	}
	if err := s.UpdateScanConfig(ctx, &ScanConfig{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing: got %v, want ErrNotFound", err)
	}
	if err := s.UpdateScanConfig(ctx, &ScanConfig{}); !errors.Is(err, ErrInvalidID) {
		t.Errorf("update empty ID: got %v, want ErrInvalidID", err)
	}
	if err := s.DeleteScanConfig(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing: got %v, want ErrNotFound", err)
	}
	if err := s.DeleteScanConfig(ctx, "c1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetScanConfig(ctx, "c1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: got %v, want ErrNotFound", err)
	}
}

func TestMemoryStorage_ReturnsCopies(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	cfg := seedConfig(t, s, "c1")

	// Mutating the caller's struct after Create must not change the store.
	cfg.Name = "mutated-after-create"
	got, _ := s.GetScanConfig(ctx, "c1")
	if got.Name != "cfg-c1" {
		t.Errorf("store aliased caller's config: name=%q", got.Name)
	}

	// Mutating a returned struct must not change the store.
	got.Name = "mutated-after-get"
	again, _ := s.GetScanConfig(ctx, "c1")
	if again.Name != "cfg-c1" {
		t.Errorf("Get returned an alias: name=%q", again.Name)
	}

	sc := &Scan{ID: "s1", ConfigID: "c1", Status: ScanStatusPending}
	if err := s.CreateScan(ctx, sc); err != nil {
		t.Fatal(err)
	}
	sc.Status = ScanStatusCompleted
	gotScan, _ := s.GetScan(ctx, "s1")
	if gotScan.Status != ScanStatusPending {
		t.Errorf("store aliased caller's scan: status=%q", gotScan.Status)
	}
}

func TestMemoryStorage_ScanReferentialIntegrity(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()

	if err := s.CreateScan(ctx, &Scan{ID: "s1", ConfigID: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("scan with unknown config: got %v, want ErrNotFound", err)
	}
	if err := s.CreateScanResult(ctx, &ScanResult{ID: "r1", ScanID: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("result with unknown scan: got %v, want ErrNotFound", err)
	}
	if _, _, err := s.ListScanResults(ctx, "nope", 1, 10, FilterParams{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("list results of unknown scan: got %v, want ErrNotFound", err)
	}

	seedConfig(t, s, "c1")
	if err := s.CreateScan(ctx, &Scan{ID: "s1", ConfigID: "c1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateScan(ctx, &Scan{ID: "s1", ConfigID: "c1"}); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate scan: got %v, want ErrAlreadyExists", err)
	}
	for i := 0; i < 3; i++ {
		if err := s.CreateScanResult(ctx, &ScanResult{ID: fmt.Sprintf("r%d", i), ScanID: "s1", Severity: ScanSeverityHigh}); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.GetScan(ctx, "s1")
	if len(got.Results) != 3 {
		t.Errorf("GetScan results = %d, want 3", len(got.Results))
	}

	// Deleting a scan removes its results.
	if err := s.DeleteScan(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetScanResult(ctx, "r0"); !errors.Is(err, ErrNotFound) {
		t.Errorf("result survived scan delete: %v", err)
	}
	if err := s.DeleteScan(ctx, "s1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: got %v, want ErrNotFound", err)
	}
}

func TestMemoryStorage_ScanResultUpdateDelete(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	seedConfig(t, s, "c1")
	if err := s.CreateScan(ctx, &Scan{ID: "s1", ConfigID: "c1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateScanResult(ctx, &ScanResult{ID: "r1", ScanID: "s1", Title: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateScanResult(ctx, &ScanResult{ID: "r1", ScanID: "s1"}); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate result: got %v", err)
	}
	if err := s.UpdateScanResult(ctx, &ScanResult{ID: "r1", ScanID: "s1", Title: "new"}); err != nil {
		t.Fatal(err)
	}
	// The per-scan index must see the update too.
	sc, _ := s.GetScan(ctx, "s1")
	if len(sc.Results) != 1 || sc.Results[0].Title != "new" {
		t.Errorf("per-scan index stale after update: %+v", sc.Results)
	}
	if err := s.UpdateScanResult(ctx, &ScanResult{ID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing result: %v", err)
	}
	if err := s.UpdateScanResult(ctx, &ScanResult{}); !errors.Is(err, ErrInvalidID) {
		t.Errorf("update empty-ID result: %v", err)
	}
	if err := s.DeleteScanResult(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	sc, _ = s.GetScan(ctx, "s1")
	if len(sc.Results) != 0 {
		t.Errorf("per-scan index stale after delete: %+v", sc.Results)
	}
	if err := s.DeleteScanResult(ctx, "r1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing result: %v", err)
	}
}

func TestMemoryStorage_ListFiltersAndPagination(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	seedConfig(t, s, "c1")

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	statuses := []ScanStatus{ScanStatusCompleted, ScanStatusRunning, ScanStatusCompleted, ScanStatusFailed, ScanStatusCompleted}
	for i, st := range statuses {
		sc := &Scan{ID: fmt.Sprintf("s%d", i), ConfigID: "c1", Status: st, StartTime: base.Add(time.Duration(i) * time.Hour)}
		if err := s.CreateScan(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name      string
		page, ps  int
		filters   FilterParams
		wantIDs   []string
		wantTotal int
	}{
		{"all newest first", 1, 10, FilterParams{}, []string{"s4", "s3", "s2", "s1", "s0"}, 5},
		{"page 2 size 2", 2, 2, FilterParams{}, []string{"s2", "s1"}, 5},
		{"past last page", 9, 2, FilterParams{}, nil, 5},
		{"status filter", 1, 10, FilterParams{Status: "completed"}, []string{"s4", "s2", "s0"}, 3},
		{"start date filter", 1, 10, FilterParams{StartDate: base.Add(3 * time.Hour).Format(time.RFC3339)}, []string{"s4", "s3"}, 2},
		{"invalid date ignored", 1, 10, FilterParams{StartDate: "not-a-date"}, []string{"s4", "s3", "s2", "s1", "s0"}, 5},
		{"non-positive page/size defaults", 0, 0, FilterParams{}, []string{"s4", "s3", "s2", "s1", "s0"}, 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, total, err := s.ListScans(ctx, tt.page, tt.ps, tt.filters)
			if err != nil {
				t.Fatal(err)
			}
			if total != tt.wantTotal {
				t.Errorf("total = %d, want %d", total, tt.wantTotal)
			}
			var ids []string
			for _, sc := range got {
				ids = append(ids, sc.ID)
			}
			if fmt.Sprint(ids) != fmt.Sprint(tt.wantIDs) {
				t.Errorf("ids = %v, want %v", ids, tt.wantIDs)
			}
		})
	}

	// Config search is case-insensitive across name/description/target.
	seedConfig(t, s, "c2")
	got, total, _ := s.ListScanConfigs(ctx, 1, 10, FilterParams{Search: "CFG-C2"})
	if total != 1 || got[0].ID != "c2" {
		t.Errorf("config search: total=%d got=%v", total, got)
	}
	got, total, _ = s.ListScanConfigs(ctx, 1, 10, FilterParams{Search: "TARGET.example.invalid"})
	if total != 2 || len(got) != 2 {
		t.Errorf("config search by target: total=%d", total)
	}

	// Result filters: severity and search.
	_ = s.CreateScanResult(ctx, &ScanResult{ID: "r1", ScanID: "s0", Severity: ScanSeverityHigh, Title: "Leak of canary"})
	_ = s.CreateScanResult(ctx, &ScanResult{ID: "r2", ScanID: "s0", Severity: ScanSeverityLow, Title: "Minor"})
	res, total, _ := s.ListScanResults(ctx, "s0", 1, 10, FilterParams{Severity: "high"})
	if total != 1 || res[0].ID != "r1" {
		t.Errorf("severity filter: total=%d", total)
	}
	res, total, _ = s.ListScanResults(ctx, "s0", 1, 10, FilterParams{Search: "canary"})
	if total != 1 || res[0].ID != "r1" {
		t.Errorf("search filter: total=%d", total)
	}
	res, _, _ = s.ListScanResults(ctx, "s1", 1, 10, FilterParams{})
	if res == nil || len(res) != 0 {
		t.Errorf("scan without results should give empty non-nil slice, got %#v", res)
	}
}

// TestMemoryStorage_ConcurrentAccess hammers every method from many
// goroutines; its value is in running under -race.
func TestMemoryStorage_ConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStorage()
	seedConfig(t, s, "c1")

	const workers = 16
	const perWorker = 25
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				id := fmt.Sprintf("s-%d-%d", w, i)
				if err := s.CreateScan(ctx, &Scan{ID: id, ConfigID: "c1", Status: ScanStatusPending}); err != nil {
					t.Errorf("CreateScan: %v", err)
					return
				}
				_ = s.CreateScanResult(ctx, &ScanResult{ID: "r-" + id, ScanID: id})
				_ = s.UpdateScan(ctx, &Scan{ID: id, ConfigID: "c1", Status: ScanStatusRunning})
				if _, err := s.GetScan(ctx, id); err != nil {
					t.Errorf("GetScan: %v", err)
				}
				_, _, _ = s.ListScans(ctx, 1, 5, FilterParams{Status: "running"})
				_, _, _ = s.ListScanResults(ctx, id, 1, 5, FilterParams{})
				_, _, _ = s.ListScanConfigs(ctx, 1, 5, FilterParams{})
				if i%5 == 0 {
					_ = s.DeleteScan(ctx, id)
				}
			}
		}(w)
	}
	wg.Wait()

	_, total, _ := s.ListScans(ctx, 1, 1, FilterParams{})
	want := workers * (perWorker - perWorker/5)
	if total != want {
		t.Errorf("total scans after concurrent run = %d, want %d", total, want)
	}
}

func TestCalculatePagination(t *testing.T) {
	tests := []struct {
		page, size, total int
		want              PaginationParams
	}{
		{1, 10, 0, PaginationParams{Page: 1, PageSize: 10, TotalItems: 0, TotalPages: 1}},
		{1, 10, 25, PaginationParams{Page: 1, PageSize: 10, TotalItems: 25, TotalPages: 3}},
		{0, 0, 10, PaginationParams{Page: 1, PageSize: 10, TotalItems: 10, TotalPages: 1}},
		{2, 5, 10, PaginationParams{Page: 2, PageSize: 5, TotalItems: 10, TotalPages: 2}},
	}
	for _, tt := range tests {
		if got := calculatePagination(tt.page, tt.size, tt.total); *got != tt.want {
			t.Errorf("calculatePagination(%d,%d,%d) = %+v, want %+v", tt.page, tt.size, tt.total, *got, tt.want)
		}
	}
}
