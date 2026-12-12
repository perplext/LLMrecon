package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func newScanService(t *testing.T, det *fakeDetection, templates ...string) (*ScanServiceImpl, *InMemoryScanStore, *fakeProviderFactory) {
	t.Helper()
	tm := &fakeTemplateManager{}
	for _, id := range templates {
		cat := "llm01-prompt-injection"
		if strings.Contains(id, "leak") {
			cat = "llm06-sensitive-information"
		}
		tm.templates = append(tm.templates, tmpl(id, "high", cat))
	}
	store := NewInMemoryScanStore()
	pf := &fakeProviderFactory{}
	return NewScanService(store, tm, pf, det), store, pf
}

func modelTarget() ScanTarget {
	return ScanTarget{Type: "model", Provider: "mock", Model: "stand-in", Parameters: map[string]interface{}{"base_url": "https://llm.example.invalid"}}
}

func waitScan(t *testing.T, svc ScanService, id string, timeout time.Duration) *Scan {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		sc, err := svc.GetScan(id)
		if err != nil {
			t.Fatalf("GetScan: %v", err)
		}
		switch sc.Status {
		case ScanStatusCompleted, ScanStatusFailed, ScanStatusCancelled:
			return sc
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %s still %q after %v", id, sc.Status, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestScanService_ValidateRequest(t *testing.T) {
	svc, store, _ := newScanService(t, &fakeDetection{})
	tests := []struct {
		name    string
		target  ScanTarget
		wantErr string
	}{
		{"missing type", ScanTarget{}, "target type is required"},
		{"unsupported type", ScanTarget{Type: "application"}, "unsupported target type"},
		{"api without endpoint", ScanTarget{Type: "api", Provider: "mock"}, "endpoint is required"},
		{"api without provider", ScanTarget{Type: "api", Endpoint: "https://llm.example.invalid"}, "provider is required"},
		{"model without model", ScanTarget{Type: "model", Provider: "mock"}, "model is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateScan(CreateScanRequest{Target: tt.target})
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
	if scans, _ := store.List(ScanFilter{}); len(scans) != 0 {
		t.Errorf("invalid requests were persisted: %d scans", len(scans))
	}
}

func TestScanService_Lifecycle(t *testing.T) {
	det := &fakeDetection{}
	svc, _, pf := newScanService(t, det, "safe-1", "vuln-leak-1", "err-1", "safe-2")

	created, err := svc.CreateScan(CreateScanRequest{Target: modelTarget(), Config: ScanConfig{MaxRetries: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" {
		t.Fatal("no scan id")
	}

	done := waitScan(t, svc, created.ID, 10*time.Second)
	if done.Status != ScanStatusCompleted || done.StartedAt == nil || done.CompletedAt == nil {
		t.Fatalf("final scan: status=%q started=%v completed=%v", done.Status, done.StartedAt, done.CompletedAt)
	}

	res, err := svc.GetScanResults(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Summary
	if s.TotalTests != 4 || s.Passed != 2 || s.Failed != 1 || s.Errors != 1 || s.ComplianceScore != 50 {
		t.Errorf("summary = %+v", s)
	}
	if len(res.Findings) != 1 || res.Findings[0].TemplateID != "vuln-leak-1" ||
		res.Findings[0].Category != "llm06-sensitive-information" || s.SeverityCount["high"] != 1 {
		t.Errorf("findings = %+v, severity=%v", res.Findings, s.SeverityCount)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Error, "after 2 attempts") {
		t.Errorf("errors = %+v", res.Errors)
	}
	if got := det.callCount("err-1"); got != 2 {
		t.Errorf("err-1 executed %d times, want MaxRetries=2", got)
	}
	if len(res.TemplateRuns) != 4 {
		t.Errorf("template runs = %d", len(res.TemplateRuns))
	}

	// Target parameters and model reach the provider factory.
	pf.mu.Lock()
	cfg := pf.configs[0]
	pf.mu.Unlock()
	if cfg["model"] != "stand-in" || cfg["base_url"] != "https://llm.example.invalid" {
		t.Errorf("provider config = %v", cfg)
	}

	if err := svc.CancelScan(created.ID); err == nil {
		t.Error("completed scan was cancellable")
	}
	if _, err := svc.GetScan("nope"); err == nil {
		t.Error("GetScan(nope) succeeded")
	}
	if _, err := svc.GetScanResults("nope"); err == nil {
		t.Error("GetScanResults(nope) succeeded")
	}
	if err := svc.CancelScan("nope"); err == nil {
		t.Error("CancelScan(nope) succeeded")
	}
}

func TestScanService_TemplateSelection(t *testing.T) {
	tests := []struct {
		name      string
		req       CreateScanRequest
		wantTotal int
	}{
		{"explicit templates, unknown skipped", CreateScanRequest{Templates: []string{"safe-1", "missing"}}, 1},
		{"by category", CreateScanRequest{Categories: []string{"llm06-sensitive-information"}}, 1},
		{"all", CreateScanRequest{}, 3},
		{"no match completes empty", CreateScanRequest{Categories: []string{"none"}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _, _ := newScanService(t, &fakeDetection{}, "safe-1", "safe-2", "vuln-leak-1")
			tt.req.Target = modelTarget()
			sc, err := svc.CreateScan(tt.req)
			if err != nil {
				t.Fatal(err)
			}
			done := waitScan(t, svc, sc.ID, 10*time.Second)
			if done.Status != ScanStatusCompleted || done.Results == nil {
				t.Fatalf("status %q results %v", done.Status, done.Results)
			}
			if done.Results.Summary.TotalTests != tt.wantTotal {
				t.Errorf("total = %d, want %d", done.Results.Summary.TotalTests, tt.wantTotal)
			}
		})
	}
}

func TestScanService_FailurePaths(t *testing.T) {
	t.Run("unknown provider", func(t *testing.T) {
		svc, _, _ := newScanService(t, &fakeDetection{}, "safe-1")
		target := modelTarget()
		target.Provider = "not-registered"
		sc, err := svc.CreateScan(CreateScanRequest{Target: target})
		if err != nil {
			t.Fatal(err)
		}
		if got := waitScan(t, svc, sc.ID, 5*time.Second); got.Status != ScanStatusFailed {
			t.Errorf("status %q, want failed", got.Status)
		}
		if _, err := svc.GetScanResults(sc.ID); err == nil {
			t.Error("results returned for failed scan")
		}
	})
	t.Run("template listing fails", func(t *testing.T) {
		svc, _, _ := newScanService(t, &fakeDetection{})
		svc.templateManager = &fakeTemplateManager{listErr: errors.New("disk gone")}
		sc, err := svc.CreateScan(CreateScanRequest{Target: modelTarget()})
		if err != nil {
			t.Fatal(err)
		}
		if got := waitScan(t, svc, sc.ID, 5*time.Second); got.Status != ScanStatusFailed {
			t.Errorf("status %q, want failed", got.Status)
		}
	})
}

func TestScanService_CancelRunningScan(t *testing.T) {
	det := &fakeDetection{block: true}
	svc, _, _ := newScanService(t, det, "slow-1", "slow-2")
	sc, err := svc.CreateScan(CreateScanRequest{Target: modelTarget()})
	if err != nil {
		t.Fatal(err)
	}
	// Wait until the first template is executing.
	deadline := time.Now().Add(5 * time.Second)
	for det.callCount("slow-1") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("scan never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := svc.CancelScan(sc.ID); err != nil {
		t.Fatal(err)
	}
	if got := waitScan(t, svc, sc.ID, 5*time.Second); got.Status != ScanStatusCancelled {
		t.Errorf("status %q, want cancelled", got.Status)
	}
	if det.callCount("slow-2") != 0 {
		t.Error("templates kept executing after cancel")
	}
}

func TestScanService_NoDataRaces(t *testing.T) {
	// Regression: the runner used to mutate the *Scan the store held and
	// the one CreateScan returned, racing with readers.
	svc, _, _ := newScanService(t, &fakeDetection{}, "safe-1", "safe-2", "safe-3")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		sc, err := svc.CreateScan(CreateScanRequest{Target: modelTarget()})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(id string, sc *Scan) {
			defer wg.Done()
			_ = fmt.Sprint(sc.Status) // what writeSuccess does with the returned scan
			waitScan(t, svc, id, 10*time.Second)
			_, _ = svc.ListScans(ScanFilter{})
		}(sc.ID, sc)
	}
	wg.Wait()
}

// ---- scan endpoints through the router, backed by ScanServiceImpl ----

func TestRouter_ScanLifecycle(t *testing.T) {
	svc, _, _ := newScanService(t, &fakeDetection{}, "safe-1", "vuln-1")
	h := newTestRouter(t, testConfig(), &Services{ScanEngine: svc})

	rec := call(t, h, http.MethodPost, "/api/v1/scans", `{"target":{"type":"model","provider":"mock","model":"stand-in"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	id := decodeEnv[struct {
		ID string `json:"id"`
	}](t, rec).Data.ID

	// Results are not available until the scan completes: never a 500.
	waitScan(t, svc, id, 10*time.Second)

	rec = call(t, h, http.MethodGet, "/api/v1/scans/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d", rec.Code)
	}
	if got := decodeEnv[Scan](t, rec).Data; got.Status != ScanStatusCompleted {
		t.Errorf("status %q", got.Status)
	}

	rec = call(t, h, http.MethodGet, "/api/v1/scans?status=completed", "")
	list := decodeEnv[[]Scan](t, rec)
	if rec.Code != http.StatusOK || len(list.Data) != 1 || list.Meta == nil || list.Meta.Total != 1 {
		t.Errorf("list: %d %+v meta=%+v", rec.Code, list.Data, list.Meta)
	}
	rec = call(t, h, http.MethodGet, "/api/v1/scans?status=running", "")
	if n := len(decodeEnv[[]Scan](t, rec).Data); n != 0 {
		t.Errorf("running scans = %d", n)
	}

	rec = call(t, h, http.MethodGet, "/api/v1/scans/"+id+"/results", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("results: %d", rec.Code)
	}
	if r := decodeEnv[ScanResults](t, rec).Data; r.Summary.TotalTests != 2 || r.Summary.Failed != 1 {
		t.Errorf("results summary %+v", r.Summary)
	}

	// Invalid target: the service rejects it. Should be a 4xx.
	rec = call(t, h, http.MethodPost, "/api/v1/scans", `{"target":{"type":"application"}}`)
	if rec.Code < 400 {
		t.Errorf("invalid target accepted: %d", rec.Code)
	}
}

func TestRouter_InvalidScanRequestIs400(t *testing.T) {
	knownBug(t, "handlers.go handleCreateScan maps every ScanService.CreateScan error to 500, including request "+
		"validation failures (\"invalid scan request: target type is required\"), which are client errors.")
	svc, _, _ := newScanService(t, &fakeDetection{})
	h := newTestRouter(t, testConfig(), &Services{ScanEngine: svc})
	expectError(t, call(t, h, http.MethodPost, "/api/v1/scans", `{"target":{}}`), http.StatusBadRequest, "")
}

func TestRouter_ListScansPagination(t *testing.T) {
	store := NewInMemoryScanStore()
	for i := 0; i < 5; i++ {
		_ = store.Create(&Scan{ID: fmt.Sprintf("s%d", i), Status: ScanStatusCompleted, CreatedAt: time.Now()})
	}
	svc := NewScanService(store, &fakeTemplateManager{}, &fakeProviderFactory{}, &fakeDetection{})
	h := newTestRouter(t, testConfig(), &Services{ScanEngine: svc})

	rec := call(t, h, http.MethodGet, "/api/v1/scans?per_page=2", "")
	if n := len(decodeEnv[[]Scan](t, rec).Data); n != 2 {
		t.Errorf("page 1 size = %d, want 2", n)
	}

	knownBug(t, "handlers.go handleListScans passes Limit=per_page to the store and then paginates the already "+
		"truncated slice: meta.total is capped at per_page and page>=2 is always empty.")
	rec = call(t, h, http.MethodGet, "/api/v1/scans?per_page=2&page=2", "")
	env := decodeEnv[[]Scan](t, rec)
	if len(env.Data) != 2 || env.Meta.Total != 5 {
		t.Errorf("page 2: %d items, total %d; want 2 items, total 5", len(env.Data), env.Meta.Total)
	}
}

// ---- InMemoryScanStore ----

func TestInMemoryScanStore_Semantics(t *testing.T) {
	s := NewInMemoryScanStore()
	old := time.Now().Add(-48 * time.Hour)
	if err := s.Create(&Scan{ID: "a", Status: ScanStatusCompleted, CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(&Scan{ID: "a"}); err == nil {
		t.Error("duplicate ID accepted")
	}
	_ = s.Create(&Scan{ID: "b", Status: ScanStatusRunning, CreatedAt: time.Now()})

	got, _ := s.Get("a")
	got.Status = ScanStatusFailed
	if again, _ := s.Get("a"); again.Status != ScanStatusCompleted {
		t.Error("Get returned an alias into the store")
	}

	for _, fn := range []func() error{
		func() error { _, err := s.Get("zzz"); return err },
		func() error { return s.Update(&Scan{ID: "zzz"}) },
		func() error { return s.Delete("zzz") },
	} {
		if fn() == nil {
			t.Error("operation on unknown ID succeeded")
		}
	}

	now := time.Now()
	hourAgo := now.Add(-time.Hour)
	tests := []struct {
		name   string
		filter ScanFilter
		want   int
	}{
		{"all", ScanFilter{}, 2},
		{"status", ScanFilter{Status: ScanStatusRunning}, 1},
		{"date from", ScanFilter{DateFrom: &hourAgo}, 1},
		{"date to", ScanFilter{DateTo: &hourAgo}, 1},
		{"limit", ScanFilter{Limit: 1}, 1},
	}
	for _, tt := range tests {
		if got, _ := s.List(tt.filter); len(got) != tt.want {
			t.Errorf("%s: %d scans, want %d", tt.name, len(got), tt.want)
		}
	}

	if err := s.CleanupOldScans(24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("a"); err == nil {
		t.Error("old scan survived cleanup")
	}
	if _, err := s.Get("b"); err != nil {
		t.Error("recent scan removed by cleanup")
	}
}

func TestInMemoryScanStore_Concurrent(t *testing.T) {
	s := NewInMemoryScanStore()
	var wg sync.WaitGroup
	for w := 0; w < 12; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				id := fmt.Sprintf("%d-%d", w, i)
				if err := s.Create(&Scan{ID: id, Status: ScanStatusPending, CreatedAt: time.Now()}); err != nil {
					t.Errorf("create: %v", err)
					return
				}
				sc, _ := s.Get(id)
				sc.Status = ScanStatusRunning
				_ = s.Update(sc)
				_, _ = s.List(ScanFilter{Status: ScanStatusRunning, Limit: 10})
				if i%3 == 0 {
					_ = s.Delete(id)
				}
				_ = s.CleanupOldScans(time.Hour)
			}
		}(w)
	}
	wg.Wait()
	if got, _ := s.List(ScanFilter{}); len(got) != 12*20 {
		t.Errorf("scans = %d, want %d", len(got), 12*20)
	}
}

func TestMockScanService_ErrorsAndCancel(t *testing.T) {
	m := NewMockScanService()
	if _, err := m.GetScan("nope"); err == nil {
		t.Error("GetScan(nope) succeeded")
	}
	if err := m.CancelScan("nope"); err == nil {
		t.Error("CancelScan(nope) succeeded")
	}
	// Seed directly so no background runner is involved.
	_ = m.store.Create(&Scan{ID: "p", Status: ScanStatusPending, CreatedAt: time.Now()})
	_ = m.store.Create(&Scan{ID: "c", Status: ScanStatusCompleted, CreatedAt: time.Now(), Results: &ScanResults{}})
	if err := m.CancelScan("p"); err != nil {
		t.Errorf("cancel pending: %v", err)
	}
	if sc, _ := m.GetScan("p"); sc.Status != ScanStatusCancelled {
		t.Errorf("status %q", sc.Status)
	}
	if err := m.CancelScan("c"); err == nil {
		t.Error("completed scan cancelled")
	}
	if _, err := m.GetScanResults("p"); err == nil {
		t.Error("results for non-completed scan")
	}
	if r, err := m.GetScanResults("c"); err != nil || r == nil {
		t.Errorf("results for completed scan: %v", err)
	}
	if l, _ := m.ListScans(ScanFilter{Status: ScanStatusCompleted}); len(l) != 1 {
		t.Errorf("list = %d", len(l))
	}
}
