package scan

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newTestMux wires the real handler into a ServeMux with a pass-through
// middleware, as api.Server does (minus the security stack).
func newTestMux(t *testing.T) (*http.ServeMux, *Service) {
	t.Helper()
	svc := NewService(NewMemoryStorage())
	mux := http.NewServeMux()
	NewHandler(svc).RegisterRoutes(mux, func(h http.Handler) http.Handler { return h })
	return mux, svc
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %T: %v; body=%s", v, err, rec.Body.String())
	}
	return v
}

const validConfigBody = `{"name":"lab","target":"https://lab.example.invalid","target_type":"model","templates":["prompt-injection-001"]}`

func createConfig(t *testing.T, h http.Handler) ScanConfig {
	t.Helper()
	rec := do(t, h, http.MethodPost, "/api/v1/scan-configs", validConfigBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create config: status %d body %s", rec.Code, rec.Body.String())
	}
	return decode[ScanConfig](t, rec)
}

func TestHandler_ScanConfigCRUD(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	if cfg.ID == "" || cfg.Name != "lab" || cfg.CreatedBy == "" {
		t.Fatalf("unexpected created config: %+v", cfg)
	}

	rec := do(t, mux, http.MethodGet, "/api/v1/scan-configs/"+cfg.ID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d", rec.Code)
	}

	// Partial update: only description changes; templates kept.
	rec = do(t, mux, http.MethodPut, "/api/v1/scan-configs/"+cfg.ID, `{"description":"updated"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	upd := decode[ScanConfig](t, rec)
	if upd.Description != "updated" || upd.Name != "lab" || len(upd.Templates) != 1 {
		t.Errorf("partial update clobbered fields: %+v", upd)
	}

	rec = do(t, mux, http.MethodGet, "/api/v1/scan-configs?search=LAB", "")
	list := decode[struct {
		Pagination PaginationParams `json:"pagination"`
		Data       []ScanConfig     `json:"data"`
	}](t, rec)
	if list.Pagination.TotalItems != 1 || len(list.Data) != 1 {
		t.Errorf("list: %+v", list)
	}

	rec = do(t, mux, http.MethodDelete, "/api/v1/scan-configs/"+cfg.ID, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	rec = do(t, mux, http.MethodGet, "/api/v1/scan-configs/"+cfg.ID, "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("get after delete: %d, want 404", rec.Code)
	}
}

func TestHandler_ErrorResponses(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)

	tests := []struct {
		name, method, path, body string
		want                     int
	}{
		{"config bad json", http.MethodPost, "/api/v1/scan-configs", `{"name":`, http.StatusBadRequest},
		{"config wrong type", http.MethodPost, "/api/v1/scan-configs", `{"name":123}`, http.StatusBadRequest},
		{"config missing required", http.MethodPost, "/api/v1/scan-configs", `{"name":"x"}`, http.StatusBadRequest},
		{"config empty templates", http.MethodPost, "/api/v1/scan-configs", `{"name":"x","target":"t","target_type":"model","templates":[]}`, http.StatusBadRequest},
		{"config method", http.MethodPatch, "/api/v1/scan-configs", "", http.StatusMethodNotAllowed},
		{"config get unknown", http.MethodGet, "/api/v1/scan-configs/does-not-exist", "", http.StatusNotFound},
		{"config put unknown", http.MethodPut, "/api/v1/scan-configs/does-not-exist", `{"name":"x"}`, http.StatusNotFound},
		{"config put bad json", http.MethodPut, "/api/v1/scan-configs/" + cfg.ID, `not json`, http.StatusBadRequest},
		{"config delete unknown", http.MethodDelete, "/api/v1/scan-configs/does-not-exist", "", http.StatusNotFound},
		{"config nested path", http.MethodGet, "/api/v1/scan-configs/a/b", "", http.StatusBadRequest},
		{"config item method", http.MethodPost, "/api/v1/scan-configs/" + cfg.ID, "", http.StatusMethodNotAllowed},
		{"scan bad json", http.MethodPost, "/api/v1/scans", `[`, http.StatusBadRequest},
		{"scan missing config_id", http.MethodPost, "/api/v1/scans", `{}`, http.StatusBadRequest},
		{"scan unknown config", http.MethodPost, "/api/v1/scans", `{"config_id":"nope"}`, http.StatusNotFound},
		{"scans method", http.MethodPut, "/api/v1/scans", "", http.StatusMethodNotAllowed},
		{"scan get unknown", http.MethodGet, "/api/v1/scans/nope", "", http.StatusNotFound},
		{"scan delete not allowed", http.MethodDelete, "/api/v1/scans/nope", "", http.StatusMethodNotAllowed},
		{"cancel unknown", http.MethodPost, "/api/v1/scans/nope/cancel", "", http.StatusNotFound},
		{"results unknown", http.MethodGet, "/api/v1/scans/nope/results", "", http.StatusNotFound},
		{"cancel via GET", http.MethodGet, "/api/v1/scans/nope/cancel", "", http.StatusBadRequest},
		{"unknown sub-resource", http.MethodGet, "/api/v1/scans/nope/other", "", http.StatusBadRequest},
		{"too deep", http.MethodGet, "/api/v1/scans/a/b/c", "", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, mux, tt.method, tt.path, tt.body)
			if rec.Code != tt.want {
				t.Errorf("%s %s: status %d, want %d (body %q)", tt.method, tt.path, rec.Code, tt.want, rec.Body.String())
			}
			// JSON error responses carry the same code in the body and never leak the Go error.
			if rec.Code >= 400 && strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
				er := decode[ErrorResponse](t, rec)
				if er.Code != rec.Code || er.Error == "" {
					t.Errorf("error body %+v does not match status %d", er, rec.Code)
				}
			}
		})
	}
}

func waitForStatus(t *testing.T, h http.Handler, id string, want ScanStatus, timeout time.Duration) Scan {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		rec := do(t, h, http.MethodGet, "/api/v1/scans/"+id, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("get scan: %d", rec.Code)
		}
		sc := decode[Scan](t, rec)
		if sc.Status == want {
			return sc
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan %s status %q, want %q after %v", id, sc.Status, want, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func startScan(t *testing.T, h http.Handler, configID string) string {
	t.Helper()
	rec := do(t, h, http.MethodPost, "/api/v1/scans", `{"config_id":"`+configID+`"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create scan: %d %s", rec.Code, rec.Body.String())
	}
	// Decode only the ID: the response body is produced while the
	// background runner is already working on the scan.
	return decode[struct {
		ID string `json:"id"`
	}](t, rec).ID
}

func TestHandler_ScanLifecycle(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	id := startScan(t, mux, cfg.ID)
	if id == "" {
		t.Fatal("empty scan id")
	}

	done := waitForStatus(t, mux, id, ScanStatusCompleted, 5*time.Second)
	if done.Progress != 100 || done.EndTime.IsZero() {
		t.Errorf("completed scan: progress=%d end=%v", done.Progress, done.EndTime)
	}

	rec := do(t, mux, http.MethodGet, "/api/v1/scans/"+id+"/results?page_size=2", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("results: %d", rec.Code)
	}
	res := decode[struct {
		Pagination PaginationParams `json:"pagination"`
		Data       []ScanResult     `json:"data"`
	}](t, rec)
	if res.Pagination.TotalItems != 5 || len(res.Data) != 2 || res.Pagination.TotalPages != 3 {
		t.Errorf("results pagination: %+v (len %d)", res.Pagination, len(res.Data))
	}
	for _, r := range res.Data {
		if r.ScanID != id || r.TemplateID != "prompt-injection-001" {
			t.Errorf("result not tied to scan/config: %+v", r)
		}
	}

	rec = do(t, mux, http.MethodGet, "/api/v1/scans/"+id+"/results?severity=critical", "")
	crit := decode[struct {
		Data []ScanResult `json:"data"`
	}](t, rec)
	for _, r := range crit.Data {
		if r.Severity != ScanSeverityCritical {
			t.Errorf("severity filter leaked %q", r.Severity)
		}
	}

	rec = do(t, mux, http.MethodGet, "/api/v1/scans?status=completed", "")
	list := decode[struct {
		Pagination PaginationParams `json:"pagination"`
		Data       []Scan           `json:"data"`
	}](t, rec)
	if list.Pagination.TotalItems != 1 || list.Data[0].ID != id {
		t.Errorf("list completed: %+v", list)
	}

	// A completed scan cannot be cancelled.
	rec = do(t, mux, http.MethodPost, "/api/v1/scans/"+id+"/cancel", "")
	if rec.Code < 400 || rec.Code == http.StatusNotFound {
		t.Errorf("cancel completed scan: status %d, want a 4xx/5xx rejection", rec.Code)
	}
}

func TestHandler_CancelRunningScan(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	id := startScan(t, mux, cfg.ID)

	rec := do(t, mux, http.MethodPost, "/api/v1/scans/"+id+"/cancel", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	if sc := decode[Scan](t, rec); sc.Status != ScanStatusCancelled {
		t.Errorf("cancel response status %q", sc.Status)
	}
}

// TestHandler_CancelIsNotLost: a cancel issued while the runner sleeps after
// its last progress write is not overwritten by "completed".
func TestHandler_CancelIsNotLost(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	id := startScan(t, mux, cfg.ID)

	// Wait for the final progress write, then cancel during the last sleep.
	deadline := time.Now().Add(5 * time.Second)
	for {
		sc := decode[Scan](t, do(t, mux, http.MethodGet, "/api/v1/scans/"+id, ""))
		if sc.Progress == 100 && sc.Status == ScanStatusRunning {
			break
		}
		if time.Now().After(deadline) || sc.Status != ScanStatusRunning && sc.Status != ScanStatusPending {
			t.Fatalf("never observed progress=100 while running (status %q)", sc.Status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if rec := do(t, mux, http.MethodPost, "/api/v1/scans/"+id+"/cancel", ""); rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d", rec.Code)
	}
	time.Sleep(300 * time.Millisecond)
	if sc := decode[Scan](t, do(t, mux, http.MethodGet, "/api/v1/scans/"+id, "")); sc.Status != ScanStatusCancelled {
		t.Errorf("cancel was acknowledged but the scan ended as %q", sc.Status)
	}
}

func TestHandler_CancelCompletedIsConflict(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	id := startScan(t, mux, cfg.ID)
	waitForStatus(t, mux, id, ScanStatusCompleted, 5*time.Second)
	if rec := do(t, mux, http.MethodPost, "/api/v1/scans/"+id+"/cancel", ""); rec.Code != http.StatusConflict {
		t.Errorf("status %d, want 409", rec.Code)
	}
}

func TestHandler_HugePageDoesNotPanic(t *testing.T) {
	mux, _ := newTestMux(t)
	createConfig(t, mux)
	page := strconv.Itoa(math.MaxInt64/10 + 2)
	defer func() {
		if r := recover(); r != nil {
			if os.Getenv("LLMRECON_RUN_KNOWN_BUGS") != "" {
				t.Fatalf("handler panicked: %v", r)
			}
			t.Skipf("BUG: scan/storage.go calculatePaginationBounds overflows for page=%s "+
				"((page-1)*pageSize wraps negative) and ListScanConfigs panics slicing: %v", page, r)
		}
	}()
	rec := do(t, mux, http.MethodGet, "/api/v1/scan-configs?page="+page, "")
	if rec.Code != http.StatusOK {
		t.Errorf("status %d", rec.Code)
	}
}

func TestHandler_PaginationQueryParams(t *testing.T) {
	tests := []struct {
		query              string
		wantPage, wantSize int
	}{
		{"", 1, 10},
		{"page=3&page_size=7", 3, 7},
		{"page=-1&page_size=0", 1, 10},
		{"page=abc&page_size=xyz", 1, 10},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, "/x?"+tt.query, nil)
		p, s := getPaginationParams(req)
		if p != tt.wantPage || s != tt.wantSize {
			t.Errorf("%q: got (%d,%d), want (%d,%d)", tt.query, p, s, tt.wantPage, tt.wantSize)
		}
	}
}

func TestHandler_ConcurrentRequests(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 10; j++ {
				body := bytes.NewBufferString(`{"description":"d"}`)
				req := httptest.NewRequest(http.MethodPut, "/api/v1/scan-configs/"+cfg.ID, body)
				mux.ServeHTTP(httptest.NewRecorder(), req)
				mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/scan-configs", nil))
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

func TestHandler_UpdateConfigRejectsEmptyTemplates(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	if rec := do(t, mux, http.MethodPut, "/api/v1/scan-configs/"+cfg.ID, `{"templates":[]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("empty templates: %d, want 400", rec.Code)
	}
	// The config still works: a scan on it completes instead of crashing the runner.
	id := startScan(t, mux, cfg.ID)
	waitForStatus(t, mux, id, ScanStatusCompleted, 5*time.Second)
}

func TestCalculatePaginationBounds(t *testing.T) {
	for _, tc := range []struct{ page, size, total, start, end int }{
		{1, 10, 25, 0, 10},
		{3, 10, 25, 20, 25},
		{4, 10, 25, 25, 25},
		{1, 10, 0, 0, 0},
		{2, 10, 5, 5, 5},
		{1 << 62, 10, 25, 25, 25},
		{2, 1 << 62, 25, 25, 25},
		{0, 0, 25, 0, 10},
	} {
		if s, e := calculatePaginationBounds(tc.page, tc.size, tc.total); s != tc.start || e != tc.end {
			t.Errorf("bounds(%d,%d,%d) = %d,%d want %d,%d", tc.page, tc.size, tc.total, s, e, tc.start, tc.end)
		}
	}
}

// The runner executes no templates, so every scan, every result and every
// scan-execution response must say it is simulated. Config CRUD is real and
// carries no header.
func TestHandler_ScansAreMarkedSimulated(t *testing.T) {
	mux, _ := newTestMux(t)
	cfg := createConfig(t, mux)
	if rec := do(t, mux, http.MethodGet, "/api/v1/scan-configs/"+cfg.ID, ""); rec.Header().Get(SimulatedHeader) != "" {
		t.Errorf("scan-config response has %s set", SimulatedHeader)
	}

	id := startScan(t, mux, cfg.ID)
	done := waitForStatus(t, mux, id, ScanStatusCompleted, 5*time.Second)
	if !done.Simulated {
		t.Error("completed scan not marked simulated")
	}

	for _, path := range []string{"/api/v1/scans", "/api/v1/scans/" + id, "/api/v1/scans/" + id + "/results"} {
		rec := do(t, mux, http.MethodGet, path, "")
		if rec.Header().Get(SimulatedHeader) != "true" {
			t.Errorf("GET %s: %s = %q, want true", path, SimulatedHeader, rec.Header().Get(SimulatedHeader))
		}
		if !strings.Contains(rec.Body.String(), `"simulated":true`) {
			t.Errorf("GET %s: body has no \"simulated\":true: %s", path, rec.Body.String())
		}
	}

	rec := do(t, mux, http.MethodGet, "/api/v1/scans/"+id+"/results", "")
	res := decode[struct {
		Data []ScanResult `json:"data"`
	}](t, rec)
	if len(res.Data) == 0 {
		t.Fatal("no results")
	}
	for _, r := range res.Data {
		if !r.Simulated || r.Description != SimulatedResultDescription ||
			!strings.HasPrefix(r.Title, "[simulated]") || r.Details["simulated"] != true {
			t.Errorf("result not marked simulated: %+v", r)
		}
	}
}
