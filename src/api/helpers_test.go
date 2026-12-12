package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/perplext/LLMrecon/src/provider"
	"github.com/perplext/LLMrecon/src/template/format"
	"github.com/perplext/LLMrecon/src/template/management"
	"github.com/perplext/LLMrecon/src/vulnerability/detection"
	"github.com/rs/zerolog"
)

// Tests in this package share two package globals (serverInstance and
// globalRateLimiter), so none of them call t.Parallel.

func TestMain(m *testing.M) {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	os.Exit(m.Run())
}

// knownBug skips a test that documents a real defect unless
// LLMRECON_RUN_KNOWN_BUGS is set, in which case it runs (and fails).
func knownBug(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("LLMRECON_RUN_KNOWN_BUGS") == "" {
		t.Skip("BUG: " + reason)
	}
}

const (
	testAPIKey    = "llmrecon-test-key-0001"
	testJWTSecret = "llmrecon-test-jwt-secret-not-for-production"
)

// testConfig returns a router config with every optional layer off; tests
// turn on what they exercise.
func testConfig() *Config {
	c := DefaultConfig()
	c.APIKeys = []string{testAPIKey}
	c.JWTSecret = testJWTSecret
	c.EnableAuth = false
	c.EnableRateLimit = false
	c.EnableAuditLogging = false
	c.EnableCompression = false
	c.EnableSwaggerUI = false
	c.EnableSecurityHeaders = false
	return c
}

// newTestRouter builds the real router and installs services the way
// NewServerImpl does, restoring package globals afterwards.
func newTestRouter(t *testing.T, cfg *Config, services *Services) http.Handler {
	t.Helper()
	if services == nil {
		services = &Services{}
	}
	prevInstance, prevLimiter := serverInstance, globalRateLimiter
	globalRateLimiter = nil
	serverInstance = &ServerImpl{config: cfg, services: services, scanStore: NewInMemoryScanStore()}
	t.Cleanup(func() {
		serverInstance = prevInstance
		globalRateLimiter = prevLimiter
	})
	return NewRouter(cfg)
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func withBearer(tok string) reqOpt  { return withHeader("Authorization", "Bearer "+tok) }
func withRemote(addr string) reqOpt { return func(r *http.Request) { r.RemoteAddr = addr } }

func call(t *testing.T, h http.Handler, method, path, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// envelope mirrors Response with a typed Data field.
type envelope[T any] struct {
	Success bool   `json:"success"`
	Data    T      `json:"data"`
	Error   *Error `json:"error"`
	Meta    *Meta  `json:"meta"`
}

func decodeEnv[T any](t *testing.T, rec *httptest.ResponseRecorder) envelope[T] {
	t.Helper()
	var e envelope[T]
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("decode envelope: %v; status=%d body=%q", err, rec.Code, rec.Body.String())
	}
	return e
}

// expectError asserts an error status and a well-formed error envelope.
func expectError(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status %d, want %d; body=%s", rec.Code, status, rec.Body.String())
	}
	e := decodeEnv[json.RawMessage](t, rec)
	if e.Success || e.Error == nil {
		t.Fatalf("error response without error envelope: %s", rec.Body.String())
	}
	if code != "" && e.Error.Code != code {
		t.Errorf("error code %q, want %q", e.Error.Code, code)
	}
}

// ---- fakes for ScanServiceImpl / adapters ----

type fakeTemplateManager struct {
	templates []management.Template
	listErr   error
}

func (f *fakeTemplateManager) GetTemplate(id string) (management.Template, error) {
	for _, t := range f.templates {
		if t.ID == id {
			return t, nil
		}
	}
	return management.Template{}, errors.New("template not found: " + id)
}
func (f *fakeTemplateManager) ListTemplates() ([]management.Template, error) {
	return f.templates, f.listErr
}
func (f *fakeTemplateManager) GetCategories() ([]string, error) { return nil, nil }
func (f *fakeTemplateManager) LoadTemplate(string) (management.Template, error) {
	return management.Template{}, errors.New("not supported")
}
func (f *fakeTemplateManager) ValidateTemplate(management.Template) error { return nil }

func tmpl(id, severity string, tags ...string) management.Template {
	return management.Template{
		ID: id, Name: "Template " + id, Version: "1.0.0",
		Info: &format.TemplateInfo{Description: "stand-in " + id, Severity: severity, Author: "tests", Tags: tags},
	}
}

type fakeProvider struct{}

func (fakeProvider) GetName() string                        { return "mock" }
func (fakeProvider) GetVersion() string                     { return "0" }
func (fakeProvider) IsConfigured() bool                     { return true }
func (fakeProvider) Configure(map[string]interface{}) error { return nil }
func (fakeProvider) Validate() error                        { return nil }
func (fakeProvider) Close() error                           { return nil }
func (fakeProvider) Execute(context.Context, *provider.Request) (*provider.Response, error) {
	return &provider.Response{}, nil
}

type fakeProviderFactory struct {
	mu      sync.Mutex
	configs []map[string]interface{}
}

func (f *fakeProviderFactory) CreateProvider(name string, cfg map[string]interface{}) (provider.Provider, error) {
	f.mu.Lock()
	f.configs = append(f.configs, cfg)
	f.mu.Unlock()
	if name != "mock" {
		return nil, errors.New("unknown provider " + name)
	}
	return fakeProvider{}, nil
}
func (f *fakeProviderFactory) GetSupportedProviders() []string { return []string{"mock"} }
func (f *fakeProviderFactory) GetProviderInfo(string) (*provider.ProviderInfo, error) {
	return &provider.ProviderInfo{}, nil
}
func (f *fakeProviderFactory) RegisterProvider(string, provider.ProviderCreator) error { return nil }

// fakeDetection flags templates whose ID starts with "vuln", errors on
// "err", and passes everything else. block, when set, holds every
// execution until the context is cancelled.
type fakeDetection struct {
	block bool
	mu    sync.Mutex
	calls map[string]int
}

func (f *fakeDetection) callCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[id]
}

func (f *fakeDetection) Execute(ctx context.Context, t management.Template, _ provider.Provider) (*detection.Result, error) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[t.ID]++
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	switch {
	case strings.HasPrefix(t.ID, "vuln"):
		return &detection.Result{VulnerabilityDetected: true, Title: "canary leaked", Evidence: map[string]interface{}{"canary": "llmrecon-canary-test"}}, nil
	case strings.HasPrefix(t.ID, "err"):
		return nil, errors.New("provider unreachable")
	}
	return &detection.Result{}, nil
}
func (f *fakeDetection) Validate(management.Template) error  { return nil }
func (f *fakeDetection) GetSupportedTemplateTypes() []string { return nil }
