package api

import (
	"encoding/json"
	"math"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/security"
	securityapi "github.com/perplext/LLMrecon/src/security/api"
)

// newCLIServer builds the server `llmrecon api` starts (server.go), with
// the security log in a temp dir and routes registered, but no listener.
func newCLIServer(t *testing.T, mutate func(*ServerConfig)) *Server {
	t.Helper()
	cfg := DefaultServerConfig()
	cfg.SecurityConfig = security.DefaultSecurityConfig()
	cfg.SecurityConfig.LogFilePath = filepath.Join(t.TempDir(), "security.log")
	if mutate != nil {
		mutate(cfg)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = s.securityManager.Close() })
	s.registerRoutes()
	return s
}

func TestServer_BasicRoutes(t *testing.T) {
	s := newCLIServer(t, nil)

	rec := call(t, s.mux, http.MethodGet, "/health", "")
	if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
		t.Errorf("/health: %d %q", rec.Code, rec.Body.String())
	}
	if rec := call(t, s.mux, http.MethodPost, "/health", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /health: %d", rec.Code)
	}

	rec = call(t, s.mux, http.MethodGet, "/", "", withRemote("192.0.2.1:1234"))
	if rec.Code != http.StatusOK || rec.Header().Get("X-Request-ID") == "" {
		t.Errorf("/: %d, request id %q", rec.Code, rec.Header().Get("X-Request-ID"))
	}
	if rec := call(t, s.mux, http.MethodGet, "/no-such-page", "", withRemote("192.0.2.1:1234")); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path: %d", rec.Code)
	}

	rec = call(t, s.mux, http.MethodGet, "/metrics", "", withRemote("192.0.2.1:1234"))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics: %d", rec.Code)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || m["rate_limit_stats"] == nil {
		t.Errorf("/metrics body: %v %s", err, rec.Body.String())
	}
	if rec := call(t, s.mux, http.MethodPost, "/metrics", "", withRemote("192.0.2.1:1234")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /metrics: %d", rec.Code)
	}
}

func TestServer_ScanAPIThroughSecurityStack(t *testing.T) {
	s := newCLIServer(t, nil)
	remote := withRemote("192.0.2.1:1234")

	rec := call(t, s.mux, http.MethodPost, "/api/v1/scan-configs",
		`{"name":"lab","target":"https://lab.example.invalid","target_type":"model","templates":["t1"]}`, remote)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create config: %d %s", rec.Code, rec.Body.String())
	}
	var cfg struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cfg)

	rec = call(t, s.mux, http.MethodPost, "/api/v1/scans", `{"config_id":"`+cfg.ID+`"}`, remote)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("create scan: %d %s", rec.Code, rec.Body.String())
	}
	var sc struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sc)

	for _, p := range []string{"/api/v1/scans/" + sc.ID, "/api/v1/scans/" + sc.ID + "/results", "/api/v1/scans", "/api/v1/scan-configs/" + cfg.ID} {
		if rec := call(t, s.mux, http.MethodGet, p, "", remote); rec.Code != http.StatusOK {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	if rec := call(t, s.mux, http.MethodPost, "/api/v1/scans/"+sc.ID+"/cancel", "", remote); rec.Code != http.StatusOK {
		t.Errorf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(t, s.mux, http.MethodGet, "/api/v1/scans/missing", "", remote); rec.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", rec.Code)
	}
	if rec := call(t, s.mux, http.MethodPost, "/api/v1/scans", `{`, remote); rec.Code != http.StatusBadRequest {
		t.Errorf("bad json: %d", rec.Code)
	}
}

func TestServer_RateLimiting(t *testing.T) {
	s := newCLIServer(t, func(c *ServerConfig) {
		c.SecurityConfig.RateLimiterConfig = &securityapi.RateLimiterConfig{RequestsPerMinute: 60, BurstSize: 2}
	})
	remote := withRemote("192.0.2.50:1234")
	var codes []int
	for i := 0; i < 4; i++ {
		codes = append(codes, call(t, s.mux, http.MethodGet, "/api/v1/scans", "", remote).Code)
	}
	if codes[0] != http.StatusOK || codes[len(codes)-1] != http.StatusTooManyRequests {
		t.Errorf("status sequence %v, want 200 first and 429 last", codes)
	}
	// Another client is unaffected, and /health is exempt.
	if rec := call(t, s.mux, http.MethodGet, "/api/v1/scans", "", withRemote("192.0.2.51:1234")); rec.Code != http.StatusOK {
		t.Errorf("other client: %d", rec.Code)
	}
	if rec := call(t, s.mux, http.MethodGet, "/health", "", remote); rec.Code != http.StatusOK {
		t.Errorf("/health limited: %d", rec.Code)
	}
}

func TestServer_IPAllowlist(t *testing.T) {
	s := newCLIServer(t, func(c *ServerConfig) {
		c.SecurityConfig.IPAllowlistConfig = &securityapi.IPAllowlistConfig{
			Enabled:     true,
			AllowedIPs:  []string{"192.0.2.10"},
			ExemptPaths: []string{"/health"},
		}
	})
	if rec := call(t, s.mux, http.MethodGet, "/api/v1/scans", "", withRemote("192.0.2.10:1234")); rec.Code != http.StatusOK {
		t.Errorf("allowed IP: %d", rec.Code)
	}
	if rec := call(t, s.mux, http.MethodGet, "/api/v1/scans", "", withRemote("198.51.100.7:1234")); rec.Code != http.StatusForbidden {
		t.Errorf("other IP: %d, want 403", rec.Code)
	}
	if rec := call(t, s.mux, http.MethodGet, "/health", "", withRemote("198.51.100.7:1234")); rec.Code != http.StatusOK {
		t.Errorf("/health exempt: %d", rec.Code)
	}
}

func TestServer_PanicIsReportedAs500(t *testing.T) {
	s := newCLIServer(t, nil)
	h := s.withMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := call(t, h, http.MethodGet, "/boom", "", withRemote("192.0.2.1:1234"))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("panic surfaced as %d %q", rec.Code, rec.Body.String())
	}
}

// A page number large enough to overflow (page-1)*pageSize used to panic.
func TestServer_HugePageNumberIsEmptyPage(t *testing.T) {
	s := newCLIServer(t, nil)
	remote := withRemote("192.0.2.1:1234")
	call(t, s.mux, http.MethodPost, "/api/v1/scan-configs",
		`{"name":"lab","target":"t","target_type":"model","templates":["t1"]}`, remote)
	page := strconv.Itoa(math.MaxInt64/10 + 2)
	rec := call(t, s.mux, http.MethodGet, "/api/v1/scan-configs?page="+page, "", remote)
	if rec.Code != http.StatusOK {
		t.Fatalf("huge page: %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"name":"lab"`) {
		t.Errorf("huge page returned the first page's items: %s", rec.Body.String())
	}
}

func TestNewServer_TLSMisconfiguration(t *testing.T) {
	cfg := DefaultServerConfig()
	cfg.SecurityConfig = security.DefaultSecurityConfig()
	cfg.SecurityConfig.LogFilePath = filepath.Join(t.TempDir(), "security.log")
	cfg.UseTLS = true
	cfg.CertFile = filepath.Join(t.TempDir(), "missing.crt")
	cfg.KeyFile = filepath.Join(t.TempDir(), "missing.key")
	if _, err := NewServer(cfg); err == nil {
		t.Error("NewServer accepted TLS with missing cert/key")
	}
}

// ---- ServerImpl / Config ----

func TestValidateConfig(t *testing.T) {
	valid := func() *Config {
		c := DefaultConfig()
		c.APIKeys = []string{testAPIKey}
		c.JWTSecret = testJWTSecret
		return c
	}
	if err := ValidateConfig(valid()); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"port zero", func(c *Config) { c.Port = 0 }},
		{"port too high", func(c *Config) { c.Port = 70000 }},
		{"auth without keys", func(c *Config) { c.APIKeys = nil }},
		{"default jwt secret", func(c *Config) { c.JWTSecret = "change-me-in-production" }},
		{"rate limit zero", func(c *Config) { c.RateLimit = 0 }},
		{"cert without key", func(c *Config) { c.TLSCert = "server.crt" }},
		{"tiny body limit", func(c *Config) { c.MaxRequestSize = 10 }},
		{"zero timeout", func(c *Config) { c.RequestTimeout = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid()
			tt.mutate(c)
			if err := ValidateConfig(c); err == nil {
				t.Error("invalid config accepted")
			}
		})
	}
	// Shipping defaults must not validate: they carry a placeholder secret.
	if ValidateConfig(DefaultConfig()) == nil {
		t.Error("DefaultConfig validated with placeholder JWT secret and no API keys")
	}
}

func TestServerImpl_NewAndStop(t *testing.T) {
	prev := serverInstance
	t.Cleanup(func() { serverInstance = prev })

	if _, err := NewServerImpl(DefaultConfig(), &Services{}); err == nil {
		t.Error("NewServerImpl accepted an invalid config")
	}

	cfg := testConfig()
	cfg.EnableAuth = true
	cfg.TLSCert, cfg.TLSKey = "server.crt", "server.key"
	cfg.EnableMetrics = true
	s, err := NewServerImpl(cfg, &Services{})
	if err != nil {
		t.Fatal(err)
	}
	if serverInstance != s {
		t.Error("NewServerImpl did not install itself for handlers")
	}
	if tc := s.httpServer.TLSConfig; tc == nil || tc.MinVersion < 0x0303 {
		t.Errorf("TLS config = %+v, want MinVersion >= TLS1.2", tc)
	}

	s.startBackgroundWorkers()
	done := make(chan error, 1)
	go func() { done <- s.Stop(2 * time.Second) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return; background workers ignore shutdown")
	}
}

// ---- small helpers with security relevance ----

func TestExtractAPIKey(t *testing.T) {
	tests := []struct {
		name string
		opts []reqOpt
		url  string
		want string
	}{
		{"bearer", []reqOpt{withBearer("k1")}, "/", "k1"},
		{"bearer case-insensitive", []reqOpt{withHeader("Authorization", "BEARER k1")}, "/", "k1"},
		{"x-api-key", []reqOpt{withHeader("X-API-Key", "k2")}, "/", "k2"},
		{"query", nil, "/?api_key=k3", "k3"},
		{"bearer wins over header", []reqOpt{withBearer("k1"), withHeader("X-API-Key", "k2")}, "/", "k1"},
		{"basic ignored", []reqOpt{withHeader("Authorization", "Basic abc")}, "/", ""},
		{"none", nil, "/", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, tt.url, nil)
			for _, o := range tt.opts {
				o(req)
			}
			if got := extractAPIKey(req); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMaskAPIKey(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "***",
		"short":                  "***",
		"12345678":               "***",
		"llmrecon-test-key-0001": "llmr...0001",
	} {
		got := maskAPIKey(in)
		if got != want {
			t.Errorf("maskAPIKey(%q) = %q, want %q", in, got, want)
		}
		if len(in) > 8 && strings.Contains(got, in[4:len(in)-4]) {
			t.Errorf("mask leaks the middle of the key: %q", got)
		}
	}
}

func TestPaginate(t *testing.T) {
	tests := []struct {
		page, perPage, total int
		off, lim             int
	}{
		{1, 20, 50, 0, 20},
		{3, 20, 50, 40, 10},
		{4, 20, 50, 50, 0},
		{0, 0, 5, 0, 5},
		{1, 1000, 500, 0, 100}, // per_page is capped at 100
	}
	for _, tt := range tests {
		off, lim := paginate(tt.page, tt.perPage, tt.total)
		if off != tt.off || lim != tt.lim {
			t.Errorf("paginate(%d,%d,%d) = (%d,%d), want (%d,%d)", tt.page, tt.perPage, tt.total, off, lim, tt.off, tt.lim)
		}
	}
	if calculateTotalPages(41, 20) != 3 || calculateTotalPages(40, 20) != 2 || calculateTotalPages(5, 0) != 0 {
		t.Error("calculateTotalPages")
	}
}
