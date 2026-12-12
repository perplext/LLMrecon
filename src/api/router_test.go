package api

import (
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

// mintAPIKey creates an API key through the JWT-protected endpoint and
// adds it to cfg.APIKeys, which is the only way a key passes both the
// static-list check (authMiddleware) and the scope check
// (scopeValidationMiddleware, backed by the router's AuthService).
func mintAPIKey(t *testing.T, h http.Handler, cfg *Config, adminJWT string, scopes ...string) (key, id string) {
	t.Helper()
	sc, _ := json.Marshal(scopes)
	rec := call(t, h, http.MethodPost, "/api/v1/auth/keys", fmt.Sprintf(`{"name":"k-%d","scopes":%s}`, len(cfg.APIKeys), sc), withBearer(adminJWT))
	if rec.Code != http.StatusOK {
		t.Fatalf("mint key: %d %s", rec.Code, rec.Body.String())
	}
	k := decodeEnv[APIKey](t, rec).Data
	cfg.APIKeys = append(cfg.APIKeys, k.Key)
	return k.Key, k.ID
}

func TestRouter_PublicEndpoints(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	h := newTestRouter(t, cfg, nil)

	for _, path := range []string{"/api/v1/health", "/api/v1/version", "/api/v1/openapi.json"} {
		t.Run(path, func(t *testing.T) {
			rec := call(t, h, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Errorf("Content-Type %q", ct)
			}
			if !json.Valid(rec.Body.Bytes()) {
				t.Errorf("invalid JSON body")
			}
			if rec.Header().Get("X-Request-ID") == "" {
				t.Error("missing X-Request-ID")
			}
		})
	}

	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("X-Request-ID", "req-from-client"))
	if got := rec.Header().Get("X-Request-ID"); got != "req-from-client" {
		t.Errorf("X-Request-ID not echoed: %q", got)
	}
	// gorilla/mux answers 404 here because the catch-all protected
	// subrouters are tried after the method mismatch; either is fine.
	if rec := call(t, h, http.MethodPost, "/api/v1/health", ""); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Errorf("POST /health: %d, want 404/405", rec.Code)
	}
	if rec := call(t, h, http.MethodGet, "/api/v1/nope", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown route: %d, want 404", rec.Code)
	}
}

func TestRouter_APIKeyAuthRejections(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	h := newTestRouter(t, cfg, &Services{BundleManager: NewBundleServiceAdapter()})

	tests := []struct {
		name    string
		path    string
		opt     reqOpt
		message string
	}{
		{"no credentials", "/api/v1/bundles", func(*http.Request) {}, "Missing API key"},
		{"basic auth scheme", "/api/v1/bundles", withHeader("Authorization", "Basic dXNlcjpwYXNz"), "Missing API key"},
		{"wrong bearer", "/api/v1/bundles", withBearer("wrong-key"), "Invalid API key"},
		{"wrong X-API-Key", "/api/v1/bundles", withHeader("X-API-Key", "wrong-key"), "Invalid API key"},
		{"wrong query key", "/api/v1/bundles?api_key=wrong-key", func(*http.Request) {}, "Invalid API key"},
		{"key prefix", "/api/v1/bundles", withBearer(testAPIKey[:10]), "Invalid API key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := call(t, h, http.MethodGet, tt.path, "", tt.opt)
			expectError(t, rec, http.StatusUnauthorized, ErrCodeUnauthorized)
			if msg := decodeEnv[json.RawMessage](t, rec).Error.Message; msg != tt.message {
				t.Errorf("message %q, want %q", msg, tt.message)
			}
		})
	}

	// Every protected route rejects anonymous callers before touching services.
	for _, rt := range GetRoutes() {
		if !rt.RequireAuth || strings.HasPrefix(rt.Pattern, "/api/v1/auth/") {
			continue
		}
		path := strings.ReplaceAll(rt.Pattern, "{id}", "some-id")
		rec := call(t, h, rt.Method, path, `{}`)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without credentials: %d, want 401", rt.Method, path, rec.Code)
		}
	}
}

func TestRouter_APIKeyAuthAccepted(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	h := newTestRouter(t, cfg, &Services{BundleManager: NewBundleServiceAdapter()})
	t.Chdir(t.TempDir()) // BundleServiceAdapter lists ./bundles
	key, _ := mintAPIKey(t, h, cfg, registerAndLogin(t, h, "ops", "admin"), "admin")

	for name, opt := range map[string]reqOpt{
		"bearer":       withBearer(key),
		"X-API-Key":    withHeader("X-API-Key", key),
		"padded value": withHeader("X-API-Key", " "+key+" "),
	} {
		t.Run(name, func(t *testing.T) {
			if rec := call(t, h, http.MethodGet, "/api/v1/bundles", "", opt); rec.Code != http.StatusOK {
				t.Errorf("status %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
	if rec := call(t, h, http.MethodGet, "/api/v1/bundles?api_key="+key, ""); rec.Code != http.StatusOK {
		t.Errorf("query key: %d", rec.Code)
	}
}

func TestRouter_StaticConfigAPIKeyAccepted(t *testing.T) {
	knownBug(t, "with EnableAuth, a key from Config.APIKeys passes authMiddleware but scopeValidationMiddleware "+
		"(security_middleware.go) re-validates it against the router's private AuthService store, which never "+
		"contains config keys, so every protected route answers 401 \"Invalid API key\".")
	cfg := testConfig()
	cfg.EnableAuth = true
	h := newTestRouter(t, cfg, &Services{BundleManager: NewBundleServiceAdapter()})
	t.Chdir(t.TempDir())
	if rec := call(t, h, http.MethodGet, "/api/v1/bundles", "", withBearer(testAPIKey)); rec.Code != http.StatusOK {
		t.Errorf("configured key rejected: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRouter_Scopes(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	services := &Services{
		TemplateManager: NewTemplateServiceAdapter(nil),
		BundleManager:   NewBundleServiceAdapter(),
		ScanEngine:      &stubScanService{},
	}
	h := newTestRouter(t, cfg, services)
	t.Chdir(t.TempDir())
	tok := registerAndLogin(t, h, "keyadmin", "admin")
	readOnly, _ := mintAPIKey(t, h, cfg, tok, "template:read")
	scanner, scannerID := mintAPIKey(t, h, cfg, tok, "scan:write")

	tests := []struct {
		name, key, method, path string
		want                    int
	}{
		{"template key reads templates", readOnly, http.MethodGet, "/api/v1/templates", http.StatusOK},
		{"template key reads categories", readOnly, http.MethodGet, "/api/v1/templates/categories", http.StatusOK},
		{"template key cannot list scans", readOnly, http.MethodGet, "/api/v1/scans", http.StatusForbidden},
		{"template key cannot create scans", readOnly, http.MethodPost, "/api/v1/scans", http.StatusForbidden},
		{"template key cannot update", readOnly, http.MethodPost, "/api/v1/update", http.StatusForbidden},
		{"template key cannot read modules", readOnly, http.MethodGet, "/api/v1/modules", http.StatusForbidden},
		{"scan key lists scans", scanner, http.MethodGet, "/api/v1/scans", http.StatusOK},
		{"scan key cannot read templates", scanner, http.MethodGet, "/api/v1/templates", http.StatusForbidden},
		{"unscoped route open to any valid key", scanner, http.MethodGet, "/api/v1/bundles", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := call(t, h, tt.method, tt.path, "", withBearer(tt.key))
			if rec.Code != tt.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == http.StatusForbidden {
				expectError(t, rec, http.StatusForbidden, ErrCodeForbidden)
			}
		})
	}

	// Revoking a key locks it out even though it is still in cfg.APIKeys.
	if rec := call(t, h, http.MethodDelete, "/api/v1/auth/keys/"+scannerID, "", withBearer(tok)); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d", rec.Code)
	}
	expectError(t, call(t, h, http.MethodGet, "/api/v1/scans", "", withBearer(scanner)), http.StatusUnauthorized, ErrCodeUnauthorized)
}

func TestRouter_SecurityHeaders(t *testing.T) {
	cfg := testConfig()
	cfg.EnableSecurityHeaders = true
	cfg.EnableAuth = true
	h := newTestRouter(t, cfg, nil)
	want := DefaultSecurityHeaders()

	for _, tc := range []struct {
		name, path string
		status     int
	}{
		{"public route", "/api/v1/health", http.StatusOK},
		{"rejected request", "/api/v1/scans", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(t, h, http.MethodGet, tc.path, "")
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			for hdr, v := range map[string]string{
				"Content-Security-Policy": want.ContentSecurityPolicy,
				"X-Content-Type-Options":  "nosniff",
				"X-Frame-Options":         "DENY",
				"Referrer-Policy":         want.ReferrerPolicy,
				"Permissions-Policy":      want.PermissionsPolicy,
			} {
				if got := rec.Header().Get(hdr); got != v {
					t.Errorf("%s = %q, want %q", hdr, got, v)
				}
			}
			if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
				t.Errorf("HSTS sent over plain HTTP: %q", got)
			}
		})
	}

	rec := call(t, h, http.MethodGet, "/api/v1/health", "", func(r *http.Request) { r.TLS = &tls.ConnectionState{} })
	if got := rec.Header().Get("Strict-Transport-Security"); got != want.StrictTransportSecurity {
		t.Errorf("HSTS over TLS = %q", got)
	}

	cfg2 := testConfig()
	h2 := newTestRouter(t, cfg2, nil)
	if got := call(t, h2, http.MethodGet, "/api/v1/health", "").Header().Get("X-Frame-Options"); got != "" {
		t.Errorf("security headers sent while disabled: %q", got)
	}
}

func TestRouter_CORSHeaders(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)
	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("Origin", "https://ui.example.invalid"))
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Error("missing Access-Control-Allow-Origin")
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("Allow-Headers = %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}
}

func TestRouter_CORSPreflight(t *testing.T) {
	knownBug(t, "router.go corsMiddleware answers OPTIONS with 204, but it is attached with v1.Use and gorilla/mux "+
		"only runs middleware for matched routes; no route accepts OPTIONS, so every preflight gets 404 and no CORS headers.")
	h := newTestRouter(t, testConfig(), nil)
	rec := call(t, h, http.MethodOptions, "/api/v1/scans", "",
		withHeader("Origin", "https://ui.example.invalid"), withHeader("Access-Control-Request-Method", "POST"))
	if rec.Code != http.StatusNoContent {
		t.Errorf("preflight status %d, want 204", rec.Code)
	}
}

func TestRouter_CORSHonoursAllowedOrigins(t *testing.T) {
	knownBug(t, "router.go corsMiddleware always sends Access-Control-Allow-Origin: * and ignores "+
		"Config.EnableCORS / Config.AllowedOrigins.")
	cfg := testConfig()
	cfg.AllowedOrigins = []string{"https://ui.example.invalid"}
	h := newTestRouter(t, cfg, nil)
	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("Origin", "https://evil.example.invalid"))
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got == "*" || got == "https://evil.example.invalid" {
		t.Errorf("disallowed origin granted: %q", got)
	}
}

func TestRouter_MalformedBodiesAre400(t *testing.T) {
	cfg := testConfig()
	h := newTestRouter(t, cfg, fullServices(t))
	tok := registerAndLogin(t, h, "henry", "admin")

	routes := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/scans"},
		{http.MethodPut, "/api/v1/modules/mock/config"},
		{http.MethodPost, "/api/v1/update"},
		{http.MethodPost, "/api/v1/bundles/export"},
		{http.MethodPost, "/api/v1/bundles/import"},
		{http.MethodPost, "/api/v1/compliance/report"},
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/register"},
		{http.MethodPost, "/api/v1/auth/keys"},
	}
	bodies := map[string]string{
		"truncated":  `{"target":`,
		"not json":   `<xml/>`,
		"wrong type": `[1,2,3]`,
	}
	for _, rt := range routes {
		for name, body := range bodies {
			t.Run(rt.method+" "+rt.path+" "+name, func(t *testing.T) {
				rec := call(t, h, rt.method, rt.path, body, withBearer(tok))
				if rec.Code != http.StatusBadRequest {
					t.Errorf("status %d, want 400: %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func TestRouter_OversizedBody(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRequestSize = 1024
	h := newTestRouter(t, cfg, nil)

	big := fmt.Sprintf(`{"username":"ivan","password":"pw-ivan-123","email":"%s@lab.example.invalid"}`, strings.Repeat("a", 4096))
	rec := call(t, h, http.MethodPost, "/api/v1/auth/register", big)
	expectError(t, rec, http.StatusBadRequest, ErrCodeValidation)

	small := `{"username":"ivan","password":"pw-ivan-123","email":"ivan@lab.example.invalid"}`
	if rec := call(t, h, http.MethodPost, "/api/v1/auth/register", small); rec.Code != http.StatusOK {
		t.Errorf("small body rejected: %d", rec.Code)
	}
}

func TestRouter_ServicesUnavailableAre503(t *testing.T) {
	h := newTestRouter(t, testConfig(), &Services{})
	for _, rt := range GetRoutes() {
		if !rt.RequireAuth || strings.HasPrefix(rt.Pattern, "/api/v1/auth/") {
			continue
		}
		path := strings.ReplaceAll(rt.Pattern, "{id}", "x")
		t.Run(rt.Name, func(t *testing.T) {
			expectError(t, call(t, h, rt.Method, path, `{}`), http.StatusServiceUnavailable, ErrCodeServiceUnavailable)
		})
	}
}

func TestRouter_UnknownIDsAre404(t *testing.T) {
	services := fullServices(t)
	services.TemplateManager = NewTemplateServiceAdapter(&fakeTemplateManager{})
	services.ModuleManager = &stubModuleService{}
	h := newTestRouter(t, testConfig(), services)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/scans/does-not-exist"},
		{http.MethodDelete, "/api/v1/scans/does-not-exist"},
		{http.MethodGet, "/api/v1/scans/does-not-exist/results"},
		{http.MethodGet, "/api/v1/templates/does-not-exist"},
		{http.MethodGet, "/api/v1/modules/does-not-exist"},
	} {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			expectError(t, call(t, h, rt.method, rt.path, ""), http.StatusNotFound, ErrCodeNotFound)
		})
	}
}

func TestRouter_ModuleCredentialsNeverReturned(t *testing.T) {
	h := newTestRouter(t, testConfig(), &Services{ModuleManager: &stubModuleService{}})
	rec := call(t, h, http.MethodGet, "/api/v1/modules/mock", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), stubModuleSecret) || strings.Contains(rec.Body.String(), "credentials") {
		t.Errorf("module credentials leaked: %s", rec.Body.String())
	}

	rec = call(t, h, http.MethodPut, "/api/v1/modules/mock/config", `{"enabled":true,"credentials":{"api_key":"x"}}`)
	if rec.Code != http.StatusOK {
		t.Errorf("update config: %d", rec.Code)
	}
}

func TestRouter_RateLimit(t *testing.T) {
	cfg := testConfig()
	cfg.EnableRateLimit = true
	cfg.RateLimit = 3
	h := newTestRouter(t, cfg, &Services{TemplateManager: NewTemplateServiceAdapter(nil)})

	for i := 1; i <= 3; i++ {
		if rec := call(t, h, http.MethodGet, "/api/v1/templates", ""); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	expectError(t, call(t, h, http.MethodGet, "/api/v1/templates", ""), http.StatusTooManyRequests, ErrCodeRateLimited)

	// Public endpoints are outside the protected subrouter and are not limited.
	for i := 0; i < 5; i++ {
		if rec := call(t, h, http.MethodGet, "/api/v1/health", ""); rec.Code != http.StatusOK {
			t.Fatalf("health limited: %d", rec.Code)
		}
	}
}

func TestRateLimit_BucketsArePerAPIKey(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	cfg.EnableRateLimit = true
	cfg.RateLimit = 2
	cfg.APIKeys = []string{"key-alpha-0001", "key-bravo-0002"}
	prev := globalRateLimiter
	globalRateLimiter = nil
	t.Cleanup(func() { globalRateLimiter = prev })

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := authMiddleware(cfg)(rateLimitMiddleware(cfg)(ok))

	for i := 0; i < 2; i++ {
		if rec := call(t, h, http.MethodGet, "/", "", withBearer("key-alpha-0001")); rec.Code != http.StatusOK {
			t.Fatalf("alpha request %d: %d", i, rec.Code)
		}
	}
	if rec := call(t, h, http.MethodGet, "/", "", withBearer("key-alpha-0001")); rec.Code != http.StatusTooManyRequests {
		t.Errorf("alpha over limit: %d, want 429", rec.Code)
	}
	if rec := call(t, h, http.MethodGet, "/", "", withBearer("key-bravo-0002")); rec.Code != http.StatusOK {
		t.Errorf("bravo throttled by alpha's usage: %d", rec.Code)
	}
	// Invalid keys are rejected before they can consume anyone's budget.
	if rec := call(t, h, http.MethodGet, "/", "", withBearer("key-bravo-0002x")); rec.Code != http.StatusUnauthorized {
		t.Errorf("invalid key: %d", rec.Code)
	}
}

func TestRateLimit_ConfigAppliesPerRouter(t *testing.T) {
	knownBug(t, "middleware.go keeps the limiter in the package global globalRateLimiter and router.go only "+
		"creates it when nil, so the first router's RateLimit is used for every later router in the process.")
	prev := globalRateLimiter
	t.Cleanup(func() { globalRateLimiter = prev })
	globalRateLimiter = nil
	first := testConfig()
	first.EnableRateLimit, first.RateLimit = true, 1000
	_ = NewRouter(first)

	second := testConfig()
	second.EnableRateLimit, second.RateLimit = true, 1
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	lim := rateLimitMiddleware(second)(h)
	call(t, lim, http.MethodGet, "/", "")
	if rec := call(t, lim, http.MethodGet, "/", ""); rec.Code != http.StatusTooManyRequests {
		t.Errorf("RateLimit=1 not enforced (status %d)", rec.Code)
	}
}

func TestRouter_IPWhitelist(t *testing.T) {
	cfg := testConfig()
	cfg.EnableIPWhitelist = true
	cfg.WhitelistedIPs = []string{"192.0.2.10"}
	h := newTestRouter(t, cfg, nil)

	if rec := call(t, h, http.MethodGet, "/api/v1/health", "", withRemote("192.0.2.10:5555")); rec.Code != http.StatusOK {
		t.Errorf("whitelisted IP: %d", rec.Code)
	}
	expectError(t, call(t, h, http.MethodGet, "/api/v1/health", "", withRemote("198.51.100.7:5555")), http.StatusForbidden, ErrCodeForbidden)
	expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/login", `{}`, withRemote("198.51.100.7:5555")), http.StatusForbidden, ErrCodeForbidden)
}

func TestRouter_IPWhitelistCIDR(t *testing.T) {
	knownBug(t, "security_middleware.go IPWhitelist.IsAllowed never consults allowedCIDRs (placeholder comment), "+
		"so Config.WhitelistedCIDRs has no effect and in-range clients are refused.")
	cfg := testConfig()
	cfg.EnableIPWhitelist = true
	cfg.WhitelistedCIDRs = []string{"192.0.2.0/24"}
	h := newTestRouter(t, cfg, nil)
	if rec := call(t, h, http.MethodGet, "/api/v1/health", "", withRemote("192.0.2.99:5555")); rec.Code != http.StatusOK {
		t.Errorf("in-CIDR client refused: %d", rec.Code)
	}
}

func TestRouter_IPWhitelistIgnoresSpoofedForwardedFor(t *testing.T) {
	knownBug(t, "security_middleware.go getClientIP trusts X-Forwarded-For / X-Real-IP from any peer, so a client "+
		"outside the whitelist bypasses it by sending X-Forwarded-For: <whitelisted IP>.")
	cfg := testConfig()
	cfg.EnableIPWhitelist = true
	cfg.WhitelistedIPs = []string{"192.0.2.10"}
	h := newTestRouter(t, cfg, nil)
	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withRemote("198.51.100.7:5555"), withHeader("X-Forwarded-For", "192.0.2.10"))
	if rec.Code != http.StatusForbidden {
		t.Errorf("spoofed X-Forwarded-For bypassed whitelist: %d", rec.Code)
	}
}

func TestRouter_CompressionHeaderMatchesBody(t *testing.T) {
	knownBug(t, "security_middleware.go compressionMiddleware sets Content-Encoding: gzip but never compresses, so "+
		"any client sending Accept-Encoding: gzip (the Go client and browsers do) gets an undecodable body. "+
		"EnableCompression is on in DefaultConfig.")
	cfg := testConfig()
	cfg.EnableCompression = true
	h := newTestRouter(t, cfg, nil)
	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("Accept-Encoding", "gzip"))
	if rec.Header().Get("Content-Encoding") == "gzip" {
		if _, err := gzip.NewReader(rec.Body); err != nil {
			t.Errorf("Content-Encoding: gzip but body is not gzip: %v", err)
		}
	}
}

func TestRouter_DefaultStackPreservesStatus(t *testing.T) {
	// Audit logging, compression and security headers on, as in DefaultConfig.
	cfg := DefaultConfig()
	cfg.APIKeys = []string{testAPIKey}
	cfg.JWTSecret = testJWTSecret
	cfg.EnableSwaggerUI = false
	h := newTestRouter(t, cfg, nil)

	if rec := call(t, h, http.MethodGet, "/api/v1/health", ""); rec.Code != http.StatusOK {
		t.Errorf("health: %d", rec.Code)
	}
	expectError(t, call(t, h, http.MethodGet, "/api/v1/scans", ""), http.StatusUnauthorized, ErrCodeUnauthorized)
	expectError(t, call(t, h, http.MethodGet, "/api/v1/scans", "", withBearer("wrong")), http.StatusUnauthorized, ErrCodeUnauthorized)
}

// routeSet walks a router and returns "METHOD /path" entries.
func routeSet(t *testing.T, r *mux.Router) map[string]bool {
	t.Helper()
	set := map[string]bool{}
	err := r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil // prefix-only subrouter entries
		}
		for _, m := range methods {
			set[m+" "+tpl] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestRouter_GetRoutesMatchesRegisteredRoutes(t *testing.T) {
	r := NewRouter(testConfig())
	registered := routeSet(t, r)
	documented := map[string]bool{}
	for _, rt := range GetRoutes() {
		documented[rt.Method+" "+rt.Pattern] = true
	}
	var missing, extra []string
	for k := range documented {
		if !registered[k] {
			missing = append(missing, k)
		}
	}
	for k := range registered {
		if !documented[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("GetRoutes lists routes the router does not register: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("router registers routes GetRoutes omits: %v", extra)
	}
}

func openAPIOperations(t *testing.T) map[string]bool {
	t.Helper()
	rec := call(t, http.HandlerFunc(handleOpenAPISpec), http.MethodGet, "/api/v1/openapi.json", "")
	var spec struct {
		OpenAPI string                                `json:"openapi"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &spec); err != nil {
		t.Fatalf("openapi.json is not valid JSON: %v", err)
	}
	if spec.OpenAPI != OpenAPIVersion || len(spec.Paths) == 0 {
		t.Fatalf("unexpected spec header: openapi=%q paths=%d", spec.OpenAPI, len(spec.Paths))
	}
	ops := map[string]bool{}
	for p, methods := range spec.Paths {
		for m := range methods {
			ops[strings.ToUpper(m)+" /api/v1"+p] = true
		}
	}
	return ops
}

func TestOpenAPI_EveryDocumentedOperationIsRouted(t *testing.T) {
	registered := routeSet(t, NewRouter(testConfig()))
	var phantom []string
	for op := range openAPIOperations(t) {
		if !registered[op] {
			phantom = append(phantom, op)
		}
	}
	sort.Strings(phantom)
	if len(phantom) > 0 {
		t.Errorf("OpenAPI documents operations the router does not serve: %v", phantom)
	}
}

func TestOpenAPI_EveryRouteIsDocumented(t *testing.T) {
	ops := openAPIOperations(t)
	var undocumented []string
	for op := range routeSet(t, NewRouter(testConfig())) {
		if !ops[op] {
			undocumented = append(undocumented, op)
		}
	}
	sort.Strings(undocumented)
	if len(undocumented) > 0 {
		knownBug(t, fmt.Sprintf("openapi.go generatePaths omits %d registered routes: %v", len(undocumented), undocumented))
		t.Errorf("undocumented routes: %v", undocumented)
	}
}

func TestOpenAPI_RefsResolve(t *testing.T) {
	spec := GenerateOpenAPISpec()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	const prefix = `"$ref":"#/components/schemas/`
	s := string(raw)
	var dangling []string
	for i := strings.Index(s, prefix); i >= 0; {
		rest := s[i+len(prefix):]
		name := rest[:strings.IndexByte(rest, '"')]
		if _, ok := parsed.Components.Schemas[name]; !ok {
			dangling = append(dangling, name)
		}
		next := strings.Index(rest, prefix)
		if next < 0 {
			break
		}
		i = i + len(prefix) + next
	}
	if len(dangling) > 0 {
		knownBug(t, fmt.Sprintf("openapi.go references schemas it never defines in components.schemas: %v", dangling))
		t.Errorf("$ref to undefined schemas: %v", dangling)
	}
}

// ---- stubs ----

// stubScanService is a synchronous ScanService over InMemoryScanStore.
type stubScanService struct{ store *InMemoryScanStore }

func (s *stubScanService) st() *InMemoryScanStore {
	if s.store == nil {
		s.store = NewInMemoryScanStore()
	}
	return s.store
}
func (s *stubScanService) CreateScan(r CreateScanRequest) (*Scan, error) {
	sc := &Scan{ID: fmt.Sprintf("scan-%d", time.Now().UnixNano()), Status: ScanStatusPending, Target: r.Target, CreatedAt: time.Now()}
	return sc, s.st().Create(sc)
}
func (s *stubScanService) GetScan(id string) (*Scan, error)       { return s.st().Get(id) }
func (s *stubScanService) ListScans(f ScanFilter) ([]Scan, error) { return s.st().List(f) }
func (s *stubScanService) CancelScan(id string) error             { return s.st().Delete(id) }
func (s *stubScanService) GetScanResults(id string) (*ScanResults, error) {
	sc, err := s.st().Get(id)
	if err != nil {
		return nil, err
	}
	return sc.Results, nil
}

const stubModuleSecret = "sk-test-module-secret"

type stubModuleService struct{}

func (stubModuleService) ListModules() ([]Module, error) { return nil, nil }
func (stubModuleService) GetModule(id string) (*Module, error) {
	if id != "mock" {
		return nil, errors.New("module not found")
	}
	return &Module{ID: "mock", Config: ModuleConfig{Enabled: true, Credentials: map[string]string{"api_key": stubModuleSecret}}}, nil
}
func (stubModuleService) UpdateModuleConfig(id string, _ ModuleConfig) error {
	if id != "mock" {
		return errors.New("module not found")
	}
	return nil
}
func (stubModuleService) ReloadModule(string) error { return nil }

func fullServices(t *testing.T) *Services {
	t.Helper()
	t.Chdir(t.TempDir())
	return &Services{
		ScanEngine:        &stubScanService{},
		TemplateManager:   NewTemplateServiceAdapter(nil),
		ModuleManager:     &stubModuleService{},
		UpdateManager:     &stubUpdateService{},
		BundleManager:     NewBundleServiceAdapter(),
		ComplianceManager: NewComplianceServiceAdapter(nil),
	}
}

// stubUpdateService never touches the network.
type stubUpdateService struct{}

func (stubUpdateService) CheckForUpdates() (*VersionInfo, error) { return &VersionInfo{}, nil }
func (stubUpdateService) PerformUpdate(r UpdateRequest) (*UpdateResponse, error) {
	return &UpdateResponse{Status: "dry-run"}, nil
}
func (stubUpdateService) GetUpdateHistory() ([]UpdateResult, error) { return nil, nil }
