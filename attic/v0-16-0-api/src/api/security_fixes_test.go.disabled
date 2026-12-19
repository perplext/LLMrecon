package api

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthEndpoints_RoleAssignment(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)
	adminTok := registerAndLogin(t, h, "root", "admin") // via the operator key
	userTok := registerAndLogin(t, h, "ivy", "user")

	tests := []struct {
		name string
		opts []reqOpt
		want int
	}{
		{"anonymous", nil, http.StatusForbidden},
		{"wrong operator key", []reqOpt{withHeader("X-API-Key", "not-the-key")}, http.StatusForbidden},
		{"non-admin JWT", []reqOpt{withBearer(userTok)}, http.StatusForbidden},
		{"admin JWT", []reqOpt{withBearer(adminTok)}, http.StatusOK},
		{"operator key", []reqOpt{withHeader("X-API-Key", testAPIKey)}, http.StatusOK},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := `{"username":"u` + string(rune('a'+i)) + `","password":"pw-role-123","role":"admin"}`
			rec := call(t, h, http.MethodPost, "/api/v1/auth/register", body, tt.opts...)
			if rec.Code != tt.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == http.StatusOK && decodeEnv[User](t, rec).Data.Role != "admin" {
				t.Error("role not assigned")
			}
		})
	}

	// Plain self-registration still works and yields role user.
	rec := call(t, h, http.MethodPost, "/api/v1/auth/register", `{"username":"plain","password":"pw-plain-123"}`)
	if rec.Code != http.StatusOK || decodeEnv[User](t, rec).Data.Role != "user" {
		t.Errorf("self-registration: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuthEndpoints_KeyManagementAdminOnly(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)
	adminTok := registerAndLogin(t, h, "kadmin", "admin")
	userTok := registerAndLogin(t, h, "kuser", "user")

	rec := call(t, h, http.MethodPost, "/api/v1/auth/keys", `{"name":"ops","scopes":["scan:write"]}`, withBearer(adminTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin create: %d", rec.Code)
	}
	id := decodeEnv[APIKey](t, rec).Data.ID

	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/auth/keys"},
		{http.MethodGet, "/api/v1/auth/keys/" + id},
		{http.MethodDelete, "/api/v1/auth/keys/" + id},
	} {
		expectError(t, call(t, h, c.method, c.path, "", withBearer(userTok)), http.StatusForbidden, ErrCodeForbidden)
		expectError(t, call(t, h, c.method, c.path, ""), http.StatusUnauthorized, ErrCodeUnauthorized)
	}
	if rec := call(t, h, http.MethodGet, "/api/v1/auth/keys", "", withBearer(adminTok)); rec.Code != http.StatusOK {
		t.Errorf("admin list: %d", rec.Code)
	}
}

func TestRouter_IPWhitelistTrustedProxy(t *testing.T) {
	cfg := testConfig()
	cfg.EnableIPWhitelist = true
	cfg.WhitelistedIPs = []string{"192.0.2.10"}
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	h := newTestRouter(t, cfg, nil)

	via := func(xff string) int {
		return call(t, h, http.MethodGet, "/api/v1/health", "", withRemote("10.0.0.5:443"), withHeader("X-Forwarded-For", xff)).Code
	}
	if got := via("192.0.2.10"); got != http.StatusOK {
		t.Errorf("allowed client via trusted proxy: %d", got)
	}
	if got := via("198.51.100.7"); got != http.StatusForbidden {
		t.Errorf("disallowed client via trusted proxy: %d", got)
	}
	// A forged left entry doesn't help: the proxy appends the real client.
	if got := via("192.0.2.10, 198.51.100.7"); got != http.StatusForbidden {
		t.Errorf("forged left entry: %d", got)
	}
}

func TestCompressionMiddleware(t *testing.T) {
	const body = `{"hello":"world"}`
	handler := func(status int, b string) http.Handler {
		return compressionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "999")
			w.WriteHeader(status)
			if b != "" {
				_, _ = io.WriteString(w, b)
			}
		}))
	}
	do := func(h http.Handler, method, accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", nil)
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	rec := do(handler(http.StatusOK, body), http.MethodGet, "br, gzip;q=0.8")
	if rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Content-Length") != "" {
		t.Fatalf("headers: %v", rec.Header())
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(zr); string(got) != body {
		t.Errorf("decoded %q", got)
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
		t.Error("missing Vary")
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no accept": do(handler(http.StatusOK, body), http.MethodGet, ""),
		"gzip;q=0":  do(handler(http.StatusOK, body), http.MethodGet, "gzip;q=0"),
		"HEAD":      do(handler(http.StatusOK, ""), http.MethodHead, "gzip"),
		"204":       do(handler(http.StatusNoContent, ""), http.MethodGet, "gzip"),
		"304":       do(handler(http.StatusNotModified, ""), http.MethodGet, "gzip"),
		"identity":  do(handler(http.StatusOK, body), http.MethodGet, "identity"),
		"gzipfoo":   do(handler(http.StatusOK, body), http.MethodGet, "x-gzipfoo"),
	} {
		if ce := rec.Header().Get("Content-Encoding"); ce != "" {
			t.Errorf("%s: Content-Encoding %q", name, ce)
		}
		if rec.Code == http.StatusNoContent || rec.Code == http.StatusNotModified {
			if rec.Body.Len() != 0 {
				t.Errorf("%s: body %d bytes", name, rec.Body.Len())
			}
		}
	}
}
