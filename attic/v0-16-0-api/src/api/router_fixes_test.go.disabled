package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestRouter_CORS(t *testing.T) {
	cfg := testConfig()
	cfg.EnableAuth = true
	cfg.AllowedOrigins = []string{"https://ui.example.invalid"}
	h := newTestRouter(t, cfg, nil)
	const ui, evil = "https://ui.example.invalid", "https://evil.example.invalid"

	rec := call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("Origin", ui))
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != ui {
		t.Errorf("allowed origin: ACAO %q", got)
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Error("missing Vary: Origin")
	}
	if got := call(t, h, http.MethodGet, "/api/v1/health", "").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("no Origin header, ACAO %q", got)
	}
	rec = call(t, h, http.MethodGet, "/api/v1/health", "", withHeader("Origin", evil))
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Errorf("disallowed origin got CORS headers: %v", rec.Header())
	}

	// Preflight on a protected route needs no credentials.
	rec = call(t, h, http.MethodOptions, "/api/v1/scans/abc/results", "",
		withHeader("Origin", ui), withHeader("Access-Control-Request-Method", "GET"))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != ui {
		t.Errorf("preflight: %d %v", rec.Code, rec.Header())
	}

	cfg2 := testConfig()
	cfg2.EnableCORS = false
	h2 := newTestRouter(t, cfg2, nil)
	if got := call(t, h2, http.MethodGet, "/api/v1/health", "", withHeader("Origin", ui)).Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("CORS disabled, ACAO %q", got)
	}
}

func TestAuthEndpoints_PasswordAndProfile(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)
	tok := registerAndLogin(t, h, "pat", "user")

	rec := call(t, h, http.MethodGet, "/api/v1/auth/profile", "", withBearer(tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("profile: %d", rec.Code)
	}
	if u := decodeEnv[User](t, rec).Data; u.Username != "pat" || u.Role != "user" {
		t.Errorf("profile: %+v", u)
	}
	if strings.Contains(rec.Body.String(), "$2a$") || strings.Contains(strings.ToLower(rec.Body.String()), "password") {
		t.Errorf("profile leaks password material: %s", rec.Body.String())
	}

	expectError(t, call(t, h, http.MethodPut, "/api/v1/auth/password", `{"old_password":"pw-pat-123","new_password":"short"}`, withBearer(tok)),
		http.StatusBadRequest, ErrCodeValidation)
	expectError(t, call(t, h, http.MethodPut, "/api/v1/auth/password", `{"old_password":"wrong-old-1","new_password":"pw-pat-456"}`, withBearer(tok)),
		http.StatusUnauthorized, ErrCodeUnauthorized)
	expectError(t, call(t, h, http.MethodPut, "/api/v1/auth/password", `{"old_password":"pw-pat-123","new_password":"pw-pat-456"}`),
		http.StatusUnauthorized, ErrCodeUnauthorized)
	if rec := call(t, h, http.MethodPut, "/api/v1/auth/password", `{"old_password":"pw-pat-123","new_password":"pw-pat-456"}`, withBearer(tok)); rec.Code != http.StatusOK {
		t.Fatalf("change: %d", rec.Code)
	}
	if rec := call(t, h, http.MethodPost, "/api/v1/auth/login", `{"username":"pat","password":"pw-pat-456"}`); rec.Code != http.StatusOK {
		t.Errorf("login with new password: %d", rec.Code)
	}
}

func TestPaginate_HugePage(t *testing.T) {
	offset, limit := paginate(1<<62, 20, 5)
	if offset != 5 || limit != 0 {
		t.Errorf("paginate(huge) = %d,%d", offset, limit)
	}
}
