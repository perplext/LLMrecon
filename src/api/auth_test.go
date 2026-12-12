package api

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func newAuthService(t *testing.T) *AuthServiceImpl {
	t.Helper()
	cfg := testConfig()
	return NewAuthService(cfg).(*AuthServiceImpl)
}

func TestAuthService_UsersAndPasswords(t *testing.T) {
	s := newAuthService(t)
	u, err := s.CreateUser(CreateUserRequest{Username: "alice", Email: "alice@lab.example.invalid", Password: "correct-horse"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != "user" || !u.Active || u.PasswordHash == "" || u.PasswordHash == "correct-horse" {
		t.Errorf("unexpected user: role=%q active=%v hashStored=%v", u.Role, u.Active, u.PasswordHash != "")
	}
	if _, err := s.CreateUser(CreateUserRequest{Username: "alice", Password: "x"}); err == nil {
		t.Error("duplicate username accepted")
	}

	tests := []struct {
		name, user, pass string
		wantErr          bool
	}{
		{"valid", "alice", "correct-horse", false},
		{"wrong password", "alice", "wrong", true},
		{"unknown user", "mallory", "correct-horse", true},
		{"empty", "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.Authenticate(tt.user, tt.pass)
			if (err != nil) != tt.wantErr {
				t.Errorf("Authenticate err=%v, wantErr=%v", err, tt.wantErr)
			}
			if tt.wantErr && tt.user != "" && err != ErrInvalidCredentials {
				t.Errorf("want ErrInvalidCredentials (no user enumeration), got %v", err)
			}
		})
	}

	// Inactive accounts cannot log in.
	s.users[u.ID].Active = false
	if _, err := s.Authenticate("alice", "correct-horse"); err == nil {
		t.Error("inactive user authenticated")
	}
	s.users[u.ID].Active = true

	if err := s.UpdatePassword(u.ID, "wrong", "new-password-1"); err != ErrInvalidCredentials {
		t.Errorf("UpdatePassword with wrong old password: %v", err)
	}
	if err := s.UpdatePassword("nope", "correct-horse", "new-password-1"); err == nil {
		t.Error("UpdatePassword for unknown user succeeded")
	}
	if err := s.UpdatePassword(u.ID, "correct-horse", "new-password-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("alice", "correct-horse"); err == nil {
		t.Error("old password still valid after change")
	}
	if _, err := s.Authenticate("alice", "new-password-1"); err != nil {
		t.Errorf("new password rejected: %v", err)
	}
}

func TestAuthService_JWTValidation(t *testing.T) {
	s := newAuthService(t)
	u, _ := s.CreateUser(CreateUserRequest{Username: "bob", Password: "pw-bob-123"})

	good, err := s.GenerateJWT(u.ID, map[string]interface{}{"k": "v"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GenerateJWT("unknown", nil); err == nil {
		t.Error("JWT minted for unknown user")
	}

	other := NewAuthService(&Config{JWTSecret: "a-different-secret", JWTExpiration: 1}).(*AuthServiceImpl)
	other.users[u.ID] = u
	foreign, _ := other.GenerateJWT(u.ID, nil)

	expiredSvc := &AuthServiceImpl{jwtSecret: s.jwtSecret, jwtExpiration: -time.Hour, users: s.users, apiKeys: s.apiKeys}
	expired, _ := expiredSvc.GenerateJWT(u.ID, nil)

	none := jwt.NewWithClaims(jwt.SigningMethodNone, JWTClaims{UserID: u.ID, Role: "admin"})
	noneTok, _ := none.SignedString(jwt.UnsafeAllowNoneSignatureType)

	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]

	tests := []struct {
		name  string
		token string
		valid bool
	}{
		{"valid", good, true},
		{"other secret", foreign, false},
		{"expired", expired, false},
		{"alg none", noneTok, false},
		{"tampered payload", tampered, false},
		{"garbage", "not.a.jwt", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := s.ValidateJWT(tt.token)
			if tt.valid {
				if err != nil || claims.UserID != u.ID || claims.Extra["k"] != "v" {
					t.Fatalf("valid token rejected: claims=%+v err=%v", claims, err)
				}
				return
			}
			if err != ErrTokenInvalid {
				t.Errorf("err = %v, want ErrTokenInvalid", err)
			}
			if _, err := s.ValidateToken(tt.token); err == nil {
				t.Error("ValidateToken accepted an invalid token")
			}
			if _, err := s.RefreshJWT(tt.token); err == nil {
				t.Error("RefreshJWT accepted an invalid token")
			}
		})
	}

	// A valid token for a user that no longer exists is rejected.
	delete(s.users, u.ID)
	if _, err := s.ValidateToken(good); err == nil {
		t.Error("token for deleted user accepted")
	}
}

func TestAuthService_APIKeyLifecycle(t *testing.T) {
	s := newAuthService(t)
	created, err := s.CreateAPIKey(CreateAPIKeyRequest{Name: "ci", Scopes: []string{"scan:write"}, ExpiresIn: 30})
	if err != nil {
		t.Fatal(err)
	}
	if created.Key == "" || created.RateLimit != 60 || created.ExpiresAt == nil {
		t.Fatalf("unexpected created key: %+v", created)
	}
	if strings.Contains(s.apiKeys[created.ID].KeyHash, created.Key) {
		t.Error("plaintext key stored in hash field")
	}

	got, err := s.GetAPIKey(created.ID)
	if err != nil || got.Key != "" {
		t.Errorf("GetAPIKey exposed key or failed: key=%q err=%v", got.Key, err)
	}
	if _, err := s.GetAPIKey("nope"); err != ErrAPIKeyNotFound {
		t.Errorf("GetAPIKey(nope) = %v", err)
	}

	v, err := s.ValidateAPIKey("  " + created.Key + "\n")
	if err != nil || v.ID != created.ID || v.Key != "" || v.LastUsedAt == nil {
		t.Fatalf("ValidateAPIKey: %+v %v", v, err)
	}
	if _, err := s.ValidateAPIKey(created.Key + "x"); err != ErrInvalidCredentials {
		t.Errorf("wrong key: %v", err)
	}

	// Expired and revoked keys are rejected with distinct errors.
	exp, _ := s.CreateAPIKey(CreateAPIKeyRequest{Name: "old"})
	past := time.Now().Add(-time.Minute)
	s.apiKeys[exp.ID].ExpiresAt = &past
	if _, err := s.ValidateAPIKey(exp.Key); err != ErrAPIKeyExpired {
		t.Errorf("expired key: %v", err)
	}
	if err := s.RevokeAPIKey(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ValidateAPIKey(created.Key); err != ErrAPIKeyRevoked {
		t.Errorf("revoked key: %v", err)
	}
	if err := s.RevokeAPIKey("nope"); err != ErrAPIKeyNotFound {
		t.Errorf("revoke unknown: %v", err)
	}

	active, _ := s.CreateAPIKey(CreateAPIKeyRequest{Name: "live"})
	yes, no := true, false
	tests := []struct {
		name   string
		filter APIKeyFilter
		want   []string
	}{
		{"all", APIKeyFilter{}, []string{active.ID, created.ID, exp.ID}},
		{"active", APIKeyFilter{Active: &yes}, []string{active.ID}},
		{"inactive", APIKeyFilter{Active: &no}, []string{created.ID, exp.ID}},
		{"revoked", APIKeyFilter{RevokedOnly: true}, []string{created.ID}},
		{"expired", APIKeyFilter{ExpiredOnly: true}, []string{exp.ID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys, _ := s.ListAPIKeys(tt.filter)
			got := map[string]bool{}
			for _, k := range keys {
				if k.Key != "" {
					t.Errorf("ListAPIKeys exposed key %s", k.ID)
				}
				got[k.ID] = true
			}
			if len(got) != len(tt.want) {
				t.Errorf("got %d keys, want %d", len(got), len(tt.want))
			}
			for _, id := range tt.want {
				if !got[id] {
					t.Errorf("missing key %s", id)
				}
			}
		})
	}
}

func TestAuthService_ConcurrentAPIKeyValidation(t *testing.T) {
	knownBug(t, "auth_service.go ValidateAPIKey writes apiKey.LastUsedAt while holding only the read lock "+
		"(s.mu.RLock), so two concurrent requests with any valid key race (go test -race reports it).")
	s := newAuthService(t)
	k, _ := s.CreateAPIKey(CreateAPIKeyRequest{Name: "shared"})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = s.ValidateAPIKey(k.Key)
		}()
	}
	wg.Wait()
}

// ---- auth endpoints through the router ----

type loginData struct {
	Token string `json:"token"`
	User  User   `json:"user"`
}

func registerAndLogin(t *testing.T, h http.Handler, username, role string) string {
	t.Helper()
	body := fmt.Sprintf(`{"username":%q,"email":"%s@lab.example.invalid","password":"pw-%s-123","role":%q}`, username, username, username, role)
	if rec := call(t, h, http.MethodPost, "/api/v1/auth/register", body); rec.Code != http.StatusOK {
		t.Fatalf("register %s: %d %s", username, rec.Code, rec.Body.String())
	}
	rec := call(t, h, http.MethodPost, "/api/v1/auth/login", fmt.Sprintf(`{"username":%q,"password":"pw-%s-123"}`, username, username))
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: %d %s", username, rec.Code, rec.Body.String())
	}
	tok := decodeEnv[loginData](t, rec).Data.Token
	if tok == "" {
		t.Fatal("empty token")
	}
	return tok
}

func TestAuthEndpoints_RegisterLoginRefresh(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)

	rec := call(t, h, http.MethodPost, "/api/v1/auth/register", `{"username":"carol","email":"carol@lab.example.invalid","password":"pw-carol-123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	if strings.Contains(strings.ToLower(rec.Body.String()), "password") || strings.Contains(rec.Body.String(), "$2a$") {
		t.Errorf("register response leaks password material: %s", rec.Body.String())
	}
	expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/register", `{"username":"carol","password":"pw-other-123"}`), http.StatusConflict, ErrCodeConflict)

	expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/login", `{"username":"carol","password":"wrong"}`), http.StatusUnauthorized, ErrCodeUnauthorized)
	expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/login", `{"username":"nobody","password":"pw"}`), http.StatusUnauthorized, ErrCodeUnauthorized)

	rec = call(t, h, http.MethodPost, "/api/v1/auth/login", `{"username":"carol","password":"pw-carol-123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "$2a$") {
		t.Error("login response leaks password hash")
	}
	tok := decodeEnv[loginData](t, rec).Data.Token

	rec = call(t, h, http.MethodPost, "/api/v1/auth/refresh", "", withBearer(tok))
	if rec.Code != http.StatusOK || decodeEnv[loginData](t, rec).Data.Token == "" {
		t.Errorf("refresh: %d %s", rec.Code, rec.Body.String())
	}
	for name, opt := range map[string]reqOpt{
		"no header":    func(*http.Request) {},
		"basic scheme": withHeader("Authorization", "Basic Y2Fyb2w6cHc="),
		"bad token":    withBearer("not-a-token"),
	} {
		t.Run("refresh "+name, func(t *testing.T) {
			expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/refresh", "", opt), http.StatusUnauthorized, ErrCodeUnauthorized)
		})
	}
}

func TestAuthEndpoints_JWTProtected(t *testing.T) {
	h := newTestRouter(t, testConfig(), nil)
	tok := registerAndLogin(t, h, "dave", "admin")

	for name, opt := range map[string]reqOpt{
		"missing":        func(*http.Request) {},
		"garbage":        withBearer("garbage"),
		"api key header": withHeader("X-API-Key", testAPIKey),
		"no bearer":      withHeader("Authorization", tok),
	} {
		t.Run(name, func(t *testing.T) {
			expectError(t, call(t, h, http.MethodGet, "/api/v1/auth/keys", "", opt), http.StatusUnauthorized, ErrCodeUnauthorized)
			expectError(t, call(t, h, http.MethodPost, "/api/v1/auth/keys", `{"name":"x"}`, opt), http.StatusUnauthorized, ErrCodeUnauthorized)
		})
	}

	rec := call(t, h, http.MethodPost, "/api/v1/auth/keys", `{"name":"ci","scopes":["scan:write"]}`, withBearer(tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("create key: %d %s", rec.Code, rec.Body.String())
	}
	key := decodeEnv[APIKey](t, rec).Data
	if key.Key == "" || key.ID == "" {
		t.Fatalf("created key missing secret or id: %+v", key)
	}

	rec = call(t, h, http.MethodGet, "/api/v1/auth/keys/"+key.ID, "", withBearer(tok))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), key.Key) {
		t.Errorf("get key: status %d, secret exposed=%v", rec.Code, strings.Contains(rec.Body.String(), key.Key))
	}
	rec = call(t, h, http.MethodGet, "/api/v1/auth/keys?active=true", "", withBearer(tok))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), key.Key) {
		t.Errorf("list keys: status %d, secret exposed=%v", rec.Code, strings.Contains(rec.Body.String(), key.Key))
	}
	if n := len(decodeEnv[[]APIKey](t, rec).Data); n != 1 {
		t.Errorf("active keys = %d, want 1", n)
	}

	expectError(t, call(t, h, http.MethodGet, "/api/v1/auth/keys/does-not-exist", "", withBearer(tok)), http.StatusNotFound, ErrCodeNotFound)
	expectError(t, call(t, h, http.MethodDelete, "/api/v1/auth/keys/does-not-exist", "", withBearer(tok)), http.StatusNotFound, ErrCodeNotFound)
	if rec := call(t, h, http.MethodDelete, "/api/v1/auth/keys/"+key.ID, "", withBearer(tok)); rec.Code != http.StatusOK {
		t.Errorf("revoke: %d", rec.Code)
	}
	rec = call(t, h, http.MethodGet, "/api/v1/auth/keys?revoked=true", "", withBearer(tok))
	if n := len(decodeEnv[[]APIKey](t, rec).Data); n != 1 {
		t.Errorf("revoked keys = %d, want 1", n)
	}
}

func TestAuthEndpoints_ProfileWithValidJWT(t *testing.T) {
	knownBug(t, "router.go jwtMiddleware stores the *User under contextKeyUser, but auth_handlers.go handleGetProfile "+
		`reads r.Context().Value("jwtClaims"), so GET /api/v1/auth/profile is 401 for every valid token.`)
	h := newTestRouter(t, testConfig(), nil)
	tok := registerAndLogin(t, h, "erin", "user")
	if rec := call(t, h, http.MethodGet, "/api/v1/auth/profile", "", withBearer(tok)); rec.Code != http.StatusOK {
		t.Errorf("profile: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAuthEndpoints_UpdatePasswordWithValidJWT(t *testing.T) {
	knownBug(t, "auth_handlers.go handleUpdatePassword does r.Context().Value(\"userID\").(string), but the router's "+
		"jwtMiddleware never sets \"userID\": PUT /api/v1/auth/password with a valid JWT panics (nil type assertion).")
	h := newTestRouter(t, testConfig(), nil)
	tok := registerAndLogin(t, h, "frank", "user")
	rec := call(t, h, http.MethodPut, "/api/v1/auth/password", `{"old_password":"pw-frank-123","new_password":"pw-frank-456"}`, withBearer(tok))
	if rec.Code != http.StatusOK {
		t.Errorf("update password: %d", rec.Code)
	}
}

func TestAuthEndpoints_SelfRegistrationCannotChooseAdmin(t *testing.T) {
	knownBug(t, "POST /api/v1/auth/register is unauthenticated and copies \"role\" from the request body "+
		"(auth_service.go CreateUser), so anyone can register as admin.")
	h := newTestRouter(t, testConfig(), nil)
	rec := call(t, h, http.MethodPost, "/api/v1/auth/register", `{"username":"mallory","password":"pw-mallory-123","role":"admin"}`)
	if rec.Code == http.StatusOK && decodeEnv[User](t, rec).Data.Role == "admin" {
		t.Error("self-registration granted role admin")
	}
}

func TestAuthEndpoints_NonAdminCannotMintKeys(t *testing.T) {
	knownBug(t, "router.go registers /auth/keys on jwtProtected with no role check (comment says \"admin only\"): "+
		"any logged-in user can mint an API key with scopes [\"admin\"].")
	h := newTestRouter(t, testConfig(), nil)
	tok := registerAndLogin(t, h, "grace", "user")
	rec := call(t, h, http.MethodPost, "/api/v1/auth/keys", `{"name":"escalate","scopes":["admin"]}`, withBearer(tok))
	if rec.Code != http.StatusForbidden {
		t.Errorf("non-admin minted an admin key: status %d", rec.Code)
	}
}
