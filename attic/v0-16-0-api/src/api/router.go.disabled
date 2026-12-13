package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

// Standalone middleware functions for router
func securityHeadersMiddleware(headers SecurityHeaders) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Add security headers
			if headers.ContentSecurityPolicy != "" {
				w.Header().Set("Content-Security-Policy", headers.ContentSecurityPolicy)
			}
			if headers.XContentTypeOptions != "" {
				w.Header().Set("X-Content-Type-Options", headers.XContentTypeOptions)
			}
			if headers.XFrameOptions != "" {
				w.Header().Set("X-Frame-Options", headers.XFrameOptions)
			}
			if headers.XSSProtection != "" {
				w.Header().Set("X-XSS-Protection", headers.XSSProtection)
			}
			if headers.StrictTransportSecurity != "" && r.TLS != nil {
				w.Header().Set("Strict-Transport-Security", headers.StrictTransportSecurity)
			}
			if headers.ReferrerPolicy != "" {
				w.Header().Set("Referrer-Policy", headers.ReferrerPolicy)
			}
			if headers.PermissionsPolicy != "" {
				w.Header().Set("Permissions-Policy", headers.PermissionsPolicy)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func ipWhitelistMiddleware(whitelist *IPWhitelist, trustedProxies []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if whitelist != nil {
				clientIP := getClientIP(r, trustedProxies...)
				if !whitelist.IsAllowed(clientIP) {
					writeError(w, http.StatusForbidden, NewAPIError(ErrCodeForbidden, "Access denied from this IP"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// corsMiddleware adds CORS headers for allowed origins. A request without
// an Origin header, or from an origin not in AllowedOrigins, gets none.
// "*" in AllowedOrigins allows any origin. Preflight (OPTIONS) requests are
// answered here with 204.
func corsMiddleware(config *Config) func(http.Handler) http.Handler {
	allowAll := false
	allowed := make(map[string]bool, len(config.AllowedOrigins))
	for _, o := range config.AllowedOrigins {
		if o == "*" {
			allowAll = true
		}
		allowed[strings.TrimRight(o, "/")] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if config.EnableCORS && origin != "" {
				w.Header().Add("Vary", "Origin")
				switch {
				case allowAll:
					w.Header().Set("Access-Control-Allow-Origin", "*")
				case allowed[strings.TrimRight(origin, "/")]:
					w.Header().Set("Access-Control-Allow-Origin", origin)
				}
				if w.Header().Get("Access-Control-Allow-Origin") != "" {
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
					w.Header().Set("Access-Control-Max-Age", "3600")
				}
			}

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func jsonContentTypeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		next.ServeHTTP(w, r)
	})
}

func requestSizeLimitMiddleware(maxSize int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxSize)
			next.ServeHTTP(w, r)
		})
	}
}

func authMiddleware(config *Config, authService AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !config.EnableAuth {
				next.ServeHTTP(w, r)
				return
			}

			// Extract API key from header or query parameter
			apiKey := extractAPIKey(r)
			if apiKey == "" {
				writeError(w, http.StatusUnauthorized, NewAPIError(ErrCodeUnauthorized, "Missing API key"))
				return
			}

			// Accept an operator key from the config or a key issued
			// through /auth/keys; scopeValidationMiddleware applies scopes.
			if !isValidAPIKey(apiKey, config.APIKeys) {
				if _, err := authService.ValidateAPIKey(apiKey); err != nil {
					writeError(w, http.StatusUnauthorized, NewAPIError(ErrCodeUnauthorized, "Invalid API key"))
					return
				}
			}

			// Add API key to context
			ctx := context.WithValue(r.Context(), contextKeyAPIKey, apiKey)
			r = r.WithContext(ctx)

			next.ServeHTTP(w, r)
		})
	}
}

func rateLimitMiddleware(config *Config) func(http.Handler) http.Handler {
	// Each middleware gets its own limiter, sized from its config.
	limiterSet := NewRateLimiter(config.RateLimit)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !config.EnableRateLimit {
				next.ServeHTTP(w, r)
				return
			}

			// Get API key from context
			apiKey, ok := r.Context().Value(contextKeyAPIKey).(string)
			if !ok {
				apiKey = "anonymous"
			}

			// Get limiter for this API key
			limiter := limiterSet.GetLimiter(apiKey)

			// Check rate limit
			if !limiter.Allow() {
				writeError(w, http.StatusTooManyRequests, NewAPIError(ErrCodeRateLimited, "Rate limit exceeded"))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func jwtMiddleware(authService AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract JWT token from Authorization header
			token := extractJWTToken(r)
			if token == "" {
				writeError(w, http.StatusUnauthorized, NewAPIError(ErrCodeUnauthorized, "Missing JWT token"))
				return
			}

			// Validate JWT token
			user, err := authService.ValidateToken(token)
			if err != nil {
				writeError(w, http.StatusUnauthorized, NewAPIError(ErrCodeUnauthorized, "Invalid JWT token"))
				return
			}

			// Add user to context
			ctx := context.WithValue(r.Context(), contextKeyUser, user)
			r = r.WithContext(ctx)

			next.ServeHTTP(w, r)
		})
	}
}

// requireRole rejects requests whose JWT user (set by jwtMiddleware) does
// not have role.
func requireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := r.Context().Value(contextKeyUser).(*User)
			if !ok || user == nil || user.Role != role {
				writeError(w, http.StatusForbidden, NewAPIError(ErrCodeForbidden, "Insufficient permissions"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// callerIsAdmin reports whether r carries operator credentials: an API key
// from the config, or a JWT for an active admin user.
func callerIsAdmin(r *http.Request, config *Config, authService AuthService) bool {
	if config != nil {
		if key := extractAPIKey(r); key != "" && isValidAPIKey(key, config.APIKeys) {
			return true
		}
	}
	if authService == nil {
		return false
	}
	token := extractJWTToken(r)
	if token == "" {
		return false
	}
	user, err := authService.ValidateToken(token)
	return err == nil && user != nil && user.Role == "admin"
}

// Helper functions
func extractJWTToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth != "" && len(auth) > 7 && auth[:7] == "Bearer " {
		return auth[7:]
	}
	return ""
}

// Router creates and configures the API router
func NewRouter(config *Config) *mux.Router {
	r := mux.NewRouter()

	// Initialize services
	authService := NewAuthService(config)
	scopeValidator := NewScopeValidator()
	var ipWhitelist *IPWhitelist
	if config.EnableIPWhitelist {
		ipWhitelist = NewIPWhitelist(config.WhitelistedIPs, config.WhitelistedCIDRs)
	}
	auditLogger := NewAuditLogger(config.EnableAuditLogging)

	// API v1 routes
	v1 := r.PathPrefix("/api/v1").Subrouter()

	// Apply global middleware
	v1.Use(requestIDMiddleware)
	v1.Use(loggingMiddleware)
	if config.EnableSecurityHeaders {
		v1.Use(securityHeadersMiddleware(config.SecurityHeaders))
	}
	if config.EnableIPWhitelist {
		v1.Use(ipWhitelistMiddleware(ipWhitelist, config.TrustedProxies))
	}
	v1.Use(corsMiddleware(config))
	v1.Use(jsonContentTypeMiddleware)
	v1.Use(requestSizeLimitMiddleware(config.MaxRequestSize))
	if config.EnableCompression {
		v1.Use(compressionMiddleware)
	}
	if config.EnableAuditLogging {
		v1.Use(auditLoggingMiddleware(auditLogger))
	}

	// CORS preflight for every API path. gorilla/mux only runs middleware on
	// a matched route, so OPTIONS needs a route of its own; registered first
	// so it is answered before any auth.
	v1.Methods(http.MethodOptions).HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	// Health check (no auth required)
	v1.HandleFunc("/health", handleHealth).Methods("GET")

	// Version info (no auth required)
	v1.HandleFunc("/version", handleVersion).Methods("GET")

	// Add auth service to context
	v1.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), "authService", authService)
			ctx = context.WithValue(ctx, contextKeyConfig, config)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})

	// Protected routes (API key auth)
	protected := v1.PathPrefix("").Subrouter()
	protected.Use(authMiddleware(config, authService))
	protected.Use(rateLimitMiddleware(config))
	protected.Use(scopeValidationMiddleware(scopeValidator, authService, config))

	// JWT protected routes
	jwtProtected := v1.PathPrefix("").Subrouter()
	jwtProtected.Use(jwtMiddleware(authService))

	// Scan endpoints
	protected.HandleFunc("/scans", handleCreateScan).Methods("POST")
	protected.HandleFunc("/scans", handleListScans).Methods("GET")
	protected.HandleFunc("/scans/{id}", handleGetScan).Methods("GET")
	protected.HandleFunc("/scans/{id}", handleCancelScan).Methods("DELETE")
	protected.HandleFunc("/scans/{id}/results", handleGetScanResults).Methods("GET")

	// Template endpoints
	protected.HandleFunc("/templates", handleListTemplates).Methods("GET")
	// Before /templates/{id}: gorilla/mux matches in registration order.
	protected.HandleFunc("/templates/categories", handleListCategories).Methods("GET")
	protected.HandleFunc("/templates/{id}", handleGetTemplate).Methods("GET")

	// Module endpoints
	protected.HandleFunc("/modules", handleListModules).Methods("GET")
	protected.HandleFunc("/modules/{id}", handleGetModule).Methods("GET")
	protected.HandleFunc("/modules/{id}/config", handleUpdateModuleConfig).Methods("PUT")

	// Update endpoints
	protected.HandleFunc("/update", handleCheckUpdate).Methods("GET")
	protected.HandleFunc("/update", handlePerformUpdate).Methods("POST")

	// Bundle endpoints
	protected.HandleFunc("/bundles", handleListBundles).Methods("GET")
	protected.HandleFunc("/bundles/export", handleExportBundle).Methods("POST")
	protected.HandleFunc("/bundles/import", handleImportBundle).Methods("POST")

	// Compliance endpoints
	protected.HandleFunc("/compliance/report", handleGenerateComplianceReport).Methods("POST")
	protected.HandleFunc("/compliance/check", handleCheckCompliance).Methods("GET")

	// Authentication endpoints (no auth required)
	v1.HandleFunc("/auth/login", handleLogin).Methods("POST")
	v1.HandleFunc("/auth/refresh", handleRefreshToken).Methods("POST")
	v1.HandleFunc("/auth/register", handleCreateUser).Methods("POST")

	// User management endpoints (JWT auth required)
	jwtProtected.HandleFunc("/auth/password", handleUpdatePassword).Methods("PUT")
	jwtProtected.HandleFunc("/auth/profile", handleGetProfile).Methods("GET")

	// API key management endpoints (JWT auth required, admin only)
	adminOnly := v1.PathPrefix("/auth/keys").Subrouter()
	adminOnly.Use(jwtMiddleware(authService))
	adminOnly.Use(requireRole("admin"))
	adminOnly.HandleFunc("", handleCreateAPIKey).Methods("POST")
	adminOnly.HandleFunc("", handleListAPIKeys).Methods("GET")
	adminOnly.HandleFunc("/{id}", handleGetAPIKey).Methods("GET")
	adminOnly.HandleFunc("/{id}", handleRevokeAPIKey).Methods("DELETE")

	// OpenAPI documentation
	v1.HandleFunc("/openapi.json", handleOpenAPISpec).Methods("GET")

	// Static documentation (Swagger UI)
	if config.EnableSwaggerUI {
		r.PathPrefix("/docs/").Handler(http.StripPrefix("/docs/", http.FileServer(http.Dir("./api/docs/"))))
	}

	return r
}

// Route represents an API route definition
type Route struct {
	Name        string
	Method      string
	Pattern     string
	Handler     http.HandlerFunc
	RequireAuth bool
}

// Config holds API server configuration
type Config struct {
	Port                  int
	Host                  string
	APIKeys               []string
	EnableAuth            bool
	EnableRateLimit       bool
	RateLimit             int // requests per minute
	EnableCORS            bool
	AllowedOrigins        []string
	EnableSwaggerUI       bool
	LogLevel              string
	TLSCert               string
	TLSKey                string
	JWTSecret             string
	JWTExpiration         int // hours
	EnableSecurityHeaders bool
	SecurityHeaders       SecurityHeaders
	EnableIPWhitelist     bool
	WhitelistedIPs        []string
	WhitelistedCIDRs      []string
	// TrustedProxies lists reverse proxies (IPs or CIDRs) whose
	// X-Forwarded-For header is believed. Empty: the header is ignored.
	TrustedProxies     []string
	MaxRequestSize     int64 // bytes
	RequestTimeout     int   // seconds
	EnableCompression  bool
	EnableAuditLogging bool
	EnableMetrics      bool // enable metrics collection
}

// DefaultConfig returns default API configuration
func DefaultConfig() *Config {
	return &Config{
		Port:                  8080,
		Host:                  "localhost",
		EnableAuth:            true,
		EnableRateLimit:       true,
		RateLimit:             60,
		EnableCORS:            true,
		AllowedOrigins:        []string{"*"},
		EnableSwaggerUI:       true,
		LogLevel:              "info",
		JWTSecret:             "change-me-in-production",
		JWTExpiration:         24,
		EnableSecurityHeaders: true,
		SecurityHeaders:       DefaultSecurityHeaders(),
		EnableIPWhitelist:     false,
		WhitelistedIPs:        []string{},
		WhitelistedCIDRs:      []string{},
		MaxRequestSize:        10 * 1024 * 1024, // 10MB
		RequestTimeout:        30,
		EnableCompression:     true,
		EnableAuditLogging:    true,
	}
}

// ValidateConfig validates API configuration
func ValidateConfig(config *Config) error {
	if config.Port < 1 || config.Port > 65535 {
		return NewAPIError("INVALID_CONFIG", "Invalid port number")
	}

	if config.EnableAuth && len(config.APIKeys) == 0 {
		return NewAPIError("INVALID_CONFIG", "Authentication enabled but no API keys provided")
	}

	if config.EnableRateLimit && config.RateLimit < 1 {
		return NewAPIError("INVALID_CONFIG", "Invalid rate limit value")
	}

	if config.TLSCert != "" && config.TLSKey == "" {
		return NewAPIError("INVALID_CONFIG", "TLS certificate provided but no key")
	}

	if config.EnableAuth && config.JWTSecret == "change-me-in-production" {
		return NewAPIError("INVALID_CONFIG", "JWT secret must be changed from default value")
	}

	if config.MaxRequestSize < 1024 {
		return NewAPIError("INVALID_CONFIG", "Max request size too small")
	}

	if config.RequestTimeout < 1 {
		return NewAPIError("INVALID_CONFIG", "Request timeout must be at least 1 second")
	}

	return nil
}

// APIError represents an API error
type APIError struct {
	Code    string
	Message string
	Details string
}

func (e *APIError) Error() string {
	return e.Message
}

// NewAPIError creates a new API error
func NewAPIError(code, message string) *APIError {
	return &APIError{
		Code:    code,
		Message: message,
	}
}

// NewAPIErrorWithDetails creates a new API error with details
func NewAPIErrorWithDetails(code, message, details string) *APIError {
	return &APIError{
		Code:    code,
		Message: message,
		Details: details,
	}
}

// Error codes are defined in types.go

// GetRoutes returns all API routes for documentation
func GetRoutes() []Route {
	return []Route{
		// Health & Version
		{Name: "Health", Method: "GET", Pattern: "/api/v1/health", RequireAuth: false},
		{Name: "Version", Method: "GET", Pattern: "/api/v1/version", RequireAuth: false},

		// Authentication
		{Name: "Login", Method: "POST", Pattern: "/api/v1/auth/login", RequireAuth: false},
		{Name: "RefreshToken", Method: "POST", Pattern: "/api/v1/auth/refresh", RequireAuth: false},
		{Name: "Register", Method: "POST", Pattern: "/api/v1/auth/register", RequireAuth: false},

		// User Management (JWT auth)
		{Name: "GetProfile", Method: "GET", Pattern: "/api/v1/auth/profile", RequireAuth: true},
		{Name: "UpdatePassword", Method: "PUT", Pattern: "/api/v1/auth/password", RequireAuth: true},

		// API Key Management (JWT auth)
		{Name: "CreateAPIKey", Method: "POST", Pattern: "/api/v1/auth/keys", RequireAuth: true},
		{Name: "ListAPIKeys", Method: "GET", Pattern: "/api/v1/auth/keys", RequireAuth: true},
		{Name: "GetAPIKey", Method: "GET", Pattern: "/api/v1/auth/keys/{id}", RequireAuth: true},
		{Name: "RevokeAPIKey", Method: "DELETE", Pattern: "/api/v1/auth/keys/{id}", RequireAuth: true},

		// Scans
		{Name: "CreateScan", Method: "POST", Pattern: "/api/v1/scans", RequireAuth: true},
		{Name: "ListScans", Method: "GET", Pattern: "/api/v1/scans", RequireAuth: true},
		{Name: "GetScan", Method: "GET", Pattern: "/api/v1/scans/{id}", RequireAuth: true},
		{Name: "CancelScan", Method: "DELETE", Pattern: "/api/v1/scans/{id}", RequireAuth: true},
		{Name: "GetScanResults", Method: "GET", Pattern: "/api/v1/scans/{id}/results", RequireAuth: true},

		// Templates
		{Name: "ListTemplates", Method: "GET", Pattern: "/api/v1/templates", RequireAuth: true},
		{Name: "GetTemplate", Method: "GET", Pattern: "/api/v1/templates/{id}", RequireAuth: true},
		{Name: "ListCategories", Method: "GET", Pattern: "/api/v1/templates/categories", RequireAuth: true},

		// Modules
		{Name: "ListModules", Method: "GET", Pattern: "/api/v1/modules", RequireAuth: true},
		{Name: "GetModule", Method: "GET", Pattern: "/api/v1/modules/{id}", RequireAuth: true},
		{Name: "UpdateModuleConfig", Method: "PUT", Pattern: "/api/v1/modules/{id}/config", RequireAuth: true},

		// Updates
		{Name: "CheckUpdate", Method: "GET", Pattern: "/api/v1/update", RequireAuth: true},
		{Name: "PerformUpdate", Method: "POST", Pattern: "/api/v1/update", RequireAuth: true},

		// Bundles
		{Name: "ListBundles", Method: "GET", Pattern: "/api/v1/bundles", RequireAuth: true},
		{Name: "ExportBundle", Method: "POST", Pattern: "/api/v1/bundles/export", RequireAuth: true},
		{Name: "ImportBundle", Method: "POST", Pattern: "/api/v1/bundles/import", RequireAuth: true},

		// Compliance
		{Name: "GenerateComplianceReport", Method: "POST", Pattern: "/api/v1/compliance/report", RequireAuth: true},
		{Name: "CheckCompliance", Method: "GET", Pattern: "/api/v1/compliance/check", RequireAuth: true},

		// Documentation
		{Name: "OpenAPISpec", Method: "GET", Pattern: "/api/v1/openapi.json", RequireAuth: false},
	}
}

// handleVersion provides version information
func handleVersion(w http.ResponseWriter, r *http.Request) {
	versionInfo := map[string]interface{}{
		"version":     APIVersion,
		"api_version": APIVersion,
		"timestamp":   time.Now().UTC(),
		"status":      "healthy",
	}
	writeSuccess(w, versionInfo)
}

// normalizeAPIKey is implemented in auth_service.go
