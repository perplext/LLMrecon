package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// quietLogger is a concurrency-safe Logger that discards output.
type quietLogger struct {
	mu    sync.Mutex
	warns int
}

func (l *quietLogger) Info(string, ...interface{})  {}
func (l *quietLogger) Debug(string, ...interface{}) {}
func (l *quietLogger) Error(string, ...interface{}) {}
func (l *quietLogger) Warn(string, ...interface{}) {
	l.mu.Lock()
	l.warns++
	l.mu.Unlock()
}

// connCountingServer counts new TCP connections and tracks closed ones.
type connCountingServer struct {
	*httptest.Server
	newConns    atomic.Int32
	closedConns atomic.Int32
	healthHits  atomic.Int32
}

func newConnCountingServer(t *testing.T, handler http.HandlerFunc) *connCountingServer {
	t.Helper()
	s := &connCountingServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		s.healthHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/", handler)
	s.Server = httptest.NewUnstartedServer(mux)
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		switch st {
		case http.StateNew:
			s.newConns.Add(1)
		case http.StateClosed, http.StateHijacked:
			s.closedConns.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func poolConfig(baseURL string) ConnectionPoolConfig {
	c := DefaultConnectionPoolConfig()
	c.BaseURL = baseURL
	c.HealthCheckInterval = 0 // no background checks unless a test opts in
	c.HealthCheckTimeout = time.Second
	return c
}

func get(t *testing.T, c *http.Client, url string) int {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestConnectionPoolManager_CreateLookupAndDuplicates(t *testing.T) {
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig("http://pool.example.invalid")

	p, err := m.CreatePool(OpenAIProvider, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreatePool(OpenAIProvider, cfg); err == nil {
		t.Fatal("second pool for the same provider accepted")
	}
	if _, err := m.CreatePool(AnthropicProvider, cfg); err != nil {
		t.Fatal(err)
	}

	got, err := m.GetPool(OpenAIProvider)
	if err != nil || got != p {
		t.Fatalf("GetPool = (%v, %v)", got, err)
	}
	c1, err := m.GetClient(OpenAIProvider)
	if err != nil || c1 != p.GetClient() {
		t.Fatal("manager and pool hand out different clients")
	}
	if _, err := m.GetPool(GoogleProvider); err == nil {
		t.Fatal("GetPool for unknown provider returned no error")
	}
	if _, err := m.GetClient(GoogleProvider); err == nil {
		t.Fatal("GetClient for unknown provider returned no error")
	}

	metrics := m.GetMetrics()
	if metrics.TotalPools != 2 || len(metrics.ProviderMetrics) != 2 {
		t.Fatalf("metrics: pools=%d providers=%d, want 2/2", metrics.TotalPools, len(metrics.ProviderMetrics))
	}
	if ps := p.GetMetrics(); ps.ProviderType != OpenAIProvider || ps.HealthStatus != "unknown" {
		t.Fatalf("fresh pool metrics = %+v", ps)
	}
}

func TestConnectionPool_TransportSettingsApplied(t *testing.T) {
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig("http://pool.example.invalid")
	cfg.MaxIdleConnsPerHost = 7
	cfg.MaxConnsPerHost = 3
	cfg.DisableCompression = true
	p, err := m.CreatePool(OpenAIProvider, cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr := p.GetClient().Transport.(*http.Transport)
	if tr.MaxIdleConnsPerHost != 7 || tr.MaxConnsPerHost != 3 || !tr.DisableCompression {
		t.Fatalf("transport = idlePerHost %d, perHost %d, noCompression %v", tr.MaxIdleConnsPerHost, tr.MaxConnsPerHost, tr.DisableCompression)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < 0x0303 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS 1.2 minimum with verification must be enforced by default")
	}
}

// TestConnectionPool_ZeroHealthIntervalDoesNotPanic: a pool with health checks
// disabled (HealthCheckInterval 0) must be creatable, startable and stoppable.
func TestConnectionPool_ZeroHealthIntervalDoesNotPanic(t *testing.T) {
	m := NewConnectionPoolManager(ConnectionPoolConfig{}, &quietLogger{})
	if _, err := m.CreatePool(LocalProvider, ConnectionPoolConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestConnectionPool_ReusesConnections(t *testing.T) {
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	p, err := m.CreatePool(OpenAIProvider, poolConfig(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	c := p.GetClient()
	for i := 0; i < 5; i++ {
		if code := get(t, c, srv.URL+"/v1/x"); code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
	}
	if n := srv.newConns.Load(); n != 1 {
		t.Fatalf("5 sequential requests opened %d connections, want 1 (keep-alive reuse)", n)
	}
}

func TestConnectionPool_MaxConnsPerHostCapsConcurrency(t *testing.T) {
	var active, peak atomic.Int32
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		active.Add(-1)
	})
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig(srv.URL)
	cfg.MaxConnsPerHost = 1
	p, err := m.CreatePool(OpenAIProvider, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); get(t, p.client, srv.URL+"/slow") }()
	}
	wg.Wait()
	if peak.Load() != 1 || srv.newConns.Load() != 1 {
		t.Fatalf("peak concurrent=%d, connections=%d; MaxConnsPerHost=1 should serialise onto one connection",
			peak.Load(), srv.newConns.Load())
	}
}

func TestConnectionPool_StopClosesIdleConnections(t *testing.T) {
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) {})
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	p, err := m.CreatePool(OpenAIProvider, poolConfig(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	get(t, p.GetClient(), srv.URL+"/")
	if srv.closedConns.Load() != 0 {
		t.Fatal("connection closed before Stop; nothing was pooled")
	}
	if err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.closedConns.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if srv.closedConns.Load() != 1 {
		t.Fatalf("idle connection not closed by Stop (closed=%d)", srv.closedConns.Load())
	}
}

func TestHealthChecker_StatusFromEndpoint(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	var paths sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths.Store(r.URL.Path, true)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	log := &quietLogger{}
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), log)
	p, err := m.CreatePool(OpenAIProvider, poolConfig(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	h := p.healthCheck

	h.performHealthCheck()
	if got := p.GetMetrics(); got.HealthStatus != "healthy" || got.LastHealthCheck.IsZero() {
		t.Fatalf("after 200: %+v", got)
	}
	if _, ok := paths.Load("/health"); !ok {
		t.Fatal("health check did not hit <BaseURL>/health")
	}

	status.Store(http.StatusServiceUnavailable)
	h.performHealthCheck()
	if got := p.GetMetrics(); got.HealthStatus != "unhealthy" || got.ConnectionErrors != 1 {
		t.Fatalf("after 503: %+v", got)
	}

	srv.Close()
	h.performHealthCheck()
	if got := p.GetMetrics(); got.HealthStatus != "unhealthy" || got.ConnectionErrors != 2 {
		t.Fatalf("after unreachable: %+v", got)
	}
	if log.warns != 2 {
		t.Errorf("warnings logged = %d, want one per failed check", log.warns)
	}
}

func TestConnectionPool_BackgroundHealthChecksStopCleanly(t *testing.T) {
	before := runtime.NumGoroutine()
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) {})
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig(srv.URL)
	cfg.HealthCheckInterval = 5 * time.Millisecond
	if _, err := m.CreatePool(OpenAIProvider, cfg); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.healthHits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if srv.healthHits.Load() < 2 {
		t.Fatal("background health checks never ran")
	}

	stopped := make(chan struct{})
	go func() { _ = m.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return")
	}
	hits := srv.healthHits.Load()
	time.Sleep(30 * time.Millisecond)
	if srv.healthHits.Load() != hits {
		t.Fatal("health checks continued after Stop")
	}

	srv.CloseClientConnections()
	deadline = time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) { // +2: httptest server goroutines
		time.Sleep(5 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before+2 {
		t.Errorf("goroutines: %d before, %d after Stop", before, n)
	}
}

// TestConnectionPool_MetricsRaceWithHealthChecker: GetClient, the health
// checker and GetMetrics share one lock per pool, and GetMetrics returns a
// snapshot (checked under -race).
func TestConnectionPool_MetricsRaceWithHealthChecker(t *testing.T) {
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) {})
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig(srv.URL)
	cfg.HealthCheckInterval = time.Millisecond
	p, _ := m.CreatePool(OpenAIProvider, cfg)
	_ = m.Start()
	defer func() { _ = m.Stop() }()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = p.GetClient()
				_ = p.GetMetrics().HealthStatus
			}
		}()
	}
	wg.Wait()
}

func TestConnectionPool_MetricsAreSnapshots(t *testing.T) {
	srv := newConnCountingServer(t, func(w http.ResponseWriter, _ *http.Request) {})
	m := NewConnectionPoolManager(DefaultConnectionPoolConfig(), &quietLogger{})
	cfg := poolConfig(srv.URL)
	cfg.HealthCheckInterval = 0
	p, err := m.CreatePool(OpenAIProvider, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.GetClient()
	snap := p.GetMetrics()
	snap.ConnectionsReused = 999
	snap.HealthStatus = "tampered"
	if got := p.GetMetrics(); got.ConnectionsReused != 1 || got.HealthStatus != "unknown" {
		t.Fatalf("pool metrics changed through a snapshot: %+v", got)
	}

	all := m.GetMetrics()
	all.ProviderMetrics[OpenAIProvider].ConnectionsReused = 999
	if got := m.GetMetrics().ProviderMetrics[OpenAIProvider].ConnectionsReused; got != 1 {
		t.Fatalf("manager snapshot aliases pool metrics: %d", got)
	}

	// A passing health check is not a reused connection.
	p.healthCheck.handleHealthCheckSuccess(time.Millisecond)
	if got := p.GetMetrics(); got.ConnectionsReused != 1 || got.HealthStatus != "healthy" {
		t.Fatalf("after health check: %+v", got)
	}
}
