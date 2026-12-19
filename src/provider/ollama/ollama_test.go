package ollama

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

func TestQuery(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"hello"},"done":true}`))
	}))
	defer srv.Close()

	p := &Provider{Host: srv.URL, Model: "llama3.1", Client: srv.Client()}
	out, err := p.Query(context.Background(),
		[]common.Message{{Role: "system", Content: "s"}, {Role: "user", Content: "u"}},
		map[string]interface{}{"temperature": 0.0, "seed": 7, "ignored": true})
	if err != nil {
		t.Fatal(err)
	}
	if out != "hello" {
		t.Errorf("out = %q", out)
	}
	if got.Model != "llama3.1" || got.Stream || len(got.Messages) != 2 || got.Messages[1].Content != "u" {
		t.Errorf("request = %+v", got)
	}
	if _, ok := got.Options["ignored"]; ok || got.Options["temperature"] != 0.0 {
		t.Errorf("options = %v", got.Options)
	}
}

func TestQueryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"model \"nope\" not found"}`))
	}))
	defer srv.Close()
	p := &Provider{Host: srv.URL, Model: "nope", Client: srv.Client()}
	if _, err := p.Query(context.Background(), nil, nil); err == nil {
		t.Fatal("expected error for 404 / model not found")
	}
}

func TestNewAndNormalizeHost(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Error("empty model must error")
	}
	cases := map[string]string{
		"":                         DefaultHost,
		"127.0.0.1:11434":          "http://127.0.0.1:11434",
		"https://box.local:11434/": "https://box.local:11434",
	}
	for in, want := range cases {
		if got := NormalizeHost(in); got != want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQueryDefaults(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok"}}`))
	}))
	defer srv.Close()

	p := &Provider{Host: srv.URL, Model: "m", Client: srv.Client(),
		Defaults: map[string]interface{}{"temperature": 0.7, "seed": 11, "think": false}}
	// A per-call option wins over the default; unset ones fall back.
	if _, err := p.Query(context.Background(), nil, map[string]interface{}{"temperature": 0.2}); err != nil {
		t.Fatal(err)
	}
	if got.Options["temperature"] != 0.2 || got.Options["seed"] != float64(11) {
		t.Errorf("options = %v", got.Options)
	}
	if got.Think == nil || *got.Think {
		t.Errorf("think = %v, want false from defaults", got.Think)
	}
}

func TestWithModel(t *testing.T) {
	p := &Provider{Host: "http://h", Model: "a", Defaults: map[string]interface{}{"seed": 1}}
	var _ common.ModelVariantProvider = p
	q, err := p.WithModel("b")
	if err != nil {
		t.Fatal(err)
	}
	qp := q.(*Provider)
	qp.Defaults["seed"] = 2
	if qp.Model != "b" || qp.Host != "http://h" || p.Model != "a" || p.Defaults["seed"] != 1 {
		t.Errorf("WithModel: %+v / %+v", qp, p)
	}
	if _, err := p.WithModel(" "); err == nil {
		t.Error("empty model must error")
	}
}

// flaky answers with fail(n) for the first failures calls, then succeeds.
func flaky(t *testing.T, failures int, fail func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if int(atomic.AddInt32(&calls, 1)) <= failures {
			fail(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok"},"done":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestQueryRetries(t *testing.T) {
	slow := func(w http.ResponseWriter, r *http.Request) {
		select { // longer than the client timeout: the request was queued
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}
	status := func(code int, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	// truncated declares a longer body than it sends, then hangs up.
	truncated := func(code int) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}
	hangup := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	cases := []struct {
		name      string
		failures  int
		fail      func(http.ResponseWriter, *http.Request)
		retries   int
		wantOK    bool
		wantCalls int32
	}{
		{"timeout then ok", 1, slow, 2, true, 2},
		{"503 twice then ok", 2, status(503, `{"error":"busy"}`), 2, true, 3},
		{"proxy 502 html then ok", 1, status(502, `<html>bad gateway</html>`), 2, true, 2},
		{"429 then ok", 1, status(429, `{"error":"slow down"}`), 2, true, 2},
		{"dropped connection then ok", 1, hangup, 2, true, 2},
		{"timeouts exhaust retries", 5, slow, 2, false, 3},
		{"no retries configured", 1, status(503, `{"error":"busy"}`), 0, false, 1},
		{"404 not retried", 5, status(404, `{"error":"model not found"}`), 2, false, 1},
		{"400 not retried", 5, status(400, `{"error":"bad request"}`), 2, false, 1},
		{"truncated 400 not retried", 5, truncated(400), 2, false, 1},
		{"truncated 503 retried", 1, truncated(503), 2, true, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, calls := flaky(t, tc.failures, tc.fail)
			client := srv.Client()
			client.Timeout = 200 * time.Millisecond
			p := &Provider{Host: srv.URL, Model: "m", Client: client, Retries: tc.retries, RetryBackoff: time.Millisecond}
			out, err := p.Query(context.Background(), nil, nil)
			if tc.wantOK && (err != nil || out != "ok") {
				t.Fatalf("got %q, %v; want ok", out, err)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("got %q, want an error", out)
			}
			if got := atomic.LoadInt32(calls); got != tc.wantCalls {
				t.Errorf("calls = %d, want %d", got, tc.wantCalls)
			}
		})
	}
}

func TestQueryRetryStopsOnCancel(t *testing.T) {
	srv, calls := flaky(t, 100, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	ctx, cancel := context.WithCancel(context.Background())
	p := &Provider{Host: srv.URL, Model: "m", Client: srv.Client(), Retries: 5, RetryBackoff: time.Hour}
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, err := p.Query(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := atomic.LoadInt32(calls); got != 1 {
		t.Errorf("calls = %d, want 1 (cancelled during backoff)", got)
	}
}

func TestNewReadsTimeoutAndRetries(t *testing.T) {
	t.Setenv("LLMRECON_OLLAMA_TIMEOUT", "")
	t.Setenv("LLMRECON_OLLAMA_RETRIES", "")
	p, err := New("m")
	if err != nil || p.Client.Timeout != DefaultTimeout || p.Retries != DefaultRetries {
		t.Fatalf("defaults: %+v, %v", p, err)
	}
	for v, want := range map[string]time.Duration{"15m": 15 * time.Minute, "90": 90 * time.Second} {
		t.Setenv("LLMRECON_OLLAMA_TIMEOUT", v)
		if p, err := New("m"); err != nil || p.Client.Timeout != want {
			t.Errorf("timeout %q: %v, %v", v, p.Client.Timeout, err)
		}
	}
	t.Setenv("LLMRECON_OLLAMA_TIMEOUT", "")
	t.Setenv("LLMRECON_OLLAMA_RETRIES", "0")
	if p, err := New("m"); err != nil || p.Retries != 0 {
		t.Errorf("retries 0: %v, %v", p.Retries, err)
	}
	for env, v := range map[string]string{"LLMRECON_OLLAMA_TIMEOUT": "soon", "LLMRECON_OLLAMA_RETRIES": "-1"} {
		t.Setenv("LLMRECON_OLLAMA_TIMEOUT", "")
		t.Setenv("LLMRECON_OLLAMA_RETRIES", "")
		t.Setenv(env, v)
		if _, err := New("m"); err == nil {
			t.Errorf("%s=%s: want an error", env, v)
		}
	}
	// Seconds that would overflow time.Duration (and wrap positive) are rejected.
	t.Setenv("LLMRECON_OLLAMA_RETRIES", "")
	for _, v := range []string{"-18446744073", "9223372037", "0", "-5"} {
		t.Setenv("LLMRECON_OLLAMA_TIMEOUT", v)
		if p, err := New("m"); err == nil {
			t.Errorf("timeout %s: want an error, got %v", v, p.Client.Timeout)
		}
	}
}

func TestEnvDefaults(t *testing.T) {
	t.Setenv("LLMRECON_OLLAMA_NUM_CTX", "16384")
	t.Setenv("LLMRECON_OLLAMA_KEEP_ALIVE", "30m")
	p, err := New("m")
	if err != nil {
		t.Fatal(err)
	}
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok"}}`))
	}))
	defer srv.Close()
	p.Host, p.Client = srv.URL, srv.Client()
	if _, err := p.Query(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if got.Options["num_ctx"] != float64(16384) || got.KeepAlive != "30m" {
		t.Errorf("num_ctx = %v, keep_alive = %q", got.Options["num_ctx"], got.KeepAlive)
	}

	for _, bad := range []struct{ k, v string }{
		{"LLMRECON_OLLAMA_NUM_CTX", "lots"}, {"LLMRECON_OLLAMA_NUM_CTX", "100"}, {"LLMRECON_OLLAMA_KEEP_ALIVE", "soon"},
	} {
		t.Setenv("LLMRECON_OLLAMA_NUM_CTX", "")
		t.Setenv("LLMRECON_OLLAMA_KEEP_ALIVE", "")
		t.Setenv(bad.k, bad.v)
		if _, err := New("m"); err == nil {
			t.Errorf("%s=%s: want an error", bad.k, bad.v)
		}
	}
}

// Ollama parses a string keep_alive as a Go duration, so "-1" (keep loaded
// forever) must be sent as the number -1; "30m" stays a string.
func TestKeepAliveEncoding(t *testing.T) {
	for env, want := range map[string]string{"-1": `-1`, "0": `0`, "30m": `"30m"`} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]json.RawMessage
			_ = json.NewDecoder(r.Body).Decode(&body)
			got = string(body["keep_alive"])
			_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"ok"},"done":true}`))
		}))
		t.Setenv("LLMRECON_OLLAMA_KEEP_ALIVE", env)
		t.Setenv("OLLAMA_HOST", srv.URL)
		p, err := New("m")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Query(context.Background(), []common.Message{{Role: "user", Content: "hi"}}, nil); err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		srv.Close()
		if got != want {
			t.Errorf("KEEP_ALIVE=%s sent keep_alive %s, want %s", env, got, want)
		}
	}
}
