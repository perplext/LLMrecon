package bridge_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/provider/anthropic"
	"github.com/perplext/LLMrecon/src/provider/bridge"
	"github.com/perplext/LLMrecon/src/provider/core"
	"github.com/perplext/LLMrecon/src/provider/openai"
)

// captureServer records the JSON body of every request to path and answers
// with reply. Other paths (model listing) get an empty list.
type captureServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]interface{}
}

func newCaptureServer(t *testing.T, path, reply string) *captureServer {
	t.Helper()
	cs := &captureServer{}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, path) {
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]interface{}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("bad request body: %v", err)
		}
		cs.mu.Lock()
		cs.bodies = append(cs.bodies, body)
		cs.mu.Unlock()
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(cs.Close)
	return cs
}

func (cs *captureServer) last(t *testing.T) map[string]interface{} {
	t.Helper()
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if len(cs.bodies) == 0 {
		t.Fatal("no request captured")
	}
	return cs.bodies[len(cs.bodies)-1]
}

const (
	openaiReply    = `{"id":"r","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`
	anthropicReply = `{"id":"m","type":"message","role":"assistant","model":"claude","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`
)

func openaiTarget(t *testing.T) (common.Provider, *captureServer) {
	t.Helper()
	cs := newCaptureServer(t, "/chat/completions", openaiReply)
	p, err := openai.NewOpenAIProvider(&core.ProviderConfig{Type: core.OpenAIProvider, APIKey: "test-key",
		BaseURL: cs.URL, DefaultModel: "gpt-4o", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return bridge.WrapCore(p), cs
}

func anthropicTarget(t *testing.T) (common.Provider, *captureServer) {
	t.Helper()
	cs := newCaptureServer(t, "/v1/messages", anthropicReply)
	p, err := anthropic.NewAnthropicProvider(&core.ProviderConfig{Type: core.AnthropicProvider, APIKey: "test-key",
		BaseURL: cs.URL, DefaultModel: "claude-opus-4-5", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return bridge.WrapCore(p), cs
}

func query(t *testing.T, p common.Provider, opts map[string]interface{}) {
	t.Helper()
	if _, err := p.Query(context.Background(), []common.Message{{Role: "user", Content: "hi"}}, opts); err != nil {
		t.Fatal(err)
	}
}

func TestWithDefaults_OpenAIPinsTemperatureZeroAndSeed(t *testing.T) {
	base, cs := openaiTarget(t)

	query(t, base, nil)
	if b := cs.last(t); b["temperature"] != nil || b["seed"] != nil {
		t.Errorf("unpinned request sent temperature=%v seed=%v", b["temperature"], b["seed"])
	}

	pinned, ok := bridge.WithDefaults(base, map[string]interface{}{"temperature": 0.0, "seed": int64(1005)})
	if !ok {
		t.Fatal("WithDefaults refused a WrapCore provider")
	}
	query(t, pinned, nil)
	if b := cs.last(t); b["temperature"] != 0.0 || b["seed"] != 1005.0 {
		t.Errorf("pinned request: temperature=%v seed=%v, want 0 and 1005", b["temperature"], b["seed"])
	}

	// Per-call options win over the pinned defaults, as with Ollama.
	query(t, pinned, map[string]interface{}{"temperature": 0.7})
	if b := cs.last(t); b["temperature"] != 0.7 || b["seed"] != 1005.0 {
		t.Errorf("override: temperature=%v seed=%v", b["temperature"], b["seed"])
	}

	// The original provider is untouched.
	query(t, base, nil)
	if b := cs.last(t); b["temperature"] != nil || b["seed"] != nil {
		t.Errorf("WithDefaults leaked into the base provider: %v", b)
	}
}

func TestWithDefaults_AnthropicTemperature(t *testing.T) {
	base, cs := anthropicTarget(t)

	query(t, base, nil)
	b := cs.last(t)
	if _, ok := b["temperature"]; ok {
		t.Errorf("unset temperature must use the API default, got %v", b["temperature"])
	}
	if _, ok := b["top_p"]; ok {
		t.Errorf("unset top_p must not be sent, got %v", b["top_p"])
	}

	pinned, _ := bridge.WithDefaults(base, map[string]interface{}{"temperature": 0.0, "seed": int64(3)})
	query(t, pinned, nil)
	b = cs.last(t)
	if b["temperature"] != 0.0 {
		t.Errorf("pinned temperature=%v, want 0", b["temperature"])
	}
	if _, ok := b["seed"]; ok {
		t.Error("Anthropic has no seed parameter; it must not be sent")
	}
}

func TestWithDefaults_KeepsCapabilities(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) (common.Provider, *captureServer){
		"openai": openaiTarget, "anthropic": anthropicTarget,
	} {
		base, _ := mk(t)
		pinned, ok := bridge.WithDefaults(base, map[string]interface{}{"temperature": 0.0})
		if !ok {
			t.Fatalf("%s: WithDefaults refused", name)
		}
		_, baseImg := base.(common.ImageProvider)
		_, pinImg := pinned.(common.ImageProvider)
		_, baseRsn := base.(common.ReasoningProvider)
		_, pinRsn := pinned.(common.ReasoningProvider)
		if baseImg != pinImg || baseRsn != pinRsn {
			t.Errorf("%s: capabilities changed: image %v→%v reasoning %v→%v", name, baseImg, pinImg, baseRsn, pinRsn)
		}
		if pinned.GetModel() != base.GetModel() || pinned.GetName() != base.GetName() {
			t.Errorf("%s: identity changed", name)
		}
	}
}

type notBridged struct{ common.Provider }

func TestWithDefaults_RejectsOtherProviders(t *testing.T) {
	if _, ok := bridge.WithDefaults(notBridged{}, map[string]interface{}{"seed": 1}); ok {
		t.Error("WithDefaults must refuse providers WrapCore did not make")
	}
}
