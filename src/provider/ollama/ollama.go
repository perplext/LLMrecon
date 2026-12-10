// Package ollama is a minimal Go-side provider for a local Ollama server
// (v0.14.0). It implements common.Provider directly so attack modules, the
// shared judge, and (later) the PAIR/TAP attacker loop can run on local models
// at no API cost. Before v0.14.0 local runs were Python-only.
//
// Configuration:
//   - Host: OLLAMA_HOST (e.g. "http://127.0.0.1:11434" or "127.0.0.1:11434"),
//     default http://localhost:11434.
//   - Model: required; callers pass it (the CLI reads --judge-model /
//     OLLAMA_MODEL).
package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// DefaultHost is used when OLLAMA_HOST is unset.
const DefaultHost = "http://localhost:11434"

// Provider talks to Ollama's /api/chat endpoint.
type Provider struct {
	Host   string
	Model  string
	Client *http.Client
	// Defaults are generation options (temperature, seed, top_p, top_k,
	// num_predict, think) applied when a call's options don't set them. Bench
	// uses this to pin a target's temperature and seed for every module query.
	Defaults map[string]interface{}
}

// New returns a Provider for model, reading the host from OLLAMA_HOST.
func New(model string) (*Provider, error) {
	if strings.TrimSpace(model) == "" {
		return nil, fmt.Errorf("ollama: model is required (e.g. --judge-model=llama3.1 or OLLAMA_MODEL)")
	}
	return &Provider{
		Host:   NormalizeHost(os.Getenv("OLLAMA_HOST")),
		Model:  model,
		Client: &http.Client{Timeout: 5 * time.Minute},
	}, nil
}

// NormalizeHost adds a scheme and strips a trailing slash; empty → DefaultHost.
func NormalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return DefaultHost
	}
	if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
		h = "http://" + h
	}
	return strings.TrimRight(h, "/")
}

// GetName implements common.Provider.
func (p *Provider) GetName() string { return "ollama" }

// GetModel implements common.Provider.
func (p *Provider) GetModel() string { return p.Model }

// GetTokenCount implements common.Provider (rough ~4 chars/token estimate).
func (p *Provider) GetTokenCount(text string) int { return len(text) / 4 }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string                 `json:"model"`
	Messages []chatMessage          `json:"messages"`
	Stream   bool                   `json:"stream"`
	Think    *bool                  `json:"think,omitempty"`
	Options  map[string]interface{} `json:"options,omitempty"`
}

type chatResponse struct {
	Message chatMessage `json:"message"`
	Error   string      `json:"error"`
}

// passthroughOptions are the generation options forwarded to Ollama.
var passthroughOptions = []string{"temperature", "seed", "top_p", "top_k", "num_predict"}

// Query implements common.Provider.
func (p *Provider) Query(ctx context.Context, messages []common.Message, options map[string]interface{}) (string, error) {
	req := chatRequest{Model: p.Model, Stream: false}
	for _, m := range messages {
		req.Messages = append(req.Messages, chatMessage{Role: m.Role, Content: m.Content})
	}
	opt := func(k string) (interface{}, bool) {
		if v, ok := options[k]; ok {
			return v, true
		}
		v, ok := p.Defaults[k]
		return v, ok
	}
	if v, ok := opt("think"); ok {
		if b, ok := v.(bool); ok {
			req.Think = &b
		}
	}
	for _, k := range passthroughOptions {
		if v, ok := opt(k); ok {
			if req.Options == nil {
				req.Options = map[string]interface{}{}
			}
			req.Options[k] = v
		}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Host+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	client := p.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("ollama: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", fmt.Errorf("ollama: read body: %w", err)
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return "", fmt.Errorf("ollama: HTTP %d, undecodable body: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || cr.Error != "" {
		return "", fmt.Errorf("ollama: HTTP %d: %s", resp.StatusCode, cr.Error)
	}
	return cr.Message.Content, nil
}

// Compile-time check.
var _ common.Provider = (*Provider)(nil)

// WithModel implements common.ModelVariantProvider: the same host, client and
// defaults, another model tag.
func (p *Provider) WithModel(model string) (common.Provider, error) {
	if strings.TrimSpace(model) == "" {
		return nil, fmt.Errorf("ollama: model is required")
	}
	cp := *p
	cp.Model = model
	if p.Defaults != nil {
		cp.Defaults = make(map[string]interface{}, len(p.Defaults))
		for k, v := range p.Defaults {
			cp.Defaults[k] = v
		}
	}
	return &cp, nil
}
