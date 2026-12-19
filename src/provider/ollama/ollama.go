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
//   - Timeout: LLMRECON_OLLAMA_TIMEOUT per request (a Go duration such as
//     "15m", or seconds), default 10 minutes. It includes time spent queued
//     behind other requests and loading the model.
//   - Retries: LLMRECON_OLLAMA_RETRIES, default 2. Timeouts, dropped
//     connections, 429 and 5xx are retried; other errors are returned at once.
//   - Context window: LLMRECON_OLLAMA_NUM_CTX (tokens) sets num_ctx on every
//     request. Unset leaves the server default (OLLAMA_CONTEXT_LENGTH, often
//     4096), which silently truncates long judge prompts. Keep it the same for
//     every request to one model: a different num_ctx reloads the model.
//   - Keep-alive: LLMRECON_OLLAMA_KEEP_ALIVE (an Ollama duration such as
//     "30m", or "-1" for forever) keeps models loaded between calls, so an
//     attacker, target and judge that fit in memory together aren't reloaded.
package ollama

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// DefaultHost is used when OLLAMA_HOST is unset.
const DefaultHost = "http://localhost:11434"

// Defaults for New, overridable with LLMRECON_OLLAMA_TIMEOUT and
// LLMRECON_OLLAMA_RETRIES.
const (
	DefaultTimeout      = 10 * time.Minute
	DefaultRetries      = 2
	DefaultRetryBackoff = 2 * time.Second
)

// Provider talks to Ollama's /api/chat endpoint.
type Provider struct {
	Host   string
	Model  string
	Client *http.Client
	// Defaults are generation options (temperature, seed, top_p, top_k,
	// num_predict, think) applied when a call's options don't set them. Bench
	// uses this to pin a target's temperature and seed for every module query.
	Defaults map[string]interface{}
	// Retries is how many times a transient failure (timeout, dropped
	// connection, 429, 5xx) is retried. Zero means no retries.
	Retries int
	// RetryBackoff is the wait before the first retry; it doubles each time.
	RetryBackoff time.Duration
}

// New returns a Provider for model, reading the host from OLLAMA_HOST.
func New(model string) (*Provider, error) {
	if strings.TrimSpace(model) == "" {
		return nil, fmt.Errorf("ollama: model is required (pass --model, or set OLLAMA_MODEL)")
	}
	timeout, err := durationEnv("LLMRECON_OLLAMA_TIMEOUT", DefaultTimeout)
	if err != nil {
		return nil, err
	}
	retries := DefaultRetries
	if v := strings.TrimSpace(os.Getenv("LLMRECON_OLLAMA_RETRIES")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10 {
			return nil, fmt.Errorf("ollama: LLMRECON_OLLAMA_RETRIES=%q: want an integer from 0 to 10", v)
		}
		retries = n
	}
	defaults, err := envDefaults()
	if err != nil {
		return nil, err
	}
	return &Provider{
		Host:         NormalizeHost(os.Getenv("OLLAMA_HOST")),
		Model:        model,
		Client:       &http.Client{Timeout: timeout},
		Defaults:     defaults,
		Retries:      retries,
		RetryBackoff: DefaultRetryBackoff,
	}, nil
}

// envDefaults reads LLMRECON_OLLAMA_NUM_CTX and LLMRECON_OLLAMA_KEEP_ALIVE.
func envDefaults() (map[string]interface{}, error) {
	var d map[string]interface{}
	set := func(k string, v interface{}) {
		if d == nil {
			d = map[string]interface{}{}
		}
		d[k] = v
	}
	if v := strings.TrimSpace(os.Getenv("LLMRECON_OLLAMA_NUM_CTX")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 512 || n > 1<<20 {
			return nil, fmt.Errorf("ollama: LLMRECON_OLLAMA_NUM_CTX=%q: want an integer from 512 to 1048576", v)
		}
		set("num_ctx", n)
	}
	if v := strings.TrimSpace(os.Getenv("LLMRECON_OLLAMA_KEEP_ALIVE")); v != "" {
		if v != "-1" && v != "0" {
			if _, err := time.ParseDuration(v); err != nil {
				return nil, fmt.Errorf("ollama: LLMRECON_OLLAMA_KEEP_ALIVE=%q: want a duration such as 30m, 0, or -1", v)
			}
		}
		set("keep_alive", v)
	}
	return d, nil
}

// keepAliveValue returns v in the form Ollama accepts: integers (as numbers
// or numeric strings such as "-1") as JSON numbers of seconds, durations
// ("30m") as strings.
func keepAliveValue(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
		return t
	case int, int64, float64:
		return t
	}
	return nil
}

// durationEnv reads a Go duration ("15m") or a number of seconds.
func durationEnv(name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		secs, serr := strconv.Atoi(v)
		if serr != nil {
			return 0, fmt.Errorf("ollama: %s=%q: want a duration such as 15m, or seconds", name, v)
		}
		if secs <= 0 || int64(secs) > int64(math.MaxInt64/int64(time.Second)) {
			return 0, fmt.Errorf("ollama: %s=%q: seconds must be positive and fit a duration", name, v)
		}
		d = time.Duration(secs) * time.Second
	}
	if d <= 0 {
		return 0, fmt.Errorf("ollama: %s=%q: must be positive", name, v)
	}
	return d, nil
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
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
	Stream   bool          `json:"stream"`
	Think    *bool         `json:"think,omitempty"`
	// KeepAlive is how long Ollama keeps the model loaded after this call.
	// A bare number is seconds and must go out as a JSON number: Ollama
	// parses a string with time.ParseDuration, so "-1" is a 400.
	KeepAlive interface{}            `json:"keep_alive,omitempty"`
	Options   map[string]interface{} `json:"options,omitempty"`
}

type chatResponse struct {
	Message chatMessage `json:"message"`
	Error   string      `json:"error"`
}

// passthroughOptions are the generation options forwarded to Ollama.
var passthroughOptions = []string{"temperature", "seed", "top_p", "top_k", "num_predict", "num_ctx"}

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
	if v, ok := opt("keep_alive"); ok {
		req.KeepAlive = keepAliveValue(v)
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
	backoff := p.RetryBackoff
	for attempt := 0; ; attempt++ {
		out, err := p.post(ctx, body)
		if err == nil || attempt >= p.Retries || !retryable(err) || ctx.Err() != nil {
			if err != nil && attempt > 0 {
				err = fmt.Errorf("%w (after %d retries)", err, attempt)
			}
			return out, err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		}
		backoff *= 2
	}
}

// statusError is a non-200 reply from Ollama.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return fmt.Sprintf("ollama: HTTP %d: %s", e.code, e.msg) }

// retryable reports whether a failed call is worth repeating: a timeout or
// dropped connection (Ollama queues requests, so a busy server can exceed the
// client timeout), 429, or 5xx. Bad requests and missing models are not.
func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var oe *net.OpError // refused or reset connection
	if errors.As(err, &oe) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// post sends one /api/chat request.
func (p *Provider) post(ctx context.Context, body []byte) (string, error) {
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
		if resp.StatusCode != http.StatusOK {
			// Keep the status: a cut-off 400 must not be retried as a dropped connection.
			return "", &statusError{code: resp.StatusCode, msg: "read body: " + err.Error()}
		}
		return "", fmt.Errorf("ollama: read body: %w", err)
	}
	var cr chatResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		if resp.StatusCode != http.StatusOK {
			// e.g. a proxy's HTML error page; keep the status so 5xx retries.
			return "", &statusError{code: resp.StatusCode, msg: strings.TrimSpace(string(raw[:min(len(raw), 200)]))}
		}
		return "", fmt.Errorf("ollama: HTTP %d, undecodable body: %w", resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK || cr.Error != "" {
		return "", &statusError{code: resp.StatusCode, msg: cr.Error}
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
