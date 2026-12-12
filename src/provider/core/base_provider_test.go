package core

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBaseProvider_ModelsDriveCapabilities(t *testing.T) {
	p := NewBaseProvider(OpenAIProvider, nil)
	if p.GetConfig() == nil || p.GetConfig().Type != OpenAIProvider || p.ValidateConfig() != nil {
		t.Fatal("nil config should default to a config of the provider's type")
	}
	p.AddCapability(EmbeddingCapability)
	p.SetModels([]ModelInfo{
		{ID: "m1", Capabilities: []ModelCapability{ChatCompletionCapability}},
		{ID: "m2", Capabilities: []ModelCapability{ChatCompletionCapability, ReasoningCapability}},
	})
	ctx := context.Background()

	// SetModels recomputes capabilities from the models (dropping the manual one).
	caps := p.GetCapabilities()
	sort.Slice(caps, func(i, j int) bool { return caps[i] < caps[j] })
	if len(caps) != 2 || caps[0] != ChatCompletionCapability || caps[1] != ReasoningCapability {
		t.Fatalf("capabilities = %v, want [chat-completion reasoning]", caps)
	}
	if !p.SupportsCapability(ctx, ReasoningCapability) || p.SupportsCapability(ctx, EmbeddingCapability) {
		t.Fatal("SupportsCapability disagrees with the models")
	}
	p.AddCapability(AudioInputCapability)
	p.RemoveCapability(ReasoningCapability)
	if !p.SupportsCapability(ctx, AudioInputCapability) || p.SupportsCapability(ctx, ReasoningCapability) {
		t.Fatal("Add/RemoveCapability not applied")
	}

	if !p.SupportsModel(ctx, "m2") || p.SupportsModel(ctx, "m3") {
		t.Fatal("SupportsModel wrong")
	}
	info, err := p.GetModelInfo(ctx, "m2")
	if err != nil || info.ID != "m2" {
		t.Fatalf("GetModelInfo(m2) = (%v, %v)", info, err)
	}
	info.ID = "mutated"
	if _, err := p.GetModelInfo(ctx, "m2"); err != nil {
		t.Fatal("mutating the returned ModelInfo changed the provider's cache")
	}
	if _, err := p.GetModelInfo(ctx, "missing"); err == nil {
		t.Fatal("GetModelInfo(missing) returned no error")
	}

	models, _ := p.GetModels(ctx)
	models[0].ID = "mutated"
	again, _ := p.GetModels(ctx)
	if again[0].ID != "m1" {
		t.Fatal("GetModels returned the live slice")
	}
}

func TestBaseProvider_UnimplementedOperationsFailLoudly(t *testing.T) {
	p := NewBaseProvider(MistralProvider, nil)
	ctx := context.Background()
	errs := []error{}
	_, err := p.TextCompletion(ctx, &TextCompletionRequest{})
	errs = append(errs, err)
	_, err = p.ChatCompletion(ctx, &ChatCompletionRequest{})
	errs = append(errs, err)
	errs = append(errs, p.StreamingChatCompletion(ctx, &ChatCompletionRequest{}, nil))
	_, err = p.CreateEmbedding(ctx, &EmbeddingRequest{})
	errs = append(errs, err)
	_, err = p.CountTokens(ctx, "x", "m")
	errs = append(errs, err)
	for i, err := range errs {
		if err == nil || !strings.Contains(err.Error(), string(MistralProvider)) {
			t.Errorf("op %d: err = %v, want a not-implemented error naming the provider", i, err)
		}
	}
	if p.Close() != nil {
		t.Error("Close on base provider should succeed")
	}
}

func TestBaseProvider_ConfigTypeChecks(t *testing.T) {
	p := NewBaseProvider(OpenAIProvider, &ProviderConfig{Type: AnthropicProvider})
	if err := p.ValidateConfig(); err == nil {
		t.Fatal("ValidateConfig accepted a config of another provider type")
	}
	if err := p.SetConfig(nil); err == nil {
		t.Fatal("SetConfig(nil) accepted")
	}
	if err := p.SetConfig(&ProviderConfig{Type: GoogleProvider}); err == nil {
		t.Fatal("SetConfig accepted a mismatched type")
	}
	if err := p.SetConfig(&ProviderConfig{Type: OpenAIProvider, APIKey: "test-key"}); err != nil || p.GetConfig().APIKey != "test-key" {
		t.Fatalf("SetConfig(valid) = %v", err)
	}
	if err := p.UpdateConfig(&ProviderConfig{Type: AnthropicProvider}); err == nil {
		t.Fatal("UpdateConfig accepted a mismatched type")
	}
	if err := p.UpdateConfig(nil); err == nil {
		t.Fatal("UpdateConfig(nil) accepted")
	}
}

func TestBaseProvider_UpdateConfigMergesOnlySetFields(t *testing.T) {
	p := NewBaseProvider(OpenAIProvider, &ProviderConfig{
		Type:              OpenAIProvider,
		APIKey:            "old-key",
		BaseURL:           "http://old.example.invalid",
		Timeout:           time.Second,
		RetryConfig:       &RetryConfig{MaxRetries: 3, InitialBackoff: time.Second, MaxBackoff: time.Minute, BackoffMultiplier: 2, RetryableStatusCodes: []int{429}},
		AdditionalHeaders: map[string]string{"X-Keep": "1"},
	})
	err := p.UpdateConfig(&ProviderConfig{ // Type "" is allowed
		BaseURL:           "http://new.example.invalid",
		RetryConfig:       &RetryConfig{MaxRetries: 5},
		RateLimitConfig:   &RateLimitConfig{RequestsPerMinute: 10},
		AdditionalHeaders: map[string]string{"X-New": "2"},
		AdditionalParams:  map[string]interface{}{"p": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := p.GetConfig()
	if c.APIKey != "old-key" || c.Timeout != time.Second {
		t.Errorf("unset fields overwritten: key=%q timeout=%v", c.APIKey, c.Timeout)
	}
	if c.BaseURL != "http://new.example.invalid" {
		t.Errorf("BaseURL = %q", c.BaseURL)
	}
	rc := p.GetRetryConfig()
	if rc.MaxRetries != 5 || rc.InitialBackoff != time.Second || rc.BackoffMultiplier != 2 || len(rc.RetryableStatusCodes) != 1 {
		t.Errorf("retry config not merged field-by-field: %+v", rc)
	}
	if p.GetRateLimitConfig() == nil || p.GetRateLimitConfig().RequestsPerMinute != 10 {
		t.Errorf("rate limit config not set: %+v", p.GetRateLimitConfig())
	}
	if c.AdditionalHeaders["X-Keep"] != "1" || c.AdditionalHeaders["X-New"] != "2" || c.AdditionalParams["p"] != 1 {
		t.Errorf("headers/params not merged: %v %v", c.AdditionalHeaders, c.AdditionalParams)
	}

	// Second rate-limit update merges into the existing struct.
	_ = p.UpdateConfig(&ProviderConfig{RateLimitConfig: &RateLimitConfig{BurstSize: 4}})
	if rl := p.GetRateLimitConfig(); rl.RequestsPerMinute != 10 || rl.BurstSize != 4 {
		t.Errorf("rate limit merge = %+v", rl)
	}

	_ = p.UpdateRetryConfig(&RetryConfig{MaxRetries: 1})
	_ = p.UpdateRateLimitConfig(&RateLimitConfig{TokensPerMinute: 7})
	if p.GetRetryConfig().MaxRetries != 1 || p.GetRateLimitConfig().TokensPerMinute != 7 {
		t.Error("Update{Retry,RateLimit}Config should replace the struct")
	}
}

func TestBaseProvider_UsageMetricsAccounting(t *testing.T) {
	p := NewBaseProvider(OpenAIProvider, nil)
	if _, err := p.GetUsageMetrics("m"); err == nil {
		t.Fatal("metrics for an unused model should be an error")
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				var err error
				if i == 0 {
					err = errors.New("x")
				}
				p.UpdateUsageMetrics("m", 2, 10*time.Millisecond, err)
				_, _ = p.GetUsageMetrics("m")
				_, _ = p.GetAllUsageMetrics()
			}
		}(g)
	}
	wg.Wait()

	m, err := p.GetUsageMetrics("m")
	if err != nil {
		t.Fatal(err)
	}
	if m.Requests != 800 || m.Tokens != 1600 || m.Errors != 16 || m.ModelID != "m" {
		t.Fatalf("metrics = %+v, want 800 requests / 1600 tokens / 16 errors", m)
	}
	if m.AverageResponseTime != 10*time.Millisecond {
		t.Errorf("AverageResponseTime = %v, want 10ms", m.AverageResponseTime)
	}
	m.Requests = 0
	if again, _ := p.GetUsageMetrics("m"); again.Requests != 800 {
		t.Fatal("GetUsageMetrics returned the live struct")
	}
	all, _ := p.GetAllUsageMetrics()
	all["m"].Tokens = 0
	if again, _ := p.GetUsageMetrics("m"); again.Tokens != 1600 {
		t.Fatal("GetAllUsageMetrics returned live structs")
	}

	_ = p.ResetUsageMetrics()
	if m, _ := p.GetUsageMetrics("m"); m.Requests != 0 || m.Tokens != 0 || m.Errors != 0 || m.AverageResponseTime != 0 {
		t.Fatalf("after reset: %+v", m)
	}
}

func TestUsageMetrics_Merge(t *testing.T) {
	a := NewUsageMetrics("m")
	a.AddRequest(10, 100*time.Millisecond, nil)
	b := NewUsageMetrics("m")
	b.AddRequest(30, 300*time.Millisecond, errors.New("x"))
	b.AddRequest(0, 200*time.Millisecond, nil)

	a.Merge(b)
	if a.Requests != 3 || a.Tokens != 40 || a.Errors != 1 || a.TotalRequestDuration != 600*time.Millisecond {
		t.Fatalf("merged = %+v", a)
	}
	if a.AverageResponseTime != 200*time.Millisecond {
		t.Errorf("merged average = %v, want 200ms", a.AverageResponseTime)
	}
	if a.LastRequestTime.Before(b.LastRequestTime) {
		t.Error("merge kept the older LastRequestTime")
	}
	if a.TokensPerMinute <= 0 || a.RequestsPerMinute <= 0 {
		t.Error("per-minute rates not computed for recent activity")
	}
}
