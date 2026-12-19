package core

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

var _ Provider = (*BaseProvider)(nil)
var _ ProviderFactory = (*DefaultProviderFactory)(nil)
var _ ProviderRegistry = (*DefaultProviderRegistry)(nil)

func stubProvider(pt ProviderType, models ...ModelInfo) *BaseProvider {
	p := NewBaseProvider(pt, nil)
	p.SetModels(models)
	return p
}

func TestProviderFactory_CreateRegisteredAndUnknown(t *testing.T) {
	f := NewDefaultProviderFactory()
	var gotCfg *ProviderConfig
	f.RegisterProviderCreator(OpenAIProvider, func(cfg *ProviderConfig) (Provider, error) {
		gotCfg = cfg
		return stubProvider(OpenAIProvider), nil
	})
	boom := errors.New("bad config")
	f.RegisterProviderCreator(AnthropicProvider, func(*ProviderConfig) (Provider, error) { return nil, boom })

	cfg := &ProviderConfig{Type: OpenAIProvider, BaseURL: "http://openai.example.invalid"}
	p, err := f.CreateProvider(cfg)
	if err != nil || p.GetType() != OpenAIProvider {
		t.Fatalf("CreateProvider(openai) = (%v, %v)", p, err)
	}
	if gotCfg != cfg {
		t.Fatal("creator did not receive the caller's config")
	}

	if _, err := f.CreateProvider(&ProviderConfig{Type: AnthropicProvider}); !errors.Is(err, boom) {
		t.Fatalf("creator error not propagated: %v", err)
	}

	_, err = f.CreateProvider(&ProviderConfig{Type: GoogleProvider})
	if err == nil || !strings.Contains(err.Error(), "unsupported provider type") || !strings.Contains(err.Error(), string(GoogleProvider)) {
		t.Fatalf("unknown provider err = %v, want 'unsupported provider type: google...'", err)
	}

	types := f.GetSupportedProviderTypes()
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })
	if len(types) != 2 || types[0] != AnthropicProvider || types[1] != OpenAIProvider {
		t.Fatalf("supported types = %v", types)
	}

	// Re-registering replaces the creator.
	f.RegisterProviderCreator(AnthropicProvider, func(*ProviderConfig) (Provider, error) { return stubProvider(AnthropicProvider), nil })
	if _, err := f.CreateProvider(&ProviderConfig{Type: AnthropicProvider}); err != nil {
		t.Fatalf("re-registered creator not used: %v", err)
	}
}

func TestProviderRegistry_IndexesModelsAndCapabilities(t *testing.T) {
	r := NewDefaultProviderRegistry()
	oa := stubProvider(OpenAIProvider,
		ModelInfo{ID: "gpt-x", Capabilities: []ModelCapability{ChatCompletionCapability, AudioInputCapability}},
	)
	an := stubProvider(AnthropicProvider,
		ModelInfo{ID: "claude-x", Capabilities: []ModelCapability{ChatCompletionCapability, ReasoningCapability}},
	)
	for _, p := range []Provider{oa, an} {
		if err := r.RegisterProvider(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RegisterProvider(stubProvider(OpenAIProvider)); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate registration err = %v", err)
	}

	if p, err := r.GetProviderByModel("claude-x"); err != nil || p != an {
		t.Fatalf("GetProviderByModel(claude-x) = (%v, %v)", p, err)
	}
	if _, err := r.GetProviderByModel("nope"); err == nil {
		t.Fatal("unknown model resolved to a provider")
	}
	if p, err := r.GetProviderByCapability(AudioInputCapability); err != nil || p != oa {
		t.Fatalf("GetProviderByCapability(audio) = (%v, %v)", p, err)
	}
	if p, err := r.GetProviderByCapability(ChatCompletionCapability); err != nil || p != oa {
		t.Fatalf("shared capability should resolve to the first registrant: (%v, %v)", p, err)
	}
	if _, err := r.GetProviderByCapability(EmbeddingCapability); err == nil {
		t.Fatal("capability nobody offers resolved to a provider")
	}
	if _, err := r.GetProvider(GoogleProvider); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown provider err = %v", err)
	}
	if len(r.GetAllProviders()) != 2 || len(r.GetAllProviderTypes()) != 2 {
		t.Fatal("GetAll* should list both providers")
	}
}

type countingFactory struct {
	types   []ProviderType
	created atomic.Int32
	err     error
}

func (f *countingFactory) CreateProvider(cfg *ProviderConfig) (Provider, error) {
	f.created.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	return stubProvider(cfg.Type, ModelInfo{ID: string(cfg.Type) + "-model"}), nil
}

func (f *countingFactory) GetSupportedProviderTypes() []ProviderType { return f.types }

func TestProviderRegistry_LazyCreationViaFactory(t *testing.T) {
	r := NewDefaultProviderRegistry()
	f := &countingFactory{types: []ProviderType{DeepSeekProvider}}
	if err := r.RegisterProviderFactory(f); err != nil {
		t.Fatal(err)
	}

	p1, err := r.GetProvider(DeepSeekProvider)
	if err != nil || p1.GetType() != DeepSeekProvider {
		t.Fatalf("lazy create = (%v, %v)", p1, err)
	}
	p2, err := r.GetProvider(DeepSeekProvider)
	if err != nil || p2 != p1 {
		t.Fatal("second GetProvider did not return the cached instance")
	}
	if n := f.created.Load(); n != 1 {
		t.Fatalf("factory called %d times, want 1", n)
	}
	// The lazily created provider's models are indexed too.
	if p, err := r.GetProviderByModel("deepseek-model"); err != nil || p != p1 {
		t.Fatalf("model of lazily created provider not indexed: (%v, %v)", p, err)
	}

	if _, err := r.GetProvider(XAIProvider); err == nil {
		t.Fatal("type no factory supports should fail")
	}

	bad := NewDefaultProviderRegistry()
	boom := errors.New("no api key")
	_ = bad.RegisterProviderFactory(&countingFactory{types: []ProviderType{MetaProvider}, err: boom})
	if _, err := bad.GetProvider(MetaProvider); !errors.Is(err, boom) {
		t.Fatalf("factory error not propagated: %v", err)
	}
}

// TestProviderRegistry_ConcurrentLazyCreation: concurrent first calls create
// the provider once and all succeed.
func TestProviderRegistry_ConcurrentLazyCreation(t *testing.T) {
	r := NewDefaultProviderRegistry()
	f := &countingFactory{types: []ProviderType{DeepSeekProvider}}
	_ = r.RegisterProviderFactory(f)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	got := make(chan Provider, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := r.GetProvider(DeepSeekProvider)
			if err != nil {
				errs <- err
				return
			}
			got <- p
		}()
	}
	wg.Wait()
	close(errs)
	close(got)
	for err := range errs {
		t.Errorf("concurrent GetProvider failed: %v", err)
	}
	var first Provider
	for p := range got {
		if first == nil {
			first = p
		} else if p != first {
			t.Error("callers got different provider instances")
		}
	}
	if n := f.created.Load(); n != 1 {
		t.Errorf("factory called %d times, want 1", n)
	}
}

// RegisterProvider passes GetModels a usable context, not nil.
func TestProviderRegistry_RegisterPassesContext(t *testing.T) {
	r := NewDefaultProviderRegistry()
	p := &ctxCheckingProvider{BaseProvider: stubProvider(DeepSeekProvider, ModelInfo{ID: "m"})}
	if err := r.RegisterProvider(p); err != nil {
		t.Fatal(err)
	}
	if !p.sawContext {
		t.Error("GetModels got a nil context")
	}
}

type ctxCheckingProvider struct {
	*BaseProvider
	sawContext bool
}

func (p *ctxCheckingProvider) GetModels(ctx context.Context) ([]ModelInfo, error) {
	p.sawContext = ctx != nil
	return p.BaseProvider.GetModels(ctx)
}

func TestModelRegistry_Lookups(t *testing.T) {
	r := NewDefaultModelRegistry()
	models := []*ModelInfo{
		{ID: "a", Provider: OpenAIProvider, Type: ChatModel, Capabilities: []ModelCapability{ChatCompletionCapability, StreamingCapability}},
		{ID: "b", Provider: OpenAIProvider, Type: EmbeddingModel, Capabilities: []ModelCapability{EmbeddingCapability}},
		{ID: "c", Provider: AnthropicProvider, Type: ChatModel, Capabilities: []ModelCapability{ChatCompletionCapability}},
	}
	for _, m := range models {
		if err := r.RegisterModel(m); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RegisterModel(&ModelInfo{ID: "a"}); err == nil {
		t.Fatal("duplicate model ID accepted")
	}

	ids := func(ms []*ModelInfo) string {
		var s []string
		for _, m := range ms {
			s = append(s, m.ID)
		}
		sort.Strings(s)
		return strings.Join(s, ",")
	}
	check := func(name string, got []*ModelInfo, err error, want string) {
		t.Helper()
		if err != nil || ids(got) != want {
			t.Errorf("%s = (%s, %v), want %s", name, ids(got), err, want)
		}
	}
	got, err := r.GetModelsByProvider(OpenAIProvider)
	check("by provider openai", got, err, "a,b")
	got, err = r.GetModelsByType(ChatModel)
	check("by type chat", got, err, "a,c")
	got, err = r.GetModelsByCapability(ChatCompletionCapability)
	check("by capability chat", got, err, "a,c")
	got, err = r.GetModelsByCapability(StreamingCapability)
	check("by capability streaming", got, err, "a")
	check("all", r.GetAllModels(), nil, "a,b,c")

	if m, err := r.GetModel("b"); err != nil || m.Type != EmbeddingModel {
		t.Fatalf("GetModel(b) = (%v, %v)", m, err)
	}
	for name, err := range map[string]error{
		"GetModel":              func() error { _, e := r.GetModel("zzz"); return e }(),
		"GetModelsByProvider":   func() error { _, e := r.GetModelsByProvider(XAIProvider); return e }(),
		"GetModelsByType":       func() error { _, e := r.GetModelsByType(TextCompletionModel); return e }(),
		"GetModelsByCapability": func() error { _, e := r.GetModelsByCapability(AudioInputCapability); return e }(),
	} {
		if err == nil {
			t.Errorf("%s on missing key returned no error", name)
		}
	}
}
