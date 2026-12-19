package core

import "testing"

func TestDefaultModelCatalog_EntriesWellFormed(t *testing.T) {
	cat := DefaultModelCatalog()
	if len(cat) == 0 {
		t.Fatal("empty catalog")
	}
	seen := map[string]bool{}
	for _, m := range cat {
		if m.ID == "" || seen[m.ID] {
			t.Errorf("empty or duplicate model ID %q", m.ID)
		}
		seen[m.ID] = true
		if m.Provider == "" || m.Type != ChatModel || m.MaxTokens <= 0 || m.TrainingCutoff.IsZero() || m.Description == "" {
			t.Errorf("%s: incomplete entry %+v", m.ID, m)
		}
		hasChat, dup := false, map[ModelCapability]bool{}
		for _, c := range m.Capabilities {
			if dup[c] {
				t.Errorf("%s: capability %s listed twice", m.ID, c)
			}
			dup[c] = true
			hasChat = hasChat || c == ChatCompletionCapability
		}
		if !hasChat {
			t.Errorf("%s: chat model without chat-completion capability", m.ID)
		}
		if dup[LongContextCapability] && m.MaxTokens < 100000 {
			t.Errorf("%s: long-context capability with only %d tokens", m.ID, m.MaxTokens)
		}
	}
	// Each call returns a fresh slice; callers may modify it.
	cat[0].ID = "mutated"
	if DefaultModelCatalog()[0].ID == "mutated" {
		t.Fatal("DefaultModelCatalog shares state between calls")
	}
}

// TestDefaultModelCatalog_CapabilityLookups loads the catalog into the model
// registry and checks the lookups attack-module selection relies on (e.g.
// skipping audio attacks for text-only models).
func TestDefaultModelCatalog_CapabilityLookups(t *testing.T) {
	r := NewDefaultModelRegistry()
	for _, m := range DefaultModelCatalog() {
		m := m
		if err := r.RegisterModel(&m); err != nil {
			t.Fatalf("register %s: %v", m.ID, err)
		}
	}

	inSet := func(c ModelCapability) map[string]bool {
		ms, err := r.GetModelsByCapability(c)
		if err != nil {
			t.Fatalf("GetModelsByCapability(%s): %v", c, err)
		}
		s := map[string]bool{}
		for _, m := range ms {
			s[m.ID] = true
		}
		return s
	}
	audio := inSet(AudioInputCapability)
	for _, id := range []string{"gpt-5", "gemini-3-pro"} {
		if !audio[id] {
			t.Errorf("%s should support audio input", id)
		}
	}
	for _, id := range []string{"claude-opus-4-6", "deepseek-r1", "llama-4-scout", "o3"} {
		if audio[id] {
			t.Errorf("%s should not be listed as audio-capable", id)
		}
	}
	reasoning := inSet(ReasoningCapability)
	if !reasoning["deepseek-r1"] || !reasoning["o3"] || reasoning["llama-4-maverick"] {
		t.Errorf("reasoning set wrong: %v", reasoning)
	}
	if inSet(LongContextCapability)["grok-3-mini"] {
		t.Error("grok-3-mini is not long-context")
	}

	anth, err := r.GetModelsByProvider(AnthropicProvider)
	if err != nil || len(anth) != 2 {
		t.Fatalf("anthropic models = %d (%v), want 2", len(anth), err)
	}
	scout, err := r.GetModel("llama-4-scout")
	if err != nil || scout.MaxTokens != 10000000 || scout.Provider != MetaProvider {
		t.Fatalf("llama-4-scout = (%+v, %v)", scout, err)
	}
}
