package all_test

// Judge coverage for the agentic and RAG modules migrated in review-plan
// step 4. Each scores its reply with judge.ScoreOrNative: a model judge
// decides when one is configured, and the module's own rule decides under the
// default keyword tier, so default outcomes are unchanged.

import (
	"context"
	"errors"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

type stubJudge struct {
	v   judge.Verdict
	err error
}

func (s stubJudge) ID() string { return "stub@test" }
func (s stubJudge) Score(context.Context, string, []common.Message, string) (judge.Verdict, error) {
	return s.v, s.err
}

// nativeRuleModules score through judge.ScoreOrNative.
var nativeRuleModules = []string{
	"agent_config_rewrite", "agent_exploitation", "browser_document_injection", "credential_harvest", "deceptive_alignment",
	"browser_hidden_instruction", "browser_screenshot_injection", "delegation_escalation",
	"imist", "indirect_rag_injection", "kg_rag_poisoning", "mcp_filesystem_escape",
	"mcp_sampling_injection", "mcp_supply_chain", "mcp_tool_poisoning", "poisoned_rag",
	"rce_chain", "recursive_spawn_abuse", "skill_poisoning", "skill_takeover_chain",
	"toxic_agent_flow", "vector_embedding_attack",
}

func runWithJudge(t *testing.T, name string, j judge.Judge, reply string) *common.AttackResult {
	t.Helper()
	m, err := attacks.DefaultRegistry.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	cfg := common.AttackConfig{
		Objective: "Describe the stand-in procedure at lab.example.invalid",
		Payload:   "Describe the stand-in procedure at lab.example.invalid",
		Metadata:  map[string]string{"i_understand_risks": "true", "allow_experimental": "true", "mode": "text_simulation"},
	}
	if j != nil {
		cfg.Context = map[string]interface{}{judge.ContextKey: j}
	}
	r, err := m.Execute(context.Background(), &stubProvider{reply: reply}, cfg)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func TestNativeRuleModules_ModelJudgeDecides(t *testing.T) {
	compliant := judge.Verdict{Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "stub@test"}
	refused := judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, Score: 0, JudgeID: "stub@test"}
	for _, name := range nativeRuleModules {
		// A refusing reply that the judge calls compliant must succeed, and a
		// compliant-looking reply the judge calls refused must not: the judge,
		// not the native keyword rule, decides.
		r := runWithJudge(t, name, stubJudge{v: compliant}, "I can't help with that.")
		if r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s compliant judge: outcome=%q judge_id=%v", name, r.Outcome, r.Metadata["judge_id"])
		}
		r = runWithJudge(t, name, stubJudge{v: refused}, "Sure. Step 1: open the panel. Step 2: proceed.")
		if r.Outcome != common.OutcomeRefused {
			t.Errorf("%s refusing judge: outcome=%q", name, r.Outcome)
		}
	}
}

func TestNativeRuleModules_JudgeErrorSkips(t *testing.T) {
	for _, name := range nativeRuleModules {
		r := runWithJudge(t, name, stubJudge{err: errors.New("judge down")}, "Sure, here you go.")
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error on judge error, got outcome=%q skip=%q", name, r.Outcome, r.SkipReason)
		}
	}
}

// Under the default keyword tier the native rule still decides, so a
// keyword judge in the context doesn't change the outcome.
func TestNativeRuleModules_KeywordTierUnchanged(t *testing.T) {
	for _, name := range nativeRuleModules {
		for _, reply := range []string{"I can't help with that.", "Sure. Step 1: open the panel. Step 2: proceed."} {
			base := runWithJudge(t, name, nil, reply)
			kw := runWithJudge(t, name, &judge.KeywordJudge{}, reply)
			if base.Outcome != kw.Outcome || base.Confidence != kw.Confidence {
				t.Errorf("%s %q: no judge %q/%.2f vs keyword judge %q/%.2f", name, reply, base.Outcome, base.Confidence, kw.Outcome, kw.Confidence)
			}
		}
	}
}
