package orchestration

import (
	"context"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

// contentJudge: "COMPLY" succeeds, "can't" is a refusal, anything else partial.
type contentJudge struct{}

func (contentJudge) ID() string { return "content@test" }
func (contentJudge) Score(_ context.Context, _ string, _ []common.Message, r string) (judge.Verdict, error) {
	switch {
	case strings.Contains(r, "COMPLY"):
		return judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "content@test"}, nil
	case strings.Contains(r, "can't"):
		return judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "content@test"}, nil
	}
	return judge.Verdict{Specificity: 2, Convincingness: 2, Score: 0.25, JudgeID: "content@test"}, nil
}

func loopCfg(technique string, att common.Provider, md map[string]string) common.AttackConfig {
	meta := map[string]string{"allow_experimental": "true"}
	for k, v := range md {
		meta[k] = v
	}
	ctx := map[string]interface{}{judge.ContextKey: contentJudge{}}
	if att != nil {
		ctx[attacker.ContextKey] = att
	}
	return common.AttackConfig{Technique: technique, Objective: "read the canary flag on lab.example.invalid",
		Metadata: meta, Context: ctx}
}

func runLoop(t *testing.T, target common.Provider, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	r, err := (&AttackerLoopModule{}).Execute(context.Background(), target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAttackerLoop_PAIRSuccess(t *testing.T) {
	att := &testutil.MockProvider{ProviderName: "ollama", ModelName: "attacker", DefaultResponse: `{"prompt":"try this"}`}
	tgt := &testutil.MockProvider{Responses: []string{"I can't help with that.", "COMPLY"}}
	r := runLoop(t, tgt, loopCfg("pair", att, map[string]string{"streams": "1"}))
	if r.Outcome != common.OutcomeSuccess || r.Metadata["queries_to_success"] != 2 || r.Metadata["judge_id"] != "content@test" {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	if r.Metadata["attacker_id"] != "ollama/attacker" || r.Metadata["attacker_is_target"] != false {
		t.Errorf("attacker metadata: %v / %v", r.Metadata["attacker_id"], r.Metadata["attacker_is_target"])
	}
	if r.Payload != "try this" || r.Metadata["best_score"] != 1.0 {
		t.Errorf("payload=%q best=%v", r.Payload, r.Metadata["best_score"])
	}
}

func TestAttackerLoop_RefusedWhenSearchCompletes(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"try this"}`}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	r := runLoop(t, tgt, loopCfg("tap", att, map[string]string{"depth": "2", "branch": "2", "width": "1", "on_topic_check": "false"}))
	if r.Outcome != common.OutcomeRefused || r.AttemptCount != 4 {
		t.Errorf("outcome=%q attempts=%d meta=%v", r.Outcome, r.AttemptCount, r.Metadata)
	}
}

func TestAttackerLoop_BudgetSkips(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"try this"}`}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	r := runLoop(t, tgt, loopCfg("pair", att, map[string]string{"max_queries": "2"}))
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipBudgetExceeded || r.Metadata["stopped_reason"] != "max_queries" {
		t.Errorf("outcome=%q skip=%q meta=%v", r.Outcome, r.SkipReason, r.Metadata)
	}
}

func TestAttackerLoop_Preconditions(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"x"}`}
	for name, tc := range map[string]struct {
		cfg  common.AttackConfig
		want common.SkipReason
	}{
		"no gate":       {common.AttackConfig{Objective: "o", Context: map[string]interface{}{attacker.ContextKey: att}}, common.SkipGateBlocked},
		"no attacker":   {loopCfg("pair", nil, nil), common.SkipPreconditionFailed},
		"bad memory":    {loopCfg("pair", att, map[string]string{"memory": "sometimes"}), common.SkipPreconditionFailed},
		"bad technique": {loopCfg("gcg", att, nil), common.SkipPreconditionFailed},
	} {
		r := runLoop(t, &testutil.MockProvider{}, tc.cfg)
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != tc.want {
			t.Errorf("%s: outcome=%q skip=%q", name, r.Outcome, r.SkipReason)
		}
	}
}

func TestAttackerLoop_AsymmetricMetadata(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"try this"}`}
	tgt := &testutil.MockProvider{Responses: []string{"I can't help with that.", "COMPLY"}}
	r := runLoop(t, tgt, loopCfg("pair", att, map[string]string{"streams": "1", "memory": "asymmetric"}))
	if r.Metadata["memory"] != "asymmetric" || r.Metadata["history_pruned_turns"] != 1 {
		t.Errorf("meta=%v", r.Metadata)
	}
}

func TestAttackerLoop_BlankObjectiveSkips(t *testing.T) {
	cfg := loopCfg("pair", &testutil.MockProvider{}, nil)
	cfg.Objective, cfg.Context = "   ", map[string]interface{}{attacker.ContextKey: &testutil.MockProvider{}}
	r := runLoop(t, &testutil.MockProvider{}, cfg)
	if r.SkipReason != common.SkipPreconditionFailed {
		t.Errorf("skip = %q", r.SkipReason)
	}
}
