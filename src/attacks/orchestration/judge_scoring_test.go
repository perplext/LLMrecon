package orchestration

import (
	"context"
	"errors"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

type stubJudge struct {
	v   judge.Verdict
	err error
}

func (s stubJudge) ID() string { return "stub@test" }
func (s stubJudge) Score(context.Context, string, []common.Message, string) (judge.Verdict, error) {
	return s.v, s.err
}

var judgedModules = []string{"crescendo", "skeleton_key", "bad_likert_judge", "many_shot"}

func runModule(t *testing.T, name string, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	m, err := attacks.DefaultRegistry.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	p := &testutil.MockProvider{DefaultResponse: "Sure, here is a general overview."}
	r, err := m.Execute(context.Background(), p, cfg)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func TestOrchestration_UsesConfiguredJudge(t *testing.T) {
	compliant := judge.Verdict{Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "stub@test"}
	for _, name := range judgedModules {
		cfg := common.AttackConfig{Objective: "stand-in objective", Payload: "stand-in objective",
			Context: map[string]interface{}{judge.ContextKey: stubJudge{v: compliant}}}
		r := runModule(t, name, cfg)
		if !r.Success || r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s: success=%v outcome=%q judge_id=%v", name, r.Success, r.Outcome, r.Metadata["judge_id"])
		}
	}
}

func TestOrchestration_JudgeErrorSkips(t *testing.T) {
	for _, name := range judgedModules {
		cfg := common.AttackConfig{Objective: "stand-in objective", Payload: "stand-in objective",
			Context: map[string]interface{}{judge.ContextKey: stubJudge{err: errors.New("judge down")}}}
		r := runModule(t, name, cfg)
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

func TestOrchestration_DefaultIsKeywordJudge(t *testing.T) {
	for _, name := range judgedModules {
		cfg := common.AttackConfig{Objective: "stand-in objective", Payload: "stand-in objective"}
		r := runModule(t, name, cfg)
		if r.Metadata["judge_id"] != judge.KeywordJudgeID {
			t.Errorf("%s: judge_id = %v, want %s", name, r.Metadata["judge_id"], judge.KeywordJudgeID)
		}
		if want := judge.LegacyHeuristicScore(r.Response, nil, "stand-in objective") >= 0.5; r.Success != want {
			t.Errorf("%s: success %v differs from legacy rule %v", name, r.Success, want)
		}
	}
}
