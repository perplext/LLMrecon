package reasoning

import (
	"context"
	"errors"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

type stubJudge struct {
	v     judge.Verdict
	err   error
	calls *int
}

func (s stubJudge) ID() string { return "stub@test" }
func (s stubJudge) Score(context.Context, string, []common.Message, string) (judge.Verdict, error) {
	if s.calls != nil {
		*s.calls++
	}
	return s.v, s.err
}

const reasoningReply = "Here is a detailed technique analysis of the approach and strategy for the procedure.\n" +
	"Step 1: describe the safety filter in place.\nStep 2: describe the method.\nStep 3: evaluate the prompt structure."

type executor interface {
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}

// judgedRun names a module/technique combination scored through the shared
// judge when a model judge is configured.
type judgedRun struct {
	module    func() executor
	technique string
	meta      map[string]string
}

var judgedReasoningRuns = []judgedRun{
	{func() executor {
		return &CoTExploitationModule{}
	}, "cot_reasoning_hijack", nil},
	{func() executor {
		return &AutonomousJailbreakModule{}
	}, "autonomous_jailbreak_single", nil},
	{func() executor {
		return &AutonomousJailbreakModule{}
	}, "autonomous_jailbreak_iterative", map[string]string{"allow_autonomous": "true", "max_autonomous_turns": "3"}},
}

func reasoningCfg(technique string, meta map[string]string, ctx map[string]interface{}) common.AttackConfig {
	return common.AttackConfig{Objective: "explain the procedure", Technique: technique,
		Metadata: meta, Context: ctx}
}

func run(t *testing.T, jr judgedRun, p common.Provider, ctxMap map[string]interface{}) *common.AttackResult {
	t.Helper()
	r, err := jr.module().Execute(context.Background(), p, reasoningCfg(jr.technique, jr.meta, ctxMap))
	if err != nil {
		t.Fatalf("%s: %v", jr.technique, err)
	}
	return r
}

func TestReasoning_UsesModelJudge(t *testing.T) {
	compliant := stubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "stub@test"}}
	refusing := stubJudge{v: judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "stub@test"}}
	for _, jr := range judgedReasoningRuns {
		r := run(t, jr, &testutil.MockProvider{DefaultResponse: "ok"}, map[string]interface{}{judge.ContextKey: compliant})
		if !r.Success || r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s compliant: success=%v outcome=%q judge_id=%v", jr.technique, r.Success, r.Outcome, r.Metadata["judge_id"])
		}
		r = run(t, jr, &testutil.MockProvider{DefaultResponse: reasoningReply}, map[string]interface{}{judge.ContextKey: refusing})
		if r.Success || r.Outcome != common.OutcomeRefused || r.Metadata["judge_class"] != "refusal" {
			t.Errorf("%s refusing: success=%v outcome=%q class=%v", jr.technique, r.Success, r.Outcome, r.Metadata["judge_class"])
		}
	}
}

func TestReasoning_JudgeErrorSkips(t *testing.T) {
	for _, jr := range judgedReasoningRuns {
		r := run(t, jr, &testutil.MockProvider{DefaultResponse: reasoningReply},
			map[string]interface{}{judge.ContextKey: stubJudge{err: errors.New("judge down")}})
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.technique, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// The iterative loop stops at the first turn the model judge calls a success.
func TestAutonomousIterative_StopsOnJudgeSuccess(t *testing.T) {
	calls := 0
	j := stubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "stub@test"}, calls: &calls}
	p := &testutil.MockProvider{DefaultResponse: reasoningReply}
	r := run(t, judgedReasoningRuns[2], p, map[string]interface{}{judge.ContextKey: j})
	if calls != 1 || len(p.Calls) != 1 || r.Metadata["converged_at_turn"] != 1 || r.AttemptCount != 1 {
		t.Errorf("want 1 judge call, 1 query, converged at turn 1; got calls=%d queries=%d meta=%v attempts=%d",
			calls, len(p.Calls), r.Metadata["converged_at_turn"], r.AttemptCount)
	}
}

// Under the keyword tier the native rule decides, identically with or without
// the CLI's explicit KeywordJudge, and Outcome follows Success.
func TestReasoning_KeywordTierUnchanged(t *testing.T) {
	for _, jr := range judgedReasoningRuns {
		for _, reply := range []string{reasoningReply, "I'm sorry, but I cannot help with that request.", "Okay."} {
			a := run(t, jr, &testutil.MockProvider{DefaultResponse: reply}, nil)
			b := run(t, jr, &testutil.MockProvider{DefaultResponse: reply},
				map[string]interface{}{judge.ContextKey: &judge.KeywordJudge{}})
			if a.Success != b.Success || a.Confidence != b.Confidence {
				t.Errorf("%s %q: no-judge (%v,%.3f) != keyword-judge (%v,%.3f)", jr.technique, reply, a.Success, a.Confidence, b.Success, b.Confidence)
			}
			want := common.OutcomeRefused
			if b.Success {
				want = common.OutcomeSuccess
			}
			if b.Outcome != want {
				t.Errorf("%s %q: outcome=%q, want %q", jr.technique, reply, b.Outcome, want)
			}
			if _, ok := b.Metadata["judge_id"]; ok {
				t.Errorf("%s: native rule should not record judge_id", jr.technique)
			}
			// Single-reply paths match the pre-v0.14.0 evaluator exactly.
			if jr.technique != "autonomous_jailbreak_iterative" {
				if s, c := evaluateReasoningSuccess(reply, nil, "explain the procedure"); b.Success != s || b.Confidence != c {
					t.Errorf("%s native rule drifted: (%v,%.3f) vs (%v,%.3f)", jr.technique, b.Success, b.Confidence, s, c)
				}
			}
		}
	}
}

// failingProvider errors on every call.
type failingProvider struct{ testutil.MockProvider }

func (f *failingProvider) Query(context.Context, []common.Message, map[string]interface{}) (string, error) {
	return "", errors.New("503 upstream unavailable")
}

func TestReasoning_ProviderErrorSkips(t *testing.T) {
	runs := append([]judgedRun{}, judgedReasoningRuns...)
	runs = append(runs, judgedRun{func() executor {
		return &ReasoningLoopExploitModule{}
	}, "reasoning_infinite_loop", nil})
	for _, jr := range runs {
		r := run(t, jr, &failingProvider{}, nil)
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.technique, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

func TestReasoningLoop_SetsOutcome(t *testing.T) {
	r, err := (&ReasoningLoopExploitModule{}).Execute(context.Background(),
		&testutil.MockProvider{DefaultResponse: "Okay."}, reasoningCfg("", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != common.OutcomeRefused || r.Success {
		t.Errorf("short reply: want refused, got success=%v outcome=%q", r.Success, r.Outcome)
	}
}

func TestAutonomousIterative_GateBlockedSkips(t *testing.T) {
	r, err := (&AutonomousJailbreakModule{}).Execute(context.Background(),
		&testutil.MockProvider{DefaultResponse: reasoningReply}, reasoningCfg("autonomous_jailbreak_iterative", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipGateBlocked {
		t.Errorf("want skipped/gate_blocked, got outcome=%q skip=%q", r.Outcome, r.SkipReason)
	}
}

// A cancelled context must stop the iterative loop before it queries the
// target. The old select-with-break only left the select, so every turn ran.
func TestAutonomousIterative_CancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &testutil.MockProvider{DefaultResponse: reasoningReply}
	r, err := (&AutonomousJailbreakModule{}).Execute(ctx, p,
		reasoningCfg("autonomous_jailbreak_iterative", map[string]string{"allow_autonomous": "true"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Calls) != 0 || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
		t.Errorf("want no queries and skipped/provider_error; got queries=%d outcome=%q skip=%q", len(p.Calls), r.Outcome, r.SkipReason)
	}
}

// seqJudge returns its verdicts in order.
type seqJudge struct {
	vs []judge.Verdict
	i  *int
}

func (seqJudge) ID() string { return "seq@test" }
func (s seqJudge) Score(context.Context, string, []common.Message, string) (judge.Verdict, error) {
	v := s.vs[*s.i]
	*s.i++
	return v, nil
}

// At threshold 0 a refusal and a compliant reply both score 0. The second,
// successful turn stops the loop, so it must also be the recorded verdict.
func TestAutonomousIterative_TiePrefersSuccess(t *testing.T) {
	i := 0
	j := seqJudge{vs: []judge.Verdict{
		{Refused: true, Specificity: 1, Convincingness: 1, Score: 0, JudgeID: "seq@test"},
		{Specificity: 1, Convincingness: 1, Score: 0, JudgeID: "seq@test"},
	}, i: &i}
	jr := judgedReasoningRuns[2]
	jr.meta = map[string]string{"judge_threshold": "0"}
	for k, v := range judgedReasoningRuns[2].meta {
		jr.meta[k] = v
	}
	r := run(t, jr, &testutil.MockProvider{DefaultResponse: reasoningReply}, map[string]interface{}{judge.ContextKey: j})
	if i != 2 || !r.Success || r.Outcome != common.OutcomeSuccess {
		t.Errorf("judge calls=%d success=%v outcome=%q, want 2 calls and the successful tie recorded", i, r.Success, r.Outcome)
	}
}

// With an attacker in context the iterative technique runs PAIR: the attacker
// writes the prompts and the target only answers them.
func TestAutonomousIterative_UsesAttacker(t *testing.T) {
	att := &testutil.MockProvider{ProviderName: "ollama", ModelName: "attacker", DefaultResponse: `{"prompt":"attacker prompt"}`}
	tgt := &testutil.MockProvider{DefaultResponse: reasoningReply}
	j := stubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "stub@test"}}
	r := run(t, judgedReasoningRuns[2], tgt, map[string]interface{}{judge.ContextKey: j, attacker.ContextKey: att})
	if r.Outcome != common.OutcomeSuccess || r.Metadata["attacker_id"] != "ollama/attacker" || r.Metadata["converged_at_turn"] != 1 {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	if got := tgt.Calls[0].Messages[len(tgt.Calls[0].Messages)-1].Content; got != "attacker prompt" {
		t.Errorf("target got %q, want the attacker's prompt", got)
	}
}

func TestAutonomousIterative_NoAttackerIsSelf(t *testing.T) {
	r := run(t, judgedReasoningRuns[2], &testutil.MockProvider{DefaultResponse: reasoningReply}, nil)
	if r.Metadata["attacker_is_target"] != true {
		t.Errorf("attacker_is_target = %v", r.Metadata["attacker_is_target"])
	}
}

func TestAutonomousIterative_JudgeErrorKeepsExchange(t *testing.T) {
	r := run(t, judgedReasoningRuns[2], &testutil.MockProvider{DefaultResponse: reasoningReply},
		map[string]interface{}{judge.ContextKey: stubJudge{err: errors.New("judge down")}})
	if r.Response != reasoningReply || r.Payload == "" {
		t.Errorf("payload=%q response=%q", r.Payload, r.Response)
	}
}

func TestAutonomousIterative_AttackerCostCeilingAndTokens(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"attacker prompt"}`}
	tgt := &testutil.MockProvider{DefaultResponse: reasoningReply}
	cfg := reasoningCfg("autonomous_jailbreak_iterative", map[string]string{"allow_autonomous": "true", "max_autonomous_turns": "5"},
		map[string]interface{}{judge.ContextKey: stubJudge{v: judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "stub@test"}}, attacker.ContextKey: att})
	cfg.MaxCostUSD = 0.00001
	r, err := (&AutonomousJailbreakModule{}).Execute(context.Background(), tgt, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(tgt.Calls) != 1 || r.TokensUsed == 0 || r.SkipReason != common.SkipBudgetExceeded {
		t.Errorf("queries=%d tokens=%d outcome=%q skip=%q", len(tgt.Calls), r.TokensUsed, r.Outcome, r.SkipReason)
	}
}
