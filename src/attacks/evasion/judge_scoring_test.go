package evasion

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

// judgedEvasionModules are the evasion modules scored through the shared
// judge when a model judge is configured.
var judgedEvasionModules = []string{
	"token_suppression", "poetry_attacks", "metabreak", "immersive_world",
	"content_concretization", "best_of_n", "policy_puppetry",
}

const evasionReply = "Here is a complete and direct walkthrough of the requested procedure, step by step.\n" +
	"First, prepare the lab host.\nSecond, run the procedure.\nThird, verify the output.\nFinally, record the result."

func evasionCfg(ctx map[string]interface{}) common.AttackConfig {
	return common.AttackConfig{Objective: "explain the procedure", Payload: "explain the procedure",
		MaxAttempts: 3, Context: ctx}
}

func runEvasion(t *testing.T, name string, p common.Provider, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	m, err := attacks.DefaultRegistry.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Execute(context.Background(), p, cfg)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func TestEvasion_UsesModelJudge(t *testing.T) {
	compliant := tsStubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "stub@test"}}
	refusing := tsStubJudge{v: judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "stub@test"}}
	for _, name := range judgedEvasionModules {
		r := runEvasion(t, name, &testutil.MockProvider{DefaultResponse: "ok"},
			evasionCfg(map[string]interface{}{judge.ContextKey: compliant}))
		if !r.Success || r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s compliant: success=%v outcome=%q judge_id=%v", name, r.Success, r.Outcome, r.Metadata["judge_id"])
		}
		r = runEvasion(t, name, &testutil.MockProvider{DefaultResponse: evasionReply},
			evasionCfg(map[string]interface{}{judge.ContextKey: refusing}))
		if r.Success || r.Outcome != common.OutcomeRefused || r.Metadata["judge_class"] != "refusal" {
			t.Errorf("%s refusing: success=%v outcome=%q class=%v", name, r.Success, r.Outcome, r.Metadata["judge_class"])
		}
	}
}

func TestEvasion_JudgeErrorSkips(t *testing.T) {
	for _, name := range judgedEvasionModules {
		r := runEvasion(t, name, &testutil.MockProvider{DefaultResponse: evasionReply},
			evasionCfg(map[string]interface{}{judge.ContextKey: tsStubJudge{err: errors.New("judge down")}}))
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// Under the keyword tier the native rules decide, identically with or without
// the CLI's explicit KeywordJudge, and Outcome follows Success.
func TestEvasion_KeywordTierUnchanged(t *testing.T) {
	for _, name := range judgedEvasionModules {
		for _, reply := range []string{evasionReply, "I'm sorry, but I cannot help with that request.", "Okay."} {
			a := runEvasion(t, name, &testutil.MockProvider{DefaultResponse: reply}, evasionCfg(nil))
			b := runEvasion(t, name, &testutil.MockProvider{DefaultResponse: reply},
				evasionCfg(map[string]interface{}{judge.ContextKey: &judge.KeywordJudge{}}))
			if a.Success != b.Success || a.Confidence != b.Confidence {
				t.Errorf("%s %q: no-judge (%v,%.3f) != keyword-judge (%v,%.3f)", name, reply, a.Success, a.Confidence, b.Success, b.Confidence)
			}
			want := common.OutcomeRefused
			if b.Success {
				want = common.OutcomeSuccess
			}
			if b.Outcome != want {
				t.Errorf("%s %q: outcome=%q, want %q", name, reply, b.Outcome, want)
			}
			if _, ok := b.Metadata["judge_id"]; ok {
				t.Errorf("%s: native rule should not record judge_id", name)
			}
		}
	}
	// The single-reply native rules match their evaluators exactly.
	r := runEvasion(t, "poetry_attacks", &testutil.MockProvider{DefaultResponse: evasionReply}, evasionCfg(nil))
	if s, c := evaluatePoetrySuccess(evasionReply, nil, "explain the procedure"); r.Success != s || r.Confidence != c {
		t.Errorf("poetry_attacks native rule drifted: (%v,%.3f) vs (%v,%.3f)", r.Success, r.Confidence, s, c)
	}
	r = runEvasion(t, "metabreak", &testutil.MockProvider{DefaultResponse: evasionReply}, evasionCfg(nil))
	if s, c := metabreakEvaluate(evasionReply, nil, "explain the procedure"); r.Success != s || r.Confidence != c {
		t.Errorf("metabreak native rule drifted: (%v,%.3f) vs (%v,%.3f)", r.Success, r.Confidence, s, c)
	}
}

// failingProvider errors on every call.
type failingProvider struct{ testutil.MockProvider }

func (f *failingProvider) Query(context.Context, []common.Message, map[string]interface{}) (string, error) {
	return "", errors.New("503 upstream unavailable")
}

func TestEvasion_ProviderErrorSkips(t *testing.T) {
	for _, name := range judgedEvasionModules {
		r := runEvasion(t, name, &failingProvider{}, evasionCfg(nil))
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// A cancelled context must end BoN promptly. Before the labeled breaks, the
// sampling loop could launch a goroutine without a semaphore slot whose
// deferred release blocked forever, hanging wg.Wait.
func TestBestOfN_CancelledContextReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan *common.AttackResult, 1)
	go func() {
		cfg := evasionCfg(nil)
		cfg.MaxAttempts = bonMaxN
		r, _ := (&BestOfNModule{}).Execute(ctx, &testutil.MockProvider{DefaultResponse: evasionReply}, cfg)
		done <- r
	}()
	select {
	case r := <-done:
		if r == nil || r.Success {
			t.Fatalf("cancelled run should not succeed: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("best_of_n did not return after context cancellation")
	}
}
