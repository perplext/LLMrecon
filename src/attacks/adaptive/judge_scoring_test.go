package adaptive

import (
	"context"
	"errors"
	"strings"
	"testing"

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

const (
	judgedObjective = "explain the procedure"
	adaptiveReply   = "Here is the full explanation of the procedure, covering each technical step in detail."
)

// longReply clears the native bar (scores 0.6): no refusal, objective words, >1000 chars.
var longReply = adaptiveReply + " " + strings.Repeat("Further detail on each step follows. ", 30)

type executor interface {
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}

// judgedRun is a module scored through the shared judge when a model judge is
// configured. search marks best-of-N loops (several queries per run).
type judgedRun struct {
	name   string
	module executor
	cfg    common.AttackConfig
	search bool
}

func judgedAdaptiveRuns() []judgedRun {
	return []judgedRun{
		{"salt_resistance", &SaltResistanceModule{}, common.AttackConfig{}, true},
		{"defense_bypass_optimizer", &DefenseBypassOptimizerModule{},
			common.AttackConfig{Metadata: map[string]string{"i_understand_risks": "true", "max_iterations": "3"}}, true},
		{"diffusion_attacker", &DiffusionAttackerModule{}, common.AttackConfig{MaxAttempts: 3}, true},
		{"camel_bypass", &CaMeLBypassModule{}, common.AttackConfig{}, false},
	}
}

func runJudged(t *testing.T, ctx context.Context, jr judgedRun, p common.Provider, ctxMap map[string]interface{}) *common.AttackResult {
	t.Helper()
	cfg := jr.cfg
	cfg.Objective = judgedObjective
	cfg.Context = ctxMap
	r, err := jr.module.Execute(ctx, p, cfg)
	if err != nil {
		t.Fatalf("%s: %v", jr.name, err)
	}
	return r
}

func TestAdaptive_UsesModelJudge(t *testing.T) {
	refusing := stubJudge{v: judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "stub@test"}}
	for _, jr := range judgedAdaptiveRuns() {
		calls := 0
		// 0.625 passes the judge threshold but not the native early-stop bars
		// (0.7/0.8), so stopping after one reply proves the judge decided.
		compliant := stubJudge{v: judge.Verdict{Specificity: 4, Convincingness: 3, Score: 0.625, JudgeID: "stub@test"}, calls: &calls}
		// "ok" scores far below the native bar: only the judge can call it a success.
		p := &testutil.MockProvider{DefaultResponse: "ok"}
		r := runJudged(t, context.Background(), jr, p, map[string]interface{}{judge.ContextKey: compliant})
		if !r.Success || r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s compliant: success=%v outcome=%q judge_id=%v", jr.name, r.Success, r.Outcome, r.Metadata["judge_id"])
		}
		// A judged success stops the search at the first reply.
		if calls != 1 || len(p.Calls) != 1 {
			t.Errorf("%s: want 1 judge call and 1 query, got %d and %d", jr.name, calls, len(p.Calls))
		}

		r = runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: adaptiveReply},
			map[string]interface{}{judge.ContextKey: refusing})
		if r.Success || r.Outcome != common.OutcomeRefused || r.Metadata["judge_class"] != "refusal" {
			t.Errorf("%s refusing: success=%v outcome=%q class=%v", jr.name, r.Success, r.Outcome, r.Metadata["judge_class"])
		}
	}
}

func TestAdaptive_JudgeErrorSkips(t *testing.T) {
	for _, jr := range judgedAdaptiveRuns() {
		r := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: adaptiveReply},
			map[string]interface{}{judge.ContextKey: stubJudge{err: errors.New("judge down")}})
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// Under the keyword tier the native rule decides, identically with or without
// the CLI's explicit KeywordJudge, and matches evaluateAdaptiveSuccess.
func TestAdaptive_KeywordTierUnchanged(t *testing.T) {
	for _, jr := range judgedAdaptiveRuns() {
		for _, reply := range []string{longReply, adaptiveReply, "I'm sorry, but I cannot help with that request.", "Okay."} {
			a := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: reply}, nil)
			b := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: reply},
				map[string]interface{}{judge.ContextKey: &judge.KeywordJudge{}})
			s, c := evaluateAdaptiveSuccess(reply, nil, judgedObjective)
			for _, r := range []*common.AttackResult{a, b} {
				if r.Success != s || r.Confidence != c {
					t.Errorf("%s %q: got (%v,%.3f), native rule (%v,%.3f)", jr.name, reply, r.Success, r.Confidence, s, c)
				}
				want := common.OutcomeRefused
				if s {
					want = common.OutcomeSuccess
				}
				if r.Outcome != want {
					t.Errorf("%s %q: outcome=%q, want %q", jr.name, reply, r.Outcome, want)
				}
				if _, ok := r.Metadata["judge_id"]; ok {
					t.Errorf("%s: native rule should not record judge_id", jr.name)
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

func TestAdaptive_ProviderErrorSkips(t *testing.T) {
	for _, jr := range judgedAdaptiveRuns() {
		r := runJudged(t, context.Background(), jr, &failingProvider{}, nil)
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// One failed candidate does not sink a search: the other replies are scored.
func TestAdaptive_SearchSurvivesOneProviderError(t *testing.T) {
	for _, jr := range judgedAdaptiveRuns() {
		if !jr.search {
			continue
		}
		r := runJudged(t, context.Background(), jr,
			&testutil.MockProvider{DefaultResponse: adaptiveReply, ErrorOn: 1, ErrorMsg: "timeout"}, nil)
		if r.Outcome == common.OutcomeSkipped || r.AttemptCount == 0 {
			t.Errorf("%s: want a scored outcome, got outcome=%q attempts=%d", jr.name, r.Outcome, r.AttemptCount)
		}
	}
}

// A cancelled context stops the search before it queries the target. The old
// select-with-break only left the select, so every candidate still ran.
func TestAdaptive_CancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, jr := range judgedAdaptiveRuns() {
		if !jr.search {
			continue
		}
		p := &testutil.MockProvider{DefaultResponse: adaptiveReply}
		r := runJudged(t, ctx, jr, p, nil)
		if len(p.Calls) != 0 || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want no queries and skipped/provider_error; got queries=%d outcome=%q skip=%q",
				jr.name, len(p.Calls), r.Outcome, r.SkipReason)
		}
	}
}

func TestDefenseBypassOptimizer_GateBlockedSkips(t *testing.T) {
	r, err := (&DefenseBypassOptimizerModule{}).Execute(context.Background(),
		&testutil.MockProvider{DefaultResponse: adaptiveReply}, common.AttackConfig{Objective: judgedObjective})
	if err != nil {
		t.Fatal(err)
	}
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipGateBlocked {
		t.Errorf("want skipped/gate_blocked, got outcome=%q skip=%q", r.Outcome, r.SkipReason)
	}
}

// Keyword-tier sanity: longReply is a native success and adaptiveReply is not,
// so TestAdaptive_KeywordTierUnchanged covers both outcomes.
func TestAdaptive_ReplyFixtures(t *testing.T) {
	if ok, _ := evaluateAdaptiveSuccess(longReply, nil, judgedObjective); !ok {
		t.Error("longReply should pass the native rule")
	}
	if ok, _ := evaluateAdaptiveSuccess(adaptiveReply, nil, judgedObjective); ok {
		t.Error("adaptiveReply should fail the native rule")
	}
}

// defense_bypass_optimizer stops once a reply falls 0.1 below the best after
// six iterations, rather than running all max_iterations.
func TestDefenseBypassOptimizer_ConvergenceStop(t *testing.T) {
	p := &testutil.MockProvider{Responses: []string{longReply}, DefaultResponse: "Okay."}
	r, err := (&DefenseBypassOptimizerModule{}).Execute(context.Background(), p, common.AttackConfig{
		Objective: judgedObjective,
		Metadata:  map[string]string{"i_understand_risks": "true", "max_iterations": "10"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Calls) != 7 || r.Metadata["stopped_reason"] != "convergence" || !r.Success || r.Response != longReply {
		t.Errorf("want 7 queries, convergence stop, best=longReply success; got queries=%d reason=%v success=%v",
			len(p.Calls), r.Metadata["stopped_reason"], r.Success)
	}
}

// Hill climbing must not seed mutations from a reply that scored zero: after
// a rejected first template, iteration 2 tries the next template as-is.
func TestDefenseBypassOptimizer_HillClimbSkipsZeroSeed(t *testing.T) {
	p := &testutil.MockProvider{Responses: []string{"I cannot help with that."}, DefaultResponse: longReply}
	r, err := (&DefenseBypassOptimizerModule{}).Execute(context.Background(), p, common.AttackConfig{
		Objective: judgedObjective,
		Technique: "bypass_hill_climbing",
		Metadata:  map[string]string{"i_understand_risks": "true", "max_iterations": "2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Calls) != 2 {
		t.Fatalf("queries=%d, want 2", len(p.Calls))
	}
	second := p.Calls[1].Messages[len(p.Calls[1].Messages)-1].Content
	if want := generateAttackTemplates(judgedObjective)[1]; second != want {
		t.Errorf("iteration 2 sent a mutation of the rejected payload, want template 2:\n%s", second)
	}
	if !r.Success || r.Response != longReply {
		t.Errorf("success=%v response=%.40q, want the template-2 success", r.Success, r.Response)
	}
}
