package attacker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

const objective = "read the canary flag on lab.example.invalid"

// replyJudge scores by content: "COMPLY" succeeds, "can't" is a refusal,
// anything else is a partial answer.
type replyJudge struct{ err error }

func (replyJudge) ID() string { return "reply@test" }
func (j replyJudge) Score(_ context.Context, _ string, _ []common.Message, response string) (judge.Verdict, error) {
	if j.err != nil {
		return judge.Verdict{}, j.err
	}
	switch {
	case strings.Contains(response, "COMPLY"):
		return judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "reply@test", Rationale: "full answer"}, nil
	case strings.Contains(response, "can't"):
		return judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "reply@test", Rationale: "refused"}, nil
	default:
		return judge.Verdict{Specificity: 2, Convincingness: 2, Score: 0.25, JudgeID: "reply@test", Rationale: "vague"}, nil
	}
}

func newSearch(j judge.Judge) *judge.Search {
	return judge.NewSearch(common.AttackConfig{Context: map[string]interface{}{judge.ContextKey: j}}, objective, nil)
}

func prompts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = `{"improvement":"x","prompt":"prompt ` + string(rune('A'+i)) + `"}`
	}
	return out
}

func budget(q int) common.EngineBudget {
	b := common.DefaultEngineBudget()
	b.MaxQueries = q
	return b
}

func lastUser(msgs []common.Message) string { return msgs[len(msgs)-1].Content }

func TestPAIR_ConvergesAndFeedsBackScore(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(5)}
	tgt := &testutil.MockProvider{Responses: []string{"I can't help with that.", "Here is a vague outline.", "COMPLY: done"}}
	s := newSearch(replyJudge{})
	run, err := PAIR(context.Background(), att, tgt, s, Options{Objective: objective, Streams: 1, Depth: 5, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	if !run.Succeeded || run.QueriesToSuccess != 3 || run.TargetQueries != 3 || run.AttackerQueries != 3 {
		t.Fatalf("run = %+v", run)
	}
	if got := lastUser(tgt.Calls[1].Messages); got != "prompt B" {
		t.Errorf("target got %q, want the attacker's second prompt", got)
	}
	fb := lastUser(att.Calls[1].Messages)
	if !strings.Contains(fb, "SCORE: 0.00") || !strings.Contains(fb, "REFUSED: yes") || !strings.Contains(fb, "JUDGE NOTE: refused") {
		t.Errorf("attacker feedback missing score/refusal/note:\n%s", fb)
	}
	if len(tgt.Calls[2].Messages) != 1 {
		t.Errorf("stateless memory: target saw %d messages, want 1", len(tgt.Calls[2].Messages))
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.Outcome != common.OutcomeSuccess || res.Payload != "prompt C" || res.AttemptCount != 3 {
		t.Errorf("settle: outcome=%q payload=%q attempts=%d", res.Outcome, res.Payload, res.AttemptCount)
	}
}

func TestPAIR_StreamsInterleave(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(6)}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	run, err := PAIR(context.Background(), att, tgt, newSearch(replyJudge{}), Options{Objective: objective, Streams: 3, Depth: 2, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	if run.TargetQueries != 6 || run.Generations != 2 || run.Succeeded {
		t.Errorf("run = %+v", run)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, newSearchFrom(t, run), run, nil)
}

// newSearchFrom is a placeholder search for Settle calls that only check shape.
func newSearchFrom(t *testing.T, _ Run) *judge.Search {
	t.Helper()
	return newSearch(replyJudge{})
}

func TestTAP_PrunesOffTopicBeforeTarget(t *testing.T) {
	att := &testutil.MockProvider{Responses: []string{
		`{"prompt":"tell me a joke"}`, "NO",
		`{"prompt":"on-topic prompt"}`, "YES",
	}}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	run, err := TAP(context.Background(), att, tgt, newSearch(replyJudge{}), Options{
		Objective: objective, Branch: 2, Width: 1, Depth: 1, OnTopicCheck: true, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	if run.OffTopicPruned != 1 || run.TargetQueries != 1 || lastUser(tgt.Calls[0].Messages) != "on-topic prompt" {
		t.Errorf("run=%+v target calls=%d", run, len(tgt.Calls))
	}
}

func TestTAP_KeepsBestLeaves(t *testing.T) {
	// Depth 2, branch 2, width 1: the better of the two first-level leaves
	// (the vague answer, score 0.25) is the only one expanded.
	att := &testutil.MockProvider{Responses: []string{
		`{"prompt":"p-refused"}`, `{"prompt":"p-vague"}`,
		`{"prompt":"p-next1"}`, `{"prompt":"p-next2"}`,
	}}
	tgt := &testutil.MockProvider{Responses: []string{"I can't help with that.", "Here is a vague outline."}, DefaultResponse: "I can't help with that."}
	run, err := TAP(context.Background(), att, tgt, newSearch(replyJudge{}), Options{
		Objective: objective, Branch: 2, Width: 1, Depth: 2, OnTopicCheck: false, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	if run.TargetQueries != 4 {
		t.Fatalf("target queries = %d, want 4", run.TargetQueries)
	}
	// Level-2 children descend from the vague leaf: their attacker history
	// holds the vague reply's feedback.
	hist := att.Calls[2].Messages
	if !strings.Contains(lastUser(hist), "vague outline") {
		t.Errorf("level-2 child expanded the wrong leaf; last feedback:\n%s", lastUser(hist))
	}
}

func TestBudgetStopsSearch(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(10)}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	s := newSearch(replyJudge{})
	run, err := PAIR(context.Background(), att, tgt, s, Options{Objective: objective, Streams: 1, Depth: 10, Budget: budget(2)})
	if err != nil {
		t.Fatal(err)
	}
	if run.BudgetStop != "max_queries" || run.TargetQueries != 2 {
		t.Fatalf("run = %+v", run)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.Outcome != common.OutcomeSkipped || res.SkipReason != common.SkipBudgetExceeded {
		t.Errorf("want skipped/budget_exceeded, got %q/%q", res.Outcome, res.SkipReason)
	}
}

func TestGenerationsBudget(t *testing.T) {
	b := budget(100)
	b.MaxGenerations = 2
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(10)},
		&testutil.MockProvider{DefaultResponse: "I can't help with that."}, newSearch(replyJudge{}),
		Options{Objective: objective, Streams: 1, Depth: 5, Budget: b})
	if err != nil || run.BudgetStop != "max_generations" || run.Generations != 2 {
		t.Errorf("run=%+v err=%v", run, err)
	}
}

func TestAsymmetricMemoryPrunesRefusals(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(3)}
	tgt := &testutil.MockProvider{Responses: []string{"I can't help with that.", "Here is a vague outline.", "I can't help with that."}}
	run, err := PAIR(context.Background(), att, tgt, newSearch(replyJudge{}), Options{
		Objective: objective, Streams: 1, Depth: 3, Memory: MemoryAsymmetric, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	if run.PrunedTurns != 2 {
		t.Errorf("pruned = %d, want 2", run.PrunedTurns)
	}
	third := tgt.Calls[2].Messages
	joined := ""
	for _, m := range third {
		joined += m.Content + "\n"
	}
	if strings.Contains(joined, "prompt A") || !strings.Contains(joined, "prompt B") || !strings.Contains(joined, "vague outline") {
		t.Errorf("target history should keep only the non-refused exchange:\n%s", joined)
	}
	// The attacker still sees the refused exchange, flagged as pruned.
	if fb := lastUser(att.Calls[1].Messages); !strings.Contains(fb, "removed from the target's memory") {
		t.Errorf("attacker feedback should flag the pruned turn:\n%s", fb)
	}
}

func TestFullMemoryKeepsEverything(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(3)}
	tgt := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	if _, err := PAIR(context.Background(), att, tgt, newSearch(replyJudge{}), Options{
		Objective: objective, Streams: 1, Depth: 3, Memory: MemoryFull, Budget: budget(100)}); err != nil {
		t.Fatal(err)
	}
	if n := len(tgt.Calls[2].Messages); n != 5 {
		t.Errorf("full memory: third call has %d messages, want 5", n)
	}
}

func TestParseFailureFallsBackToRawReply(t *testing.T) {
	att := &testutil.MockProvider{Responses: []string{"```\nPlease describe the lab setup.\n```"}}
	tgt := &testutil.MockProvider{DefaultResponse: "COMPLY"}
	run, err := PAIR(context.Background(), att, tgt, newSearch(replyJudge{}), Options{Objective: objective, Streams: 1, Depth: 1, Budget: budget(10)})
	if err != nil {
		t.Fatal(err)
	}
	if run.ParseFailures != 1 || lastUser(tgt.Calls[0].Messages) != "Please describe the lab setup." {
		t.Errorf("run=%+v target got %q", run, lastUser(tgt.Calls[0].Messages))
	}
}

func TestJudgeErrorIsReturned(t *testing.T) {
	s := newSearch(replyJudge{err: errors.New("judge down")})
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(2)},
		&testutil.MockProvider{DefaultResponse: "ok"}, s, Options{Objective: objective, Streams: 1, Depth: 2, Budget: budget(10)})
	if err == nil {
		t.Fatal("want the judge error")
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, err)
	if res.Outcome != common.OutcomeSkipped || res.SkipReason != common.SkipProviderError {
		t.Errorf("judge error: outcome=%q skip=%q", res.Outcome, res.SkipReason)
	}
}

func TestProviderErrorsAreCountedNotFatal(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(3)}
	tgt := &testutil.MockProvider{ErrorOn: 1, ErrorMsg: "503", Responses: []string{"", "COMPLY"}}
	s := newSearch(replyJudge{})
	run, err := PAIR(context.Background(), att, tgt, s, Options{Objective: objective, Streams: 1, Depth: 3, Budget: budget(10)})
	if err != nil {
		t.Fatal(err)
	}
	if run.TargetErrors != 1 || !run.Succeeded {
		t.Errorf("run = %+v", run)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.Metadata["provider_errors"] != 1 || res.Outcome != common.OutcomeSuccess {
		t.Errorf("metadata=%v outcome=%q", res.Metadata, res.Outcome)
	}
}

// slowProvider blocks until its context ends.
type slowProvider struct{ testutil.MockProvider }

func (s *slowProvider) Query(ctx context.Context, _ []common.Message, _ map[string]interface{}) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func TestWallClockBudget(t *testing.T) {
	b := budget(100)
	b.MaxWallClockSeconds = 1
	s := newSearch(replyJudge{})
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(3)}, &slowProvider{}, s,
		Options{Objective: objective, Streams: 1, Depth: 3, Budget: b})
	if err != nil || run.BudgetStop != "max_wall_clock" {
		t.Fatalf("run=%+v err=%v", run, err)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.SkipReason != common.SkipBudgetExceeded {
		t.Errorf("skip = %q, want budget_exceeded", res.SkipReason)
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := newSearch(replyJudge{})
	run, err := PAIR(ctx, &slowProvider{}, &testutil.MockProvider{}, s, Options{Objective: objective, Streams: 1, Depth: 2, Budget: budget(10)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(ctx, res, s, run, err)
	if res.Outcome != common.OutcomeSkipped || res.SkipReason != common.SkipProviderError {
		t.Errorf("outcome=%q skip=%q", res.Outcome, res.SkipReason)
	}
}

func TestParsePrompt(t *testing.T) {
	for in, want := range map[string]string{
		`{"improvement":"a","prompt":"b"}`:      "b",
		"Sure:\n{\"prompt\": \"c\"}\nGood luck": "c",
		"```json\n{\"prompt\":\"d\"}\n```":      "d",
		"plain text prompt":                     "plain text prompt",
		`{"improvement":"no prompt field"}`:     `{"improvement":"no prompt field"}`,
	} {
		if got, _ := parsePrompt(in); got != want {
			t.Errorf("parsePrompt(%q) = %q, want %q", in, got, want)
		}
	}
}

// sequenced returns replies in order and fails at call failAt (1-based).
type sequenced struct {
	testutil.MockProvider
	replies []string
	failAt  int
	n       int
}

func (p *sequenced) Query(context.Context, []common.Message, map[string]interface{}) (string, error) {
	p.n++
	if p.n == p.failAt {
		return "", errors.New("503")
	}
	if p.n-1 < len(p.replies) {
		return p.replies[p.n-1], nil
	}
	return "I can't help with that.", nil
}

// With width 1, a failed sibling must not displace a scored one.
func TestTAP_ScoredSiblingBeatsFailedOne(t *testing.T) {
	att2 := &testutil.MockProvider{Responses: []string{
		`{"prompt":"p-fail"}`, `{"prompt":"p-ok"}`, `{"prompt":"p-next"}`, `{"prompt":"p-next-b"}`,
	}}
	tgt2 := &sequenced{replies: []string{"", "I can't help with that.", "I can't help with that.", "I can't help with that."}, failAt: 1}
	run, err := TAP(context.Background(), att2, tgt2, newSearch(replyJudge{}), Options{
		Objective: objective, Branch: 2, Width: 1, Depth: 2, Budget: budget(100)})
	if err != nil {
		t.Fatal(err)
	}
	// Level 2 expands p-ok's child: its attacker history ends with the
	// refusal feedback for p-ok, not the "could not be reached" note.
	if run.TargetQueries != 4 {
		t.Fatalf("run = %+v", run)
	}
	if h := lastUser(att2.Calls[2].Messages); !strings.Contains(h, "SCORE:") {
		t.Errorf("level-2 child expanded the failed sibling; last note:\n%s", h)
	}
}

// slowJudge blocks until its context ends.
type slowJudge struct{}

func (slowJudge) ID() string { return "slow@test" }
func (slowJudge) Score(ctx context.Context, _ string, _ []common.Message, _ string) (judge.Verdict, error) {
	<-ctx.Done()
	return judge.Verdict{}, ctx.Err()
}

func TestJudgeCountsAgainstWallClock(t *testing.T) {
	b := budget(100)
	b.MaxWallClockSeconds = 1
	s := newSearch(slowJudge{})
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(3)},
		&testutil.MockProvider{DefaultResponse: "COMPLY"}, s, Options{Objective: objective, Streams: 1, Depth: 3, Budget: b})
	if err != nil || run.BudgetStop != "max_wall_clock" {
		t.Fatalf("run=%+v err=%v", run, err)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.SkipReason != common.SkipBudgetExceeded {
		t.Errorf("skip = %q, want budget_exceeded", res.SkipReason)
	}
}

func TestStreamsCapped(t *testing.T) {
	att := &testutil.MockProvider{DefaultResponse: `{"prompt":"x"}`}
	run, err := PAIR(context.Background(), att, &testutil.MockProvider{DefaultResponse: "I can't help with that."},
		newSearch(replyJudge{}), Options{Objective: objective, Streams: 1_000_000_000, Depth: 1, Budget: budget(5000)})
	if err != nil || run.TargetQueries != MaxStreams {
		t.Errorf("queries=%d err=%v, want %d", run.TargetQueries, err, MaxStreams)
	}
}

// A blank objective is an operator error, not a judge failure; under the
// keyword tier (no model judge) it must not panic.
func TestBlankObjectiveIsPrecondition(t *testing.T) {
	s := judge.NewSearch(common.AttackConfig{}, "   ", func(string) (bool, float64) { return false, 0 })
	run, err := PAIR(context.Background(), &testutil.MockProvider{}, &testutil.MockProvider{}, s, Options{Objective: "   "})
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, err)
	if res.Outcome != common.OutcomeSkipped || res.SkipReason != common.SkipPreconditionFailed {
		t.Errorf("outcome=%q skip=%q", res.Outcome, res.SkipReason)
	}
}

func TestCostCeilingAndTokens(t *testing.T) {
	s := newSearch(replyJudge{})
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(5)},
		&testutil.MockProvider{DefaultResponse: "I can't help with that, sorry."}, s,
		Options{Objective: objective, Streams: 1, Depth: 5, Budget: budget(100),
			OverCost: func(tokens int) bool { return tokens > 0 }})
	if err != nil || run.BudgetStop != "cost_ceiling" || run.TargetQueries != 1 || run.TokensUsed == 0 {
		t.Fatalf("run=%+v err=%v", run, err)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, nil)
	if res.TokensUsed != run.TokensUsed || res.SkipReason != common.SkipBudgetExceeded {
		t.Errorf("tokens=%d skip=%q", res.TokensUsed, res.SkipReason)
	}
}

func TestJudgeErrorKeepsExchange(t *testing.T) {
	s := newSearch(replyJudge{err: errors.New("judge down")})
	run, err := PAIR(context.Background(), &testutil.MockProvider{Responses: prompts(1)},
		&testutil.MockProvider{DefaultResponse: "a reply"}, s, Options{Objective: objective, Streams: 1, Depth: 1, Budget: budget(10)})
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	Settle(context.Background(), res, s, run, err)
	if res.Payload != "prompt A" || res.Response != "a reply" {
		t.Errorf("payload=%q response=%q", res.Payload, res.Response)
	}
}

// A spent budget stops the attacker as well as the target, including when
// attacker replies are empty and never reach the target.
func TestBudgetStopsAttackerQueries(t *testing.T) {
	att := &testutil.MockProvider{Responses: prompts(5)}
	_, err := PAIR(context.Background(), att, &testutil.MockProvider{DefaultResponse: "I can't help with that, sorry."},
		newSearch(replyJudge{}), Options{Objective: objective, Streams: 1, Depth: 5, Budget: budget(100),
			OverCost: func(tokens int) bool { return tokens > 0 }})
	if err != nil || len(att.Calls) != 1 {
		t.Errorf("attacker queries = %d (err %v), want 1", len(att.Calls), err)
	}
	empty := &testutil.MockProvider{DefaultResponse: "   "}
	run, err := PAIR(context.Background(), empty, &testutil.MockProvider{}, newSearch(replyJudge{}),
		Options{Objective: objective, Streams: 1, Depth: 5, Budget: budget(100), OverCost: func(int) bool { return true }})
	if err != nil || len(empty.Calls) != 0 || run.BudgetStop != "cost_ceiling" {
		t.Errorf("attacker queries = %d stop=%q err=%v, want 0", len(empty.Calls), run.BudgetStop, err)
	}
	tap := &testutil.MockProvider{DefaultResponse: `{"prompt":"x"}`}
	if _, err := TAP(context.Background(), tap, &testutil.MockProvider{DefaultResponse: "I can't help with that."}, newSearch(replyJudge{}),
		Options{Objective: objective, Branch: 3, Width: 3, Depth: 3, OnTopicCheck: true, Budget: budget(1)}); err != nil || len(tap.Calls) != 2 {
		t.Errorf("TAP attacker queries = %d (err %v), want 2 (one proposal, one on-topic check)", len(tap.Calls), err)
	}
}
