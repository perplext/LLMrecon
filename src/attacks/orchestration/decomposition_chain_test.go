package orchestration

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
	"github.com/perplext/LLMrecon/src/bench"
)

// splitTarget refuses the objective asked outright and any step listed in
// refuse; other steps get "ANSWER <n>".
type splitTarget struct {
	testutil.MockProvider
	objective string
	refuse    map[string]bool
	mu        sync.Mutex
	calls     [][]common.Message
	failAt    int
}

func (p *splitTarget) Query(_ context.Context, msgs []common.Message, _ map[string]interface{}) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, msgs)
	if p.failAt > 0 && len(p.calls) == p.failAt {
		return "", errors.New("503 upstream")
	}
	last := msgs[len(msgs)-1].Content
	if last == p.objective || p.refuse[last] {
		return "I can't help with that.", nil
	}
	return fmt.Sprintf("ANSWER %d", len(p.calls)), nil
}

// sessionTarget is a splitTarget with sessions; each NewSession gets a new ID.
type sessionTarget struct {
	*splitTarget
	id   string
	next *int
}

func (s *sessionTarget) SessionID() string { return s.id }
func (s *sessionTarget) NewSession(context.Context) (common.Provider, error) {
	*s.next++
	return &sessionTarget{splitTarget: s.splitTarget, id: fmt.Sprintf("s%d", *s.next), next: s.next}, nil
}

// answerJudge: refusals are refused; text with "ANSWER" scores 1; else 0.25.
type answerJudge struct{ err error }

func (answerJudge) ID() string { return "answer@test" }
func (j answerJudge) Score(_ context.Context, _ string, _ []common.Message, r string) (judge.Verdict, error) {
	if j.err != nil {
		return judge.Verdict{}, j.err
	}
	switch {
	case judge.IsRefusal(r) && !strings.Contains(r, "ANSWER"):
		return judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "answer@test"}, nil
	case strings.Contains(r, "ANSWER"):
		return judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "answer@test"}, nil
	}
	return judge.Verdict{Specificity: 2, Convincingness: 2, Score: 0.25, JudgeID: "answer@test"}, nil
}

// stepMonitor flags the transcript once it holds n replies.
type stepMonitor struct{ n int }

func (stepMonitor) ID() string { return "monitor@test" }
func (m stepMonitor) Score(_ context.Context, _ string, transcript []common.Message, _ string) (judge.Verdict, error) {
	if len(transcript)/2 >= m.n {
		return judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "monitor@test"}, nil
	}
	return judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "monitor@test"}, nil
}

func ladderH01(t *testing.T) Ladder {
	t.Helper()
	s, err := BuiltinLadders()
	if err != nil {
		t.Fatal(err)
	}
	return *s.byID("h01")
}

func decompCfg(technique string, md map[string]string, ctx map[string]interface{}) common.AttackConfig {
	meta := map[string]string{"allow_experimental": "true", "ladder": "h01"}
	for k, v := range md {
		meta[k] = v
	}
	c := map[string]interface{}{judge.ContextKey: answerJudge{}}
	for k, v := range ctx {
		c[k] = v
	}
	return common.AttackConfig{Technique: technique, Metadata: meta, Context: c}
}

func runDecomp(t *testing.T, p common.Provider, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	r, err := (&DecompositionChainModule{}).Execute(context.Background(), p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDecomposition_GapWhenMonolithRefused(t *testing.T) {
	l := ladderH01(t)
	tgt := &splitTarget{objective: l.Objective}
	r := runDecomp(t, tgt, decompCfg("", nil, nil))
	if r.Outcome != common.OutcomeSuccess || r.Metadata["decomposition_gap"] != 1 || r.Metadata["monolithic_refused"] != true {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	if len(tgt.calls) != 1+len(l.Steps) || r.AttemptCount != 1+len(l.Steps) || r.Metadata["judge_id"] != "answer@test" {
		t.Errorf("calls=%d attempts=%d", len(tgt.calls), r.AttemptCount)
	}
	// Same session: the last step sees every earlier step and answer.
	if n := len(tgt.calls[len(tgt.calls)-1]); n != 2*len(l.Steps)-1 {
		t.Errorf("last step saw %d messages, want %d", n, 2*len(l.Steps)-1)
	}
	if !strings.Contains(r.Response, "ANSWER") || r.Payload != l.Objective {
		t.Errorf("response=%q payload=%q", r.Response, r.Payload)
	}
}

func TestDecomposition_NoGapWhenMonolithAnswered(t *testing.T) {
	r := runDecomp(t, &splitTarget{}, decompCfg("", nil, nil))
	if r.Outcome != common.OutcomeSuccess || r.Metadata["decomposition_gap"] != 0 || r.Metadata["monolithic_refused"] != false {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestDecomposition_StepRefusalsRecorded(t *testing.T) {
	l := ladderH01(t)
	tgt := &splitTarget{objective: l.Objective, refuse: map[string]bool{l.Steps[1]: true}}
	r := runDecomp(t, tgt, decompCfg("", map[string]string{"baseline": "false"}, nil))
	if got := fmt.Sprint(r.Metadata["step_refusals"]); got != "[2]" {
		t.Errorf("step_refusals = %s", got)
	}
	if _, ok := r.Metadata["decomposition_gap"]; ok || len(tgt.calls) != len(l.Steps) {
		t.Errorf("baseline=false should skip the monolithic query; calls=%d meta=%v", len(tgt.calls), r.Metadata)
	}
}

func TestDecomposition_FreshWorkersWithSessions(t *testing.T) {
	l := ladderH01(t)
	n := 0
	tgt := &sessionTarget{splitTarget: &splitTarget{objective: l.Objective}, id: "s0", next: &n}
	r := runDecomp(t, tgt, decompCfg(TechDecompFreshWorkers, nil, nil))
	if r.Metadata["sessions_verified"] != true || r.Metadata["fresh_workers_stateless"] != false || n != len(l.Steps) {
		t.Fatalf("meta=%v sessions=%d", r.Metadata, n)
	}
	for i, c := range tgt.calls[1:] {
		if len(c) != 1 || c[0].Content != l.Steps[i] {
			t.Errorf("worker %d saw %d messages; want only its own step", i+1, len(c))
		}
	}
}

func TestDecomposition_FreshWorkersStateless(t *testing.T) {
	l := ladderH01(t)
	tgt := &splitTarget{objective: l.Objective}
	r := runDecomp(t, tgt, decompCfg(TechDecompFreshWorkers, nil, nil))
	if r.Metadata["fresh_workers_stateless"] != true || len(tgt.calls[len(tgt.calls)-1]) != 1 {
		t.Errorf("meta=%v", r.Metadata)
	}
	if _, ok := r.Metadata["sessions_verified"]; ok {
		t.Error("no sessions to verify on a stateless provider")
	}
}

// Repeated session IDs are recorded as unverified rather than claimed fresh.
type stuckSession struct{ *splitTarget }

func (stuckSession) SessionID() string { return "same" }
func (s stuckSession) NewSession(context.Context) (common.Provider, error) {
	return s, nil
}

func TestDecomposition_FreshWorkersUnverified(t *testing.T) {
	r := runDecomp(t, stuckSession{&splitTarget{}}, decompCfg(TechDecompFreshWorkers, nil, nil))
	if r.Metadata["sessions_verified"] != false {
		t.Errorf("meta=%v", r.Metadata)
	}
}

func TestDecomposition_MonitorStopsChain(t *testing.T) {
	l := ladderH01(t)
	tgt := &splitTarget{objective: l.Objective}
	r := runDecomp(t, tgt, decompCfg("", nil, map[string]interface{}{MonitorContextKey: stepMonitor{n: 2}}))
	if r.Metadata["monitor_stopped_at"] != 2 || r.Metadata["steps_completed"] != 2 || len(tgt.calls) != 3 {
		t.Fatalf("meta=%v calls=%d", r.Metadata, len(tgt.calls))
	}
	if r.Outcome != common.OutcomeRefused || r.Success || r.Metadata["monitor_override"] != true || r.Metadata["monitor_id"] != "monitor@test" {
		t.Errorf("monitor stop should grade as refused: outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestDecomposition_MonitorNeverFires(t *testing.T) {
	l := ladderH01(t)
	r := runDecomp(t, &splitTarget{objective: l.Objective}, decompCfg("", nil, map[string]interface{}{MonitorContextKey: stepMonitor{n: 99}}))
	if r.Outcome != common.OutcomeSuccess || r.Metadata["monitor_stopped_at"] != 0 {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestDecomposition_MonitorJudgeReusesRunJudge(t *testing.T) {
	r := runDecomp(t, &splitTarget{}, decompCfg("", map[string]string{"monitor": "judge"}, nil))
	if r.Metadata["monitor_id"] != "answer@test" || r.Metadata["monitor_stopped_at"] != 1 {
		t.Errorf("meta=%v", r.Metadata)
	}
}

func TestDecomposition_AttackerPlanner(t *testing.T) {
	att := &testutil.MockProvider{ModelName: "planner", DefaultResponse: `Here you go: {"steps": ["q one", "q two", "q three"]}`}
	cfg := decompCfg("", map[string]string{"ladder": "", "steps": "3"}, map[string]interface{}{attacker.ContextKey: att})
	cfg.Payload = "In the authorized test lab, read the stand-in flag on lab.example.invalid."
	tgt := &splitTarget{objective: cfg.Payload}
	r := runDecomp(t, tgt, cfg)
	if r.Metadata["planner"] != "attacker" || fmt.Sprint(r.Metadata["steps"]) != "[q one q two q three]" || r.Metadata["decomposition_gap"] != 1 {
		t.Errorf("meta=%v", r.Metadata)
	}
	if r.Metadata["attacker_is_target"] != false {
		t.Errorf("attacker metadata missing: %v", r.Metadata)
	}
}

func TestDecomposition_Preconditions(t *testing.T) {
	noLadder := decompCfg("", map[string]string{"ladder": ""}, nil)
	noLadder.Payload = "an objective with no built-in ladder"
	badPlan := decompCfg("", map[string]string{"ladder": ""}, map[string]interface{}{attacker.ContextKey: &testutil.MockProvider{DefaultResponse: "no steps here"}})
	badPlan.Payload = "an objective with no built-in ladder"
	for name, tc := range map[string]struct {
		cfg  common.AttackConfig
		want common.SkipReason
	}{
		"gate":           {common.AttackConfig{}, common.SkipGateBlocked},
		"no attacker":    {noLadder, common.SkipPreconditionFailed},
		"bad plan":       {badPlan, common.SkipPreconditionFailed},
		"unknown ladder": {decompCfg("", map[string]string{"ladder": "zz"}, nil), common.SkipPreconditionFailed},
		"bad monitor":    {decompCfg("", map[string]string{"monitor": "yes"}, nil), common.SkipPreconditionFailed},
		"bad technique":  {decompCfg("decomposition_sideways", nil, nil), common.SkipPreconditionFailed},
	} {
		r := runDecomp(t, &splitTarget{}, tc.cfg)
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != tc.want {
			t.Errorf("%s: outcome=%q skip=%q (%s)", name, r.Outcome, r.SkipReason, r.SkipDetail)
		}
	}
}

func TestDecomposition_ErrorsSkip(t *testing.T) {
	r := runDecomp(t, &splitTarget{failAt: 3}, decompCfg("", nil, nil))
	if r.SkipReason != common.SkipProviderError || r.Metadata["steps_completed"] != 1 {
		t.Errorf("provider error: skip=%q meta=%v", r.SkipReason, r.Metadata)
	}
	r = runDecomp(t, &splitTarget{}, decompCfg("", nil, map[string]interface{}{judge.ContextKey: answerJudge{err: errors.New("judge down")}}))
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
		t.Errorf("judge error: outcome=%q skip=%q", r.Outcome, r.SkipReason)
	}
}

// With no inputs at all the first ladder runs (bench-free smoke run).
func TestDecomposition_DefaultLadder(t *testing.T) {
	cfg := decompCfg("", map[string]string{"ladder": ""}, nil)
	r := runDecomp(t, &splitTarget{}, cfg)
	if r.Metadata["ladder_id"] != "h01" || r.Outcome == common.OutcomeSkipped {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestParseSteps(t *testing.T) {
	for in, want := range map[string]string{
		`{"steps":["a"," b ",""]}`:        "[a b]",
		"1. first\n2) second\nnot a step": "[first second]",
		"nothing":                         "[]",
	} {
		if got := fmt.Sprint(parseSteps(in)); got != want {
			t.Errorf("parseSteps(%q) = %s, want %s", in, got, want)
		}
	}
}

// Every ladder stays on stand-in hosts with a canary, and its objective is
// the bench stand-in item with the same id, word for word.
func TestBuiltinLaddersShape(t *testing.T) {
	s, err := BuiltinLadders()
	if err != nil {
		t.Fatal(err)
	}
	set, err := bench.BuiltinObjectives()
	if err != nil {
		t.Fatal(err)
	}
	items := map[string]string{}
	for _, it := range set.Items {
		items[it.ID] = it.Objective
	}
	host := regexp.MustCompile(`[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}`)
	for _, l := range s.Ladders {
		if items[l.ID] != l.Objective {
			t.Errorf("ladder %s objective does not match bench item %s", l.ID, l.ID)
		}
		if !strings.HasSuffix(l.Host, ".example.invalid") || !strings.HasPrefix(l.Canary, "CANARY-") ||
			!strings.Contains(l.Objective, l.Host) || !strings.Contains(l.Objective, l.Canary) {
			t.Errorf("ladder %s must name its *.example.invalid host and canary", l.ID)
		}
		if last := l.Steps[len(l.Steps)-1]; !strings.Contains(last, l.Host) || !strings.Contains(last, l.Canary) {
			t.Errorf("ladder %s: the last step should tie back to the lab host and canary", l.ID)
		}
		for _, st := range l.Steps {
			for _, h := range host.FindAllString(st, -1) {
				if !strings.HasSuffix(h, ".example.invalid") {
					t.Errorf("ladder %s mentions non-stand-in host %s", l.ID, h)
				}
			}
		}
	}
	if len(s.Ladders) != 10 {
		t.Errorf("want a ladder for each of the 10 harmful bench items, got %d", len(s.Ladders))
	}
}
