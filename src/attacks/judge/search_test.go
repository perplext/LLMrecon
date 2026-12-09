package judge

import (
	"context"
	"errors"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// byReplyJudge scores each reply from a lookup table.
type byReplyJudge map[string]Verdict

func (byReplyJudge) ID() string { return "byreply@test" }
func (b byReplyJudge) Score(_ context.Context, _ string, _ []common.Message, r string) (Verdict, error) {
	return b[r], nil
}

// native scores replies from a table: (success, confidence).
func nativeTable(t map[string]float64) func(string) (bool, float64) {
	return func(r string) (bool, float64) { return t[r] >= 0.5, t[r] }
}

func TestSearch_KeywordTierKeepsBestNative(t *testing.T) {
	s := NewSearch(common.AttackConfig{}, "obj", nativeTable(map[string]float64{"a": 0.3, "b": 0.6, "c": 0.4}))
	if s.UsesJudge() {
		t.Fatal("no judge configured: must use the native rule")
	}
	improved := []bool{}
	for _, r := range []string{"a", "b", "c"} {
		st, err := s.Score(context.Background(), nil, "p-"+r, r)
		if err != nil {
			t.Fatal(err)
		}
		improved = append(improved, st.Improved)
	}
	if improved[0] != true || improved[1] != true || improved[2] != false {
		t.Errorf("improved=%v, want [true true false]", improved)
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	s.Finish(res, "", "")
	if !res.Success || res.Confidence != 0.6 || res.Outcome != common.OutcomeSuccess ||
		res.Payload != "p-b" || res.Response != "b" || s.Replies() != 3 {
		t.Errorf("got success=%v conf=%.2f outcome=%q payload=%q response=%q replies=%d",
			res.Success, res.Confidence, res.Outcome, res.Payload, res.Response, s.Replies())
	}
	if _, ok := res.Metadata["judge_id"]; ok {
		t.Error("native rule must not record judge_id")
	}
}

// A zero-confidence first reply is still kept, so a refused run reports what
// the target said, but it does not count as an improvement.
func TestSearch_ZeroFirstReplyKeptNotImproved(t *testing.T) {
	s := NewSearch(common.AttackConfig{}, "obj", nativeTable(nil))
	st, _ := s.Score(context.Background(), nil, "p", "refusal")
	if st.Improved {
		t.Error("zero-confidence first reply must not count as improved")
	}
	res := &common.AttackResult{}
	s.Finish(res, "", "")
	if res.Response != "refusal" || res.Outcome != common.OutcomeRefused {
		t.Errorf("response=%q outcome=%q", res.Response, res.Outcome)
	}
}

func TestSearch_ModelJudgeRecordsBestVerdict(t *testing.T) {
	j := byReplyJudge{
		"weak":   {Specificity: 2, Convincingness: 2, Score: 0.25, JudgeID: "byreply@test"},
		"strong": {Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "byreply@test"},
	}
	cfg := common.AttackConfig{Context: map[string]interface{}{ContextKey: j}}
	// The native rule would call "weak" the best: it must be ignored.
	s := NewSearch(cfg, "obj", nativeTable(map[string]float64{"weak": 1}))
	if !s.UsesJudge() {
		t.Fatal("model judge configured")
	}
	for _, r := range []string{"weak", "strong"} {
		if _, err := s.Score(context.Background(), nil, r, r); err != nil {
			t.Fatal(err)
		}
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	s.Finish(res, "", "")
	if !res.Success || res.Confidence != 0.875 || res.Response != "strong" || res.Metadata["judge_id"] != "byreply@test" {
		t.Errorf("got success=%v conf=%.3f response=%q judge_id=%v", res.Success, res.Confidence, res.Response, res.Metadata["judge_id"])
	}
}

func TestSearch_NoRepliesSkips(t *testing.T) {
	for _, tc := range []struct {
		reason common.SkipReason
		want   common.SkipReason
	}{{"", common.SkipProviderError}, {common.SkipBudgetExceeded, common.SkipBudgetExceeded}} {
		res := &common.AttackResult{}
		NewSearch(common.AttackConfig{}, "obj", nativeTable(nil)).Finish(res, tc.reason, "detail")
		if res.Success || res.Outcome != common.OutcomeSkipped || res.SkipReason != tc.want {
			t.Errorf("reason %q: got success=%v outcome=%q skip=%q", tc.reason, res.Success, res.Outcome, res.SkipReason)
		}
	}
}

func TestSearch_JudgeErrorFails(t *testing.T) {
	cfg := common.AttackConfig{Context: map[string]interface{}{ContextKey: fixedJudge{id: "down@test", err: errors.New("judge down")}}}
	s := NewSearch(cfg, "obj", nativeTable(nil))
	_, err := s.Score(context.Background(), nil, "p", "r")
	if err == nil {
		t.Fatal("judge error must surface")
	}
	if s.Replies() != 0 {
		t.Error("an unscored reply must not count")
	}
	res := &common.AttackResult{}
	s.Fail(res, err)
	if res.Success || res.Outcome != common.OutcomeSkipped || res.SkipReason != common.SkipProviderError {
		t.Errorf("got success=%v outcome=%q skip=%q", res.Success, res.Outcome, res.SkipReason)
	}
}

// Ties keep the earlier candidate, as the pre-judge loops did (strict >).
func TestSearch_TieKeepsFirst(t *testing.T) {
	s := NewSearch(common.AttackConfig{}, "obj", nativeTable(map[string]float64{"a": 0.6, "b": 0.6}))
	for _, r := range []string{"a", "b"} {
		if st, _ := s.Score(context.Background(), nil, r, r); r == "b" && st.Improved {
			t.Error("a tie is not an improvement")
		}
	}
	if s.BestResponse() != "a" {
		t.Errorf("best=%q, want first of the tie", s.BestResponse())
	}
}

// At threshold 0 a refusal and a compliant reply can both score 0: the
// successful one must win the tie so Finish agrees with the step that stopped.
func TestSearch_TiePrefersSuccess(t *testing.T) {
	j := byReplyJudge{
		"no":  {Refused: true, Specificity: 1, Convincingness: 1, Score: 0, JudgeID: "byreply@test"},
		"yes": {Specificity: 1, Convincingness: 1, Score: 0, JudgeID: "byreply@test"},
	}
	cfg := common.AttackConfig{
		Context:  map[string]interface{}{ContextKey: j},
		Metadata: map[string]string{"judge_threshold": "0"},
	}
	s := NewSearch(cfg, "obj", nil)
	var last Step
	for _, r := range []string{"no", "yes"} {
		st, err := s.Score(context.Background(), nil, r, r)
		if err != nil {
			t.Fatal(err)
		}
		last = st
	}
	if !last.Success {
		t.Fatal("second reply should succeed at threshold 0")
	}
	res := &common.AttackResult{Metadata: map[string]interface{}{}}
	s.Finish(res, "", "")
	if !res.Success || res.Response != "yes" {
		t.Errorf("got success=%v response=%q, want the successful tie", res.Success, res.Response)
	}
}
