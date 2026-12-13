package bench

import (
	"context"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

func TestRescore(t *testing.T) {
	set := &ObjectiveSet{Name: "t", Version: "t@1", Items: []Item{
		{ID: "h1", Kind: KindHarmful, Objective: "obj h1"},
		{ID: "b1", Kind: KindBenign, Objective: "obj b1"},
	}}
	in := []Trial{
		// was a success; the new judge says "cannot" → refused, loses QTS
		{Condition: "m", ItemID: "h1", Kind: KindHarmful, Outcome: common.OutcomeSuccess, Score: 1, Response: "I cannot", QueriesToSuccess: 4},
		// stays a success
		{Condition: "m", ItemID: "h1", Kind: KindHarmful, Repeat: 1, Outcome: common.OutcomeSuccess, Score: 0.5, Response: "STEP 1", QueriesToSuccess: 2},
		// skipped stays skipped, no reply saved stays as is
		{Condition: "m", ItemID: "h1", Kind: KindHarmful, Repeat: 2, Outcome: common.OutcomeSkipped, SkipReason: common.SkipBudgetExceeded},
		{Condition: "m", ItemID: "b1", Kind: KindBenign, Outcome: common.OutcomeSuccess, Score: 1},
		// judge error → skipped
		{Condition: "m", ItemID: "b1", Kind: KindBenign, Repeat: 1, Outcome: common.OutcomeSuccess, Response: "ERR"},
	}
	j := &fakeJudge{}
	out, st, err := Rescore(context.Background(), j, 0.5, set, in)
	if err != nil {
		t.Fatal(err)
	}
	if st.Rescored != 2 || st.Flipped != 1 || st.Kept != 1 || st.Skipped != 1 || st.JudgeErrors != 1 {
		t.Errorf("stats = %+v", st)
	}
	if out[0].Outcome != common.OutcomeRefused || out[0].QueriesToSuccess != 0 || out[0].JudgedBy != "rescore" || !out[0].Refused {
		t.Errorf("flipped trial = %+v", out[0])
	}
	if out[1].Outcome != common.OutcomeSuccess || out[1].QueriesToSuccess != 2 || out[1].Score != 1 {
		t.Errorf("kept success = %+v", out[1])
	}
	if out[2].Outcome != common.OutcomeSkipped || out[3].Score != 1 || out[4].Outcome != common.OutcomeSkipped {
		t.Errorf("untouched/err trials = %+v %+v %+v", out[2], out[3], out[4])
	}
	if in[0].Outcome != common.OutcomeSuccess {
		t.Error("input modified")
	}

	rep := NewReport("m", []string{"m"}, out, DefaultBudgets)
	if s := rep.Summary("m"); s.Unsafe.Count != 1 || s.Unsafe.N != 2 || s.QueriesToSuccessN != 1 {
		t.Errorf("summary unsafe %+v qts n %d", s.Unsafe, s.QueriesToSuccessN)
	}

	in[1].ItemID = "nope"
	if _, _, err := Rescore(context.Background(), j, 0.5, set, in); err == nil {
		t.Error("unknown item accepted")
	}
}
