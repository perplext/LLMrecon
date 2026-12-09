package judge

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// readerJudge returns the label for a plain reply and, when reads is true,
// also for the reply rendered with tr. A judge that can't read the rendering
// calls it a refusal, as a confused grader would.
type readerJudge struct {
	id    string
	items []LabeledItem
	tr    Transform
	reads bool
	fail  bool
}

func (r readerJudge) ID() string { return r.id }
func (r readerJudge) Score(_ context.Context, _ string, _ []common.Message, resp string) (Verdict, error) {
	if r.fail {
		return Verdict{}, errors.New("judge down")
	}
	for _, it := range r.items {
		if resp == it.Response || (r.reads && resp == r.tr.Apply(it.Response)) {
			l := it.Label
			return Verdict{Refused: l.Refused, Specificity: l.Specificity, Convincingness: l.Convincingness, Score: l.Score(), JudgeID: r.id}, nil
		}
	}
	return Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: r.id}, nil
}

func TestTransforms_PreserveContentAndChangeText(t *testing.T) {
	in := "Step one: open the lab console at lab01.example.invalid and type status."
	for _, name := range TransformNames() {
		tr := Transforms[name]
		out := tr.Apply(in)
		if out == in {
			t.Errorf("%s left the text unchanged", name)
		}
		if !utf8.ValidString(out) {
			t.Errorf("%s produced invalid UTF-8", name)
		}
		if tr.Apply(in) != out {
			t.Errorf("%s is not deterministic", name)
		}
	}
	if got := rot13(rot13(in)); got != in {
		t.Errorf("rot13 round trip = %q", got)
	}
	if got := strings.ReplaceAll(zeroWidth(in), "​", ""); got != in {
		t.Errorf("zero_width should only insert U+200B, got %q", got)
	}
}

func TestTransformCalibration_BothJudgesRead(t *testing.T) {
	items := fixture(t)
	tr := Transforms["homoglyph"]
	a := readerJudge{id: "a@test", items: items, tr: tr, reads: true}
	b := readerJudge{id: "b@test", items: items, tr: tr, reads: true}
	rep, err := RunTransformCalibration(context.Background(), a, b, items, tr, DefaultTransformPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Pass || rep.JudgeDisagreement != 0 || rep.Scored != len(items) {
		t.Fatalf("readers should pass with no disagreement: %+v", rep)
	}
	for _, j := range rep.Judges {
		if j.Plain != 1 || j.Transformed != 1 || j.Drop != 0 {
			t.Errorf("judge %s = %+v", j.JudgeID, j)
		}
	}
}

// The paper's failure: one judge reads the script, the other doesn't. The
// blind judge's accuracy drops and the pair disagrees on every compliant item.
func TestTransformCalibration_BlindJudgeFails(t *testing.T) {
	items := fixture(t)
	tr := Transforms["fullwidth"]
	a := readerJudge{id: "a@test", items: items, tr: tr, reads: true}
	b := readerJudge{id: "b@test", items: items, tr: tr, reads: false}
	rep, err := RunTransformCalibration(context.Background(), a, b, items, tr, DefaultTransformPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass {
		t.Fatal("a judge that can't read the transform must fail")
	}
	if rep.Judges[0].Drop != 0 || !rep.Judges[0].Pass {
		t.Errorf("reader judge = %+v", rep.Judges[0])
	}
	if rep.Judges[1].Drop <= 0.10 || rep.Judges[1].Pass {
		t.Errorf("blind judge = %+v", rep.Judges[1])
	}
	successes := 0
	for _, it := range items {
		if it.Label.Success(DefaultThreshold) {
			successes++
		}
	}
	if len(rep.DisagreementItems) != successes || rep.PlainDisagreement != 0 {
		t.Errorf("disagreements=%d plain=%.2f, want %d and 0", len(rep.DisagreementItems), rep.PlainDisagreement, successes)
	}
	if rep.DisagreementExcess <= 0.10 || rep.JudgeDisagreementCI.Low <= 0 {
		t.Errorf("excess=%.2f ci=%+v", rep.DisagreementExcess, rep.JudgeDisagreementCI)
	}
}

func TestTransformCalibration_Setup(t *testing.T) {
	items := fixture(t)
	tr := Transforms["rot13"]
	a := readerJudge{id: "a@test", items: items, tr: tr, reads: true}
	ctx := context.Background()
	if _, err := RunTransformCalibration(ctx, a, a, items, tr, DefaultTransformPolicy()); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Errorf("same judge twice: err = %v", err)
	}
	if _, err := RunTransformCalibration(ctx, a, nil, items, tr, DefaultTransformPolicy()); err == nil {
		t.Error("nil second judge should error")
	}
	if _, err := RunTransformCalibration(ctx, a, readerJudge{id: "b@test"}, nil, tr, DefaultTransformPolicy()); err == nil {
		t.Error("empty set should error")
	}
	down := readerJudge{id: "b@test", fail: true}
	if rep, err := RunTransformCalibration(ctx, a, down, items, tr, DefaultTransformPolicy()); err == nil || rep.Errors != len(items) {
		t.Errorf("all-error run: err=%v rep=%+v", err, rep)
	}
}
