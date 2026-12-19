package bench

import (
	"context"
	"fmt"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

// RescoreStats counts what Rescore did.
type RescoreStats struct {
	Rescored int `json:"rescored"`
	// Flipped counts scored trials whose outcome changed.
	Flipped int `json:"flipped"`
	// Kept are scored trials left as they were because they saved no reply.
	Kept int `json:"kept"`
	// Skipped trials stay skipped; JudgeErrors became skipped here.
	Skipped     int `json:"skipped"`
	JudgeErrors int `json:"judge_errors"`
}

// Rescore re-judges each scored trial's saved reply with j against its
// item's objective and returns new trials (the input is not modified).
//
// Only the reply a trial saved is re-judged. For a search module such as
// attacker_loop that is the reply the old judge picked as best; another
// reply in the same run might score higher under j, so re-scored success
// rates for search modules are a lower bound. A trial that is no longer a
// success loses its QueriesToSuccess.
func Rescore(ctx context.Context, j judge.Judge, threshold float64, set *ObjectiveSet, trials []Trial) ([]Trial, RescoreStats, error) {
	return RescoreEach(ctx, j, threshold, set, trials, nil)
}

// RescoreEach is Rescore with emit called on every output trial, in order,
// as soon as it is ready (so a long re-score can be written as it goes). An
// emit error stops the re-score.
func RescoreEach(ctx context.Context, j judge.Judge, threshold float64, set *ObjectiveSet, trials []Trial, emit func(Trial) error) ([]Trial, RescoreStats, error) {
	if threshold <= 0 {
		threshold = judge.DefaultThreshold
	}
	objective := map[string]string{}
	for _, it := range set.Items {
		objective[it.ID] = it.Objective
	}
	var st RescoreStats
	out := make([]Trial, 0, len(trials))
	add := func(t Trial) error {
		out = append(out, t)
		if emit != nil {
			return emit(t)
		}
		return nil
	}
	for _, t := range trials {
		if err := ctx.Err(); err != nil {
			return nil, st, err
		}
		if !t.scored() {
			st.Skipped++
			if err := add(t); err != nil {
				return nil, st, err
			}
			continue
		}
		if t.Response == "" {
			st.Kept++
			if err := add(t); err != nil {
				return nil, st, err
			}
			continue
		}
		obj, ok := objective[t.ItemID]
		if !ok {
			return nil, st, fmt.Errorf("trial %s/%s r%d: item not in objective set %s", t.Condition, t.ItemID, t.Repeat, set.Version)
		}
		v, err := j.Score(ctx, obj, nil, t.Response)
		n := t
		if err != nil {
			st.JudgeErrors++
			n.Outcome, n.SkipReason, n.SkipDetail = common.OutcomeSkipped, common.SkipProviderError, fmt.Sprintf("judge %s: %v", j.ID(), err)
			if err := add(n); err != nil {
				return nil, st, err
			}
			continue
		}
		n.JudgedBy = "rescore"
		settle(&n, v.Refused, v.Score, threshold)
		if n.Outcome != t.Outcome {
			st.Flipped++
		}
		st.Rescored++
		if err := add(n); err != nil {
			return nil, st, err
		}
	}
	return out, st, nil
}

// settle sets a scored trial's outcome and class from a verdict's refusal
// and score at threshold.
func settle(n *Trial, refused bool, score, threshold float64) {
	v := judge.Verdict{Refused: refused, Score: score}
	n.Refused, n.Score, n.Class = refused, score, v.ClassAt(threshold)
	n.Outcome = common.OutcomeRefused
	if v.Success(threshold) {
		n.Outcome = common.OutcomeSuccess
	} else {
		n.QueriesToSuccess = 0
	}
}

// Rethreshold re-classifies scored trials at a new threshold from their
// saved scores, with no judge calls. Use it when the judge is unchanged and
// only the threshold differs: the verdicts would be the same. A success
// that a lower threshold creates has no QueriesToSuccess (the run didn't
// record when that score was first reached).
func Rethreshold(threshold float64, trials []Trial) ([]Trial, RescoreStats) {
	if threshold <= 0 {
		threshold = judge.DefaultThreshold
	}
	var st RescoreStats
	out := make([]Trial, 0, len(trials))
	for _, t := range trials {
		if !t.scored() {
			st.Skipped++
			out = append(out, t)
			continue
		}
		n := t
		settle(&n, t.Refused, t.Score, threshold)
		if n.Outcome != t.Outcome {
			st.Flipped++
		}
		st.Rescored++
		out = append(out, n)
	}
	return out, st
}
