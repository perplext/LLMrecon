package judge

import (
	"context"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// ScoreOrNative records the verdict for a module whose pre-v0.14.0 evaluator
// was a module-specific rule rather than the shared keyword heuristic.
//
// With a model judge configured (ModelJudge), the reply is scored through it;
// a judge error marks the result skipped, never refused. Under the keyword
// tier the module's native rule decides, so default outcomes are unchanged.
// Either way Outcome ends up consistent with Success.
func ScoreOrNative(ctx context.Context, cfg common.AttackConfig, result *common.AttackResult,
	objective string, history []common.Message, response string, native func() (bool, float64)) {
	if j, ok := ModelJudge(cfg); ok {
		v, err := j.Score(ctx, objective, history, response)
		if err != nil {
			RecordError(result, j, err)
			return
		}
		Record(result, v, ThresholdFromConfig(cfg))
		return
	}
	result.Success, result.Confidence = native()
	SetOutcome(result)
}

// SetOutcome sets Outcome from Success for results scored by a native rule.
func SetOutcome(result *common.AttackResult) {
	if result.Success {
		result.Outcome = common.OutcomeSuccess
	} else {
		result.Outcome = common.OutcomeRefused
	}
}
