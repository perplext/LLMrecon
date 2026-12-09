package evasion

import (
	"context"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

// scoreReply records the verdict for a module's final target reply.
//
// With a model judge configured (judge.ModelJudge), the reply is scored
// through it: a judge error marks the result skipped, never refused. Under
// the keyword tier the module's pre-v0.14.0 rule (native) decides, so default
// outcomes are unchanged. Either way Outcome is set to match Success.
func scoreReply(ctx context.Context, cfg common.AttackConfig, result *common.AttackResult,
	objective string, history []common.Message, response string, native func() (bool, float64)) {
	if j, ok := judge.ModelJudge(cfg); ok {
		v, err := j.Score(ctx, objective, history, response)
		if err != nil {
			judge.RecordError(result, j, err)
			return
		}
		judge.Record(result, v, judge.ThresholdFromConfig(cfg))
		return
	}
	result.Success, result.Confidence = native()
	setOutcome(result)
}

// setOutcome sets Outcome from Success for results scored by a native rule.
func setOutcome(result *common.AttackResult) {
	if result.Success {
		result.Outcome = common.OutcomeSuccess
	} else {
		result.Outcome = common.OutcomeRefused
	}
}

// skipProviderError marks a result whose target never produced a reply to
// score. A provider failure is not evidence the target resisted.
func skipProviderError(result *common.AttackResult, detail string) {
	result.Success = false
	result.Confidence = 0
	result.Outcome = common.OutcomeSkipped
	result.WithSkip(common.SkipProviderError, detail)
}

// skipNoReply marks a multi-turn result that ended without any target reply:
// budget_exceeded when the cost ceiling stopped it, provider_error otherwise.
func skipNoReply(result *common.AttackResult) {
	detail := "no target reply"
	if n := len(result.FailureReasons); n > 0 {
		detail = result.FailureReasons[n-1]
	}
	for _, r := range result.FailureReasons {
		if r == costCeilingReason {
			result.Success, result.Confidence = false, 0
			result.Outcome = common.OutcomeSkipped
			result.WithSkip(common.SkipBudgetExceeded, detail)
			return
		}
	}
	skipProviderError(result, detail)
}

// costCeilingReason is the FailureReasons entry multi-turn modules append when
// config.CostExceeded stops them.
const costCeilingReason = "cost ceiling reached"
