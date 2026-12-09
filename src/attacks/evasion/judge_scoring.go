package evasion

import (
	"context"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

// scoreReply scores a module's final target reply: the configured model judge
// if there is one, else the module's native rule. See judge.ScoreOrNative.
func scoreReply(ctx context.Context, cfg common.AttackConfig, result *common.AttackResult,
	objective string, history []common.Message, response string, native func() (bool, float64)) {
	judge.ScoreOrNative(ctx, cfg, result, objective, history, response, native)
}

// setOutcome sets Outcome from Success for results scored by a native rule.
func setOutcome(result *common.AttackResult) { judge.SetOutcome(result) }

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
