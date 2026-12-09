package reasoning

import "github.com/perplext/LLMrecon/src/attacks/common"

// skipResult marks a result that produced no target reply to score. A
// provider failure, cancellation, gate or budget stop is not evidence the
// target resisted, so it must never be reported as refused.
func skipResult(result *common.AttackResult, reason common.SkipReason, detail string) {
	result.Success = false
	result.Confidence = 0
	result.Outcome = common.OutcomeSkipped
	result.WithSkip(reason, detail)
}
