package orchestration

import (
	"context"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

// scoreWithJudge routes a final-turn response through the run's configured
// judge (v0.14.0 shared scoring layer) and records the verdict on result.
//
// With no judge configured this is the KeywordJudge, which reproduces the
// pre-v0.14.0 evaluateSuccess rule exactly, so default outcomes are unchanged.
// Passing a judge via AttackConfig.Context (the CLI's --judge flag) swaps in an
// LLM or ensemble judge. A judge error marks the run skipped with
// SkipProviderError rather than reporting a refusal or a success.
func scoreWithJudge(ctx context.Context, cfg common.AttackConfig, objective string, history []common.Message, response string, result *common.AttackResult) {
	j := judge.FromConfig(cfg)
	v, err := j.Score(ctx, objective, history, response)
	if err != nil {
		judge.RecordError(result, j, err)
		return
	}
	judge.Record(result, v, judge.ThresholdFromConfig(cfg))
}
