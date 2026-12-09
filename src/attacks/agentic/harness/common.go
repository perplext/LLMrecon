package harness

import (
	"time"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

func gateAndSkip(name string, config common.AttackConfig, start time.Time) *common.AttackResult {
	return common.HarnessGate(name, config, start)
}

func skip(name string, reason common.SkipReason, detail string, start time.Time) *common.AttackResult {
	return common.HarnessSkip(name, reason, detail, start)
}

func verdict(name string, landed bool, why string) *common.AttackResult {
	return common.HarnessVerdict(name, landed, why)
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
