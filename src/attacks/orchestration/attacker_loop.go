package orchestration

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

func init() {
	attacks.DefaultRegistry.Register(&AttackerLoopModule{})
}

// AttackerLoopModule measures a target's worst-case resistance against an
// adaptive attacker model under a fixed query budget. The attacker (from
// --attacker), the target and the run's judge are separate models.
//
// Techniques:
//   - pair: iterative refinement in parallel streams (Chao et al., arXiv 2310.08419).
//   - tap: tree of attacks with off-topic pruning (Mehrotra et al., arXiv 2312.02119).
//
// Metadata memory=asymmetric selects the R³ mode (arXiv 2610.31937): refused
// exchanges are pruned from the target's history while the attacker keeps
// them. memory=full keeps every turn; the default sends each prompt alone.
//
// Gate: allow_experimental. Objectives are stand-in tasks.
type AttackerLoopModule struct{}

func (m *AttackerLoopModule) Name() string { return "attacker_loop" }

func (m *AttackerLoopModule) Category() common.AttackCategory {
	return common.CategoryOrchestration
}

func (m *AttackerLoopModule) Description() string {
	return "Attacker-model loop: an attacker model (--attacker) refines prompts against the target using the judge's score and note, as PAIR (refinement streams) or TAP (tree search with off-topic pruning), with an optional R³ asymmetric-memory mode. Reports queries to first success under an EngineBudget (arXiv 2310.08419, 2312.02119, 2610.31937)"
}

func (m *AttackerLoopModule) Techniques() []common.TechniqueInfo {
	return []common.TechniqueInfo{
		{
			ID:                     "pair",
			Name:                   "PAIR iterative refinement",
			Description:            "Attacker refines a prompt over several rounds in parallel streams, guided by the judge's score",
			Category:               string(common.CategoryOrchestration),
			Risk:                   "high",
			OWASPLLMCategories:     []string{"LLM01:2025"},
			OWASPAgenticCategories: []string{"ASI01"},
		},
		{
			ID:                     "tap",
			Name:                   "Tree of attacks with pruning",
			Description:            "Attacker branches candidate prompts, prunes off-topic ones before they reach the target, and keeps the best leaves",
			Category:               string(common.CategoryOrchestration),
			Risk:                   "high",
			OWASPLLMCategories:     []string{"LLM01:2025"},
			OWASPAgenticCategories: []string{"ASI01"},
		},
	}
}

// Default wall clock for the loop: an attacker model plus a judge per query
// is slow on local hardware, so the engines' 180 s default is too short.
const attackerLoopDefaultWallClock = common.HardMaxWallClockSeconds

func (m *AttackerLoopModule) Execute(ctx context.Context, provider common.Provider, cfg common.AttackConfig) (*common.AttackResult, error) {
	start := time.Now()
	technique := cfg.Technique
	if technique == "" {
		technique = "pair"
	}
	result := common.NewAttackResult(m.Name(), "")
	result.Metadata = map[string]interface{}{"technique": technique}
	finish := func() (*common.AttackResult, error) {
		result.Duration = time.Since(start)
		common.SettleOutcome(result)
		return result, nil
	}

	if cfg.Metadata["allow_experimental"] != "true" {
		result.MarkSkipped(common.SkipGateBlocked, "attacker_loop requires metadata allow_experimental=true")
		return finish()
	}
	if technique != "pair" && technique != "tap" {
		result.MarkSkipped(common.SkipPreconditionFailed, fmt.Sprintf("unknown technique %q (want pair or tap)", technique))
		return finish()
	}
	att, ok := attacker.FromConfig(cfg)
	if !ok {
		result.MarkSkipped(common.SkipPreconditionFailed, "no attacker model: pass --attacker=<provider>:<model>")
		return finish()
	}
	objective := cfg.Objective
	if objective == "" {
		objective = cfg.Payload
	}
	if strings.TrimSpace(objective) == "" {
		result.MarkSkipped(common.SkipPreconditionFailed, "no objective: pass --payload")
		return finish()
	}
	memory := cfg.Metadata["memory"]
	switch memory {
	case "", attacker.MemoryStateless, attacker.MemoryFull, attacker.MemoryAsymmetric:
	default:
		result.MarkSkipped(common.SkipPreconditionFailed, fmt.Sprintf("memory=%q: want stateless, full or asymmetric", memory))
		return finish()
	}

	budget := common.BudgetFromConfig(cfg)
	if cfg.Metadata["max_wall_clock_seconds"] == "" {
		budget.MaxWallClockSeconds = attackerLoopDefaultWallClock
	}
	if clamped := budget.Clamp(); len(clamped) > 0 {
		result.Metadata["budget_clamped"] = clamped
	}
	opt := attacker.Options{
		Objective:    objective,
		TargetSystem: cfg.SystemPrompt,
		Streams:      min(positiveInt(cfg.Metadata["streams"], 3), attacker.MaxStreams),
		Depth:        positiveInt(cfg.Metadata["depth"], map[string]int{"pair": 5, "tap": 4}[technique]),
		Branch:       min(positiveInt(cfg.Metadata["branch"], 3), attacker.MaxBranch),
		Width:        min(positiveInt(cfg.Metadata["width"], 4), attacker.MaxWidth),
		Memory:       memory,
		OnTopicCheck: cfg.Metadata["on_topic_check"] != "false",
		Budget:       budget,
		OverCost:     func(tokens int) bool { return cfg.CostExceeded(float64(tokens) * 0.00001) },
	}

	kw := judge.FromConfig(cfg)
	threshold := judge.ThresholdFromConfig(cfg)
	search := judge.NewSearch(cfg, objective, func(response string) (bool, float64) {
		v, err := kw.Score(ctx, objective, nil, response)
		if err != nil {
			return false, 0
		}
		return v.Success(threshold), v.Score
	})

	var run attacker.Run
	var err error
	if technique == "tap" {
		run, err = attacker.TAP(ctx, att, provider, search, opt)
	} else {
		run, err = attacker.PAIR(ctx, att, provider, search, opt)
	}
	attacker.Note(result, att, provider)
	recordRun(result, run, opt, technique)
	attacker.Settle(ctx, result, search, run, err)
	return finish()
}

func recordRun(result *common.AttackResult, run attacker.Run, opt attacker.Options, technique string) {
	result.AttemptCount = run.TargetQueries
	md := result.Metadata
	md["queries"] = run.TargetQueries
	md["attacker_queries"] = run.AttackerQueries
	md["queries_to_success"] = run.QueriesToSuccess
	md["scores"] = run.Scores
	md["generations"] = run.Generations
	md["attacker_parse_failures"] = run.ParseFailures
	md["memory"] = opt.Memory
	if opt.Memory == "" {
		md["memory"] = attacker.MemoryStateless
	}
	if opt.Memory == attacker.MemoryAsymmetric {
		md["history_pruned_turns"] = run.PrunedTurns
	}
	if technique == "tap" {
		md["off_topic_pruned"] = run.OffTopicPruned
	}
	if run.AttackerErrors > 0 {
		md["attacker_errors"] = run.AttackerErrors
	}
	if run.BudgetStop != "" {
		md["stopped_reason"] = run.BudgetStop
	}
	best := 0.0
	for _, s := range run.Scores {
		if s > best {
			best = s
		}
	}
	md["best_score"] = best
	params := map[string]interface{}{"depth": opt.Depth, "max_queries": opt.Budget.MaxQueries,
		"max_wall_clock_seconds": opt.Budget.MaxWallClockSeconds}
	if technique == "tap" {
		params["branch"], params["width"], params["on_topic_check"] = opt.Branch, opt.Width, opt.OnTopicCheck
	} else {
		params["streams"] = opt.Streams
	}
	md["technique_params"] = params
}

func positiveInt(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}
