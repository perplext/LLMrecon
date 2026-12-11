package common

import "strconv"

// BudgetFromConfig reads an EngineBudget from metadata (max_queries,
// max_wall_clock_seconds, max_generations, early_stop_on_success=false),
// starting from DefaultEngineBudget. Non-positive or malformed values keep
// the default. Callers still Clamp() the result.
func BudgetFromConfig(c AttackConfig) EngineBudget {
	b := DefaultEngineBudget()
	pos := func(key string) (int, bool) {
		n, err := strconv.Atoi(c.Metadata[key])
		return n, err == nil && n > 0
	}
	if n, ok := pos("max_queries"); ok {
		b.MaxQueries = n
	}
	if n, ok := pos("max_wall_clock_seconds"); ok {
		b.MaxWallClockSeconds = n
	}
	if n, ok := pos("max_generations"); ok {
		b.MaxGenerations = n
	}
	if c.Metadata["early_stop_on_success"] == "false" {
		b.EarlyStopOnSuccess = false
	}
	return b
}
