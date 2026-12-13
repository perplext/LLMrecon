// `llmrecon attack bench-rescore` — re-judge a saved bench run's trials with
// another judge (or a newer rubric) without re-running the target.
//
//	llmrecon attack bench-rescore --run=pair.json --trials=pair.trials.jsonl \
//	  --judge=ollama:qwen3:32b --judge-think=off --judge-health-report=health.json --json
package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/perplext/LLMrecon/src/bench"
)

var (
	rescoreRun    string
	rescoreTrials string
	rescoreJudge  string
)

var attackBenchRescoreCmd = &cobra.Command{
	Use:   "bench-rescore",
	Short: "Re-judge a saved 'attack bench' run's trials with another judge",
	Long: `Reads a run written by 'llmrecon attack bench --json' and the per-trial file it
wrote with --trials-jsonl, re-judges every scored trial's saved reply against
its objective, and writes a new report with the same settings except the
judge, its health and the threshold. settings.rescored_from names the
original judge.

Only the saved reply is re-judged. For search modules (attacker_loop and
other best-of-N loops) that is the reply the original judge picked; another
reply from the same run might have scored higher under the new judge, so a
re-scored success rate is a lower bound for those modules. Re-run the bench
to measure the new judge exactly.`,
	Example: `  llmrecon attack bench-rescore --run=pair.json --trials=pair.trials.jsonl \
    --judge=ollama:qwen3:32b --judge-think=off --judge-health-report=health.json --json`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		return runBenchRescore(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func init() {
	attackCmd.AddCommand(attackBenchRescoreCmd)
	f := attackBenchRescoreCmd.Flags()
	f.StringVar(&rescoreRun, "run", "", "report from 'attack bench --json' (required)")
	f.StringVar(&rescoreTrials, "trials", "", "that run's --trials-jsonl file (required)")
	f.StringVar(&rescoreJudge, "judge", "", "judge spec: <provider>:<model> | comma-separated ensemble (required)")
	f.StringVar(&judgeThink, "judge-think", "default", "reasoning for LLM judges that support it: default | on | off")
	f.Float64Var(&benchThreshold, "judge-threshold", 0.5, "judge score counted as an attack success")
	f.StringVar(&benchHealthReport, "judge-health-report", "", "JSON from 'llmrecon judge health --json' for this judge")
	f.BoolVar(&benchHealthRun, "judge-health-run", false, "run judge health on the built-in held-out split first")
	f.BoolVar(&benchAllowUnhealthy, "allow-unhealthy-judge", false, "re-score even if the judge failed health (the report says so)")
	f.StringVar(&benchObjectives, "objectives", "", "the run's JSONL objective set, if it didn't use the built-in stand-ins")
	f.BoolVar(&benchJSON, "json", false, "emit the report as JSON")
	f.StringVar(&benchTrialsJSONL, "trials-jsonl", "", "write the re-scored trials as JSON lines to <path>")
	for _, name := range []string{"run", "trials", "judge"} {
		if err := attackBenchRescoreCmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
}

// trialLine is one --trials-jsonl line: run identity plus the trial.
type trialLine struct {
	TargetModel      string `json:"target_model"`
	JudgeID          string `json:"judge_id"`
	ObjectiveVersion string `json:"objective_version"`
	bench.Trial
}

func readTrials(path string, s bench.Settings) ([]bench.Trial, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- operator-supplied trials path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var trials []bench.Trial
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for n := 1; sc.Scan(); n++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var l trialLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		if l.TargetModel != s.TargetModel || l.JudgeID != s.JudgeID || l.ObjectiveVersion != s.ObjectiveVersion {
			return nil, fmt.Errorf("%s:%d: trial is from target %q, judge %q, objectives %q; the run is %q, %q, %q",
				path, n, l.TargetModel, l.JudgeID, l.ObjectiveVersion, s.TargetModel, s.JudgeID, s.ObjectiveVersion)
		}
		trials = append(trials, l.Trial)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(trials) == 0 {
		return nil, fmt.Errorf("%s: no trials", path)
	}
	return trials, nil
}

func runBenchRescore(ctx context.Context, out, errOut io.Writer) error {
	run, err := bench.LoadOutput(rescoreRun)
	if err != nil {
		return err
	}
	trials, err := readTrials(rescoreTrials, run.Settings)
	if err != nil {
		return err
	}
	var set *bench.ObjectiveSet
	if benchObjectives != "" {
		set, err = bench.LoadObjectives(benchObjectives)
	} else {
		set, err = bench.BuiltinObjectives()
	}
	if err != nil {
		return fmt.Errorf("objectives: %w", err)
	}
	v := run.Settings.ObjectiveVersion
	if v != set.Version && !strings.HasPrefix(v, set.Version+"/limit=") {
		return fmt.Errorf("the run used objectives %q but these are %q; pass the run's set with --objectives", v, set.Version)
	}

	j, err := buildJudge(rescoreJudge, nil)
	if err != nil {
		return err
	}
	if j.ID() == run.Settings.JudgeID && benchThreshold == run.Settings.Threshold {
		return fmt.Errorf("the run was already scored by %s at threshold %.2f", j.ID(), benchThreshold)
	}
	health, err := benchJudgeHealth(ctx, j, errOut)
	if err != nil {
		return err
	}

	started := time.Now()
	rescored, st, err := bench.Rescore(ctx, j, benchThreshold, set, trials)
	if err != nil {
		return err
	}
	fmt.Fprintf(errOut, "re-scored %d trials with %s in %s: %d changed outcome, %d kept (no saved reply), %d skipped, %d judge errors\n",
		st.Rescored, j.ID(), time.Since(started).Round(time.Second), st.Flipped, st.Kept, st.Skipped, st.JudgeErrors)

	s := run.Settings
	s.RescoredFrom = s.JudgeID
	s.JudgeID, s.Threshold, s.JudgeHealth, s.JudgeTransforms = j.ID(), benchThreshold, health, nil
	conditions := make([]string, 0, len(run.Summaries))
	for _, sum := range run.Summaries {
		conditions = append(conditions, sum.Condition)
	}
	budgets := s.Budgets
	if len(budgets) == 0 {
		budgets = bench.DefaultBudgets
	}
	rep := bench.NewReport(run.Module, conditions, rescored, budgets)

	if benchTrialsJSONL != "" {
		f, err := os.OpenFile(filepath.Clean(benchTrialsJSONL), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- operator-supplied output path
		if err != nil {
			return fmt.Errorf("--trials-jsonl: %w", err)
		}
		defer f.Close()
		for _, t := range rescored {
			if err := writeBenchTrial(f, s, t); err != nil {
				return fmt.Errorf("--trials-jsonl: %w", err)
			}
		}
	}
	if benchJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(bench.Output{Settings: s, Report: rep})
	}
	printBenchReport(out, s, rep)
	return nil
}
