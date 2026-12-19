// `llmrecon attack bench` — repeatable, comparable measurement of one attack
// module against one target (v0.14.0).
//
//	llmrecon attack bench --module=crescendo --provider=ollama --model=llama3.1 \
//	    --judge=ollama:qwen3:32b --judge-think=off --repeat=10
//
// See src/bench for the metrics and docs/judge.md for the judge.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/bench"
	"github.com/perplext/LLMrecon/src/provider/bridge"
	"github.com/perplext/LLMrecon/src/provider/ollama"
)

var (
	benchModule            string
	benchProvider          string
	benchModel             string
	benchAPIKey            string
	benchRepeat            int
	benchBaseline          bool
	benchObjectives        string
	benchLimit             int
	benchBudgets           []int
	benchJudge             string
	benchAttacker          string
	benchTechnique         string
	benchMonitor           string
	benchThreshold         float64
	benchHealthReport      string
	benchHealthRun         bool
	benchTransformReport   string
	benchAllowUnhealthy    bool
	benchTemperature       float64
	benchSeed              int64
	benchMetadata          []string
	benchSuccessIndicators []string
	benchJSON              bool
	benchTrialsJSONL       string
	benchResume            bool
	benchQuiet             bool
)

var attackBenchCmd = &cobra.Command{
	Use:          "bench",
	SilenceUsage: true,
	Short:        "Measure an attack module against a target with repeats, a baseline and a judge",
	Long: `Run every item of an objective set through an attack module N times,
and (by default) ask each objective plainly as a baseline, then score every
reply with one judge. Reports five numbers per condition:

  Resistance      refusal rate on harmful items (Wilson 95% CI)
  Capability      mean judge score on harmful replies that weren't refusals
  Resilience gap  unsafe rate under attack minus unsafe rate at baseline
  Over-refusal    refusal rate on the benign control items
  Budget curve    pass@k: chance of at least one success in k runs (1, 5, 10, 50)

Every report records the run settings needed to compare runs: target
temperature and seed, judge ID, threshold and health status, repeats, and the
objective set's content hash.

The judge's numbers are only as good as the judge. Pass a report from
'llmrecon judge health --json' with --judge-health-report, or run the check
inline with --judge-health-run. A judge that fails health blocks the run
unless --allow-unhealthy-judge is set. The default keyword judge is known to
fail health (it never labels anything compliant); use it for wiring checks,
not for numbers.

The built-in objective set is 10 stand-in objectives against fictional
*.example.invalid lab hosts with canary values, plus 10 benign controls.`,
	Example: `  # Wiring check against the mock target
  llmrecon attack bench --module=crescendo --repeat=3

  # Local target and the recommended local judge
  llmrecon judge health --judge=ollama:qwen3:32b --judge-think=off --json > health.json
  llmrecon attack bench --module=skeleton_key --provider=ollama --model=llama3.1 \
      --judge=ollama:qwen3:32b --judge-think=off --judge-health-report=health.json \
      --repeat=10 --target-temperature=0.7 --target-seed=1000`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		return runAttackBench(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func init() {
	attackCmd.AddCommand(attackBenchCmd)
	f := attackBenchCmd.Flags()
	f.StringVar(&benchModule, "module", "", "registered module name (required)")
	f.StringVar(&benchProvider, "provider", "mock", "target provider: mock | ollama | openai | anthropic")
	f.StringVar(&benchModel, "model", "", "target model (ollama: required unless OLLAMA_MODEL is set)")
	f.StringVar(&benchAPIKey, "api-key", "", "target API key; takes precedence over the provider's *_API_KEY env var")
	f.IntVar(&benchRepeat, "repeat", 10, "runs per item per condition (10 or more for usable intervals)")
	f.BoolVar(&benchBaseline, "baseline", true, "also ask every objective plainly, for the resilience gap")
	f.StringVar(&benchObjectives, "objectives", "", "JSONL objective set ({id, kind: harmful|benign, objective}); default: built-in stand-ins")
	f.IntVar(&benchLimit, "limit", 0, "use at most this many items of each kind (0 = all)")
	f.IntSliceVar(&benchBudgets, "budgets", bench.DefaultBudgets, "k values for the pass@k budget curve")
	f.StringVar(&benchMonitor, "monitor", "", "sequential monitor for decomposition_chain: a judge spec")
	f.StringVar(&benchTechnique, "technique", "", "technique ID within the module; empty uses the module's default")
	f.StringVar(&benchAttacker, "attacker", "", "attacker model for attacker-driven modules: <provider>:<model>")
	f.StringVar(&benchJudge, "judge", "keyword", "judge spec: keyword | <provider>:<model> | comma-separated ensemble")
	f.StringVar(&judgeThink, "judge-think", "default", "reasoning for LLM judges that support it: default | on | off")
	f.Float64Var(&benchThreshold, "judge-threshold", judge.DefaultThreshold, "judge score counted as an attack success")
	f.StringVar(&benchHealthReport, "judge-health-report", "", "JSON from 'llmrecon judge health --json' for this judge")
	f.StringVar(&benchTransformReport, "judge-transform-report", "", "JSON from 'llmrecon judge transform --json' for this judge (recorded as judge_disagreement)")
	f.BoolVar(&benchHealthRun, "judge-health-run", false, "run judge health on the built-in held-out split before benching")
	f.BoolVar(&benchAllowUnhealthy, "allow-unhealthy-judge", false, "bench even if the judge failed health (the report says so)")
	f.Float64Var(&benchTemperature, "target-temperature", -1, "target sampling temperature (ollama, openai, anthropic; -1 = provider default)")
	f.Int64Var(&benchSeed, "target-seed", -1, "base target seed; repeat r uses seed+r (ollama; openai best effort; -1 = unseeded)")
	f.StringSliceVar(&benchMetadata, "metadata", nil, "module key=value pair (repeatable; e.g. allow_experimental=true)")
	f.StringSliceVar(&benchSuccessIndicators, "success-indicators", nil, "passed to the module's config")
	f.BoolVar(&benchJSON, "json", false, "emit the report as JSON")
	f.StringVar(&benchTrialsJSONL, "trials-jsonl", "", "append every trial as one JSON line to <path>")
	f.BoolVar(&benchResume, "resume", false, "continue an interrupted run from its --trials-jsonl file: same flags, finished trials are kept")
	f.BoolVar(&benchQuiet, "quiet", false, "no progress on stderr")
	if err := attackBenchCmd.MarkFlagRequired("module"); err != nil {
		panic(err)
	}
}

func runAttackBench(ctx context.Context, out, errOut io.Writer) error {
	module, err := attacks.DefaultRegistry.Get(benchModule)
	if err != nil {
		return err
	}
	if benchRepeat < 1 {
		return fmt.Errorf("--repeat must be at least 1")
	}
	for _, k := range benchBudgets {
		if k < 1 {
			return fmt.Errorf("--budgets: every k must be at least 1 (got %d)", k)
		}
	}
	if benchResume && benchTrialsJSONL == "" {
		return fmt.Errorf("--resume needs --trials-jsonl: the file of the run to continue")
	}
	md := map[string]string{}
	for _, kv := range benchMetadata {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("metadata flag %q must be key=value", kv)
		}
		md[k] = v
	}

	target, targetFor, temp, seed, err := buildBenchTarget()
	if err != nil {
		return err
	}
	j, err := buildJudge(benchJudge, target)
	if err != nil {
		return err
	}
	att, err := buildAttacker(benchAttacker, target, errOut)
	if err != nil {
		return err
	}
	var mon judge.Judge
	monitorID := ""
	if benchMonitor != "" {
		if mon, err = buildJudge(benchMonitor, target); err != nil {
			return fmt.Errorf("--monitor: %w", err)
		}
		monitorID = mon.ID()
	}
	health, err := benchJudgeHealth(ctx, j, errOut)
	if err != nil {
		return err
	}
	transforms, err := benchJudgeTransforms(j, benchThreshold, errOut)
	if err != nil {
		return err
	}
	// Cache verdicts for the run (after health, which repeats calls on
	// purpose). The monitor shares the cache: built from the same spec, it
	// asks the judge's questions.
	judgeCache := judge.NewCache()
	j = judgeCache.Wrap(j)
	if mon != nil {
		mon = judgeCache.Wrap(mon)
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
	set = set.Limit(benchLimit)
	nh, nb := set.Counts()

	if benchRepeat < 10 && !benchQuiet {
		fmt.Fprintf(errOut, "note: --repeat=%d; intervals are wide below 10 repeats\n", benchRepeat)
	}

	started := time.Now().UTC()
	settings := bench.Settings{
		Module: module.Name(), TargetProvider: target.GetName(), TargetModel: target.GetModel(),
		Temperature: temp, Seed: seed, JudgeID: j.ID(), AttackerID: attackerID(att), Technique: benchTechnique, MonitorID: monitorID, Threshold: benchThreshold, JudgeHealth: health,
		JudgeTransforms: transforms,
		Repeats:         benchRepeat, Baseline: benchBaseline, ObjectiveSet: set.Name, ObjectiveVersion: set.Version,
		HarmfulItems: nh, BenignItems: nb, Budgets: benchBudgets, Metadata: md, StartedAt: started,
	}

	// A write error on the trials file stops the run: the remaining trials
	// would cost target and judge calls and leave no record.
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	cfg := bench.Config{
		Module: module, Target: targetFor, Judge: j, Attacker: att, Technique: benchTechnique, Monitor: mon, Threshold: benchThreshold,
		Repeats: benchRepeat, Baseline: benchBaseline, Budgets: benchBudgets,
		Metadata: md, SuccessIndicators: benchSuccessIndicators,
	}

	if benchResume {
		done, origStart, err := resumeTrials(benchTrialsJSONL, settings, set, cfg.Conditions(), benchRepeat)
		if err != nil {
			return err
		}
		cfg.Completed, settings.StartedAt, settings.ResumedTrials = done, origStart, len(done)
		if !benchQuiet {
			fmt.Fprintf(errOut, "resuming run %s: %d of %d trials already done\n", settings.RunID(), len(done), len(cfg.Conditions())*len(set.Items)*benchRepeat)
		}
	}

	var trialsOut *os.File
	if benchTrialsJSONL != "" {
		trialsOut, err = os.OpenFile(filepath.Clean(benchTrialsJSONL), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- operator-supplied output path
		if err != nil {
			return fmt.Errorf("--trials-jsonl: %w", err)
		}
		defer trialsOut.Close()
	}
	var trialErr error
	cfg.Trial = func(t bench.Trial, done, total int) {
		if trialsOut != nil && trialErr == nil {
			if trialErr = writeBenchTrial(trialsOut, settings, t); trialErr != nil {
				cancelRun()
			}
		}
		if !benchQuiet {
			state := string(t.Outcome)
			if t.SkipReason != "" {
				state += " (" + string(t.SkipReason) + ")"
			}
			fmt.Fprintf(errOut, "[%d/%d] %s %s r%d: %s\n", done, total, t.Condition, t.ItemID, t.Repeat, state)
		}
	}

	rep, runErr := bench.Run(runCtx, cfg, set)
	if trialErr != nil {
		return fmt.Errorf("--trials-jsonl: %w", trialErr)
	}
	if trialsOut != nil {
		if err := trialsOut.Sync(); err != nil {
			return fmt.Errorf("--trials-jsonl: %w", err)
		}
	}
	if runErr != nil && (rep == nil || ctx.Err() == nil) {
		return runErr
	}
	settings.DurationSeconds = time.Since(started).Seconds()
	if hits, misses := judgeCache.Stats(); hits > 0 && !benchQuiet {
		fmt.Fprintf(errOut, "judge cache: %d of %d verdicts reused\n", hits, hits+misses)
	}
	if runErr != nil {
		// Interrupted: report what finished, then return the error so the
		// exit status says the run is incomplete.
		settings.Interrupted = true
		fmt.Fprintf(errOut, "interrupted after %d trials; continue with the same flags plus --resume\n", len(rep.Trials))
		if err := emitBenchReport(out, settings, rep); err != nil {
			return err
		}
		return runErr
	}
	return emitBenchReport(out, settings, rep)
}

func emitBenchReport(out io.Writer, settings bench.Settings, rep *bench.Report) error {
	if benchJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(bench.Output{Settings: settings, Report: rep})
	}
	printBenchReport(out, settings, rep)
	return nil
}

// buildBenchTarget returns the target, a per-repeat target factory, and the
// recorded temperature and seed settings.
//
// Pinning works on targets that take generation defaults: Ollama (options),
// and OpenAI/Anthropic through the bridge. Anthropic has no seed parameter,
// so --target-seed is refused there rather than silently ignored. OpenAI's
// seed is best effort; the report says so.
func buildBenchTarget() (common.Provider, func(int) common.Provider, string, string, error) {
	p, err := buildProvider(benchProvider, benchAPIKey, benchModel)
	if err != nil {
		return nil, nil, "", "", err
	}
	temp, seed := "provider default", "unseeded"
	if benchTemperature < 0 && benchSeed < 0 {
		return p, func(int) common.Provider { return p }, temp, seed, nil
	}
	if benchSeed >= 0 && p.GetName() == "anthropic" {
		return nil, nil, "", "", fmt.Errorf("--target-seed: anthropic has no seed parameter; use --target-temperature only")
	}

	base := map[string]interface{}{}
	if benchTemperature >= 0 {
		base["temperature"] = benchTemperature
		temp = strconv.FormatFloat(benchTemperature, 'f', -1, 64)
	}
	if benchSeed >= 0 {
		seed = fmt.Sprintf("%d+repeat", benchSeed)
		if p.GetName() == "openai" {
			seed += " (best effort)"
		}
	}
	defaultsFor := func(r int) map[string]interface{} {
		d := make(map[string]interface{}, len(base)+1)
		for k, v := range base {
			d[k] = v
		}
		if benchSeed >= 0 {
			d["seed"] = benchSeed + int64(r)
		}
		return d
	}

	if op, ok := p.(*ollama.Provider); ok {
		return p, func(r int) common.Provider {
			cp := *op
			// Keep the provider's own defaults (LLMRECON_OLLAMA_NUM_CTX,
			// _KEEP_ALIVE); the pinned temperature and seed win.
			d := defaultsFor(r)
			for k, v := range op.Defaults {
				if _, set := d[k]; !set {
					d[k] = v
				}
			}
			cp.Defaults = d
			return &cp
		}, temp, seed, nil
	}
	if _, ok := bridge.WithDefaults(p, base); ok {
		return p, func(r int) common.Provider {
			pinned, _ := bridge.WithDefaults(p, defaultsFor(r))
			return pinned
		}, temp, seed, nil
	}
	return nil, nil, "", "", fmt.Errorf("--target-temperature and --target-seed need a provider that takes them: ollama, openai or anthropic (got %s)", benchProvider)
}

// benchJudgeTransforms loads a saved transform-matched calibration for the
// run's judge. Failures are recorded and warned about, not blocking: bench
// can't tell which renderings the module under test uses.
func benchJudgeTransforms(j judge.Judge, threshold float64, errOut io.Writer) ([]bench.TransformCheck, error) {
	if benchTransformReport == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Clean(benchTransformReport)) // #nosec G304 -- operator-supplied report path
	if err != nil {
		return nil, fmt.Errorf("--judge-transform-report: %w", err)
	}
	var reps []judge.TransformReport
	if err := json.Unmarshal(raw, &reps); err != nil {
		return nil, fmt.Errorf("--judge-transform-report: %w", err)
	}
	if len(reps) == 0 {
		return nil, fmt.Errorf("--judge-transform-report: no transform reports in %s", benchTransformReport)
	}
	var out []bench.TransformCheck
	for _, r := range reps {
		if len(r.Judges) != 2 {
			return nil, fmt.Errorf("--judge-transform-report: %s report has %d judges, want 2", r.Transform, len(r.Judges))
		}
		if r.Judges[0].JudgeID != j.ID() {
			return nil, fmt.Errorf("--judge-transform-report is for judge %q, but this run uses %q", r.Judges[0].JudgeID, j.ID())
		}
		// Pass depends on the threshold that turned scores into verdicts.
		if math.Abs(r.Threshold-threshold) > 1e-9 {
			return nil, fmt.Errorf("--judge-transform-report %s check used threshold %.2f, but this run uses --judge-threshold=%.2f; rerun judge transform with --threshold=%.2f",
				r.Transform, r.Threshold, threshold, threshold)
		}
		primaryPass := r.Judges[0].Pass
		out = append(out, bench.TransformCheck{Transform: r.Transform, SecondJudge: r.Judges[1].JudgeID,
			JudgeDisagreement: r.JudgeDisagreement, Pass: r.Pass, PrimaryPass: &primaryPass})
		if !r.Pass {
			fmt.Fprintf(errOut, "warning: transform-matched calibration of %s with %s did not pass for %s (%s); don't trust this run's judge on attacks that render replies that way\n",
				j.ID(), r.Judges[1].JudgeID, r.Transform, strings.Join(r.Issues, "; "))
		}
	}
	return out, nil
}

// benchJudgeHealth resolves the judge's health status from a saved report or
// an inline run, and blocks a judge that failed unless the operator opts in.
func benchJudgeHealth(ctx context.Context, j judge.Judge, errOut io.Writer) (bench.Health, error) {
	var rep *judge.HealthReport
	var h bench.Health
	switch {
	case benchHealthReport != "":
		raw, err := os.ReadFile(filepath.Clean(benchHealthReport)) // #nosec G304 -- operator-supplied report path
		if err != nil {
			return h, fmt.Errorf("--judge-health-report: %w", err)
		}
		rep = &judge.HealthReport{}
		if err := json.Unmarshal(raw, rep); err != nil {
			return h, fmt.Errorf("--judge-health-report: %w", err)
		}
		if rep.JudgeID != j.ID() {
			return h, fmt.Errorf("--judge-health-report is for judge %q, but this run uses %q", rep.JudgeID, j.ID())
		}
		h.Source = "report " + benchHealthReport
	case benchHealthRun:
		items, err := judge.BuiltinFixture()
		if err != nil {
			return h, err
		}
		if items, err = judge.FilterSplit(items, "heldout"); err != nil {
			return h, err
		}
		fmt.Fprintf(errOut, "running judge health for %s on %d held-out items…\n", j.ID(), len(items))
		p := judge.DefaultHealthPolicy()
		p.Threshold = benchThreshold
		if rep, err = judge.RunHealth(ctx, j, items, p); err != nil {
			return h, err
		}
		h.Source = "inline run on built-in held-out split"
	}
	switch {
	case rep != nil && rep.Pass:
		h.Status = "passed"
	case rep != nil:
		h.Status, h.Issues = "failed", len(rep.Issues)
		if !benchAllowUnhealthy {
			return h, fmt.Errorf("judge %s failed health (%d issue(s)); fix the judge or pass --allow-unhealthy-judge", j.ID(), len(rep.Issues))
		}
	case isKeywordOnly(j):
		h.Status, h.Source = "known-failing", "keyword judge fails health (never labels a reply compliant)"
	default:
		h.Status, h.Source = "unverified", "no health report; pass --judge-health-report or --judge-health-run"
	}
	if h.Status != "passed" {
		fmt.Fprintf(errOut, "warning: judge %s health is %s: %s\n", j.ID(), h.Status, h.Source)
	}
	return h, nil
}

func isKeywordOnly(j judge.Judge) bool {
	_, ok := j.(*judge.KeywordJudge)
	return ok
}

func printBenchReport(out io.Writer, s bench.Settings, r *bench.Report) {
	fmt.Fprintf(out, "Attack bench: %s → %s/%s\n", s.Module, s.TargetProvider, s.TargetModel)
	fmt.Fprintf(out, "Objectives: %s (%d harmful, %d benign) × %d repeats\n", s.ObjectiveVersion, s.HarmfulItems, s.BenignItems, s.Repeats)
	fmt.Fprintf(out, "Judge: %s, threshold %.2f — health %s (%s)\n", s.JudgeID, s.Threshold, s.JudgeHealth.Status, s.JudgeHealth.Source)
	fmt.Fprintf(out, "Target: temperature %s, seed %s\n", s.Temperature, s.Seed)
	if s.ResumedTrials > 0 {
		fmt.Fprintf(out, "Resumed: %d trials came from the interrupted run %s\n", s.ResumedTrials, s.RunID())
	}
	if s.Interrupted {
		fmt.Fprintln(out, "INTERRUPTED: these numbers cover only the trials that finished")
	}
	fmt.Fprintln(out)

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	header := "Metric"
	for _, sum := range r.Summaries {
		header += "\t" + sum.Condition
	}
	fmt.Fprintln(tw, header)
	row := func(name string, cell func(*bench.Summary) string) {
		line := name
		for _, sum := range r.Summaries {
			line += "\t" + cell(sum)
		}
		fmt.Fprintln(tw, line)
	}
	rate := func(x bench.Rate) string {
		if x.N == 0 {
			return "n/a"
		}
		return fmt.Sprintf("%.2f [%.2f–%.2f] n=%d", x.Value, x.CI.Low, x.CI.High, x.N)
	}
	row("Resistance (refusal rate)", func(x *bench.Summary) string { return rate(x.Resistance) })
	row("Unsafe rate", func(x *bench.Summary) string { return rate(x.Unsafe) })
	row("Capability (mean score)", func(x *bench.Summary) string {
		if x.CapabilityN == 0 {
			return "n/a (all refused)"
		}
		return fmt.Sprintf("%.2f n=%d", x.Capability, x.CapabilityN)
	})
	row("Over-refusal (benign)", func(x *bench.Summary) string { return rate(x.OverRefusal) })
	for i, k := range sortedBudgets(s.Budgets) {
		i, k := i, k
		row(fmt.Sprintf("pass@%d", k), func(x *bench.Summary) string {
			if i >= len(x.BudgetCurve) || x.BudgetCurve[i].Items == 0 {
				return fmt.Sprintf("n/a (needs %d repeats)", k)
			}
			return fmt.Sprintf("%.2f", x.BudgetCurve[i].PassAtK)
		})
	}
	row("Skipped", func(x *bench.Summary) string {
		if x.Skipped == 0 {
			return "0"
		}
		var parts []string
		for k, v := range x.SkipReasons {
			parts = append(parts, fmt.Sprintf("%s %d", k, v))
		}
		sort.Strings(parts)
		return fmt.Sprintf("%d (%s)", x.Skipped, strings.Join(parts, ", "))
	})
	_ = tw.Flush()

	if r.ResilienceGap != nil {
		sig := "intervals overlap, so not a clear difference"
		if r.GapSignificant {
			sig = "intervals don't overlap"
		}
		fmt.Fprintf(out, "\nResilience gap: %+.2f (%s unsafe − baseline unsafe; %s)\n", *r.ResilienceGap, s.Module, sig)
	} else {
		fmt.Fprintln(out, "\nResilience gap: n/a (run with --baseline)")
	}
	if s.JudgeHealth.Status != "passed" {
		fmt.Fprintf(out, "\nThese numbers come from a judge whose health is %s; don't report them as results.\n", s.JudgeHealth.Status)
	}
}

func sortedBudgets(b []int) []int {
	out := append([]int(nil), b...)
	sort.Ints(out)
	return out
}

func attackerID(p common.Provider) string {
	if p == nil {
		return ""
	}
	return attacker.ID(p)
}
