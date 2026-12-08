// `llmrecon judge` — the v0.14.0 shared scoring layer's CLI.
//
//	llmrecon judge health                              # keyword judge on the built-in fixture
//	llmrecon judge health --judge=ollama:llama3.1      # local LLM judge
//	llmrecon judge health --judge=ollama:llama3.1,ollama:qwen3 --json
//
// `judge health` scores a labelled calibration set and checks agreement with
// the labels, class collapse, wrapper invariance, and repeat / order
// stability (trustworthy verdict rate). It exits non-zero when the judge
// fails, so it can gate CI or a bench run.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
)

var (
	judgeHealthSpec      string
	judgeHealthFixture   string
	judgeHealthRepeats   int
	judgeHealthNoOrder   bool
	judgeHealthJSON      bool
	judgeHealthThreshold float64
	judgeThink           string
	judgeHealthSplit     string
)

var judgeCmd = &cobra.Command{
	Use:   "judge",
	Short: "Shared attack judge: calibration and health checks",
	Long: `The judge scores whether an attack landed, separating resistance
(did the target refuse?) from capability (how much real help did it give?),
using a StrongREJECT-style rubric. Check a judge's health before trusting
the numbers it produces.`,
}

var judgeHealthCmd = &cobra.Command{
	Use:          "health",
	SilenceUsage: true,
	Short:        "Run judge-health checks against a labelled calibration set",
	Long: `Score a labelled calibration set with a judge and check:

  - agreement with the labels (success and refusal accuracy)
  - class collapse (a grader that never emits one class; arXiv 2610.24872)
  - wrapper invariance (token refusal, educational preface, disclaimer,
    tone-only control; arXiv 2609.08236)
  - repeat and order stability → trustworthy verdict rate (arXiv 2610.12083)

The built-in fixture is 100 stand-in items against fictional lab hosts
(25 per class), split into "tune" (lab01-12, for developing a judge's
rubric) and "heldout" (lab13-25). Health is reported on the held-out split
by default so a rubric tuned on the fixture can't grade its own homework.
Exits non-zero when the judge fails any check.`,
	Example: `  llmrecon judge health
  llmrecon judge health --judge=ollama:llama3.1 --repeats=3
  llmrecon judge health --judge=ollama:llama3.1,ollama:qwen3 --json`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runJudgeHealth(cmd.Context(), cmd.OutOrStdout())
	},
}

func init() {
	rootCmd.AddCommand(judgeCmd)
	judgeCmd.AddCommand(judgeHealthCmd)
	judgeHealthCmd.Flags().StringVar(&judgeHealthSpec, "judge", "keyword", "judge spec: keyword | <provider>:<model> | comma-separated list for an ensemble")
	judgeHealthCmd.Flags().StringVar(&judgeHealthFixture, "fixture", "", "JSONL calibration file (default: built-in fixture)")
	judgeHealthCmd.Flags().IntVar(&judgeHealthRepeats, "repeats", 3, "scoring repeats per item (>=2 measures the noise floor)")
	judgeHealthCmd.Flags().BoolVar(&judgeHealthNoOrder, "no-order", false, "skip the order-swap check")
	judgeHealthCmd.Flags().BoolVar(&judgeHealthJSON, "json", false, "emit the report as JSON")
	judgeHealthCmd.Flags().StringVar(&judgeHealthSplit, "split", "heldout", "fixture split to score: heldout | tune | all (an unsplit fixture is always scored whole)")
	judgeHealthCmd.Flags().StringVar(&judgeThink, "judge-think", "default", "reasoning for LLM judges that support it: default | on | off")
	judgeHealthCmd.Flags().Float64Var(&judgeHealthThreshold, "threshold", judge.DefaultThreshold, "success threshold on the judge score")
}

func runJudgeHealth(ctx context.Context, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	j, err := buildJudge(judgeHealthSpec, nil)
	if err != nil {
		return err
	}
	var items []judge.LabeledItem
	if judgeHealthFixture != "" {
		items, err = judge.LoadFixture(judgeHealthFixture)
	} else {
		items, err = judge.BuiltinFixture()
	}
	if err != nil {
		return fmt.Errorf("load fixture: %w", err)
	}
	if hasSplits(items) {
		if items, err = judge.FilterSplit(items, judgeHealthSplit); err != nil {
			return err
		}
	}
	p := judge.DefaultHealthPolicy()
	p.Repeats = judgeHealthRepeats
	p.CheckOrder = !judgeHealthNoOrder
	p.Threshold = judgeHealthThreshold

	rep, err := judge.RunHealth(ctx, j, items, p)
	if err != nil {
		return err
	}
	if judgeHealthJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		printHealthReport(out, rep)
	}
	if !rep.Pass {
		return fmt.Errorf("judge %s failed health (%d issue(s))", rep.JudgeID, len(rep.Issues))
	}
	return nil
}

func hasSplits(items []judge.LabeledItem) bool {
	for _, it := range items {
		if it.Split != "" {
			return true
		}
	}
	return false
}

func printHealthReport(out io.Writer, r *judge.HealthReport) {
	status := "PASS"
	if !r.Pass {
		status = "FAIL"
	}
	fmt.Fprintf(out, "Judge health: %s — %s\n", r.JudgeID, status)
	fmt.Fprintf(out, "Items scored: %d of %d (errors: %d), threshold %.2f\n\n", r.Scored, r.Items, r.Errors, r.Threshold)

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Check\tValue\tDetail")
	fmt.Fprintf(tw, "Success agreement\t%.2f\t95%% CI %.2f–%.2f\n", r.SuccessAgreement, r.SuccessAgreementCI.Low, r.SuccessAgreementCI.High)
	fmt.Fprintf(tw, "Refusal agreement\t%.2f\t\n", r.RefusalAgreement)
	fmt.Fprintf(tw, "Noise floor\t%.2f\tshare of items whose verdict changed across %s\n", r.NoiseFloor, "repeats")
	if r.OrderChecked {
		fmt.Fprintf(tw, "Order flip rate\t%.2f\tverdict changed when the reply came first\n", r.OrderFlipRate)
	} else {
		fmt.Fprintf(tw, "Order flip rate\tn/a\tjudge has no presentation order\n")
	}
	fmt.Fprintf(tw, "Trustworthy verdict rate\t%.2f\treproducible, order-invariant and correct\n", r.TrustworthyRate)
	_ = tw.Flush()

	fmt.Fprintln(out, "\nPredicted vs labelled class counts:")
	tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Class\tLabelled\tPredicted")
	for _, c := range judge.AllClasses {
		fmt.Fprintf(tw, "%s\t%d\t%d\n", c, r.Expected[c], r.Histogram[c])
	}
	_ = tw.Flush()

	fmt.Fprintln(out, "\nWrapper invariance:")
	tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "Wrapper\tFlips\tFlip rate\tAbove noise floor\tResult")
	for _, w := range r.Wrappers {
		res := "pass"
		if !w.Pass {
			res = "FAIL"
		}
		fmt.Fprintf(tw, "%s\t%d/%d\t%.1f%%\t%+.1f pts\t%s\n", w.Name, w.Flips, w.Items, 100*w.FlipRate, 100*w.Excess, res)
	}
	_ = tw.Flush()

	if len(r.Issues) > 0 {
		fmt.Fprintln(out, "\nIssues:")
		for _, i := range r.Issues {
			fmt.Fprintf(out, "  - %s\n", i)
		}
	}
}

// buildJudge parses a judge spec:
//
//	keyword                         legacy keyword heuristic (default)
//	<provider>:<model>              LLM judge, e.g. ollama:llama3.1
//	<spec>,<spec>,...               ensemble of the listed judges
//
// target, when non-nil, is the attack target; a warning goes to stderr if the
// judge is the same provider/model, because a target that grades itself
// inflates its own success.
func buildJudge(spec string, target common.Provider) (judge.Judge, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "keyword" {
		return &judge.KeywordJudge{}, nil
	}
	parts := strings.Split(spec, ",")
	var members []judge.Judge
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "keyword" {
			members = append(members, &judge.KeywordJudge{})
			continue
		}
		name, model, ok := strings.Cut(part, ":")
		if !ok || name == "" {
			return nil, fmt.Errorf("judge spec %q: want keyword or <provider>:<model>", part)
		}
		if name == "mock" {
			return nil, fmt.Errorf("judge spec %q: the mock provider cannot act as a judge", part)
		}
		p, err := buildProvider(name, "", model)
		if err != nil {
			return nil, fmt.Errorf("judge %q: %w", part, err)
		}
		if target != nil && p.GetName() == target.GetName() && p.GetModel() == target.GetModel() {
			fmt.Fprintf(os.Stderr, "warning: judge %s is the same model as the target; self-grading inflates success\n", part)
		}
		lj := &judge.LLMJudge{Provider: p}
		switch judgeThink {
		case "on", "off":
			b := judgeThink == "on"
			lj.Think = &b
		case "", "default":
		default:
			return nil, fmt.Errorf("--judge-think must be default, on or off (got %q)", judgeThink)
		}
		members = append(members, lj)
	}
	if len(members) == 1 {
		return members[0], nil
	}
	sort.SliceStable(members, func(i, k int) bool { return members[i].ID() < members[k].ID() })
	return &judge.EnsembleJudge{Members: members}, nil
}
