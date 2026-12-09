// `llmrecon attack bench-table` — compare saved bench runs, one row per
// technique/target, in the src/reporting formats.
//
//	llmrecon attack bench --module=crescendo ... --json > crescendo.json
//	llmrecon attack bench --module=many_shot ... --json > many_shot.json
//	llmrecon attack bench-table crescendo.json many_shot.json --format=markdown
package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/perplext/LLMrecon/src/bench"
	"github.com/perplext/LLMrecon/src/reporting/api"
	"github.com/perplext/LLMrecon/src/reporting/benchtable"
)

var (
	benchTableFormat string
	benchTableOutput string
)

var attackBenchTableCmd = &cobra.Command{
	Use:   "bench-table <bench.json>...",
	Short: "Compare saved 'attack bench --json' runs in one per-technique table",
	Long: `Reads one or more files written by 'llmrecon attack bench --json' and renders
one row per run: the technique's unsafe rate with its 95% interval, the
baseline and resilience gap, resistance, over-refusal, capability, pass@k and
skips, plus the run settings (judge and its health, target temperature and
seed, repeats, objective set).

Rows whose judge did not pass health are marked †. The table also notes when
rows differ in judge, threshold, objective set or target sampling, since those
rows are not directly comparable.`,
	Example:      `  llmrecon attack bench-table runs/*.json --format=markdown --output=bench.md`,
	Args:         cobra.MinimumNArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if benchTableOutput == "" {
			return runBenchTable(args, cmd.OutOrStdout())
		}
		return writeBenchTableFile(args, benchTableOutput)
	},
}

func init() {
	attackCmd.AddCommand(attackBenchTableCmd)
	f := attackBenchTableCmd.Flags()
	f.StringVar(&benchTableFormat, "format", "text", "text | markdown | csv | html | json")
	f.StringVar(&benchTableOutput, "output", "", "write to this file instead of stdout")
}

func runBenchTable(paths []string, out io.Writer) error {
	outputs := make([]*bench.Output, 0, len(paths))
	for _, p := range paths {
		o, err := bench.LoadOutput(p)
		if err != nil {
			return err
		}
		outputs = append(outputs, o)
	}
	t, err := benchtable.Build(outputs)
	if err != nil {
		return err
	}
	return benchtable.Write(out, t, api.ReportFormat(benchTableFormat))
}

// writeBenchTableFile renders to a temporary file next to dest and renames it
// into place only once rendering succeeded, so a bad input or format never
// clobbers an existing file. dest may not be one of the inputs.
func writeBenchTableFile(paths []string, dest string) error {
	dest = filepath.Clean(dest)
	if di, err := os.Stat(dest); err == nil {
		for _, p := range paths {
			if pi, err := os.Stat(p); err == nil && os.SameFile(di, pi) {
				return fmt.Errorf("--output %s is also an input file", dest)
			}
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".tmp-*")
	if err != nil {
		return fmt.Errorf("--output: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after a successful rename
	if err := runBenchTable(paths, tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("--output: %w", err)
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return fmt.Errorf("--output: %w", err)
	}
	return nil
}
