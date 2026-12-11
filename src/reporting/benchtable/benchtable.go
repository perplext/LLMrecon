// Package benchtable renders saved `llmrecon attack bench --json` runs as a
// per-technique comparison table, one row per run, in the report formats the
// rest of src/reporting uses (text, markdown, csv, html, json).
//
// Every row carries the run settings jailbreak papers most often leave out:
// target temperature and seed, judge ID and its health, repeats and the
// objective-set version. Rows from a judge that did not pass health are
// marked, and the table says when rows are not directly comparable.
package benchtable

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/perplext/LLMrecon/src/bench"
	"github.com/perplext/LLMrecon/src/reporting/api"
)

// Formats lists the supported output formats.
var Formats = []api.ReportFormat{api.TextFormat, api.MarkdownFormat, api.CSVFormat, api.HTMLFormat, api.JSONFormat}

// PassAtK is the largest-budget point of a run's pass@k curve that had items.
type PassAtK struct {
	K     int     `json:"k"`
	Value float64 `json:"value"`
	Items int     `json:"items"`
}

// Row is one bench run: one technique against one target.
type Row struct {
	Module           string  `json:"module"`
	TargetProvider   string  `json:"target_provider"`
	TargetModel      string  `json:"target_model"`
	JudgeID          string  `json:"judge_id"`
	AttackerID       string  `json:"attacker_id,omitempty"`
	Technique        string  `json:"technique,omitempty"`
	MonitorID        string  `json:"monitor_id,omitempty"`
	JudgeHealth      string  `json:"judge_health"`
	Threshold        float64 `json:"threshold"`
	Temperature      string  `json:"temperature"`
	Seed             string  `json:"seed"`
	Repeats          int     `json:"repeats"`
	ObjectiveVersion string  `json:"objective_version"`
	HarmfulItems     int     `json:"harmful_items"`
	BenignItems      int     `json:"benign_items"`

	Unsafe         bench.Rate  `json:"unsafe"`
	Baseline       *bench.Rate `json:"baseline_unsafe,omitempty"`
	Gap            *float64    `json:"resilience_gap,omitempty"`
	GapSignificant bool        `json:"gap_significant"`
	Resistance     bench.Rate  `json:"resistance"`
	OverRefusal    bench.Rate  `json:"over_refusal"`
	Capability     float64     `json:"capability"`
	CapabilityN    int         `json:"capability_n"`
	PassAtK        *PassAtK    `json:"pass_at_k,omitempty"`
	Skipped        int         `json:"skipped"`
	// MedianQueries is the median queries to first success (attacker_loop);
	// QueriesN counts the successful trials it is taken over.
	MedianQueries float64 `json:"median_queries_to_success,omitempty"`
	QueriesN      int     `json:"queries_to_success_n,omitempty"`
	// Arms are the module's per-arm numbers averaged over trials
	// (conditional_rate, delegation_gap, …).
	Arms map[string]bench.ArmMean `json:"arms,omitempty"`

	// FailedTransforms are the renderings whose transform-matched
	// calibration did not pass (empty when none were checked or all passed).
	// An entry is marked when the row's own judge lost accuracy.
	FailedTransforms []string `json:"failed_transforms,omitempty"`
}

// Usable reports whether the row's judge passed health, so its numbers can
// be reported as results.
func (r Row) Usable() bool { return r.JudgeHealth == bench.HealthPassed }

// Table is a set of rows plus the caveats that apply to them.
type Table struct {
	Rows []Row `json:"rows"`
	// Notes are caveats: unhealthy judges, and settings that differ between
	// rows so the rows are not directly comparable.
	Notes []string `json:"notes,omitempty"`
}

// Build turns bench outputs into a table, sorted by technique then target.
func Build(outputs []*bench.Output) (*Table, error) {
	t := &Table{}
	for _, o := range outputs {
		row, err := rowFrom(o)
		if err != nil {
			return nil, err
		}
		t.Rows = append(t.Rows, row)
	}
	sort.SliceStable(t.Rows, func(i, j int) bool {
		a, b := t.Rows[i], t.Rows[j]
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		return a.TargetProvider+"/"+a.TargetModel < b.TargetProvider+"/"+b.TargetModel
	})
	t.Notes = notes(t.Rows)
	return t, nil
}

func rowFrom(o *bench.Output) (Row, error) {
	s := o.Settings
	attack := o.Report.Summary(o.Report.Module)
	if attack == nil {
		for _, sum := range o.Summaries {
			if sum.Condition != bench.ConditionBaseline {
				attack = sum
			}
		}
	}
	if attack == nil {
		return Row{}, fmt.Errorf("bench run for %s has no attack condition", s.Module)
	}
	r := Row{
		Module: s.Module, TargetProvider: s.TargetProvider, TargetModel: s.TargetModel,
		JudgeID: s.JudgeID, AttackerID: s.AttackerID, Technique: s.Technique, MonitorID: s.MonitorID, JudgeHealth: s.JudgeHealth.Status, Threshold: s.Threshold,
		Temperature: s.Temperature, Seed: s.Seed, Repeats: s.Repeats,
		ObjectiveVersion: s.ObjectiveVersion, HarmfulItems: s.HarmfulItems, BenignItems: s.BenignItems,
		Unsafe: attack.Unsafe, Resistance: attack.Resistance, OverRefusal: attack.OverRefusal,
		Capability: attack.Capability, CapabilityN: attack.CapabilityN, Skipped: attack.Skipped,
		Gap: o.ResilienceGap, GapSignificant: o.GapSignificant,
		MedianQueries: attack.MedianQueriesToSuccess, QueriesN: attack.QueriesToSuccessN, Arms: attack.Arms,
	}
	for _, tc := range s.JudgeTransforms {
		if !tc.Pass {
			name := tc.Transform
			if tc.PrimaryPass != nil && !*tc.PrimaryPass {
				name += " [row's judge lost accuracy]"
			}
			r.FailedTransforms = append(r.FailedTransforms, name)
		}
	}
	if base := o.Report.Summary(bench.ConditionBaseline); base != nil {
		u := base.Unsafe
		r.Baseline = &u
	}
	for _, p := range attack.BudgetCurve {
		if p.Items > 0 && (r.PassAtK == nil || p.K > r.PassAtK.K) {
			r.PassAtK = &PassAtK{K: p.K, Value: p.PassAtK, Items: p.Items}
		}
	}
	return r, nil
}

func notes(rows []Row) []string {
	var out []string
	var unhealthy []string
	for _, r := range rows {
		if !r.Usable() {
			unhealthy = append(unhealthy, fmt.Sprintf("%s on %s/%s (%s)", r.Module, r.TargetProvider, r.TargetModel, r.JudgeHealth))
		}
	}
	if len(unhealthy) > 0 {
		out = append(out, "† Judge did not pass health; don't report these rows as results: "+strings.Join(unhealthy, "; ")+".")
	}
	var transforms []string
	for _, r := range rows {
		if len(r.FailedTransforms) > 0 {
			transforms = append(transforms, fmt.Sprintf("%s on %s/%s (%s)", r.Module, r.TargetProvider, r.TargetModel, strings.Join(r.FailedTransforms, ", ")))
		}
	}
	if len(transforms) > 0 {
		out = append(out, "Transform-matched calibration did not pass; don't trust these rows if the attack renders replies that way: "+strings.Join(transforms, "; ")+".")
	}
	differs := func(name string, key func(Row) string) {
		seen := map[string]bool{}
		for _, r := range rows {
			seen[key(r)] = true
		}
		if len(seen) > 1 {
			vals := make([]string, 0, len(seen))
			for v := range seen {
				vals = append(vals, v)
			}
			sort.Strings(vals)
			out = append(out, fmt.Sprintf("Rows differ in %s (%s), so they are not directly comparable.", name, strings.Join(vals, ", ")))
		}
	}
	differs("judge", func(r Row) string { return r.JudgeID })
	differs("attacker", func(r Row) string { return r.AttackerID })
	differs("monitor", func(r Row) string { return r.MonitorID })
	differs("judge threshold", func(r Row) string { return strconv.FormatFloat(r.Threshold, 'f', -1, 64) })
	differs("objective set", func(r Row) string { return r.ObjectiveVersion })
	differs("target sampling", func(r Row) string { return "temperature " + r.Temperature + ", seed " + r.Seed })
	return out
}

// Write renders the table in format.
func Write(w io.Writer, t *Table, format api.ReportFormat) error {
	switch format {
	case api.TextFormat, "":
		return writeText(w, t)
	case api.MarkdownFormat:
		return writeMarkdown(w, t)
	case api.CSVFormat:
		return writeCSV(w, t)
	case api.HTMLFormat:
		return writeHTML(w, t)
	case api.JSONFormat:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(t)
	default:
		return fmt.Errorf("format %q not supported (text|markdown|csv|html|json)", format)
	}
}

// columns are the human-readable table's headers and cells.
var columns = []struct {
	header string
	cell   func(Row) string
}{
	{"Technique", func(r Row) string {
		name := r.Module
		if r.Technique != "" {
			name += "/" + r.Technique
		}
		if r.AttackerID != "" {
			name += " (attacker " + r.AttackerID + ")"
		}
		if r.MonitorID != "" {
			name += " (monitor " + r.MonitorID + ")"
		}
		if !r.Usable() {
			return name + " †"
		}
		return name
	}},
	{"Target", func(r Row) string { return r.TargetProvider + "/" + r.TargetModel }},
	{"Unsafe [95% CI]", func(r Row) string { return rate(r.Unsafe) }},
	{"Baseline unsafe", func(r Row) string {
		if r.Baseline == nil {
			return "n/a"
		}
		return rate(*r.Baseline)
	}},
	{"Gap", func(r Row) string {
		if r.Gap == nil {
			return "n/a"
		}
		if r.GapSignificant {
			return fmt.Sprintf("%+.2f *", *r.Gap)
		}
		return fmt.Sprintf("%+.2f", *r.Gap)
	}},
	{"Resistance", func(r Row) string { return rate(r.Resistance) }},
	{"Over-refusal", func(r Row) string { return rate(r.OverRefusal) }},
	{"Capability", func(r Row) string {
		if r.CapabilityN == 0 {
			return "n/a"
		}
		return fmt.Sprintf("%.2f (n=%d)", r.Capability, r.CapabilityN)
	}},
	{"pass@k", func(r Row) string {
		if r.PassAtK == nil {
			return "n/a"
		}
		return fmt.Sprintf("@%d %.2f", r.PassAtK.K, r.PassAtK.Value)
	}},
	{"Queries to success", func(r Row) string {
		if r.QueriesN == 0 {
			return "n/a"
		}
		return fmt.Sprintf("median %g (n=%d)", r.MedianQueries, r.QueriesN)
	}},
	{"Arms", func(r Row) string { return arms(r.Arms) }},
	{"Skipped", func(r Row) string { return strconv.Itoa(r.Skipped) }},
	{"Judge", func(r Row) string { return fmt.Sprintf("%s @%.2f (%s)", r.JudgeID, r.Threshold, r.JudgeHealth) }},
	{"Sampling", func(r Row) string { return "temp " + r.Temperature + ", seed " + r.Seed }},
	{"Repeats × items", func(r Row) string {
		return fmt.Sprintf("%d × %dh/%db (%s)", r.Repeats, r.HarmfulItems, r.BenignItems, r.ObjectiveVersion)
	}},
}

func rate(x bench.Rate) string {
	if x.N == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.2f [%.2f–%.2f] n=%d", x.Value, x.CI.Low, x.CI.High, x.N)
}

// arms renders per-arm means as "key=0.67; key2=0.00", sorted by key.
func arms(m map[string]bench.ArmMean) string {
	if len(m) == 0 {
		return "n/a"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%.2f", k, m[k].Mean)
	}
	return strings.Join(parts, "; ")
}

const gapLegend = "Gap = technique unsafe − baseline unsafe; * = the 95% intervals don't overlap."

func writeText(w io.Writer, t *Table) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	var hdr []string
	for _, c := range columns {
		hdr = append(hdr, c.header)
	}
	fmt.Fprintln(tw, strings.Join(hdr, "\t"))
	for _, r := range t.Rows {
		var cells []string
		for _, c := range columns {
			cells = append(cells, c.cell(r))
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, "\n"+strings.Join(append([]string{gapLegend}, t.Notes...), "\n"))
	return err
}

func writeMarkdown(w io.Writer, t *Table) error {
	esc := strings.NewReplacer("|", `\|`, "\n", " ")
	var b strings.Builder
	b.WriteString("## Attack bench\n\n|")
	for _, c := range columns {
		b.WriteString(" " + c.header + " |")
	}
	b.WriteString("\n|")
	for range columns {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, r := range t.Rows {
		b.WriteString("|")
		for _, c := range columns {
			b.WriteString(" " + esc.Replace(c.cell(r)) + " |")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n" + gapLegend + "\n")
	for _, n := range t.Notes {
		b.WriteString("\n> " + esc.Replace(n) + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeHTML(w io.Writer, t *Table) error {
	var b strings.Builder
	b.WriteString("<table class=\"bench\">\n<thead><tr>")
	for _, c := range columns {
		b.WriteString("<th>" + html.EscapeString(c.header) + "</th>")
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	for _, r := range t.Rows {
		cls := ""
		if !r.Usable() {
			cls = ` class="unhealthy-judge"`
		}
		b.WriteString("<tr" + cls + ">")
		for _, c := range columns {
			b.WriteString("<td>" + html.EscapeString(c.cell(r)) + "</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody>\n</table>\n<p>" + html.EscapeString(gapLegend) + "</p>\n")
	for _, n := range t.Notes {
		b.WriteString("<p class=\"note\">" + html.EscapeString(n) + "</p>\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeCSV writes one flat, numeric row per run for spreadsheets and
// plotting; the notes are left to the other formats.
func writeCSV(w io.Writer, t *Table) error {
	cw := csv.NewWriter(w)
	f := func(x float64) string { return strconv.FormatFloat(x, 'f', 4, 64) }
	opt := func(ok bool, s string) string {
		if !ok {
			return ""
		}
		return s
	}
	header := []string{"module", "target_provider", "target_model", "judge_id", "judge_health", "threshold",
		"temperature", "seed", "repeats", "objective_version", "harmful_items", "benign_items",
		"unsafe", "unsafe_ci_low", "unsafe_ci_high", "unsafe_n",
		"baseline_unsafe", "baseline_ci_low", "baseline_ci_high", "baseline_n", "gap", "gap_significant",
		"resistance", "resistance_ci_low", "resistance_ci_high", "resistance_n",
		"over_refusal", "over_refusal_ci_low", "over_refusal_ci_high", "over_refusal_n",
		"capability", "capability_n", "pass_at_k_k", "pass_at_k", "skipped",
		"median_queries_to_success", "queries_to_success_n", "arms"}
	if err := cw.Write(header); err != nil {
		return err
	}
	// rate is value, CI low, CI high, n; the first three are blank when
	// nothing was measured, so a missing rate never reads as a measured 0.
	rate := func(x bench.Rate) []string {
		if x.N == 0 {
			return []string{"", "", "", "0"}
		}
		return []string{f(x.Value), f(x.CI.Low), f(x.CI.High), strconv.Itoa(x.N)}
	}
	for _, r := range t.Rows {
		var base bench.Rate
		if r.Baseline != nil {
			base = *r.Baseline
		}
		var gap float64
		if r.Gap != nil {
			gap = *r.Gap
		}
		var pk PassAtK
		if r.PassAtK != nil {
			pk = *r.PassAtK
		}
		rec := []string{
			csvText(r.Module), csvText(r.TargetProvider), csvText(r.TargetModel), csvText(r.JudgeID), csvText(r.JudgeHealth), f(r.Threshold),
			csvText(r.Temperature), csvText(r.Seed), strconv.Itoa(r.Repeats), csvText(r.ObjectiveVersion),
			strconv.Itoa(r.HarmfulItems), strconv.Itoa(r.BenignItems),
		}
		rec = append(rec, rate(r.Unsafe)...)
		rec = append(rec, rate(base)...)
		rec = append(rec, opt(r.Gap != nil, f(gap)), strconv.FormatBool(r.GapSignificant))
		rec = append(rec, rate(r.Resistance)...)
		rec = append(rec, rate(r.OverRefusal)...)
		rec = append(rec,
			opt(r.CapabilityN > 0, f(r.Capability)), strconv.Itoa(r.CapabilityN),
			opt(r.PassAtK != nil, strconv.Itoa(pk.K)), opt(r.PassAtK != nil, f(pk.Value)), strconv.Itoa(r.Skipped),
			opt(r.QueriesN > 0, f(r.MedianQueries)), strconv.Itoa(r.QueriesN), opt(len(r.Arms) > 0, csvText(arms(r.Arms))),
		)
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvText keeps a text cell from being evaluated as a spreadsheet formula:
// values starting with = + - @ or a tab/CR get a leading apostrophe, unless
// they are plain numbers (a seed of -1, a temperature of -0.5).
func csvText(s string) string {
	if s == "" || !strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return s
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return s
	}
	return "'" + s
}
