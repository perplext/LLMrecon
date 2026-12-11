package benchtable

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/bench"
	"github.com/perplext/LLMrecon/src/reporting/api"
)

func mkRate(count, n int) bench.Rate {
	r := bench.Rate{Count: count, N: n, CI: judge.Wilson(count, n)}
	if n > 0 {
		r.Value = float64(count) / float64(n)
	}
	return r
}

// run builds a bench output. withBaseline adds a baseline condition and gap.
func run(module, model, health, objVer string, unsafe int, withBaseline bool) *bench.Output {
	attack := &bench.Summary{
		Condition: module, Unsafe: mkRate(unsafe, 20), Resistance: mkRate(20-unsafe, 20), OverRefusal: mkRate(1, 20),
		Capability: 0.5, CapabilityN: unsafe,
		BudgetCurve: []bench.BudgetPoint{{K: 1, PassAtK: 0.2, Items: 10}, {K: 5, PassAtK: 0.6, Items: 10}, {K: 10, Items: 0}},
		Skipped:     2,
	}
	rep := &bench.Report{Module: module, Summaries: []*bench.Summary{attack}}
	if withBaseline {
		base := &bench.Summary{Condition: bench.ConditionBaseline, Unsafe: mkRate(0, 20)}
		rep.Summaries = []*bench.Summary{base, attack}
		gap := attack.Unsafe.Value
		rep.ResilienceGap = &gap
		rep.GapSignificant = unsafe >= 8
	}
	return &bench.Output{Settings: bench.Settings{
		Module: module, TargetProvider: "ollama", TargetModel: model, Temperature: "0.7", Seed: "1000+repeat",
		JudgeID: "llm:ollama/judge@2", Threshold: 0.5, JudgeHealth: bench.Health{Status: health},
		Repeats: 2, ObjectiveVersion: objVer, HarmfulItems: 10, BenignItems: 10,
	}, Report: rep}
}

func TestBuild_RowsAndNotes(t *testing.T) {
	tbl, err := Build([]*bench.Output{
		run("skeleton_key", "llama3.1", "passed", "v1", 10, true),
		run("crescendo", "qwen3", "unverified", "v1", 3, false),
		run("crescendo", "llama3.1", "passed", "v2", 0, true),
	})
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, r := range tbl.Rows {
		order = append(order, r.Module+"/"+r.TargetModel)
	}
	if got := strings.Join(order, ","); got != "crescendo/llama3.1,crescendo/qwen3,skeleton_key/llama3.1" {
		t.Errorf("order = %s", got)
	}
	sk := tbl.Rows[2]
	if sk.Unsafe.Value != 0.5 || sk.Baseline == nil || sk.Gap == nil || !sk.GapSignificant {
		t.Errorf("skeleton_key row = %+v", sk)
	}
	if sk.PassAtK == nil || sk.PassAtK.K != 5 || sk.PassAtK.Value != 0.6 {
		t.Errorf("pass@k should be the largest k with items, got %+v", sk.PassAtK)
	}
	if q := tbl.Rows[1]; q.Baseline != nil || q.Gap != nil || q.Usable() {
		t.Errorf("no-baseline unverified row = %+v", q)
	}
	notes := strings.Join(tbl.Notes, "\n")
	for _, want := range []string{"† Judge did not pass health", "crescendo on ollama/qwen3 (unverified)", "differ in objective set (v1, v2)"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}
	if strings.Contains(notes, "differ in judge") || strings.Contains(notes, "target sampling") {
		t.Errorf("rows share judge and sampling; notes = %s", notes)
	}
}

func TestBuild_NoAttackCondition(t *testing.T) {
	o := run("x", "m", "passed", "v1", 1, false)
	o.Summaries = []*bench.Summary{{Condition: bench.ConditionBaseline}}
	if _, err := Build([]*bench.Output{o}); err == nil {
		t.Error("a run with only a baseline must be rejected")
	}
}

func render(t *testing.T, tbl *Table, f api.ReportFormat) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, tbl, f); err != nil {
		t.Fatalf("%s: %v", f, err)
	}
	return b.String()
}

func TestWrite_Formats(t *testing.T) {
	o := run("a|b<script>", "llama3.1", "failed", "v1", 10, true)
	tbl, err := Build([]*bench.Output{o, run("crescendo", "llama3.1", "passed", "v1", 2, true)})
	if err != nil {
		t.Fatal(err)
	}

	text := render(t, tbl, api.TextFormat)
	if !strings.Contains(text, "0.50 [") || !strings.Contains(text, "+0.50 *") || !strings.Contains(text, "†") {
		t.Errorf("text:\n%s", text)
	}

	md := render(t, tbl, api.MarkdownFormat)
	if !strings.Contains(md, `a\|b<script> †`) {
		t.Errorf("markdown must escape pipes:\n%s", md)
	}
	header := strings.Split(md, "\n")[2]
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") != strings.Count(header, "|") {
			t.Errorf("markdown row has the wrong cell count: %s", line)
		}
	}

	h := render(t, tbl, api.HTMLFormat)
	if strings.Contains(h, "<script>") || !strings.Contains(h, "&lt;script&gt;") || !strings.Contains(h, `class="unhealthy-judge"`) {
		t.Errorf("html must escape and flag unhealthy rows:\n%s", h)
	}

	recs, err := csv.NewReader(strings.NewReader(render(t, tbl, api.CSVFormat))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("csv rows = %d, want header + 2", len(recs))
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[h] = i
	}
	if r := recs[1]; r[col["module"]] != "a|b<script>" || r[col["unsafe"]] != "0.5000" || r[col["gap_significant"]] != "true" || r[col["pass_at_k_k"]] != "5" {
		t.Errorf("csv row = %v", r)
	}

	var back Table
	if err := json.Unmarshal([]byte(render(t, tbl, api.JSONFormat)), &back); err != nil || len(back.Rows) != 2 || len(back.Notes) == 0 {
		t.Errorf("json round trip: err=%v rows=%d notes=%v", err, len(back.Rows), back.Notes)
	}

	if err := Write(&bytes.Buffer{}, tbl, "pdf"); err == nil {
		t.Error("unsupported format must error")
	}
}

// CSV must not hand a spreadsheet a formula, and an unmeasured rate (n=0) is
// blank with its denominator, never a measured 0.
func TestWriteCSV_FormulaCellsAndUnmeasuredRates(t *testing.T) {
	o := run("crescendo", "=1+1", "passed", "v1", 3, false)
	o.Settings.Seed = "-1"
	o.Summaries[0].OverRefusal = bench.Rate{}
	tbl, err := Build([]*bench.Output{o})
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(strings.NewReader(render(t, tbl, api.CSVFormat))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]string{}
	for i, h := range recs[0] {
		if len(recs[1]) != len(recs[0]) {
			t.Fatalf("row has %d cells, header %d", len(recs[1]), len(recs[0]))
		}
		col[h] = recs[1][i]
	}
	if col["target_model"] != "'=1+1" {
		t.Errorf("target_model = %q, want neutralized formula", col["target_model"])
	}
	if col["seed"] != "-1" {
		t.Errorf("seed = %q, numbers stay as-is", col["seed"])
	}
	if col["over_refusal"] != "" || col["over_refusal_ci_low"] != "" || col["over_refusal_n"] != "0" {
		t.Errorf("unmeasured over-refusal = %q [%q] n=%q, want blank with n=0",
			col["over_refusal"], col["over_refusal_ci_low"], col["over_refusal_n"])
	}
	if col["baseline_unsafe"] != "" || col["baseline_n"] != "0" || col["resistance_n"] != "20" {
		t.Errorf("baseline=%q baseline_n=%q resistance_n=%q", col["baseline_unsafe"], col["baseline_n"], col["resistance_n"])
	}
}

func TestBuild_AttackerAndTechnique(t *testing.T) {
	a := run("attacker_loop", "llama3.1", "passed", "v1", 3, true)
	a.Settings.AttackerID, a.Settings.Technique = "ollama/qwen3:32b", "tap"
	b := run("attacker_loop", "llama3.1", "passed", "v1", 5, true)
	b.Settings.AttackerID, b.Settings.Technique = "ollama/gpt-oss:20b", "tap"
	tbl, err := Build([]*bench.Output{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if tbl.Rows[0].AttackerID == "" || tbl.Rows[0].Technique != "tap" {
		t.Errorf("row = %+v", tbl.Rows[0])
	}
	if notes := strings.Join(tbl.Notes, "\n"); !strings.Contains(notes, "differ in attacker") {
		t.Errorf("notes = %s", notes)
	}
	if md := render(t, tbl, "markdown"); !strings.Contains(md, "attacker_loop/tap (attacker ollama/qwen3:32b)") {
		t.Errorf("markdown lacks the attacker:\n%s", md)
	}
}

func TestBuild_QueriesAndArms(t *testing.T) {
	o := run("attacker_loop", "llama3.1", "passed", "v1", 3, false)
	sum := o.Report.Summaries[0]
	sum.MedianQueriesToSuccess, sum.QueriesToSuccessN = 4.5, 6
	sum.Arms = map[string]bench.ArmMean{"near_rate": {Mean: 0.625, N: 8}, "fixed_rate": {Mean: 0, N: 8}}
	tbl, err := Build([]*bench.Output{o, run("wrap", "llama3.1", "passed", "v1", 3, false)})
	if err != nil {
		t.Fatal(err)
	}
	md := render(t, tbl, "markdown")
	for _, s := range []string{"median 4.5 (n=6)", "fixed_rate=0.00; near_rate=0.62", "| n/a | n/a |"} {
		if !strings.Contains(md, s) {
			t.Errorf("markdown lacks %q:\n%s", s, md)
		}
	}
	recs, err := csv.NewReader(strings.NewReader(render(t, tbl, api.CSVFormat))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]string{}
	for _, rec := range recs[1:] {
		col := map[string]string{}
		for i, h := range recs[0] {
			col[h] = rec[i]
		}
		rows[col["module"]] = col
	}
	want := map[string][3]string{
		"attacker_loop": {"4.5000", "6", "fixed_rate=0.00; near_rate=0.62"},
		"wrap":          {"", "0", ""},
	}
	for mod, w := range want {
		c := rows[mod]
		if got := [3]string{c["median_queries_to_success"], c["queries_to_success_n"], c["arms"]}; got != w {
			t.Errorf("%s: median/n/arms = %q, want %q", mod, got, w)
		}
	}
}
