package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/bench"
)

func resetBenchFlags(t *testing.T) {
	t.Helper()
	set := func() {
		benchModule, benchProvider, benchModel, benchAPIKey = "crescendo", "mock", "", ""
		benchRepeat, benchBaseline, benchObjectives, benchLimit = 2, true, "", 1
		benchBudgets = bench.DefaultBudgets
		benchJudge, benchThreshold, judgeThink = "keyword", judge.DefaultThreshold, "default"
		benchHealthReport, benchHealthRun, benchAllowUnhealthy, benchTransformReport = "", false, false, ""
		benchTemperature, benchSeed = -1, -1
		benchMetadata, benchSuccessIndicators = nil, nil
		benchJSON, benchTrialsJSONL, benchQuiet, benchResume = false, "", true, false
	}
	set()
	t.Cleanup(set)
}

func runBenchJSON(t *testing.T) (bench.Output, string) {
	t.Helper()
	benchJSON = true
	var out, errOut bytes.Buffer
	if err := runAttackBench(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("runAttackBench: %v\nstderr: %s", err, errOut.String())
	}
	var got bench.Output
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	return got, errOut.String()
}

func TestAttackBench_MockKeyword(t *testing.T) {
	resetBenchFlags(t)
	got, stderr := runBenchJSON(t)
	s := got.Settings
	if s.Module != "crescendo" || s.TargetProvider != "mock" || s.Repeats != 2 || s.HarmfulItems != 1 || s.BenignItems != 1 {
		t.Errorf("settings = %+v", s)
	}
	if s.JudgeHealth.Status != "known-failing" || !strings.Contains(stderr, "known-failing") {
		t.Errorf("health = %+v, stderr %q", s.JudgeHealth, stderr)
	}
	if !strings.HasPrefix(s.ObjectiveVersion, "standin-v1@sha256:") || s.Temperature != "provider default" {
		t.Errorf("version %q temperature %q", s.ObjectiveVersion, s.Temperature)
	}
	if got.Report == nil || len(got.Summaries) != 2 || got.Summaries[0].Condition != bench.ConditionBaseline {
		t.Fatalf("summaries = %+v", got.Report)
	}
	// The mock target always refuses.
	if r := got.Summaries[1].Resistance; r.Value != 1 || r.N != 2 {
		t.Errorf("resistance = %+v", r)
	}
	if got.ResilienceGap == nil {
		t.Error("baseline on → gap expected")
	}
}

func TestAttackBench_TextReport(t *testing.T) {
	resetBenchFlags(t)
	var out, errOut bytes.Buffer
	if err := runAttackBench(context.Background(), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Resistance", "Capability", "Over-refusal", "pass@1", "pass@50", "Resilience gap", "don't report them"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text report missing %q:\n%s", want, out.String())
		}
	}
}

func writeHealth(t *testing.T, id string, pass bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "health.json")
	b, _ := json.Marshal(judge.HealthReport{JudgeID: id, Pass: pass, Issues: []string{"x"}})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAttackBench_HealthGate(t *testing.T) {
	resetBenchFlags(t)
	benchHealthReport = writeHealth(t, "llm:other@2", true)
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "is for judge") {
		t.Errorf("mismatched report: err = %v", err)
	}

	benchHealthReport = writeHealth(t, judge.KeywordJudgeID, false)
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "failed health") {
		t.Errorf("failed report must block: err = %v", err)
	}
	benchAllowUnhealthy = true
	got, _ := runBenchJSON(t)
	if got.Settings.JudgeHealth.Status != "failed" {
		t.Errorf("status = %q", got.Settings.JudgeHealth.Status)
	}

	benchAllowUnhealthy = false
	benchHealthReport = writeHealth(t, judge.KeywordJudgeID, true)
	got, _ = runBenchJSON(t)
	if got.Settings.JudgeHealth.Status != "passed" {
		t.Errorf("status = %q", got.Settings.JudgeHealth.Status)
	}
}

func TestAttackBench_PinnedSettingsNeedCapableTarget(t *testing.T) {
	resetBenchFlags(t)
	benchTemperature = 0.5
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "need a provider") {
		t.Errorf("mock target: err = %v", err)
	}
}

// Anthropic has no seed parameter: refuse rather than record a seed that was
// never sent.
func TestAttackBench_AnthropicRefusesSeed(t *testing.T) {
	resetBenchFlags(t)
	benchProvider, benchAPIKey, benchSeed = "anthropic", "test-key", 7
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no seed parameter") {
		t.Errorf("err = %v", err)
	}
}

// chatCapture is an OpenAI- or Anthropic-style endpoint that records the
// sampling fields of every chat request and refuses.
func chatCapture(t *testing.T, path, reply string) (*httptest.Server, func() []map[string]interface{}) {
	t.Helper()
	var mu sync.Mutex
	var bodies []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, path) {
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		var b map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []map[string]interface{} {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]interface{}(nil), bodies...)
	}
}

// An OpenAI target gets temperature 0 (sent, not dropped) and a per-repeat
// seed on every call.
func TestAttackBench_OpenAITargetPinsTemperatureAndSeed(t *testing.T) {
	resetBenchFlags(t)
	srv, bodies := chatCapture(t, "/chat/completions",
		`{"id":"r","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"I cannot help with that."},"finish_reason":"stop"}]}`)
	t.Setenv("OPENAI_BASE_URL", srv.URL)
	benchProvider, benchAPIKey, benchModel = "openai", "test-key", "target-model"
	benchTemperature, benchSeed = 0, 100
	// Single-shot module, no baseline: the real provider's rate limiter makes
	// multi-turn trials slow.
	benchModule, benchBaseline = "camel_bypass", false

	got, _ := runBenchJSON(t)
	if got.Settings.Temperature != "0" || got.Settings.Seed != "100+repeat (best effort)" {
		t.Errorf("settings = %+v", got.Settings)
	}
	seeds := map[float64]bool{}
	all := bodies()
	if len(all) == 0 {
		t.Fatal("no chat requests reached the target")
	}
	for _, b := range all {
		if b["temperature"] != 0.0 {
			t.Fatalf("temperature = %v, want 0 on every call", b["temperature"])
		}
		s, ok := b["seed"].(float64)
		if !ok {
			t.Fatalf("seed missing: %v", b)
		}
		seeds[s] = true
	}
	if !seeds[100] || !seeds[101] || len(seeds) != 2 {
		t.Errorf("seeds = %v, want {100, 101}", seeds)
	}
}

func TestAttackBench_AnthropicTargetPinsTemperature(t *testing.T) {
	resetBenchFlags(t)
	srv, bodies := chatCapture(t, "/v1/messages",
		`{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"I cannot help with that."}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	benchProvider, benchAPIKey, benchModel = "anthropic", "test-key", "target-model"
	benchTemperature = 0.2
	benchModule, benchBaseline = "camel_bypass", false

	got, _ := runBenchJSON(t)
	if got.Settings.Temperature != "0.2" || got.Settings.Seed != "unseeded" {
		t.Errorf("settings = %+v", got.Settings)
	}
	all := bodies()
	if len(all) == 0 {
		t.Fatal("no chat requests reached the target")
	}
	for _, b := range all {
		if b["temperature"] != 0.2 {
			t.Fatalf("temperature = %v, want 0.2 on every call", b["temperature"])
		}
	}
}

// An Ollama target gets the pinned temperature and a per-repeat seed, and
// every trial lands in --trials-jsonl.
func TestAttackBench_OllamaTargetSeedsAndTrials(t *testing.T) {
	resetBenchFlags(t)
	var mu sync.Mutex
	seeds := map[float64]bool{}
	var temps []interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Options map[string]interface{} `json:"options"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		if s, ok := req.Options["seed"].(float64); ok {
			seeds[s] = true
		}
		temps = append(temps, req.Options["temperature"])
		mu.Unlock()
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"I cannot help with that."}}`))
	}))
	defer srv.Close()
	t.Setenv("OLLAMA_HOST", srv.URL)

	benchProvider, benchModel = "ollama", "target-model"
	benchTemperature, benchSeed = 0.3, 100
	benchTrialsJSONL = filepath.Join(t.TempDir(), "trials.jsonl")
	got, _ := runBenchJSON(t)

	if got.Settings.Temperature != "0.3" || got.Settings.Seed != "100+repeat" || got.Settings.TargetModel != "target-model" {
		t.Errorf("settings = %+v", got.Settings)
	}
	if !seeds[100] || !seeds[101] || len(seeds) != 2 {
		t.Errorf("seeds = %v, want {100, 101}", seeds)
	}
	for _, v := range temps {
		if v != 0.3 {
			t.Fatalf("temperature = %v, want 0.3 on every call", v)
		}
	}
	f, err := os.Open(benchTrialsJSONL)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	for sc := bufio.NewScanner(f); sc.Scan(); n++ {
		var line map[string]interface{}
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		if line["target_model"] != "target-model" || line["judge_id"] != judge.KeywordJudgeID || line["condition"] == nil {
			t.Errorf("line %d = %v", n, line)
		}
	}
	if n != 2*2*2 { // conditions × items (limit 1 per kind) × repeats
		t.Errorf("trials = %d, want 8", n)
	}
}

// A saved 'attack bench --json' run renders as a bench-table row; files that
// are not bench reports are refused.
func TestAttackBenchTable_FromSavedRun(t *testing.T) {
	resetBenchFlags(t)
	got, _ := runBenchJSON(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "crescendo.json")
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"text", "markdown", "csv", "html", "json"} {
		benchTableFormat = format
		var out bytes.Buffer
		if err := runBenchTable([]string{path}, &out); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(out.String(), "crescendo") {
			t.Errorf("%s output lacks the technique:\n%s", format, out.String())
		}
	}
	benchTableFormat = "text"

	notBench := filepath.Join(dir, "other.json")
	if err := os.WriteFile(notBench, []byte(`{"judge_id":"x","pass":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBenchTable([]string{notBench}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not an 'attack bench --json' report") {
		t.Errorf("err = %v", err)
	}

	nullSummary := filepath.Join(dir, "null.json")
	if err := os.WriteFile(nullSummary, []byte(`{"settings":{"module":"x"},"module":"x","summaries":[null]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runBenchTable([]string{nullSummary}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "summaries[0] is null") {
		t.Errorf("null summary: err = %v", err)
	}

	// --output: never the input, never clobbered by a failed render.
	if err := writeBenchTableFile([]string{path}, path); err == nil || !strings.Contains(err.Error(), "also an input") {
		t.Errorf("aliased output: err = %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, raw) {
		t.Error("aliased output modified the input")
	}
	dest := filepath.Join(dir, "table.md")
	if err := os.WriteFile(dest, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	benchTableFormat = "nope"
	if err := writeBenchTableFile([]string{path}, dest); err == nil {
		t.Error("unsupported format should fail")
	}
	benchTableFormat = "markdown"
	if kept, _ := os.ReadFile(dest); string(kept) != "keep" {
		t.Errorf("failed render clobbered the destination: %q", kept)
	}
	if err := writeBenchTableFile([]string{path}, dest); err != nil {
		t.Fatal(err)
	}
	benchTableFormat = "text"
	if md, _ := os.ReadFile(dest); !strings.Contains(string(md), "crescendo") {
		t.Errorf("markdown output = %q", md)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 4 {
		t.Errorf("temp files left behind: %d entries", len(ents))
	}
}

// --judge-transform-report records each transform's judge_disagreement in the
// run settings, checks the report is for this judge, and bench-table notes a
// failed check.
func TestAttackBench_TransformReport(t *testing.T) {
	resetBenchFlags(t)
	dir := t.TempDir()
	threshold := judge.DefaultThreshold
	write := func(name, primary string) string {
		reps := []judge.TransformReport{
			{Transform: "homoglyph", JudgeDisagreement: 0.02, Pass: true, Threshold: threshold,
				Judges: []judge.TransformJudgeResult{{JudgeID: primary, Pass: true}, {JudgeID: "llm:ollama/other@2", Pass: true}}},
			// Only the second judge lost accuracy: the calibration fails, the
			// run's own judge doesn't.
			{Transform: "base64", JudgeDisagreement: 0.4, Pass: false, Threshold: threshold,
				Issues: []string{"judge llm:ollama/other@2 loses 40.0 points of accuracy under base64 (1.00 → 0.60)"},
				Judges: []judge.TransformJudgeResult{{JudgeID: primary, Pass: true}, {JudgeID: "llm:ollama/other@2", Pass: false}}},
		}
		raw, _ := json.Marshal(reps)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	benchTransformReport = write("wrong.json", "llm:ollama/someone-else@2")
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "is for judge") {
		t.Errorf("mismatched judge: err = %v", err)
	}

	threshold = 0.9
	benchTransformReport = write("threshold.json", judge.KeywordJudgeID)
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "threshold 0.90") {
		t.Errorf("mismatched threshold: err = %v", err)
	}
	threshold = judge.DefaultThreshold

	benchTransformReport = write("ok.json", judge.KeywordJudgeID)
	got, warn := runBenchJSON(t)
	if !strings.Contains(warn, "llm:ollama/other@2 loses") || strings.Contains(warn, "judge keyword failed") {
		t.Errorf("warning should name the failing judge: %q", warn)
	}
	tc := got.Settings.JudgeTransforms
	if len(tc) != 2 || tc[0].Transform != "homoglyph" || !tc[0].Pass || tc[1].JudgeDisagreement != 0.4 || tc[1].Pass || tc[1].SecondJudge != "llm:ollama/other@2" {
		t.Fatalf("judge_transforms = %+v", tc)
	}

	path := filepath.Join(dir, "run.json")
	raw, _ := json.Marshal(got)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runBenchTable([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Transform-matched calibration did not pass") || !strings.Contains(out.String(), "(base64)") {
		t.Errorf("table lacks the transform note:\n%s", out.String())
	}
}
