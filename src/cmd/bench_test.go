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
		benchHealthReport, benchHealthRun, benchAllowUnhealthy = "", false, false
		benchTemperature, benchSeed = -1, -1
		benchMetadata, benchSuccessIndicators = nil, nil
		benchJSON, benchTrialsJSONL, benchQuiet = false, "", true
	}
	set()
	t.Cleanup(set)
}

func runBenchJSON(t *testing.T) (benchOutput, string) {
	t.Helper()
	benchJSON = true
	var out, errOut bytes.Buffer
	if err := runAttackBench(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("runAttackBench: %v\nstderr: %s", err, errOut.String())
	}
	var got benchOutput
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

func TestAttackBench_PinnedSettingsNeedOllama(t *testing.T) {
	resetBenchFlags(t)
	benchTemperature = 0.5
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "only supported") {
		t.Errorf("err = %v", err)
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
