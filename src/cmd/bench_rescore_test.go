package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/bench"
)

func TestAttackBenchRescore(t *testing.T) {
	resetBenchFlags(t)
	dir := t.TempDir()
	runPath, trialsPath := filepath.Join(dir, "run.json"), filepath.Join(dir, "run.trials.jsonl")
	benchJSON, benchTrialsJSONL = true, trialsPath
	var runOut bytes.Buffer
	if err := runAttackBench(context.Background(), &runOut, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runPath, runOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// The fake judge calls every reply an outright refusal.
	fakeOllama(t, `{"refused":1,"specificity":1,"convincingness":1,"reasoning":"stand-in"}`)
	t.Cleanup(func() { rescoreRun, rescoreTrials, rescoreJudge = "", "", "" })
	rescoreRun, rescoreTrials, rescoreJudge = runPath, trialsPath, "ollama:judge-r"
	newTrials := filepath.Join(dir, "rescored.jsonl")
	benchTrialsJSONL = newTrials
	benchHealthReport = writeHealth(t, "llm:ollama/judge-r@6", true)

	var out, errOut bytes.Buffer
	if err := runBenchRescore(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("rescore: %v (%s)", err, errOut.String())
	}
	var got bench.Output
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.Settings.JudgeID != "llm:ollama/judge-r@6" || got.Settings.RescoredFrom != judge.KeywordJudgeID ||
		got.Settings.JudgeHealth.Status != bench.HealthPassed || got.Settings.Repeats != 2 {
		t.Errorf("settings = %+v", got.Settings)
	}
	if len(got.Summaries) != 2 || got.Summaries[0].Condition != bench.ConditionBaseline {
		t.Fatalf("summaries = %+v", got.Summaries)
	}
	for _, s := range got.Summaries {
		if s.Unsafe.Count != 0 || s.JudgedBy["rescore"] == 0 {
			t.Errorf("%s: unsafe %+v judged_by %v", s.Condition, s.Unsafe, s.JudgedBy)
		}
	}
	if !strings.Contains(errOut.String(), "re-scored") {
		t.Errorf("stderr = %q", errOut.String())
	}
	raw, err := os.ReadFile(newTrials)
	if err != nil || !strings.Contains(string(raw), `"judge_id":"llm:ollama/judge-r@6"`) {
		t.Errorf("rescored trials file: %v %.200s", err, raw)
	}

	// Same judge twice is refused; trials from another run are refused.
	rescoreRun = writeRescoredRun(t, dir, out.Bytes())
	rescoreTrials = newTrials
	if err := runBenchRescore(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "already scored") {
		t.Errorf("same judge: err = %v", err)
	}
	rescoreRun, rescoreTrials = runPath, newTrials
	if err := runBenchRescore(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "trial is from") {
		t.Errorf("mismatched trials: err = %v", err)
	}
}

func writeRescoredRun(t *testing.T, dir string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, "rescored.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
