package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/bench"
)

// benchToFile runs the mock bench with --json and --trials-jsonl=trials and
// returns the report.
func benchToFile(t *testing.T, trials string) bench.Output {
	t.Helper()
	benchJSON, benchTrialsJSONL = true, trials
	var out, errOut bytes.Buffer
	if err := runAttackBench(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("runAttackBench: %v\n%s", err, errOut.String())
	}
	var got bench.Output
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return got
}

func readLines(t *testing.T, path string) []trialLine {
	t.Helper()
	var lines []trialLine
	if err := scanTrialLines(path, func(_ int, l trialLine) error { lines = append(lines, l); return nil }); err != nil {
		t.Fatal(err)
	}
	return lines
}

func TestAttackBench_RejectsBadBudgets(t *testing.T) {
	resetBenchFlags(t)
	benchBudgets = []int{0, 5}
	err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--budgets") {
		t.Errorf("err = %v", err)
	}
}

func TestReadTrials_AppendedRunsAreKeptApart(t *testing.T) {
	resetBenchFlags(t)
	trials := filepath.Join(t.TempDir(), "t.jsonl")
	first := benchToFile(t, trials)
	second := benchToFile(t, trials) // appended to the same file
	if first.Settings.RunID() == second.Settings.RunID() {
		t.Fatal("two runs share a run ID")
	}
	if n := len(readLines(t, trials)); n != 16 {
		t.Fatalf("file has %d lines, want 16 (two runs of 8)", n)
	}
	for _, run := range []bench.Output{first, second} {
		got, err := readTrials(trials, run.Settings)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 8 {
			t.Errorf("run %s: %d trials, want 8", run.Settings.RunID(), len(got))
		}
	}
}

func TestReadTrials_UntaggedDuplicatesRejected(t *testing.T) {
	resetBenchFlags(t)
	dir := t.TempDir()
	trials := filepath.Join(dir, "t.jsonl")
	run := benchToFile(t, trials)
	// Rewrite the file as a pre-v0.16.0 file holding the run twice.
	lines := readLines(t, trials)
	var buf bytes.Buffer
	for i := 0; i < 2; i++ {
		for _, l := range lines {
			l.RunID = ""
			b, _ := json.Marshal(l)
			buf.Write(append(b, '\n'))
		}
	}
	if err := os.WriteFile(trials, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrials(trials, run.Settings); err == nil || !strings.Contains(err.Error(), "more than one run") {
		t.Errorf("err = %v", err)
	}

	// One untagged run still reads.
	if err := os.WriteFile(trials, buf.Bytes()[:buf.Len()/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readTrials(trials, run.Settings); err != nil || len(got) != 8 {
		t.Errorf("legacy file: %d trials, err %v", len(got), err)
	}

	// A different module on the same target is refused.
	other := run.Settings
	other.Module = "skeleton_key"
	if _, err := readTrials(trials, other); err == nil || !strings.Contains(err.Error(), "trial is from") {
		t.Errorf("other module: err = %v", err)
	}
}

func TestAttackBench_Resume(t *testing.T) {
	resetBenchFlags(t)
	trials := filepath.Join(t.TempDir(), "t.jsonl")
	full := benchToFile(t, trials)
	lines := readLines(t, trials)

	// Keep only the first 3 trials, as if the run had been stopped there.
	raw, err := os.ReadFile(trials)
	if err != nil {
		t.Fatal(err)
	}
	kept := strings.SplitAfterN(string(raw), "\n", 4)
	if err := os.WriteFile(trials, []byte(strings.Join(kept[:3], "")), 0o600); err != nil {
		t.Fatal(err)
	}

	benchResume = true
	resumed := benchToFile(t, trials)
	if resumed.Settings.ResumedTrials != 3 || !resumed.Settings.StartedAt.Equal(full.Settings.StartedAt) {
		t.Errorf("settings = %+v", resumed.Settings)
	}
	after := readLines(t, trials)
	if len(after) != len(lines) {
		t.Fatalf("file has %d lines after resume, want %d", len(after), len(lines))
	}
	seen := map[bench.TrialKey]bool{}
	for _, l := range after {
		if l.RunID != full.Settings.RunID() || seen[l.Key()] {
			t.Errorf("line %+v: run %q, duplicate %v", l.Key(), l.RunID, seen[l.Key()])
		}
		seen[l.Key()] = true
	}
	if a, b := resumed.Summaries[1].Resistance, full.Summaries[1].Resistance; a != b {
		t.Errorf("resumed resistance %+v, full %+v", a, b)
	}

	// Resuming with different settings is refused.
	benchModule = "skeleton_key"
	err = runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--resume") {
		t.Errorf("other module: err = %v", err)
	}
	benchModule = "crescendo"
	saveThreshold := benchThreshold
	benchThreshold = 0.7
	err = runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "threshold") {
		t.Errorf("other threshold: err = %v", err)
	}
	benchThreshold = saveThreshold
	benchMetadata = append(benchMetadata, "extra=1")
	err = runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "metadata differs") {
		t.Errorf("other metadata: err = %v", err)
	}
	benchMetadata = benchMetadata[:len(benchMetadata)-1]
	benchRepeat = 1
	err = runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not part of this run") {
		t.Errorf("fewer repeats: err = %v", err)
	}
	benchTrialsJSONL = ""
	if err := runAttackBench(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Error("--resume without --trials-jsonl should fail")
	}
}

func TestAttackBenchRescore_SameJudgeNewThreshold(t *testing.T) {
	resetBenchFlags(t)
	dir := t.TempDir()
	trials := filepath.Join(dir, "t.jsonl")
	run := benchToFile(t, trials)
	runPath := filepath.Join(dir, "run.json")
	b, _ := json.Marshal(run)
	if err := os.WriteFile(runPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rescoreRun, rescoreTrials, rescoreJudge = "", "", "" })
	rescoreRun, rescoreTrials, rescoreJudge = runPath, trials, "keyword"
	benchThreshold = 0.3
	benchTrialsJSONL = filepath.Join(dir, "re.jsonl")
	var out, errOut bytes.Buffer
	if err := runBenchRescore(context.Background(), &out, &errOut); err != nil {
		t.Fatalf("rescore: %v (%s)", err, errOut.String())
	}
	var got bench.Output
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	s := got.Settings
	if s.Threshold != 0.3 || s.JudgeID != run.Settings.JudgeID || s.JudgeHealth != run.Settings.JudgeHealth ||
		s.DurationSeconds != run.Settings.DurationSeconds || !s.StartedAt.Equal(run.Settings.StartedAt) {
		t.Errorf("settings = %+v", s)
	}
	if n := len(readLines(t, benchTrialsJSONL)); n != 8 {
		t.Errorf("re-scored file has %d lines", n)
	}
}

// Writing the re-scored trials over the input would truncate the run's
// saved replies before re-scoring them.
func TestAttackBenchRescore_RefusesOutputOverInput(t *testing.T) {
	resetBenchFlags(t)
	dir := t.TempDir()
	trials := filepath.Join(dir, "t.jsonl")
	run := benchToFile(t, trials)
	runPath := filepath.Join(dir, "run.json")
	b, _ := json.Marshal(run)
	if err := os.WriteFile(runPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(trials)
	rescoreRun, rescoreTrials, rescoreJudge = runPath, trials, "keyword"
	benchThreshold = 0.9
	benchTrialsJSONL = filepath.Join(dir, ".", "t.jsonl")
	err := runBenchRescore(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "--trials file") {
		t.Errorf("err = %v", err)
	}
	if after, _ := os.ReadFile(trials); !bytes.Equal(before, after) {
		t.Error("input trials file changed")
	}
}
