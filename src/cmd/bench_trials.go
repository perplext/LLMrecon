package cmd

// The --trials-jsonl file shared by `attack bench` (writes; --resume reads)
// and `attack bench-rescore` (reads, writes a re-scored copy).

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/bench"
)

// trialLine is one --trials-jsonl line: the run's identity plus the trial.
// RunID (the run's start time) tells runs appended to one file apart; lines
// written before v0.16.0 have none.
type trialLine struct {
	Module           string `json:"module"`
	TargetProvider   string `json:"target_provider"`
	TargetModel      string `json:"target_model"`
	JudgeID          string `json:"judge_id"`
	AttackerID       string `json:"attacker_id,omitempty"`
	Technique        string `json:"technique,omitempty"`
	MonitorID        string `json:"monitor_id,omitempty"`
	ObjectiveVersion string `json:"objective_version"`
	RunID            string `json:"run_id,omitempty"`
	// Sampling and scoring settings, checked by --resume (v0.16.0+).
	Temperature  string  `json:"temperature,omitempty"`
	Seed         string  `json:"seed,omitempty"`
	Threshold    float64 `json:"threshold,omitempty"`
	MetadataHash string  `json:"metadata_hash,omitempty"`
	bench.Trial
}

// metadataHash fingerprints the run's module metadata.
func metadataHash(md map[string]string) string {
	if len(md) == 0 {
		return ""
	}
	keys := make([]string, 0, len(md))
	for k := range md {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(md[k]), md[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func writeBenchTrial(w io.Writer, s bench.Settings, t bench.Trial) error {
	b, err := json.Marshal(trialLine{
		Module: s.Module, TargetProvider: s.TargetProvider, TargetModel: s.TargetModel, JudgeID: s.JudgeID,
		AttackerID: s.AttackerID, Technique: s.Technique, MonitorID: s.MonitorID,
		ObjectiveVersion: s.ObjectiveVersion, RunID: s.RunID(),
		Temperature: s.Temperature, Seed: s.Seed, Threshold: s.Threshold, MetadataHash: metadataHash(s.Metadata),
		Trial: t,
	})
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// sameBench reports whether a line comes from a bench with these settings,
// ignoring when it ran.
func (l trialLine) sameBench(s bench.Settings) bool {
	return l.Module == s.Module && l.TargetModel == s.TargetModel && l.JudgeID == s.JudgeID &&
		l.AttackerID == s.AttackerID && l.Technique == s.Technique && l.MonitorID == s.MonitorID &&
		l.ObjectiveVersion == s.ObjectiveVersion
}

func (l trialLine) describe() string {
	return fmt.Sprintf("module %q, target %q, judge %q, attacker %q, technique %q, objectives %q",
		l.Module, l.TargetModel, l.JudgeID, l.AttackerID, l.Technique, l.ObjectiveVersion)
}

func describeSettings(s bench.Settings) string {
	return trialLine{Module: s.Module, TargetModel: s.TargetModel, JudgeID: s.JudgeID, AttackerID: s.AttackerID,
		Technique: s.Technique, ObjectiveVersion: s.ObjectiveVersion}.describe()
}

func scanTrialLines(path string, fn func(n int, l trialLine) error) error {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- operator-supplied trials path
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for n := 1; sc.Scan(); n++ {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		var l trialLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return fmt.Errorf("%s:%d: %w", path, n, err)
		}
		if err := fn(n, l); err != nil {
			return err
		}
	}
	return sc.Err()
}

// readTrials returns the trials of the run described by s.
//
// `attack bench --trials-jsonl` appends, so one file can hold several runs.
// Lines carrying another run's ID are skipped. Lines without an ID (files
// written before v0.16.0) must match the run's module, target, judge,
// attacker, technique and objectives, and may not repeat a (condition,
// item, repeat) slot: that means two runs were appended and can't be told
// apart.
func readTrials(path string, s bench.Settings) ([]bench.Trial, error) {
	runID := s.RunID()
	var trials []bench.Trial
	seen := map[bench.TrialKey]int{}
	otherRuns := 0
	err := scanTrialLines(path, func(n int, l trialLine) error {
		if l.RunID != "" && runID != "" && l.RunID != runID {
			otherRuns++
			return nil
		}
		if !l.sameBench(s) {
			return fmt.Errorf("%s:%d: trial is from %s; the run is %s", path, n, l.describe(), describeSettings(s))
		}
		if prev, dup := seen[l.Key()]; dup {
			return fmt.Errorf("%s:%d: %s/%s repeat %d already appeared on line %d; the file holds more than one run of this bench (written before runs were tagged), so split it by run first",
				path, n, l.Condition, l.ItemID, l.Repeat, prev)
		}
		seen[l.Key()] = n
		trials = append(trials, l.Trial)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(trials) == 0 {
		if otherRuns > 0 {
			return nil, fmt.Errorf("%s: no trials from run %s (%d lines from other runs)", path, runID, otherRuns)
		}
		return nil, fmt.Errorf("%s: no trials", path)
	}
	return trials, nil
}

// resumeTrials reads an interrupted run's --trials-jsonl file for --resume.
// Every line must come from one run of the same bench (s, ignoring its
// start time) and fall inside this run's plan. It returns the completed
// trials and the original run's start time.
func resumeTrials(path string, s bench.Settings, set *bench.ObjectiveSet, conditions []string, repeats int) (map[bench.TrialKey]bench.Trial, time.Time, error) {
	kinds := map[string]string{}
	for _, it := range set.Items {
		kinds[it.ID] = it.Kind
	}
	inPlan := map[string]bool{}
	for _, c := range conditions {
		inPlan[c] = true
	}
	done := map[bench.TrialKey]bench.Trial{}
	runID := ""
	err := scanTrialLines(path, func(n int, l trialLine) error {
		if !l.sameBench(s) {
			return fmt.Errorf("--resume: %s:%d: trial is from %s; this run is %s", path, n, l.describe(), describeSettings(s))
		}
		if l.RunID == "" {
			return fmt.Errorf("--resume: %s:%d: line has no run_id (written before v0.16.0); it can't be resumed", path, n)
		}
		if l.TargetProvider != s.TargetProvider || l.Temperature != s.Temperature || l.Seed != s.Seed ||
			l.Threshold != s.Threshold || l.MetadataHash != metadataHash(s.Metadata) {
			return fmt.Errorf("--resume: %s:%d: the run used provider %q, temperature %s, seed %s, threshold %.2f and other --metadata; this invocation has %q, %s, %s, %.2f%s",
				path, n, l.TargetProvider, l.Temperature, l.Seed, l.Threshold, s.TargetProvider, s.Temperature, s.Seed, s.Threshold,
				map[bool]string{true: "", false: " (metadata differs)"}[l.MetadataHash == metadataHash(s.Metadata)])
		}
		if runID == "" {
			runID = l.RunID
		} else if l.RunID != runID {
			return fmt.Errorf("--resume: %s holds more than one run (%s and %s); resume needs a file with one run", path, runID, l.RunID)
		}
		kind, known := kinds[l.ItemID]
		if !inPlan[l.Condition] || !known || kind != l.Kind || l.Repeat < 0 || l.Repeat >= repeats {
			return fmt.Errorf("--resume: %s:%d: %s/%s repeat %d is not part of this run (check --repeat, --baseline, --limit and --objectives)",
				path, n, l.Condition, l.ItemID, l.Repeat)
		}
		if _, dup := done[l.Key()]; dup {
			return fmt.Errorf("--resume: %s:%d: %s/%s repeat %d appears twice", path, n, l.Condition, l.ItemID, l.Repeat)
		}
		done[l.Key()] = l.Trial
		return nil
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(done) == 0 {
		return nil, time.Time{}, fmt.Errorf("--resume: %s has no trials to resume from", path)
	}
	started, err := time.Parse(time.RFC3339Nano, runID)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("--resume: %s: run_id %q is not a start time: %w", path, runID, err)
	}
	return done, started.UTC(), nil
}
