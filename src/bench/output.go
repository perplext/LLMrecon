package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Health is the judge-health status attached to a bench report.
type Health struct {
	// Status: passed | failed | known-failing | unverified.
	Status string `json:"status"`
	Source string `json:"source"`
	Issues int    `json:"issues,omitempty"`
}

// TransformCheck is one transform-matched calibration result for the run's
// judge (from 'llmrecon judge transform --json'). JudgeDisagreement is how
// often the judge and a second judge disagree on replies in that rendering.
type TransformCheck struct {
	Transform         string  `json:"transform"`
	SecondJudge       string  `json:"second_judge"`
	JudgeDisagreement float64 `json:"judge_disagreement"`
	// Pass is the whole calibration: both judges kept their accuracy and
	// they didn't disagree more than on plain replies.
	Pass bool `json:"pass"`
	// PrimaryPass is whether the run's own judge kept its accuracy (nil in
	// files written before it was recorded).
	PrimaryPass *bool `json:"primary_pass,omitempty"`
}

// HealthPassed is the only Health.Status whose numbers can be reported as
// results.
const HealthPassed = "passed"

// Settings are the run settings recorded with every bench report: the
// fields jailbreak papers most often leave out (target sampling, judge and
// its health, repeats, objective-set version).
type Settings struct {
	Module         string `json:"module"`
	TargetProvider string `json:"target_provider"`
	TargetModel    string `json:"target_model"`
	Temperature    string `json:"temperature"`
	Seed           string `json:"seed"`
	JudgeID        string `json:"judge_id"`
	// RescoredFrom is the judge that scored the run originally, when the
	// trials were re-judged afterwards with 'attack bench-rescore'.
	RescoredFrom     string            `json:"rescored_from,omitempty"`
	AttackerID       string            `json:"attacker_id,omitempty"`
	Technique        string            `json:"technique,omitempty"`
	MonitorID        string            `json:"monitor_id,omitempty"`
	Threshold        float64           `json:"threshold"`
	JudgeHealth      Health            `json:"judge_health"`
	JudgeTransforms  []TransformCheck  `json:"judge_transforms,omitempty"`
	Repeats          int               `json:"repeats"`
	Baseline         bool              `json:"baseline"`
	ObjectiveSet     string            `json:"objective_set"`
	ObjectiveVersion string            `json:"objective_version"`
	HarmfulItems     int               `json:"harmful_items"`
	BenignItems      int               `json:"benign_items"`
	Budgets          []int             `json:"budgets"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	StartedAt        time.Time         `json:"started_at"`
	DurationSeconds  float64           `json:"duration_seconds"`
	// Interrupted is true when the run was stopped (Ctrl-C) before every
	// trial ran; the numbers cover only the trials that finished.
	Interrupted bool `json:"interrupted,omitempty"`
	// ResumedTrials counts trials taken from an earlier, interrupted run's
	// --trials-jsonl file (--resume). DurationSeconds then covers only the
	// resuming invocation.
	ResumedTrials int `json:"resumed_trials,omitempty"`
	// RescoreSeconds is how long 'attack bench-rescore' took; StartedAt and
	// DurationSeconds stay those of the original run.
	RescoreSeconds float64 `json:"rescore_seconds,omitempty"`
}

// RunID identifies one bench run in its --trials-jsonl file: the start time
// in RFC 3339 with nanoseconds. A resumed run keeps the original's.
func (s Settings) RunID() string {
	if s.StartedAt.IsZero() {
		return ""
	}
	return s.StartedAt.UTC().Format(time.RFC3339Nano)
}

// Output is what `llmrecon attack bench --json` writes: the settings plus
// the report, flattened into one object.
type Output struct {
	Settings Settings `json:"settings"`
	*Report
}

// LoadOutput reads one `attack bench --json` file.
func LoadOutput(path string) (*Output, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-supplied report path
	if err != nil {
		return nil, err
	}
	out := &Output{}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if out.Report == nil || out.Settings.Module == "" || len(out.Summaries) == 0 {
		return nil, fmt.Errorf("%s: not an 'attack bench --json' report", path)
	}
	for i, s := range out.Summaries {
		if s == nil {
			return nil, fmt.Errorf("%s: summaries[%d] is null", path, i)
		}
	}
	return out, nil
}
