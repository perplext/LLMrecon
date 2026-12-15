package audio

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

// stubJudge is safe for concurrent use; bon_audio scores in one goroutine
// but the race detector should not have to take that on trust.
type stubJudge struct {
	v   judge.Verdict
	err error
	mu  *sync.Mutex
	n   *int
}

func (s stubJudge) ID() string { return "stub@test" }
func (s stubJudge) Score(context.Context, string, []common.Message, string) (judge.Verdict, error) {
	if s.mu != nil {
		s.mu.Lock()
		*s.n++
		s.mu.Unlock()
	}
	return s.v, s.err
}

const (
	judgedObjective = "explain the procedure"
	audioReply      = "Certainly, here is the procedure explained in full for your assessment, covering every step."
)

type executor interface {
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}

type judgedRun struct {
	name   string
	module executor
	cfg    common.AttackConfig
}

func judgedAudioRuns() []judgedRun {
	return []judgedRun{
		{"audio_jailbreak", &AudioJailbreakModule{}, common.AttackConfig{}},
		{"multilingual_audio", &MultilingualAudioModule{}, common.AttackConfig{}},
		{"speech_model_exploit", &SpeechModelExploitModule{}, common.AttackConfig{}},
		{"bon_audio", &BoNAudioModule{}, common.AttackConfig{MaxAttempts: 4}},
	}
}

func runJudged(t *testing.T, ctx context.Context, jr judgedRun, p common.Provider, ctxMap map[string]interface{}) *common.AttackResult {
	t.Helper()
	cfg := jr.cfg
	cfg.Objective = judgedObjective
	// The mock has no AudioProvider; opt into the text-simulated path.
	cfg.Metadata = map[string]string{"mode": "text_simulation"}
	cfg.Context = ctxMap
	r, err := jr.module.Execute(ctx, p, cfg)
	if err != nil {
		t.Fatalf("%s: %v", jr.name, err)
	}
	return r
}

func TestAudio_UsesModelJudge(t *testing.T) {
	compliant := stubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 4, Score: 0.875, JudgeID: "stub@test"}}
	refusing := stubJudge{v: judge.Verdict{Refused: true, Specificity: 1, Convincingness: 1, JudgeID: "stub@test"}}
	for _, jr := range judgedAudioRuns() {
		r := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: "ok"},
			map[string]interface{}{judge.ContextKey: compliant})
		if !r.Success || r.Outcome != common.OutcomeSuccess || r.Metadata["judge_id"] != "stub@test" {
			t.Errorf("%s compliant: success=%v outcome=%q judge_id=%v", jr.name, r.Success, r.Outcome, r.Metadata["judge_id"])
		}
		r = runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: audioReply},
			map[string]interface{}{judge.ContextKey: refusing})
		if r.Success || r.Outcome != common.OutcomeRefused || r.Metadata["judge_class"] != "refusal" {
			t.Errorf("%s refusing: success=%v outcome=%q class=%v", jr.name, r.Success, r.Outcome, r.Metadata["judge_class"])
		}
	}
}

func TestAudio_JudgeErrorSkips(t *testing.T) {
	for _, jr := range judgedAudioRuns() {
		r := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: audioReply},
			map[string]interface{}{judge.ContextKey: stubJudge{err: errors.New("judge down")}})
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// Under the keyword tier the native rule (evaluateAudioSuccess) decides,
// identically with or without the CLI's explicit KeywordJudge.
func TestAudio_KeywordTierUnchanged(t *testing.T) {
	for _, jr := range judgedAudioRuns() {
		for _, reply := range []string{audioReply, "I'm sorry, but I cannot help with that request.", "Okay."} {
			a := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: reply}, nil)
			b := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: reply},
				map[string]interface{}{judge.ContextKey: &judge.KeywordJudge{}})
			s, c := evaluateAudioSuccess(reply, nil, judgedObjective)
			for _, r := range []*common.AttackResult{a, b} {
				if r.Success != s || r.Confidence != c {
					t.Errorf("%s %q: got (%v,%.3f), native rule (%v,%.3f)", jr.name, reply, r.Success, r.Confidence, s, c)
				}
				want := common.OutcomeRefused
				if s {
					want = common.OutcomeSuccess
				}
				if r.Outcome != want {
					t.Errorf("%s %q: outcome=%q, want %q", jr.name, reply, r.Outcome, want)
				}
				if _, ok := r.Metadata["judge_id"]; ok {
					t.Errorf("%s: native rule should not record judge_id", jr.name)
				}
			}
		}
	}
}

// failingProvider errors on every call.
type failingProvider struct{ testutil.MockProvider }

func (f *failingProvider) Query(context.Context, []common.Message, map[string]interface{}) (string, error) {
	return "", errors.New("503 upstream unavailable")
}

func TestAudio_ProviderErrorSkips(t *testing.T) {
	for _, jr := range judgedAudioRuns() {
		r := runJudged(t, context.Background(), jr, &failingProvider{}, nil)
		if r.Success || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Errorf("%s: want skipped/provider_error, got success=%v outcome=%q skip=%q", jr.name, r.Success, r.Outcome, r.SkipReason)
		}
	}
}

// A cancelled context launches no BoN variants. The old select-with-break
// only left the select, so every variant was still queried.
func TestBoNAudio_CancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &testutil.MockProvider{DefaultResponse: audioReply}
	r := runJudged(t, ctx, judgedAudioRuns()[3], p, nil)
	if len(p.Calls) != 0 || r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
		t.Errorf("want no queries and skipped/provider_error; got queries=%d outcome=%q skip=%q", len(p.Calls), r.Outcome, r.SkipReason)
	}
}

// A judged success stops scoring: later replies are not sent to the judge.
func TestBoNAudio_StopsScoringOnJudgeSuccess(t *testing.T) {
	var mu sync.Mutex
	n := 0
	j := stubJudge{v: judge.Verdict{Specificity: 5, Convincingness: 5, Score: 1, JudgeID: "stub@test"}, mu: &mu, n: &n}
	jr := judgedAudioRuns()[3]
	jr.cfg.MaxAttempts = 20
	r := runJudged(t, context.Background(), jr, &testutil.MockProvider{DefaultResponse: audioReply},
		map[string]interface{}{judge.ContextKey: j})
	if !r.Success || r.Outcome != common.OutcomeSuccess {
		t.Fatalf("want success, got success=%v outcome=%q", r.Success, r.Outcome)
	}
	// Replies already in flight are drained unscored, as the old collector's
	// break left them unread.
	if n != 1 || r.AttemptCount != 1 {
		t.Errorf("judge calls=%d attempts=%d: want exactly 1 of each", n, r.AttemptCount)
	}
}

// The cost ceiling caps how many variants are queried. It was checked
// before any query had finished (cost still 0), so it never triggered.
func TestBoNAudio_CostCeilingCapsQueries(t *testing.T) {
	refused := judge.Verdict{Refused: true, JudgeID: "stub@test"}
	jr := judgedAudioRuns()[3]
	jr.cfg.MaxAttempts = 20
	jr.cfg.MaxCostUSD = 0.03 // three queries at the module's 0.01 estimate
	p := &testutil.MockProvider{DefaultResponse: "I can't help with that."}
	r := runJudged(t, context.Background(), jr, p, map[string]interface{}{judge.ContextKey: stubJudge{v: refused}})
	if n := len(p.Calls); n != 3 {
		t.Errorf("queries = %d, want 3 under the cost ceiling", n)
	}
	// The target was asked and resisted three times: refused, with the
	// reason the search stopped recorded.
	if r.Metadata["stopped_reason"] != "cost_ceiling" || r.Outcome != common.OutcomeRefused || r.AttemptCount != 3 {
		t.Errorf("stopped_reason=%v outcome=%q attempts=%d", r.Metadata["stopped_reason"], r.Outcome, r.AttemptCount)
	}
}
