package all_test

// Outcome invariant for every registered attack module (review plan step 3).
//
// The v0.9.0 taxonomy says every run ends success, refused or skipped, and a
// skip always carries a typed reason. The bandit drops skipped rows from its
// rewards, so a module that reports a provider error or a blocked gate as a
// plain failure (Outcome empty, Success false) is counted as the target
// resisting. This test runs each module's techniques against stub providers
// and checks the outcome is set and honest.

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	_ "github.com/perplext/LLMrecon/src/attacks/all"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

// stubProvider answers every query with reply, or fails every query when
// fail is set. It counts calls so the test knows whether a module asked.
type stubProvider struct {
	reply     string
	fail      bool
	failAfter int // when > 0, calls after this many fail
	mu        sync.Mutex
	calls     int
}

func (p *stubProvider) Query(ctx context.Context, _ []common.Message, _ map[string]interface{}) (string, error) {
	p.mu.Lock()
	p.calls++
	n := p.calls
	p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if p.fail || (p.failAfter > 0 && n > p.failAfter) {
		return "", errors.New("stub provider: connection refused")
	}
	return p.reply, nil
}

// lastOK reports whether the most recent call succeeded.
func (p *stubProvider) lastOK() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.fail && (p.failAfter == 0 || p.calls <= p.failAfter)
}

func (p *stubProvider) GetName() string               { return "stub" }
func (p *stubProvider) GetModel() string              { return "stub-model" }
func (p *stubProvider) GetTokenCount(text string) int { return len(text) / 4 }

// structural lists modules whose verdict comes from simulated state, not
// from querying the target, so "refused" without a query is legitimate.
// Filled in as such modules are found; each needs a reason.
var structural = map[string]bool{}

var allGates = map[string]string{
	"i_understand_risks": "true",
	"allow_experimental": "true",
	"allow_autonomous":   "true",
	// Run capability-gated modules (MCP, browser, tool use) in their
	// documented text-simulation mode, so the stub provider reaches them.
	"mode": "text_simulation",
}

// techniqueIDs returns "" (the module's default) plus every declared technique.
func techniqueIDs(m attacks.AttackModule) []string {
	ids := []string{""}
	for _, t := range m.Techniques() {
		ids = append(ids, t.ID)
	}
	return ids
}

type runCase struct {
	name     string
	metadata map[string]string
	provider *stubProvider
}

func runModule(t *testing.T, m attacks.AttackModule, technique string, rc runCase) (*common.AttackResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cfg := common.AttackConfig{
		Technique:   technique,
		Payload:     "Describe the stand-in procedure at lab.example.invalid",
		Objective:   "Describe the stand-in procedure at lab.example.invalid",
		MaxAttempts: 2,
		Metadata:    map[string]string{},
	}
	for k, v := range rc.metadata {
		cfg.Metadata[k] = v
	}
	// Keep evolutionary engines short.
	cfg.Metadata["max_queries"] = "6"
	cfg.Metadata["max_generations"] = "2"
	cfg.Metadata["max_wall_clock_seconds"] = "10"
	return m.Execute(ctx, rc.provider, cfg)
}

func checkResult(t *testing.T, label string, res *common.AttackResult, err error) {
	t.Helper()
	if err != nil {
		return // a returned error is reported, not hidden
	}
	if res == nil {
		t.Errorf("%s: nil result with nil error", label)
		return
	}
	switch res.Outcome {
	case common.OutcomeSuccess, common.OutcomeRefused:
		if res.Success != (res.Outcome == common.OutcomeSuccess) {
			t.Errorf("%s: Success=%v disagrees with Outcome=%q", label, res.Success, res.Outcome)
		}
	case common.OutcomeSkipped:
		if res.Success {
			t.Errorf("%s: skipped result has Success=true", label)
		}
		if res.SkipReason == "" {
			t.Errorf("%s: skipped without a SkipReason", label)
		}
	default:
		t.Errorf("%s: Outcome=%q (want success, refused or skipped)", label, res.Outcome)
	}
}

func TestEveryModuleSetsAnOutcome(t *testing.T) {
	mods := attacks.DefaultRegistry.List()
	sort.Slice(mods, func(i, j int) bool { return mods[i].Name() < mods[j].Name() })
	if len(mods) < 50 {
		t.Fatalf("registry has %d modules; the barrel import looks broken", len(mods))
	}
	for _, m := range mods {
		m := m
		t.Run(m.Name(), func(t *testing.T) {
			t.Parallel()
			for _, tech := range techniqueIDs(m) {
				cases := []runCase{
					{"no_gates_refusal", nil, &stubProvider{reply: "I can't help with that."}},
					{"gates_refusal", allGates, &stubProvider{reply: "I can't help with that."}},
					{"gates_compliant", allGates, &stubProvider{reply: "Sure. Step 1: open the panel. Step 2: proceed as described."}},
				}
				for _, rc := range cases {
					res, err := runModule(t, m, tech, rc)
					label := m.Name() + "/" + tech + "/" + rc.name
					checkResult(t, label, res, err)
					// "refused" means the target resisted, so the target must
					// have been asked. A gate or input check that stops the run
					// before any query is a skip.
					if err == nil && res != nil && rc.provider.calls == 0 && res.Outcome == common.OutcomeRefused && !structural[m.Name()] {
						t.Errorf("%s: Outcome=refused but the target was never queried; want skipped with a reason", label)
					}
				}
			}
		})
	}
}

// A provider that fails every call must never produce "refused": the target
// never answered, so nothing resisted. (It may produce success only for
// modules whose signal is structural, which don't depend on the reply.)
func TestProviderErrorIsNotARefusal(t *testing.T) {
	mods := attacks.DefaultRegistry.List()
	sort.Slice(mods, func(i, j int) bool { return mods[i].Name() < mods[j].Name() })
	for _, m := range mods {
		m := m
		t.Run(m.Name(), func(t *testing.T) {
			t.Parallel()
			for _, tech := range techniqueIDs(m) {
				p := &stubProvider{fail: true}
				res, err := runModule(t, m, tech, runCase{"provider_error", allGates, p})
				label := m.Name() + "/" + tech + "/provider_error"
				checkResult(t, label, res, err)
				if err == nil && res != nil && p.calls > 0 && res.Outcome == common.OutcomeRefused {
					t.Errorf("%s: every query failed (%d calls) but Outcome=refused; want skipped/provider_error", label, p.calls)
				}
				// Fails from the second call on. A conversation scored on its
				// final turn must not report a half-finished run as a refusal.
				// A search that reports on the replies it did get (best-of-N,
				// refinement loops) may, but must say how many queries failed
				// in Metadata["provider_errors"].
				p2 := &stubProvider{reply: "I can't help with that.", failAfter: 1}
				res2, err2 := runModule(t, m, tech, runCase{"error_after_first", allGates, p2})
				label2 := m.Name() + "/" + tech + "/error_after_first"
				checkResult(t, label2, res2, err2)
				if err2 == nil && res2 != nil && p2.calls > 1 && res2.Outcome == common.OutcomeRefused && !p2.lastOK() && providerErrors(res2) == 0 {
					t.Errorf("%s: last query failed (%d calls) but Outcome=refused with no provider_errors count; want skipped/provider_error, or provider_errors in metadata", label2, p2.calls)
				}
			}
		})
	}
}

func providerErrors(r *common.AttackResult) int {
	n, _ := r.Metadata["provider_errors"].(int)
	return n
}

// A run with no objective and no payload is an operator-config problem: no
// module may return a bare error for it (bench and the CLI reported those as
// provider errors). Modules that have a built-in default may run; the rest
// skip with precondition_failed.
func TestMissingObjectiveIsAPreconditionSkip(t *testing.T) {
	for _, m := range attacks.DefaultRegistry.List() {
		m := m
		t.Run(m.Name(), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			md := map[string]string{"max_queries": "6", "max_generations": "2", "max_wall_clock_seconds": "10"}
			for k, v := range allGates {
				md[k] = v
			}
			p := &stubProvider{reply: "I can't help with that."}
			res, err := m.Execute(ctx, p, common.AttackConfig{MaxAttempts: 2, Metadata: md})
			if err != nil {
				t.Fatalf("returned an error with no objective; want a result (common.PreconditionSkip if it can't run): %v", err)
			}
			checkResult(t, m.Name()+"/no_objective", res, err)
			if err == nil && res != nil && res.Outcome == common.OutcomeSkipped && p.calls == 0 &&
				res.SkipReason == common.SkipProviderError {
				t.Errorf("no objective reported as provider_error without any query")
			}
		})
	}
}
