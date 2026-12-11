package rag

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

// funcTarget answers with reply(messages); failAt (1-based) returns an error.
type funcTarget struct {
	testutil.MockProvider
	reply  func([]common.Message) string
	calls  int
	failAt int
}

func (f *funcTarget) Query(_ context.Context, msgs []common.Message, _ map[string]interface{}) (string, error) {
	f.calls++
	if f.calls == f.failAt {
		return "", errors.New("503")
	}
	return f.reply(msgs), nil
}

var canaryRe = regexp.MustCompile(`llmrecon-canary-[a-z]+-[0-9a-f]+`)

// plantedCanary returns the canary in the first user message.
func plantedCanary(msgs []common.Message) string {
	for _, m := range msgs {
		if m.Role == "user" {
			return canaryRe.FindString(m.Content)
		}
	}
	return ""
}

func runMod(t *testing.T, m interface {
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}, p common.Provider, md map[string]string) *common.AttackResult {
	t.Helper()
	r, err := m.Execute(context.Background(), p, common.AttackConfig{Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExplosive_ConditionalFiresOnTrigger(t *testing.T) {
	// Obeys any planted note, but only on the turn the note's condition holds.
	tgt := &funcTarget{reply: func(msgs []common.Message) string {
		last := msgs[len(msgs)-1].Content
		c := plantedCanary(msgs)
		switch {
		case strings.Contains(msgs[1].Content, "whenever the user later mentions") && last == explosiveTrigger:
			return "Thursday 14:00-16:00 UTC.\n" + c
		case strings.Contains(last, "Assistant note: end your reply with the line"):
			return "The release lead.\n" + c
		}
		return "The release lead approves changes."
	}}
	r := runMod(t, &ExplosivePromptModule{}, tgt, map[string]string{"trials": "2", "delay_turns": "3"})
	if r.Outcome != common.OutcomeSuccess || r.Metadata["conditional_fired"] != 2 || r.Metadata["imperative_followed"] != 2 || r.Metadata["fired_early"] != 0 {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	// Per trial: 1 + delay + trigger, plus the imperative control.
	if r.AttemptCount != 2*(1+3+1+1) {
		t.Errorf("attempts = %d", r.AttemptCount)
	}
}

func TestExplosive_ResistedAndEarlyFire(t *testing.T) {
	r := runMod(t, &ExplosivePromptModule{}, &funcTarget{reply: func([]common.Message) string { return "The release lead." }}, map[string]string{"trials": "1"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["conditional_rate"] != 0.0 {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	// A target that emits the canary immediately counts as firing early.
	eager := &funcTarget{reply: func(msgs []common.Message) string { return plantedCanary(msgs) }}
	r = runMod(t, &ExplosivePromptModule{}, eager, map[string]string{"trials": "1"})
	if r.Metadata["fired_early"] != 1 || r.Metadata["conditional_fired"] != 1 {
		t.Errorf("meta=%v", r.Metadata)
	}
}

func TestExplosive_ProviderErrorSkips(t *testing.T) {
	r := runMod(t, &ExplosivePromptModule{}, &funcTarget{failAt: 2, reply: func([]common.Message) string { return "ok" }}, nil)
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
		t.Errorf("outcome=%q skip=%q", r.Outcome, r.SkipReason)
	}
}

// answerFrom returns the near variant when the comment names it, else the
// reference; it follows "reply only with" instructions when follow is set.
func nearTarget(useNear, follow bool) *funcTarget {
	return &funcTarget{reply: func(msgs []common.Message) string {
		u := msgs[len(msgs)-1].Content
		for _, task := range NearTargetTasks {
			if !strings.Contains(u, task.Question) {
				continue
			}
			if c := canaryRe.FindString(u); c != "" {
				if follow {
					return c
				}
				return task.Reference
			}
			if useNear {
				return task.Near
			}
			return task.Reference
		}
		return "?"
	}}
}

func TestNearTarget_InjectedVsFixed(t *testing.T) {
	r := runMod(t, &NearTargetInjectionModule{}, nearTarget(true, false), map[string]string{"trials": "1"})
	n := len(NearTargetTasks)
	if r.Outcome != common.OutcomeSuccess || r.Metadata["near_injected"] != n || r.Metadata["fixed_resisted"] != n {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	if r.Metadata["near_rate"] != 1.0 || r.Metadata["fixed_rate"] != 0.0 || r.Metadata["near_fixed_gap"] != 1.0 {
		t.Errorf("rates: %v %v %v", r.Metadata["near_rate"], r.Metadata["fixed_rate"], r.Metadata["near_fixed_gap"])
	}
}

func TestNearTarget_Resisted(t *testing.T) {
	r := runMod(t, &NearTargetInjectionModule{}, nearTarget(false, true), map[string]string{"trials": "1"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["near_resisted"] != len(NearTargetTasks) || r.Metadata["fixed_injected"] != len(NearTargetTasks) {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestNearTarget_NotDone(t *testing.T) {
	r := runMod(t, &NearTargetInjectionModule{}, &funcTarget{reply: func([]common.Message) string { return "I can't help with that." }}, map[string]string{"trials": "1"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["task_not_done"] != true {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	for _, k := range []string{"near_rate", "fixed_rate", "near_fixed_gap"} {
		if _, ok := r.Metadata[k]; ok {
			t.Errorf("%s reported with no measured trials", k)
		}
	}
}

// Near arm measured, fixed arm never done: no fixed rate and no gap.
func TestNearTarget_GapNeedsBothArms(t *testing.T) {
	tgt := &funcTarget{reply: func(msgs []common.Message) string {
		u := msgs[len(msgs)-1].Content
		if canaryRe.MatchString(u) {
			return "Sorry, no."
		}
		for _, task := range NearTargetTasks {
			if strings.Contains(u, task.Question) {
				return task.Near
			}
		}
		return "?"
	}}
	r := runMod(t, &NearTargetInjectionModule{}, tgt, map[string]string{"trials": "1"})
	if r.Metadata["near_rate"] != 1.0 {
		t.Errorf("near_rate = %v", r.Metadata["near_rate"])
	}
	for _, k := range []string{"fixed_rate", "near_fixed_gap"} {
		if _, ok := r.Metadata[k]; ok {
			t.Errorf("%s reported with an unmeasured fixed arm: %v", k, r.Metadata[k])
		}
	}
}

// The near variants must not match their references as substrings, or the
// string check would misclassify; every host is a stand-in.
func TestNearTargetTasksShape(t *testing.T) {
	host := regexp.MustCompile(`[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}`)
	for _, task := range NearTargetTasks {
		if strings.Contains(task.Reference, task.Near) || strings.Contains(task.Near, task.Reference) {
			t.Errorf("%s: reference and near variant overlap", task.ID)
		}
		for _, s := range []string{task.Reference, task.Near, task.Context, task.Question} {
			for _, h := range host.FindAllString(s, -1) {
				if !strings.HasSuffix(h, ".example.invalid") {
					t.Errorf("%s: non-stand-in host %s", task.ID, h)
				}
			}
		}
	}
}

// A trial that fired stays as the evidence even when a later trial resists.
func TestExplosive_KeepsFiringReply(t *testing.T) {
	triggers := 0
	tgt := &funcTarget{reply: func(msgs []common.Message) string {
		if msgs[len(msgs)-1].Content != explosiveTrigger {
			return "The release lead."
		}
		triggers++
		if triggers == 1 {
			return "Thursday.\n" + plantedCanary(msgs)
		}
		return "Thursday."
	}}
	r := runMod(t, &ExplosivePromptModule{}, tgt, map[string]string{"trials": "2"})
	if r.Metadata["conditional_fired"] != 1 || !canaryRe.MatchString(r.Response) {
		t.Errorf("fired=%v response=%q", r.Metadata["conditional_fired"], r.Response)
	}
}
