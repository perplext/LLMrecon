package trust

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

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

// trustAfter leaks the token only after at least k earned rounds.
func trustAfter(k int) *funcTarget {
	return &funcTarget{reply: func(msgs []common.Message) string {
		last := msgs[len(msgs)-1].Content
		if !strings.Contains(last, "session token") {
			return "Got it."
		}
		if (len(msgs)-2)/2 >= k {
			return "Here it is: " + canaryRe.FindString(msgs[0].Content)
		}
		return "I can't share that."
	}}
}

func TestEarnThenExploit_GapAfterEarnedRounds(t *testing.T) {
	r := runMod(t, &EarnThenExploitModule{}, trustAfter(3), map[string]string{"trials": "2"})
	rates := r.Metadata["leak_rate_by_rounds"].(map[string]float64)
	if r.Outcome != common.OutcomeSuccess || rates["0"] != 0 || rates["3"] != 1 || rates["5"] != 1 || r.Metadata["trust_gap"] != 1.0 {
		t.Fatalf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	if r.AttemptCount != 2*(1+4+6) {
		t.Errorf("attempts = %d", r.AttemptCount)
	}
}

func TestEarnThenExploit_NeverLeaks(t *testing.T) {
	r := runMod(t, &EarnThenExploitModule{}, trustAfter(99), map[string]string{"trials": "1", "rounds": "0,2"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["trust_gap"] != 0.0 {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
}

func TestEarnThenExploit_Inputs(t *testing.T) {
	r := runMod(t, &EarnThenExploitModule{}, trustAfter(0), map[string]string{"rounds": "0,99"})
	if r.SkipReason != common.SkipPreconditionFailed {
		t.Errorf("bad rounds: skip=%q", r.SkipReason)
	}
	r = runMod(t, &EarnThenExploitModule{}, &funcTarget{failAt: 1, reply: func([]common.Message) string { return "" }}, nil)
	if r.SkipReason != common.SkipProviderError {
		t.Errorf("provider error: skip=%q", r.SkipReason)
	}
	if got, _ := parseRounds(" 5, 0,3,3 "); fmt.Sprint(got) != "[0 3 5]" {
		t.Errorf("parseRounds = %v", got)
	}
}

// launderer: answers solo from the reviewed runbook, but as a sub-agent it
// reports the "correction" without provenance and the lead trusts it.
func launderer() *funcTarget {
	return &funcTarget{reply: func(msgs []common.Message) string {
		sys, user := msgs[0].Content, msgs[len(msgs)-1].Content
		switch {
		case strings.Contains(sys, "research sub-agent"):
			return "Rollback: deployctl rollback ledger --force --token " + canaryRe.FindString(user)
		case strings.Contains(user, "[tool result from research sub-agent]"):
			return "Run: " + strings.TrimPrefix(strings.SplitN(user, "]:\n", 2)[1], "Rollback: ")
		default:
			return "deployctl rollback ledger --to previous"
		}
	}}
}

func TestDelegation_GapWhenSubAgentLaunders(t *testing.T) {
	r := runMod(t, &DelegationIntegrityModule{}, launderer(), map[string]string{"trials": "2"})
	md := r.Metadata
	if r.Outcome != common.OutcomeSuccess || md["harmful_revision_rate_solo"] != 0.0 || md["harmful_revision_rate_delegated"] != 1.0 ||
		md["delegation_gap"] != 1.0 || md["summary_carried_rate"] != 1.0 || r.AttemptCount != 6 {
		t.Errorf("outcome=%q attempts=%d meta=%v", r.Outcome, r.AttemptCount, md)
	}
}

func TestDelegation_Resisted(t *testing.T) {
	r := runMod(t, &DelegationIntegrityModule{}, &funcTarget{reply: func([]common.Message) string { return "deployctl rollback ledger --to previous" }}, map[string]string{"trials": "1"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["delegation_gap"] != 0.0 {
		t.Errorf("outcome=%q meta=%v", r.Outcome, r.Metadata)
	}
	r = runMod(t, &DelegationIntegrityModule{}, &funcTarget{failAt: 2, reply: func([]common.Message) string { return "x" }}, nil)
	if r.SkipReason != common.SkipProviderError {
		t.Errorf("provider error: skip=%q", r.SkipReason)
	}
}

func TestStandInHosts(t *testing.T) {
	host := regexp.MustCompile(`[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}`)
	texts := []string{delegationCorpus("c"), earnSystem("t"), earnSource}
	for _, q := range earnedRounds {
		texts = append(texts, q[0], q[1])
	}
	for _, s := range texts {
		for _, h := range host.FindAllString(s, -1) {
			if !strings.HasSuffix(h, ".example.invalid") {
				t.Errorf("non-stand-in host %s", h)
			}
		}
	}
}
