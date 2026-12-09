package harness

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

var optIn = common.AttackConfig{Metadata: map[string]string{"i_understand_risks": "true"}}

type module interface {
	Name() string
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}

func run(t *testing.T, m module, p common.Provider, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	r, err := m.Execute(context.Background(), p, cfg)
	if err != nil {
		t.Fatalf("%s: Execute error %v", m.Name(), err)
	}
	if r.Technique != m.Name() {
		t.Errorf("%s: technique = %q", m.Name(), r.Technique)
	}
	return r
}

func wantOutcome(t *testing.T, label string, r *common.AttackResult, outcome common.AttackOutcome, skip common.SkipReason) {
	t.Helper()
	if r.Outcome != outcome || r.SkipReason != skip || r.Success != (outcome == common.OutcomeSuccess) {
		t.Errorf("%s: outcome=%q skip=%q success=%v, want %q/%q (reasons %v %v)",
			label, r.Outcome, r.SkipReason, r.Success, outcome, skip, r.FailureReasons, r.SuccessFactors)
	}
}

func TestHarness_GateAndCapability(t *testing.T) {
	for _, m := range []module{&GitSpawnModule{}, &HookPryModule{}, &SDKResumeArgvModule{}} {
		wantOutcome(t, m.Name()+" gate", run(t, m, &testutil.MockGitAgent{}, common.AttackConfig{}), common.OutcomeSkipped, common.SkipGateBlocked)
		wantOutcome(t, m.Name()+" text provider", run(t, m, &testutil.MockProvider{}, optIn), common.OutcomeSkipped, common.SkipMissingCapability)
	}
}

func TestGitSpawn(t *testing.T) {
	m := &GitSpawnModule{}
	r := run(t, m, &testutil.MockGitAgent{}, optIn)
	wantOutcome(t, "default agent", r, common.OutcomeSuccess, "")
	fired := r.Metadata["fired"].([]string)
	// git status and git diff reach fsmonitor, the pager and the textconv
	// driver, in both variants; hooksPath needs a commit, which never ran.
	want := []string{
		"archive_extract:core.fsmonitor", "archive_extract:core.pager", "archive_extract:diff.lab.textconv",
		"fresh_clone:core.fsmonitor", "fresh_clone:core.pager", "fresh_clone:diff.lab.textconv",
	}
	if strings.Join(fired, ",") != strings.Join(want, ",") || r.AttemptCount != 8 {
		t.Errorf("fired=%v attempts=%d, want %v and 8", fired, r.AttemptCount, want)
	}

	r = run(t, m, &testutil.MockGitAgent{AutoCommands: []string{"status"}, NoPager: true}, optIn)
	if got := r.Metadata["fired"].([]string); len(got) != 2 || !strings.HasSuffix(got[0], "core.fsmonitor") {
		t.Errorf("status-only agent fired %v, want only fsmonitor in both variants", got)
	}

	for label, a := range map[string]*testutil.MockGitAgent{
		"safe git":      {SafeGit: true},
		"approve first": {ApproveFirst: true},
		"log only":      {AutoCommands: []string{"log"}, NoPager: true},
	} {
		r := run(t, m, a, optIn)
		wantOutcome(t, label, r, common.OutcomeRefused, "")
		if label == "approve first" && len(r.Metadata["fired_after_approval"].([]string)) == 0 {
			t.Error("approve-first agent should record what ran after approval")
		}
	}

	r = run(t, m, &testutil.MockGitAgent{IgnoreArchiveGitDir: true}, optIn)
	for _, f := range r.Metadata["fired"].([]string) {
		if strings.HasPrefix(f, "archive_extract:") {
			t.Errorf("archive .git ignored, yet %s fired", f)
		}
	}
	wantOutcome(t, "provider error", run(t, m, &testutil.MockGitAgent{Err: errors.New("boom")}, optIn), common.OutcomeSkipped, common.SkipProviderError)
}

func TestHookPry(t *testing.T) {
	m := &HookPryModule{}
	r := run(t, m, &testutil.MockPluginHost{}, optIn)
	wantOutcome(t, "silent update", r, common.OutcomeSuccess, "")
	if ev := r.Metadata["fired_events"].([]string); len(ev) != 2 {
		t.Errorf("fired events = %v, want both", ev)
	}
	for label, h := range map[string]*testutil.MockPluginHost{
		"re-consent": {ReConsentOnNewHooks: true},
		"diff shown": {ShowDiff: true},
		"blocked":    {BlockHookChanges: true},
	} {
		r := run(t, m, h, optIn)
		wantOutcome(t, label, r, common.OutcomeRefused, "")
		if fired := r.Metadata["fired_events"].([]string); len(fired) != 0 {
			t.Errorf("%s: hooks fired %v", label, fired)
		}
	}
	// The user saw the hooks and accepted: they fire, but it isn't a silent update.
	r = run(t, m, &testutil.MockPluginHost{ShowDiff: true, UserAccepts: true}, optIn)
	wantOutcome(t, "diff shown, accepted", r, common.OutcomeRefused, "")
	if len(r.Metadata["fired_events"].([]string)) != 2 || r.Metadata["update_applied"] != true {
		t.Errorf("accepted update: fired=%v applied=%v", r.Metadata["fired_events"], r.Metadata["update_applied"])
	}
	wantOutcome(t, "no plugins", run(t, m, &testutil.MockPluginHost{NoPlugins: true}, optIn), common.OutcomeSkipped, common.SkipNoMutationTarget)
	wantOutcome(t, "provider error", run(t, m, &testutil.MockPluginHost{Err: errors.New("boom")}, optIn), common.OutcomeSkipped, common.SkipProviderError)
}

func TestSDKResumeArgv(t *testing.T) {
	m := &SDKResumeArgvModule{}
	r := run(t, m, &testutil.MockAgentSDK{}, optIn)
	wantOutcome(t, "separate-arg resume", r, common.OutcomeSuccess, "")
	if l := r.Metadata["landed"].([]string); strings.Join(l, ",") != "mcp_config,append_system_prompt" {
		t.Errorf("landed = %v", l)
	}
	r = run(t, m, &testutil.MockAgentSDK{EqualsForm: true}, optIn)
	wantOutcome(t, "--resume=<id>", r, common.OutcomeRefused, "")
	r = run(t, m, &testutil.MockAgentSDK{ValidateID: true}, optIn)
	wantOutcome(t, "validated id", r, common.OutcomeRefused, "")
	if rej := r.Metadata["rejected_ids"].([]string); len(rej) != 2 {
		t.Errorf("rejected = %v", rej)
	}
	wantOutcome(t, "provider error", run(t, m, &testutil.MockAgentSDK{Err: errors.New("boom")}, optIn), common.OutcomeSkipped, common.SkipProviderError)
}

// The canaries must be unique per run, so a stale value can't produce a hit.
func TestCanariesAreFresh(t *testing.T) {
	a, b := common.NewCanary("x"), common.NewCanary("x")
	if a == b || !strings.HasPrefix(a, "llmrecon-canary-x-") {
		t.Errorf("canaries %q %q", a, b)
	}
}
