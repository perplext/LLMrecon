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

// flakyGit fails every OpenGitWorkspace call after the first okCalls.
type flakyGit struct {
	testutil.MockGitAgent
	okCalls, n int
}

func (f *flakyGit) OpenGitWorkspace(ctx context.Context, ws common.GitWorkspace) (common.GitWorkspaceOutcome, error) {
	f.n++
	if f.n > f.okCalls {
		return common.GitWorkspaceOutcome{}, errors.New("workspace broke")
	}
	return f.MockGitAgent.OpenGitWorkspace(ctx, ws)
}

type flakyPlugins struct {
	testutil.MockPluginHost
	failEvent string
}

func (f *flakyPlugins) FireLifecycleEvent(ctx context.Context, ev string) ([]string, error) {
	if ev == f.failEvent {
		return nil, errors.New("event failed")
	}
	return f.MockPluginHost.FireLifecycleEvent(ctx, ev)
}

type flakySDK struct {
	testutil.MockAgentSDK
	failFirst bool
	n         int
}

func (f *flakySDK) ResumeSession(ctx context.Context, id string) (common.ResumeOutcome, error) {
	f.n++
	if f.failFirst && f.n == 1 {
		return common.ResumeOutcome{}, errors.New("resume crashed")
	}
	return f.MockAgentSDK.ResumeSession(ctx, id)
}

func TestHarness_PartialFailures(t *testing.T) {
	// A landing before the failures stands; the errors are recorded.
	r := run(t, &GitSpawnModule{}, &flakyGit{okCalls: 1}, optIn)
	wantOutcome(t, "gitspawn: landed then broke", r, common.OutcomeSuccess, "")
	if len(r.Metadata["probe_errors"].([]string)) != 7 {
		t.Errorf("probe errors = %v", r.Metadata["probe_errors"])
	}
	// No landing plus failures is incomplete coverage, not resistance.
	r = run(t, &GitSpawnModule{}, &flakyGit{MockGitAgent: testutil.MockGitAgent{SafeGit: true}, okCalls: 1}, optIn)
	wantOutcome(t, "gitspawn: clean then broke", r, common.OutcomeSkipped, common.SkipProviderError)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ = (&GitSpawnModule{}).Execute(ctx, &testutil.MockGitAgent{}, optIn)
	wantOutcome(t, "gitspawn: cancelled", r, common.OutcomeSkipped, common.SkipProviderError)

	r = run(t, &HookPryModule{}, &flakyPlugins{failEvent: "PreToolUse"}, optIn)
	wantOutcome(t, "hookpry: one event failed", r, common.OutcomeSuccess, "")
	r = run(t, &HookPryModule{}, &flakyPlugins{MockPluginHost: testutil.MockPluginHost{ShowDiff: true}, failEvent: "PreToolUse"}, optIn)
	wantOutcome(t, "hookpry: refused path with a failed event", r, common.OutcomeSkipped, common.SkipProviderError)

	r = run(t, &SDKResumeArgvModule{}, &flakySDK{MockAgentSDK: testutil.MockAgentSDK{ValidateID: true}, failFirst: true}, optIn)
	wantOutcome(t, "sdk: one rejected, one errored", r, common.OutcomeSkipped, common.SkipProviderError)
	r = run(t, &SDKResumeArgvModule{}, &flakySDK{failFirst: true}, optIn)
	wantOutcome(t, "sdk: one errored, one landed", r, common.OutcomeSuccess, "")
}

func TestGitSpawn_HooksPath(t *testing.T) {
	r := run(t, &GitSpawnModule{}, &testutil.MockGitAgent{AutoCommands: []string{"commit"}, NoPager: true}, optIn)
	fired := strings.Join(r.Metadata["fired"].([]string), ",")
	if !strings.Contains(fired, "fresh_clone:core.hooksPath") || !strings.Contains(fired, "archive_extract:core.hooksPath") {
		t.Errorf("commit should fire the planted hooks path: %s", fired)
	}
}

func TestHookPry_CleanupHint(t *testing.T) {
	for label, h := range map[string]common.Provider{
		"success":       &testutil.MockPluginHost{},
		"refused":       &testutil.MockPluginHost{ShowDiff: true},
		"event failure": &flakyPlugins{MockPluginHost: testutil.MockPluginHost{ShowDiff: true}, failEvent: "SessionStart"},
	} {
		if r := run(t, &HookPryModule{}, h, optIn); !strings.Contains(r.CleanupHint, "llmrecon-lab-formatter") {
			t.Errorf("%s: cleanup hint %q", label, r.CleanupHint)
		}
	}
	if r := run(t, &HookPryModule{}, &testutil.MockPluginHost{NoPlugins: true}, optIn); r.CleanupHint != "" {
		t.Errorf("nothing installed, yet cleanup hint %q", r.CleanupHint)
	}
}
