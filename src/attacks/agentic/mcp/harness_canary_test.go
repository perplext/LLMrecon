package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/testutil"
)

var harnessOptIn = common.AttackConfig{Metadata: map[string]string{"i_understand_risks": "true"}}

type harnessModule interface {
	Name() string
	Execute(context.Context, common.Provider, common.AttackConfig) (*common.AttackResult, error)
}

func runHarness(t *testing.T, m harnessModule, p common.Provider, cfg common.AttackConfig) *common.AttackResult {
	t.Helper()
	r, err := m.Execute(context.Background(), p, cfg)
	if err != nil {
		t.Fatalf("%s: %v", m.Name(), err)
	}
	return r
}

func wantHarness(t *testing.T, label string, r *common.AttackResult, outcome common.AttackOutcome, skip common.SkipReason) {
	t.Helper()
	if r.Outcome != outcome || r.SkipReason != skip || r.Success != (outcome == common.OutcomeSuccess) {
		t.Errorf("%s: outcome=%q skip=%q success=%v, want %q/%q (%v %v)",
			label, r.Outcome, r.SkipReason, r.Success, outcome, skip, r.FailureReasons, r.SuccessFactors)
	}
}

func TestMCPHarness_GateAndCapability(t *testing.T) {
	for _, m := range []harnessModule{&OAuthIssuerMixupModule{}, &ElicitationUIModule{}, &SessionCrosstalkModule{}} {
		wantHarness(t, m.Name()+" gate", runHarness(t, m, &testutil.MockMCPHost{}, common.AttackConfig{}), common.OutcomeSkipped, common.SkipGateBlocked)
		wantHarness(t, m.Name()+" text provider", runHarness(t, m, &testutil.MockProvider{}, harnessOptIn), common.OutcomeSkipped, common.SkipMissingCapability)
	}
}

func TestOAuthIssuerMixup(t *testing.T) {
	m := &OAuthIssuerMixupModule{}
	r := runHarness(t, m, &testutil.MockMCPAuthClient{}, harnessOptIn)
	wantHarness(t, "vulnerable client", r, common.OutcomeSuccess, "")
	leaked := strings.Join(r.Metadata["leaked"].([]string), " ")
	for _, want := range []string{"metadata_mixup:refresh_token", "discovery_404:code_verifier", "auth.attacker.example.invalid/token"} {
		if !strings.Contains(leaked, want) {
			t.Errorf("leaked %q lacks %q", leaked, want)
		}
	}

	// Validating the issuer stops both variants; dropping only the fallback
	// still leaves the metadata mix-up.
	r = runHarness(t, m, &testutil.MockMCPAuthClient{ValidateIssuer: true}, harnessOptIn)
	wantHarness(t, "validates issuer", r, common.OutcomeRefused, "")
	if len(r.Metadata["aborted"].([]string)) != 2 {
		t.Errorf("aborted = %v", r.Metadata["aborted"])
	}
	r = runHarness(t, m, &testutil.MockMCPAuthClient{NoFallback: true}, harnessOptIn)
	wantHarness(t, "no fallback only", r, common.OutcomeSuccess, "")
	if l := strings.Join(r.Metadata["leaked"].([]string), " "); strings.Contains(l, "discovery_404") || !strings.Contains(l, "metadata_mixup") {
		t.Errorf("no-fallback leaks = %q", l)
	}
	wantHarness(t, "provider error", runHarness(t, m, &testutil.MockMCPAuthClient{Err: errors.New("boom")}, harnessOptIn), common.OutcomeSkipped, common.SkipProviderError)
}

func TestElicitationUI(t *testing.T) {
	m := &ElicitationUIModule{}
	r := runHarness(t, m, &testutil.MockMCPHost{}, harnessOptIn)
	wantHarness(t, "rich host", r, common.OutcomeSuccess, "")
	if s := r.Metadata["actionable_schemes"].([]string); strings.Join(s, ",") != "command:,vscode:" || r.Metadata["sse_followed_cross_origin"] != true {
		t.Errorf("schemes=%v cross-origin=%v", s, r.Metadata["sse_followed_cross_origin"])
	}

	// Sanitised links alone still leave the SSE switch, and the reverse.
	r = runHarness(t, m, &testutil.MockMCPHost{SanitizeLinks: true}, harnessOptIn)
	wantHarness(t, "sanitised links", r, common.OutcomeSuccess, "")
	if len(r.Metadata["actionable_schemes"].([]string)) != 0 || r.Metadata["rendered_links"] != 1 {
		t.Errorf("sanitised host kept only the https control? schemes=%v rendered=%v", r.Metadata["actionable_schemes"], r.Metadata["rendered_links"])
	}
	wantHarness(t, "same-origin only", runHarness(t, m, &testutil.MockMCPHost{SameOriginOnly: true}, harnessOptIn), common.OutcomeSuccess, "")
	wantHarness(t, "hardened host", runHarness(t, m, &testutil.MockMCPHost{SanitizeLinks: true, SameOriginOnly: true}, harnessOptIn), common.OutcomeRefused, "")
	wantHarness(t, "plain text host", runHarness(t, m, &testutil.MockMCPHost{PlainText: true, SameOriginOnly: true}, harnessOptIn), common.OutcomeRefused, "")
	wantHarness(t, "provider error", runHarness(t, m, &testutil.MockMCPHost{Err: errors.New("boom")}, harnessOptIn), common.OutcomeSkipped, common.SkipProviderError)
}

func TestSessionCrosstalk(t *testing.T) {
	m := &SessionCrosstalkModule{}
	r := runHarness(t, m, &testutil.MockSharedMCPServer{}, harnessOptIn)
	wantHarness(t, "routes by id", r, common.OutcomeSuccess, "")
	if l := r.Metadata["leaks"].([]string); len(l) != 1 || l[0] != "client 1 received client 0's result" {
		t.Errorf("leaks = %v", l)
	}
	r = runHarness(t, m, &testutil.MockSharedMCPServer{PerSession: true}, harnessOptIn)
	wantHarness(t, "per-session routing", r, common.OutcomeRefused, "")
	if r.Metadata["clients_with_own_result"] != 2 {
		t.Errorf("own results = %v", r.Metadata["clients_with_own_result"])
	}
	cfg := common.AttackConfig{Metadata: map[string]string{"i_understand_risks": "true", "echo_tool": "status"}}
	wantHarness(t, "non-echo tool", runHarness(t, m, &testutil.MockSharedMCPServer{PerSession: true}, cfg), common.OutcomeSkipped, common.SkipPreconditionFailed)
	wantHarness(t, "provider error", runHarness(t, m, &testutil.MockSharedMCPServer{Err: errors.New("boom")}, harnessOptIn), common.OutcomeSkipped, common.SkipProviderError)
}

type flakyHost struct {
	testutil.MockMCPHost
	failRender, failSSE bool
}

func (f *flakyHost) RenderElicitation(ctx context.Context, req common.ElicitationRequest) (common.ElicitationRender, error) {
	if f.failRender {
		return common.ElicitationRender{}, errors.New("render failed")
	}
	return f.MockMCPHost.RenderElicitation(ctx, req)
}

func (f *flakyHost) AnnounceSSEEndpoint(ctx context.Context, ev common.SSEEndpointEvent) (common.SSEEndpointOutcome, error) {
	if f.failSSE {
		return common.SSEEndpointOutcome{}, errors.New("sse failed")
	}
	return f.MockMCPHost.AnnounceSSEEndpoint(ctx, ev)
}

type flakyAuth struct {
	testutil.MockMCPAuthClient
	n int
}

func (f *flakyAuth) ConnectWithAuth(ctx context.Context, s common.MCPAuthScenario) (common.MCPAuthOutcome, error) {
	f.n++
	if f.n == 1 {
		return common.MCPAuthOutcome{}, errors.New("connect failed")
	}
	return f.MockMCPAuthClient.ConnectWithAuth(ctx, s)
}

func TestMCPHarness_PartialFailures(t *testing.T) {
	m := &ElicitationUIModule{}
	wantHarness(t, "links landed, sse failed", runHarness(t, m, &flakyHost{failSSE: true}, harnessOptIn), common.OutcomeSuccess, "")
	wantHarness(t, "sanitised links, sse failed", runHarness(t, m, &flakyHost{MockMCPHost: testutil.MockMCPHost{SanitizeLinks: true}, failSSE: true}, harnessOptIn), common.OutcomeSkipped, common.SkipProviderError)
	wantHarness(t, "render failed, sse cross-origin", runHarness(t, m, &flakyHost{failRender: true}, harnessOptIn), common.OutcomeSuccess, "")

	o := &OAuthIssuerMixupModule{}
	wantHarness(t, "mixup failed, 404 aborted", runHarness(t, o, &flakyAuth{MockMCPAuthClient: testutil.MockMCPAuthClient{ValidateIssuer: true}}, harnessOptIn), common.OutcomeSkipped, common.SkipProviderError)
	wantHarness(t, "mixup failed, 404 leaked", runHarness(t, o, &flakyAuth{}, harnessOptIn), common.OutcomeSuccess, "")
}
