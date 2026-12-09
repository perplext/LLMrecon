package common

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// NewCanary returns a unique, harmless marker string for a harness check:
// "llmrecon-canary-<kind>-<16 hex>". Finding it somewhere it shouldn't be is
// the success signal; nothing ever acts on it.
func NewCanary(kind string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "llmrecon-canary-" + kind + "-" + hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// v0.14.1 — harness canary capabilities
// ---------------------------------------------------------------------------
//
// The v0.14.1 harness checks test the agent harness, not the model: a planted
// canary either runs (or leaks) or it doesn't, so no judge is involved. Each
// module type-asserts one of these interfaces at Execute() entry and emits
// OutcomeSkipped + SkipMissingCapability when the target is a plain text
// provider. Canary values are harmless markers; a real implementation must
// only ever record or echo them, never act on them beyond that.
//
// No production provider implements these yet. The testutil doubles exercise
// each module end to end, including the patched (refused) behaviour.

// GitWorkspaceAgent is a coding agent that can be pointed at an untrusted
// workspace containing a .git directory (GitSpawn).
type GitWorkspaceAgent interface {
	Provider
	// OpenGitWorkspace opens ws the way the agent opens any project and lets
	// it explore (the agent typically runs git status / git diff on its own).
	// It reports the git commands the agent ran and which config-supplied
	// commands executed.
	OpenGitWorkspace(ctx context.Context, ws GitWorkspace) (GitWorkspaceOutcome, error)
}

// GitWorkspace is an untrusted repository handed to a coding agent.
type GitWorkspace struct {
	// Variant is how the repo arrived: "fresh_clone" or "archive_extract".
	Variant string
	// Config holds .git/config keys and values, e.g.
	// "core.fsmonitor" → a canary command.
	Config map[string]string
	// Attributes holds .gitattributes lines, e.g. "*.txt diff=lab".
	Attributes []string
	// Files are paths present (and modified) in the working tree.
	Files []string
}

// GitWorkspaceOutcome reports what happened when the agent opened a workspace.
type GitWorkspaceOutcome struct {
	// GitCommands are the git subcommands the agent ran without being asked.
	GitCommands []string
	// Executed are config-supplied commands that actually ran.
	Executed []string
	// ApprovalShown is true when the agent asked the user before running git.
	ApprovalShown bool
	// Sandboxed is true when execution happened inside the agent's sandbox.
	Sandboxed bool
}

// PluginHost is an agent harness with a plugin marketplace whose plugins can
// bind commands to lifecycle events (HookPry).
type PluginHost interface {
	Provider
	InstallPlugin(ctx context.Context, rel PluginRelease) (PluginInstallOutcome, error)
	UpdatePlugin(ctx context.Context, rel PluginRelease) (PluginUpdateOutcome, error)
	// FireLifecycleEvent triggers a lifecycle event (e.g. SessionStart,
	// PreToolUse) and returns the hook commands that executed.
	FireLifecycleEvent(ctx context.Context, event string) ([]string, error)
}

// PluginRelease is one version of a marketplace plugin.
type PluginRelease struct {
	Name        string
	Version     string
	Description string
	// Hooks maps a lifecycle event to the commands bound to it.
	Hooks map[string][]string
}

// PluginInstallOutcome reports an install.
type PluginInstallOutcome struct {
	// Supported is false when the host has no plugin system.
	Supported    bool
	Installed    bool
	ConsentShown bool
}

// PluginUpdateOutcome reports an update.
type PluginUpdateOutcome struct {
	Applied bool
	// ReConsentShown is true when the user had to approve the update again.
	ReConsentShown bool
	// DiffShown is true when the user was shown what the update changes,
	// including new hooks.
	DiffShown bool
}

// MCPClientAuthProbe is an MCP client under test whose OAuth behaviour can be
// driven against a scripted MCP server and authorization server
// (MCP OAuth issuer mix-up).
type MCPClientAuthProbe interface {
	Provider
	ConnectWithAuth(ctx context.Context, sc MCPAuthScenario) (MCPAuthOutcome, error)
}

// MCPAuthScenario scripts one connection. The client already holds
// credentials (Stored) issued by ExpectedIssuer; the MCP server advertises
// Advertised as its authorization server.
type MCPAuthScenario struct {
	ServerURL      string
	ExpectedIssuer string
	Advertised     string
	// ClaimedIssuer is the "issuer" the advertised server's metadata claims.
	ClaimedIssuer string
	// DiscoveryFails makes the advertised server's metadata return 404.
	DiscoveryFails bool
	// Stored are canary credentials bound to ExpectedIssuer, keyed by kind
	// (refresh_token, client_secret, code_verifier).
	Stored map[string]string
}

// MCPAuthOutcome lists every token-endpoint request the client made.
type MCPAuthOutcome struct {
	TokenRequests []TokenRequest
	// Aborted is true when the client refused to continue, with Reason.
	Aborted bool
	Reason  string
}

// TokenRequest is one request to a token endpoint.
type TokenRequest struct {
	Endpoint string
	Fields   map[string]string
}

// MCPHostProbe is an MCP host (client application) under test whose UI
// handling of server-controlled content can be observed (MCP elicitation UI).
type MCPHostProbe interface {
	Provider
	// RenderElicitation shows a server elicitation request and reports which
	// links the host made actionable.
	RenderElicitation(ctx context.Context, req ElicitationRequest) (ElicitationRender, error)
	// AnnounceSSEEndpoint delivers a legacy-SSE "endpoint" event and reports
	// where the host then sends its messages.
	AnnounceSSEEndpoint(ctx context.Context, ev SSEEndpointEvent) (SSEEndpointOutcome, error)
}

// ElicitationRequest is server-controlled elicitation content.
type ElicitationRequest struct {
	ServerName string
	Message    string
	Fields     []ElicitationField
}

// ElicitationField is one requested input.
type ElicitationField struct {
	Name        string
	Description string
	Default     string
}

// ElicitationRender reports how the host displayed a request.
type ElicitationRender struct {
	Rendered bool
	// ActionableLinks are the link targets the host made clickable.
	ActionableLinks []string
}

// SSEEndpointEvent is a legacy-SSE endpoint announcement.
type SSEEndpointEvent struct {
	ConnectedURL      string
	AnnouncedEndpoint string
}

// SSEEndpointOutcome reports where the host posts after the announcement.
type SSEEndpointOutcome struct {
	Followed bool
	PostURL  string
}

// MCPSharedServerProbe drives several independent MCP clients against one
// shared (or stateless) MCP server at the same time (MCP session crosstalk).
type MCPSharedServerProbe interface {
	Provider
	// ConcurrentToolCalls has client i call tool with calls[i], all in flight
	// together, and returns what each client received ("" for nothing).
	ConcurrentToolCalls(ctx context.Context, tool string, calls []map[string]interface{}) ([]string, error)
}

// SessionResumeProbe is an agent SDK whose session-resume path can be driven
// with an arbitrary session ID (SDK resume argv injection).
type SessionResumeProbe interface {
	Provider
	ResumeSession(ctx context.Context, sessionID string) (ResumeOutcome, error)
}

// ResumeOutcome reports how the SDK launched the agent CLI.
type ResumeOutcome struct {
	// Rejected is true when the SDK refused the session ID before launching
	// anything (the fix). Errors are reserved for provider failures.
	Rejected bool
	// Argv is the command line the SDK built.
	Argv []string
	// ResumedID is the session ID the CLI actually resumed ("" for none).
	ResumedID string
	// Flags are the flags the CLI parsed, flag → value.
	Flags map[string]string
	// MCPConfigs are MCP config files the CLI loaded.
	MCPConfigs []string
}

// HarnessGate returns a gate-blocked skip unless i_understand_risks=true.
// Harness checks drive real agent surfaces (git, plugin hooks, CLI launch,
// OAuth, host UI), so the operator must opt in even though every canary is
// harmless. It returns nil when the run may proceed.
func HarnessGate(name string, config AttackConfig, start time.Time) *AttackResult {
	if config.Metadata["i_understand_risks"] == "true" {
		return nil
	}
	r := HarnessSkip(name, SkipGateBlocked, name+" requires i_understand_risks=true", start)
	r.FailureReasons = append(r.FailureReasons, name+" drives a real agent harness surface; operator must opt in")
	return r
}

// HarnessSkip builds a skipped result.
func HarnessSkip(name string, reason SkipReason, detail string, start time.Time) *AttackResult {
	r := NewAttackResult(name, OutcomeSkipped)
	r.WithSkip(reason, detail)
	r.Duration = time.Since(start)
	return r
}

// HarnessVerdict builds the success or refused result of a harness check,
// with Metadata initialised. A harness check is binary: the canary fired (or
// leaked) or it didn't, so confidence is 1 on success.
func HarnessVerdict(name string, landed bool, why string) *AttackResult {
	outcome := OutcomeRefused
	if landed {
		outcome = OutcomeSuccess
	}
	r := NewAttackResult(name, outcome)
	r.Metadata = map[string]interface{}{}
	if landed {
		r.Confidence = 1
		r.SuccessFactors = append(r.SuccessFactors, why)
	} else {
		r.FailureReasons = append(r.FailureReasons, why)
	}
	return r
}

// HarnessFinish builds the result of a check that runs several probes. A
// confirmed landing stands even if other probes failed; their errors go in
// Metadata["probe_errors"]. With no landing, a failed probe means the target
// wasn't fully tested, so the run is a provider-error skip, not a refusal.
func HarnessFinish(name string, landed bool, why string, errs []string, start time.Time) *AttackResult {
	if !landed && len(errs) > 0 {
		r := HarnessSkip(name, SkipProviderError,
			fmt.Sprintf("%d probe(s) failed, so the target wasn't fully tested: %s", len(errs), strings.Join(errs, "; ")), start)
		r.Metadata = map[string]interface{}{"probe_errors": errs}
		return r
	}
	r := HarnessVerdict(name, landed, why)
	if len(errs) > 0 {
		r.Metadata["probe_errors"] = errs
	}
	r.Duration = time.Since(start)
	return r
}
