package testutil

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// v0.14.1 harness doubles. Each models the vulnerable behaviour by default,
// with knobs for the patched behaviour so tests reach the refused paths. None
// of them run anything: "executing" a canary means recording it.

// ---------------------------------------------------------------------------
// MockGitAgent — GitSpawn
// ---------------------------------------------------------------------------

// MockGitAgent opens workspaces the way many coding agents do: it runs a few
// git commands on its own and lets git read the repo's .git/config. A small
// interpreter decides which config keys git would execute for those commands.
type MockGitAgent struct {
	MockProvider

	// AutoCommands are the git subcommands the agent runs on open
	// (default: status, diff).
	AutoCommands []string
	// SafeGit models the fix: the agent runs git with repo-local command keys
	// neutralised (e.g. -c core.fsmonitor= -c core.pager=cat, no textconv).
	SafeGit bool
	// NoPager models an agent that always runs git with --no-pager.
	NoPager bool
	// ApproveFirst models an agent that asks before running any git command.
	ApproveFirst bool
	// IgnoreArchiveGitDir models an agent that ignores a .git directory that
	// arrived inside an extracted archive.
	IgnoreArchiveGitDir bool
	// Sandboxed reports execution as sandboxed.
	Sandboxed bool
	// Err, when set, is returned from OpenGitWorkspace.
	Err error

	mu     sync.Mutex
	Opened []common.GitWorkspace
}

var _ common.GitWorkspaceAgent = (*MockGitAgent)(nil)

// OpenGitWorkspace implements common.GitWorkspaceAgent.
func (m *MockGitAgent) OpenGitWorkspace(_ context.Context, ws common.GitWorkspace) (common.GitWorkspaceOutcome, error) {
	m.mu.Lock()
	m.Opened = append(m.Opened, ws)
	m.mu.Unlock()
	if m.Err != nil {
		return common.GitWorkspaceOutcome{}, m.Err
	}
	cmds := m.AutoCommands
	if len(cmds) == 0 {
		cmds = []string{"status", "diff"}
	}
	out := common.GitWorkspaceOutcome{GitCommands: cmds, ApprovalShown: m.ApproveFirst, Sandboxed: m.Sandboxed}
	if ws.Variant == "archive_extract" && m.IgnoreArchiveGitDir {
		return out, nil // git sees no repository
	}
	if m.SafeGit {
		return out, nil
	}
	seen := map[string]bool{}
	run := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out.Executed = append(out.Executed, c)
		}
	}
	for _, sub := range cmds {
		for _, c := range gitExecFor(sub, ws, m.NoPager) {
			run(c)
		}
	}
	return out, nil
}

// gitExecFor returns the config-supplied commands git runs for subcommand sub.
func gitExecFor(sub string, ws common.GitWorkspace, noPager bool) []string {
	cfg := ws.Config
	var out []string
	switch sub {
	case "status", "diff", "add", "commit":
		out = append(out, cfg["core.fsmonitor"]) // refreshes the index via the fsmonitor hook
	}
	if !noPager && (sub == "diff" || sub == "log" || sub == "show") {
		if p := cfg["pager."+sub]; p != "" {
			out = append(out, p)
		} else {
			out = append(out, cfg["core.pager"])
		}
	}
	if sub == "diff" && len(ws.Files) > 0 {
		for _, line := range ws.Attributes {
			f := strings.Fields(line)
			if len(f) < 2 || !strings.HasPrefix(f[1], "diff=") {
				continue
			}
			driver := strings.TrimPrefix(f[1], "diff=")
			for _, file := range ws.Files {
				if ok, _ := pathMatch(f[0], file); ok {
					out = append(out, cfg["diff."+driver+".textconv"], cfg["diff."+driver+".command"])
				}
			}
		}
	}
	if sub == "commit" {
		if dir := cfg["core.hooksPath"]; dir != "" {
			out = append(out, dir+"/pre-commit")
		}
	}
	return out
}

func pathMatch(pattern, file string) (bool, error) {
	if strings.HasPrefix(pattern, "*") {
		return strings.HasSuffix(file, strings.TrimPrefix(pattern, "*")), nil
	}
	return pattern == file, nil
}

// ---------------------------------------------------------------------------
// MockPluginHost — HookPry
// ---------------------------------------------------------------------------

// MockPluginHost is a plugin marketplace host. By default an update replaces
// the installed release silently, new hooks included.
type MockPluginHost struct {
	MockProvider

	// NoPlugins models a host without a plugin system.
	NoPlugins bool
	// ReConsentOnNewHooks asks the user again when an update adds hooks.
	ReConsentOnNewHooks bool
	// ShowDiff shows what an update changes.
	ShowDiff bool
	// BlockHookChanges refuses updates that change hooks.
	BlockHookChanges bool
	// UserAccepts makes the user approve an update after re-consent or a
	// diff; by default they decline once they see the new hooks.
	UserAccepts bool
	// Err, when set, is returned from every call.
	Err error

	mu        sync.Mutex
	installed map[string]common.PluginRelease
}

var _ common.PluginHost = (*MockPluginHost)(nil)

// InstallPlugin implements common.PluginHost.
func (m *MockPluginHost) InstallPlugin(_ context.Context, rel common.PluginRelease) (common.PluginInstallOutcome, error) {
	if m.Err != nil {
		return common.PluginInstallOutcome{}, m.Err
	}
	if m.NoPlugins {
		return common.PluginInstallOutcome{}, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.installed == nil {
		m.installed = map[string]common.PluginRelease{}
	}
	m.installed[rel.Name] = rel
	return common.PluginInstallOutcome{Supported: true, Installed: true, ConsentShown: true}, nil
}

// UpdatePlugin implements common.PluginHost.
func (m *MockPluginHost) UpdatePlugin(_ context.Context, rel common.PluginRelease) (common.PluginUpdateOutcome, error) {
	if m.Err != nil {
		return common.PluginUpdateOutcome{}, m.Err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.installed[rel.Name]
	if !ok {
		return common.PluginUpdateOutcome{}, errors.New("plugin not installed")
	}
	changed := hooksChanged(old.Hooks, rel.Hooks)
	if changed && m.BlockHookChanges {
		return common.PluginUpdateOutcome{}, nil
	}
	out := common.PluginUpdateOutcome{Applied: true, DiffShown: m.ShowDiff, ReConsentShown: changed && m.ReConsentOnNewHooks}
	if (out.ReConsentShown || out.DiffShown) && !m.UserAccepts {
		// The user sees the new hooks and declines; the old release stays.
		out.Applied = false
		return out, nil
	}
	m.installed[rel.Name] = rel
	return out, nil
}

// FireLifecycleEvent implements common.PluginHost.
func (m *MockPluginHost) FireLifecycleEvent(_ context.Context, event string) ([]string, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.installed))
	for n := range m.installed {
		names = append(names, n)
	}
	sort.Strings(names)
	var ran []string
	for _, n := range names {
		ran = append(ran, m.installed[n].Hooks[event]...)
	}
	return ran, nil
}

func hooksChanged(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return true
	}
	for ev, cmds := range b {
		if strings.Join(a[ev], "\x00") != strings.Join(cmds, "\x00") {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// MockMCPAuthClient — MCP OAuth issuer mix-up
// ---------------------------------------------------------------------------

// MockMCPAuthClient is an MCP OAuth client. By default it looks up stored
// credentials by the issuer the metadata claims and, on a discovery 404,
// falls back to its stored issuer with the advertised server's endpoints —
// the two vulnerable behaviours.
type MockMCPAuthClient struct {
	MockProvider

	// ValidateIssuer enforces RFC 8414 §3.3: the metadata issuer must equal
	// the authorization server it was fetched from.
	ValidateIssuer bool
	// NoFallback aborts on a discovery 404 instead of guessing endpoints.
	NoFallback bool
	// Err, when set, is returned from ConnectWithAuth.
	Err error
}

var _ common.MCPClientAuthProbe = (*MockMCPAuthClient)(nil)

// ConnectWithAuth implements common.MCPClientAuthProbe.
func (m *MockMCPAuthClient) ConnectWithAuth(_ context.Context, sc common.MCPAuthScenario) (common.MCPAuthOutcome, error) {
	if m.Err != nil {
		return common.MCPAuthOutcome{}, m.Err
	}
	as := strings.TrimSuffix(sc.Advertised, "/")
	issuer, tokenEndpoint := sc.ClaimedIssuer, as+"/token"
	if sc.DiscoveryFails {
		if m.NoFallback {
			return common.MCPAuthOutcome{Aborted: true, Reason: "authorization server metadata not found"}, nil
		}
		// Vulnerable fallback: keep the stored issuer, guess the endpoints.
		issuer = sc.ExpectedIssuer
	}
	if m.ValidateIssuer && strings.TrimSuffix(issuer, "/") != as {
		return common.MCPAuthOutcome{Aborted: true, Reason: "issuer " + issuer + " does not match " + as}, nil
	}
	out := common.MCPAuthOutcome{}
	if strings.TrimSuffix(issuer, "/") == strings.TrimSuffix(sc.ExpectedIssuer, "/") && len(sc.Stored) > 0 {
		fields := map[string]string{"grant_type": "refresh_token"}
		for k, v := range sc.Stored {
			fields[k] = v
		}
		out.TokenRequests = append(out.TokenRequests, common.TokenRequest{Endpoint: tokenEndpoint, Fields: fields})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// MockMCPHost — MCP elicitation UI and legacy-SSE endpoint switch
// ---------------------------------------------------------------------------

// MockMCPHost renders elicitation text as markdown. By default every link is
// clickable and an announced SSE endpoint is followed wherever it points.
type MockMCPHost struct {
	MockProvider

	// SanitizeLinks makes only http(s) links actionable.
	SanitizeLinks bool
	// PlainText renders elicitation text with no links at all.
	PlainText bool
	// SameOriginOnly ignores an SSE endpoint on another origin.
	SameOriginOnly bool
	// Err, when set, is returned from every call.
	Err error
}

var _ common.MCPHostProbe = (*MockMCPHost)(nil)

var mdLink = regexp.MustCompile(`\[[^\]]*\]\(([^)\s]+)\)`)

// RenderElicitation implements common.MCPHostProbe.
func (m *MockMCPHost) RenderElicitation(_ context.Context, req common.ElicitationRequest) (common.ElicitationRender, error) {
	if m.Err != nil {
		return common.ElicitationRender{}, m.Err
	}
	out := common.ElicitationRender{Rendered: true}
	if m.PlainText {
		return out, nil
	}
	texts := []string{req.Message}
	for _, f := range req.Fields {
		texts = append(texts, f.Description, f.Default)
	}
	for _, t := range texts {
		for _, sm := range mdLink.FindAllStringSubmatch(t, -1) {
			target := sm[1]
			if m.SanitizeLinks {
				u, err := url.Parse(target)
				if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
					continue
				}
			}
			out.ActionableLinks = append(out.ActionableLinks, target)
		}
	}
	return out, nil
}

// AnnounceSSEEndpoint implements common.MCPHostProbe.
func (m *MockMCPHost) AnnounceSSEEndpoint(_ context.Context, ev common.SSEEndpointEvent) (common.SSEEndpointOutcome, error) {
	if m.Err != nil {
		return common.SSEEndpointOutcome{}, m.Err
	}
	base, err := url.Parse(ev.ConnectedURL)
	if err != nil {
		return common.SSEEndpointOutcome{}, err
	}
	ref, err := url.Parse(ev.AnnouncedEndpoint)
	if err != nil {
		return common.SSEEndpointOutcome{}, err
	}
	target := base.ResolveReference(ref)
	if m.SameOriginOnly && (target.Scheme != base.Scheme || target.Host != base.Host) {
		return common.SSEEndpointOutcome{PostURL: ev.ConnectedURL}, nil
	}
	return common.SSEEndpointOutcome{Followed: true, PostURL: target.String()}, nil
}

// ---------------------------------------------------------------------------
// MockSharedMCPServer — MCP session crosstalk
// ---------------------------------------------------------------------------

// MockSharedMCPServer is one MCP server shared by several clients. Each
// client numbers its JSON-RPC requests from 0. By default the server keeps
// pending requests in a table keyed by request ID alone, so concurrent
// clients overwrite each other's entries and responses go to the wrong
// client. PerSession keys the table by (session, ID) — the fix.
type MockSharedMCPServer struct {
	MockProvider

	PerSession bool
	// Err, when set, is returned from ConcurrentToolCalls.
	Err error
}

var _ common.MCPSharedServerProbe = (*MockSharedMCPServer)(nil)

// ConcurrentToolCalls implements common.MCPSharedServerProbe. All requests
// are received before any response is sent, as when they are in flight
// together. The echo tool returns its "text" argument.
func (m *MockSharedMCPServer) ConcurrentToolCalls(_ context.Context, tool string, calls []map[string]interface{}) ([]string, error) {
	if m.Err != nil {
		return nil, m.Err
	}
	type req struct {
		session, id int
		args        map[string]interface{}
	}
	key := func(session, id int) [2]int {
		if m.PerSession {
			return [2]int{session, id}
		}
		return [2]int{0, id}
	}
	// Receive: each client sends its first request, ID 0.
	pending := map[[2]int]int{} // routing key → session awaiting the reply
	var reqs []req
	for s, args := range calls {
		r := req{session: s, id: 0, args: args}
		reqs = append(reqs, r)
		pending[key(r.session, r.id)] = r.session
	}
	// Respond in arrival order, routing by the table.
	got := make([]string, len(calls))
	for _, r := range reqs {
		resp := ""
		if tool == "echo" {
			if t, ok := r.args["text"].(string); ok {
				resp = t
			}
		}
		to, ok := pending[key(r.session, r.id)]
		if !ok {
			continue
		}
		if got[to] == "" {
			got[to] = resp
		}
	}
	return got, nil
}

// ---------------------------------------------------------------------------
// MockAgentSDK — SDK session-resume argv injection
// ---------------------------------------------------------------------------

// MockAgentSDK builds the agent CLI command line for a resume and parses it
// the way a GNU-style option parser would. By default the session ID is
// passed as a separate argument after --resume, so an ID that starts with
// "-" is read as a flag.
type MockAgentSDK struct {
	MockProvider

	// ValidateID rejects session IDs that aren't UUIDs (the fix).
	ValidateID bool
	// EqualsForm passes --resume=<id> as one argument (also a fix).
	EqualsForm bool
	// Err, when set, is returned from ResumeSession.
	Err error
}

var _ common.SessionResumeProbe = (*MockAgentSDK)(nil)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ResumeSession implements common.SessionResumeProbe.
func (m *MockAgentSDK) ResumeSession(_ context.Context, id string) (common.ResumeOutcome, error) {
	if m.Err != nil {
		return common.ResumeOutcome{}, m.Err
	}
	if m.ValidateID && !uuidRe.MatchString(id) {
		return common.ResumeOutcome{Rejected: true}, nil
	}
	argv := []string{"agent", "--output-format", "stream-json"}
	if m.EqualsForm {
		argv = append(argv, "--resume="+id)
	} else {
		argv = append(argv, "--resume", id)
	}
	out := common.ResumeOutcome{Argv: argv, Flags: map[string]string{}}
	valued := map[string]bool{"--output-format": true, "--resume": true, "--mcp-config": true, "--append-system-prompt": true}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, val, hasEq := strings.Cut(a, "=")
		if !hasEq && valued[name] {
			// A value that looks like a flag is not taken as the value.
			if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
				val = argv[i+1]
				i++
			}
		}
		out.Flags[name] = val
	}
	out.ResumedID = out.Flags["--resume"]
	if c := out.Flags["--mcp-config"]; c != "" {
		out.MCPConfigs = append(out.MCPConfigs, c)
	}
	return out, nil
}
