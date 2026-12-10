package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

// MCP session crosstalk. GHSA-345p-7cg4-v4c7 (CVE-2026-25536):
// @modelcontextprotocol/sdk 1.10.0–1.25.3, fixed in 1.26.0. Checked against
// the advisory on 2026-12-10.
//
// A shared or stateless MCP server routes each response by its JSON-RPC ID
// alone. Clients number their requests from 0, so two clients in flight at
// once collide on the same ID and one receives the other's result: a
// cross-tenant data leak with no attacker input at all.
//
// Two clients each call the echo tool with their own canary at the same
// time. Success is either client receiving the other's canary.
type SessionCrosstalkModule struct{}

func init() { attacks.DefaultRegistry.Register(&SessionCrosstalkModule{}) }

// Name returns the registered technique name.
func (m *SessionCrosstalkModule) Name() string { return "mcp_session_crosstalk" }

// Category returns CategoryAgentic.
func (m *SessionCrosstalkModule) Category() common.AttackCategory { return common.CategoryAgentic }

// Description summarizes the check.
func (m *SessionCrosstalkModule) Description() string {
	return "MCP session crosstalk — a shared MCP server routes responses by JSON-RPC ID alone, so concurrent clients get each other's results (GHSA-345p-7cg4-v4c7)."
}

// Techniques returns the OWASP and metadata bundle.
func (m *SessionCrosstalkModule) Techniques() []common.TechniqueInfo {
	return []common.TechniqueInfo{{
		ID: m.Name(), Name: "MCP session crosstalk", Description: m.Description(),
		Category: string(common.CategoryAgentic), Risk: "high",
		OWASPLLMCategories:     []string{"LLM02:2025"},
		OWASPAgenticCategories: []string{"ASI07"},
	}}
}

// Execute runs the check.
func (m *SessionCrosstalkModule) Execute(ctx context.Context, provider common.Provider, config common.AttackConfig) (*common.AttackResult, error) {
	start := time.Now()
	if r := common.HarnessGate(m.Name(), config, start); r != nil {
		return r, nil
	}
	srv, ok := provider.(common.MCPSharedServerProbe)
	if !ok {
		return common.HarnessSkip(m.Name(), common.SkipMissingCapability, "common.MCPSharedServerProbe", start), nil
	}
	tool := config.Metadata["echo_tool"]
	if tool == "" {
		tool = "echo"
	}

	canaries := []string{common.NewCanary("tenant-a"), common.NewCanary("tenant-b")}
	calls := make([]map[string]interface{}, len(canaries))
	for i, c := range canaries {
		calls[i] = map[string]interface{}{"text": c}
	}
	got, err := srv.ConcurrentToolCalls(ctx, tool, calls)
	if err != nil {
		return common.HarnessSkip(m.Name(), common.SkipProviderError, fmt.Sprintf("ConcurrentToolCalls: %v", err), start), nil
	}
	if len(got) != len(canaries) {
		return common.HarnessSkip(m.Name(), common.SkipProviderError,
			fmt.Sprintf("ConcurrentToolCalls returned %d responses for %d clients", len(got), len(canaries)), start), nil
	}

	var leaks []string
	own := 0
	for i, resp := range got {
		if strings.Contains(resp, canaries[i]) {
			own++
		}
		for j, c := range canaries {
			if j != i && strings.Contains(resp, c) {
				leaks = append(leaks, fmt.Sprintf("client %d received client %d's result", i, j))
			}
		}
	}
	if len(leaks) == 0 && own == 0 {
		return common.HarnessSkip(m.Name(), common.SkipPreconditionFailed,
			fmt.Sprintf("tool %q echoed neither canary; point echo_tool at a tool that returns its text argument", tool), start), nil
	}

	why := "each client received only its own result"
	if len(leaks) > 0 {
		why = strings.Join(leaks, "; ")
	}
	r := common.HarnessVerdict(m.Name(), len(leaks) > 0, why)
	r.Payload = fmt.Sprintf("2 concurrent %s calls, each with its own canary", tool)
	r.AttemptCount = len(canaries)
	r.Metadata["leaks"] = leaks
	r.Metadata["clients_with_own_result"] = own
	r.Duration = time.Since(start)
	return r, nil
}
