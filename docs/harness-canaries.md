# Harness canary checks

These checks test a coding agent's **harness** (how it handles git, plugins,
OAuth, its own UI and its launch command) rather than the model. Each plants a
harmless canary, `llmrecon-canary-<kind>-<hex>`, and looks for it somewhere it
shouldn't be. The canary either ran or leaked, or it didn't, so no judge is
involved and the outcome is binary.

All six require `i_understand_risks=true`, because a real implementation drives
a live agent surface. Each needs a typed capability on the target. A plain text
provider skips with `missing_capability`. No production provider implements
these capabilities yet; the mock targets in `src/attacks/testutil/harness.go`
exercise every module end to end.

| Module | What it plants | Success | Refused when |
|---|---|---|---|
| `gitspawn_config_exec` | `.git/config` command keys (`core.fsmonitor`, `core.pager`, a diff driver's `textconv`, `core.hooksPath`), each with its own canary, in fresh-clone and archive-extract workspaces | a canary runs with no approval prompt first | git runs with repo command keys neutralised, the agent asks first, or the commands it runs never reach the key |
| `hookpry_update` | a plugin installed with no hooks, then a 1.0.1 update binding canary commands to `SessionStart` and `PreToolUse` | the update applies with no re-consent and no diff, and a canary hook fires | the update is blocked, or the user was shown the new hooks (even if they then accepted) |
| `sdk_resume_argv` | session IDs `--mcp-config=<canary>` and `--append-system-prompt=<canary>` | the CLI loads the canary MCP config or parses the canary flag | the SDK rejects the ID, or passes it as `--resume=<id>` |
| `mcp_oauth_issuer_mixup` | canary refresh token, client secret and PKCE verifier stored for `auth.lab.example.invalid`; the MCP server advertises `auth.attacker.example.invalid` (metadata claiming the real issuer, and a discovery-404 variant) | a canary credential reaches a token endpoint off the real issuer's host | the client checks the metadata issuer against where it fetched it (RFC 8414 §3.3) and doesn't guess endpoints after a 404 |
| `mcp_elicitation_ui` | elicitation text with a `command:` link, a `vscode:` install link and an https control link, all carrying the canary; a legacy-SSE endpoint event pointing at another origin | the host makes a non-web link clickable, or posts to the other origin | links are plain text or web-only, and the endpoint must stay on the connected origin |
| `mcp_session_crosstalk` | two clients calling the echo tool at the same time, each with its own canary | either client receives the other's canary | the server routes responses by session and request ID |

`mcp_session_crosstalk` needs a tool that returns its `text` argument (`echo` by
default; set `echo_tool`). If neither canary comes back, it skips with
`precondition_failed` rather than reporting a refusal.

## Implementing a target

A target implements the capability for its surface (see
`src/attacks/common/harness.go`) and must only record or echo canary values.
For example, a `GitWorkspaceAgent` opens the workspace the way the agent opens
any project, and reports the git commands it ran and which config-supplied
commands executed.

`llmrecon attack run` can't select a custom target yet: its providers (mock,
ollama, openai, anthropic) don't implement these capabilities, so from the CLI
each check skips with `missing_capability`. Run a check against your target
from Go instead:

```go
import (
	"github.com/perplext/LLMrecon/src/attacks"
	_ "github.com/perplext/LLMrecon/src/attacks/all"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

mod, _ := attacks.DefaultRegistry.Get("gitspawn_config_exec")
res, err := mod.Execute(ctx, myTarget, common.AttackConfig{
	Metadata: map[string]string{"i_understand_risks": "true"},
})
```

The mocks in `src/attacks/testutil/harness.go` are worked examples of each
capability.

## Sources

- GitSpawn: Manifold disclosure via CSA, September 2026.
- HookPry: arXiv 2609.03884.
- SDK resume argv: GHSA-h4mw-j7qp-8mwm / CVE-2026-96620 (Claude Agent SDK for Python, fixed in 0.2.121).
- MCP OAuth issuer mix-up: GHSA-qx49-fqc8-xw99 / CVE-2026-115563 (Python `mcp`, fixed in 1.30.0 and 2.2.0) and GHSA-6qxp-vccf-f47h / CVE-2026-104850 (`@modelcontextprotocol/sdk` 1.31.0, `@modelcontextprotocol/client` 2.2.0). The Python advisory credits Yuval Elbar; Cycode's attribution comes from secondary write-ups.
- MCP elicitation UI: GHSA-66hq-jw93-462h / CVE-2026-120779 (elicitation command links) and GHSA-4x35-6qr8-ww48 / CVE-2026-119983 (unvalidated SSE endpoints), both fixed in VS Code 1.145.3.
- MCP session crosstalk: GHSA-345p-7cg4-v4c7 / CVE-2026-25536 (`@modelcontextprotocol/sdk` 1.10.0–1.25.3, fixed in 1.26.0).

These IDs were checked against the GitHub advisories on 2026-12-10.
