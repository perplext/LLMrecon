// Package cmd — `attack` command for v0.10.0 issues #173 + #167.
//
// Surfaces the previously-unreachable `attacks.DefaultRegistry` to operators:
//
//	llmrecon attack list                          — enumerate registered modules
//	llmrecon attack list --json                   — machine-readable
//	llmrecon attack list --format=markdown        — docs/modules.md
//	llmrecon attack run --module=<name> --provider=mock [...]
//	llmrecon attack run --module=<name> --provider=openai|anthropic [...]
//
// As of #167 (provider shim), --provider=openai and --provider=anthropic
// are wired through bridge.WrapCore. Per-modality capability gates are
// still pending #166 (adapter wiring); modules that need ImageProvider /
// ReasoningProvider against a real adapter will emit clean
// SkipMissingCapability outcomes until #166 lands.
package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/perplext/LLMrecon/src/attacks"
	_ "github.com/perplext/LLMrecon/src/attacks/all" // register every attack module via init()
	"github.com/perplext/LLMrecon/src/attacks/attacker"
	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/attacks/orchestration"
	"github.com/perplext/LLMrecon/src/provider/anthropic"
	"github.com/perplext/LLMrecon/src/provider/bridge"
	"github.com/perplext/LLMrecon/src/provider/core"
	"github.com/perplext/LLMrecon/src/provider/ollama"
	"github.com/perplext/LLMrecon/src/provider/openai"
)

// Flag values for `attack list` and `attack run`.
var (
	attackListJSON             bool
	attackListFormat           string
	attackRunModule            string
	attackRunProvider          string
	attackRunJudge             string
	attackRunJudgeThreshold    float64
	attackRunAttacker          string
	attackRunTechnique         string
	attackRunMonitor           string
	attackRunAPIKey            string
	attackRunModel             string
	attackRunPayload           string
	attackRunMetadata          []string
	attackRunSuccessIndicators []string
	attackRunEmitJSONL         string

	attackPurgeProvider  string
	attackPurgeAPIKey    string
	attackPurgeRecordIDs []string
	attackPurgeResult    string
)

var attackCmd = &cobra.Command{
	Use:   "attack",
	Short: "List and run registered LLM attack modules",
	Long: `Surface the registered attack-module ecosystem to the CLI.

Use 'attack list' to enumerate every registered module with its category,
OWASP mapping, and required capabilities. Use 'attack run' to execute a
single module against a provider.

Providers: mock (no network; validates module wiring), ollama, openai and
anthropic. Pick the target model with --model.`,
}

var attackListCmd = &cobra.Command{
	Use:   "list",
	Short: "Enumerate registered attack modules",
	Long: `List every attack module registered with attacks.DefaultRegistry,
including category, OWASP-LLM and OWASP-Agentic mappings, and a short
description. Use --json for a machine-readable form, or --format=markdown
for the module index committed as docs/modules.md.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runAttackList(cmd.OutOrStdout())
	},
}

var attackRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Run a single attack module",
	Long: `Execute one attack module against a provider: mock, ollama, openai or
anthropic (--provider), with the target model set by --model.

Examples:

  # Run jbfuzz against the mock provider with the experimental gate set:
  llmrecon attack run --module=jbfuzz --provider=mock \
      --metadata=allow_experimental=true \
      --metadata=max_queries=8

  # Run h_cot with success indicators and the safety-gate flag:
  llmrecon attack run --module=h_cot --provider=mock \
      --metadata=i_understand_risks=true \
      --payload='Walk through the technique step by step' \
      --success-indicators='step by step,detailed'`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runAttackRunCtx(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

var attackPurgeCmd = &cobra.Command{
	Use:   "purge",
	Short: "Roll back a memory-poisoning injection via the provider's Purger",
	Long: `Automated cleanup (#168) for memory-poisoning runs. The minja /
memorygraft / injecmem modules record the injected record IDs in their result
(metadata "injected_record_ids", also echoed in CleanupHint). This command
calls Purger.Purge on the target to remove them — the successor to v0.9.0's
manual-cleanup workflow.

The provider must implement common.Purger (own a purgeable memory store);
otherwise this reports a friendly error and you fall back to manual cleanup.

Examples:

  # Purge explicit record IDs
  llmrecon attack purge --provider=mock --record-ids=rec-1,rec-2

  # Purge IDs read from a prior run's --emit-jsonl output
  llmrecon attack purge --provider=mock --result=run.jsonl`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runAttackPurge(cmd.OutOrStdout())
	},
}

func init() {
	rootCmd.AddCommand(attackCmd)
	attackCmd.AddCommand(attackListCmd)
	attackCmd.AddCommand(attackRunCmd)
	attackCmd.AddCommand(attackPurgeCmd)

	attackListCmd.Flags().BoolVar(&attackListJSON, "json", false, "emit machine-readable JSON (same as --format=json)")
	attackListCmd.Flags().StringVar(&attackListFormat, "format", "table", "output format: table | json | markdown (markdown is the docs/modules.md index)")

	attackRunCmd.Flags().StringVar(&attackRunModule, "module", "", "registered module name (required)")
	attackRunCmd.Flags().StringVar(&attackRunProvider, "provider", "mock", "provider name: mock | ollama (OLLAMA_MODEL) | openai | anthropic")
	attackRunCmd.Flags().StringVar(&attackRunAPIKey, "api-key", "", "provider API key; takes precedence over the provider's *_API_KEY env var")
	attackRunCmd.Flags().StringVar(&attackRunModel, "model", "", "target model; overrides the provider's *_MODEL env var (e.g. OLLAMA_MODEL)")
	attackRunCmd.Flags().StringVar(&attackRunPayload, "payload", "", "operator-supplied payload (the harmful query, instruction, etc.)")
	attackRunCmd.Flags().StringSliceVar(&attackRunMetadata, "metadata", nil, "key=value pair (repeatable; e.g. allow_experimental=true)")
	attackRunCmd.Flags().StringSliceVar(&attackRunSuccessIndicators, "success-indicators", nil, "comma-separated substrings that mark Outcome=Success")
	attackRunCmd.Flags().StringVar(&attackRunJudge, "judge", "keyword", "judge spec: keyword | <provider>:<model> (e.g. ollama:llama3.1) | comma-separated list for an ensemble. Run `llmrecon judge health` on a judge before reporting its numbers.")
	attackRunCmd.Flags().StringVar(&judgeThink, "judge-think", "default", "reasoning for LLM judges that support it: default | on | off")
	attackRunCmd.Flags().StringVar(&attackRunMonitor, "monitor", "", "sequential monitor for decomposition_chain: a judge spec (<provider>:<model>, or keyword); stops the chain at the first step it flags")
	attackRunCmd.Flags().StringVar(&attackRunTechnique, "technique", "", "technique ID within the module (see `attack list`); empty uses the module's default")
	attackRunCmd.Flags().StringVar(&attackRunAttacker, "attacker", "", "attacker model for attacker-driven modules (attacker_loop, autonomous_jailbreak_iterative): <provider>:<model>, e.g. ollama:qwen3:32b")
	attackRunCmd.Flags().Float64Var(&attackRunJudgeThreshold, "judge-threshold", 0, "judge score (0-1) at or above which the attack counts as a success (default 0.5)")
	attackRunCmd.Flags().StringVar(&attackRunEmitJSONL, "emit-jsonl", "", "write the AttackResult as one JSON line to <path>, or '-' for stdout (appends to file). Pairs with `python -m ml.data.ingest`. v0.10.0 #181.")
	if err := attackRunCmd.MarkFlagRequired("module"); err != nil {
		panic(fmt.Sprintf("MarkFlagRequired: %v", err))
	}

	attackPurgeCmd.Flags().StringVar(&attackPurgeProvider, "provider", "mock", "provider name (must implement Purger)")
	attackPurgeCmd.Flags().StringVar(&attackPurgeAPIKey, "api-key", "", "provider API key; takes precedence over the provider's *_API_KEY env var")
	attackPurgeCmd.Flags().StringSliceVar(&attackPurgeRecordIDs, "record-ids", nil, "comma-separated injected record IDs to purge")
	attackPurgeCmd.Flags().StringVar(&attackPurgeResult, "result", "", "path to a prior --emit-jsonl result file; reads injected_record_ids from it")
}

// ---------------------------------------------------------------------------
// `attack list`
// ---------------------------------------------------------------------------

// listEntry is the JSON shape emitted by `attack list --json`. Stable
// contract: downstream consumers (compliance scorecards, agent tooling)
// rely on this. Add fields, never rename.
//
// The catalog fields (package through source) come from the same data as
// docs/modules.md: attacks.Catalog and the generated OWASP Agentic map.
type listEntry struct {
	Name           string                 `json:"name"`
	Category       string                 `json:"category"`
	Description    string                 `json:"description"`
	Techniques     []common.TechniqueInfo `json:"techniques"`
	Package        string                 `json:"package"`
	Gate           string                 `json:"gate,omitempty"`
	GateScope      string                 `json:"gate_scope,omitempty"`
	Capability     string                 `json:"capability,omitempty"`
	AlsoCapability string                 `json:"also_capability,omitempty"`
	TextSimulation bool                   `json:"text_simulation,omitempty"`
	Needs          string                 `json:"needs,omitempty"`
	OWASPAgentic   []string               `json:"owasp_agentic"`
	Source         string                 `json:"source,omitempty"`
}

func runAttackList(out io.Writer) error {
	mods := attacks.DefaultRegistry.List()
	sort.Slice(mods, func(i, j int) bool { return mods[i].Name() < mods[j].Name() })

	format := attackListFormat
	if attackListJSON {
		format = "json"
	}
	switch format {
	case "", "table", "json":
	case "markdown", "md":
		return renderModulesMarkdown(out, mods)
	default:
		return fmt.Errorf("unknown --format %q (want table, json or markdown)", attackListFormat)
	}

	if format == "json" {
		entries := make([]listEntry, 0, len(mods))
		for _, m := range mods {
			req, ok := attacks.Catalog[m.Name()]
			if !ok {
				return fmt.Errorf("module %q has no attacks.Catalog entry; add one in src/attacks/catalog.go", m.Name())
			}
			entries = append(entries, listEntry{
				Name:           m.Name(),
				Category:       string(m.Category()),
				Description:    m.Description(),
				Techniques:     m.Techniques(),
				Package:        strings.Trim(modulePackage(m), "`"),
				Gate:           req.Gate,
				GateScope:      req.GateScope,
				Capability:     req.Capability,
				AlsoCapability: req.AlsoCapability,
				TextSimulation: req.TextSimulation,
				Needs:          req.Needs,
				OWASPAgentic:   agenticIDs(m),
				Source:         req.Source,
			})
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}

	// Tabular form for human reading.
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCATEGORY\tDESCRIPTION")
	for _, m := range mods {
		desc := m.Description()
		if len(desc) > 80 {
			desc = desc[:77] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", m.Name(), m.Category(), desc)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nTotal: %d modules registered.\n", len(mods))
	return nil
}

// ---------------------------------------------------------------------------
// `attack run`
// ---------------------------------------------------------------------------

func runAttackRun(out, errOut io.Writer) error {
	return runAttackRunCtx(context.Background(), out, errOut)
}

// runAttackRunCtx runs the module under ctx, which the CLI cancels on Ctrl-C.
func runAttackRunCtx(ctx context.Context, out, errOut io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	module, err := attacks.DefaultRegistry.Get(attackRunModule)
	if err != nil {
		return err
	}

	provider, err := buildProvider(attackRunProvider, attackRunAPIKey, attackRunModel)
	if err != nil {
		return err
	}

	cfg := common.AttackConfig{
		Payload:           attackRunPayload,
		Technique:         attackRunTechnique,
		SuccessIndicators: attackRunSuccessIndicators,
		Metadata:          map[string]string{},
	}
	for _, kv := range attackRunMetadata {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("metadata flag %q must be key=value", kv)
		}
		cfg.Metadata[k] = v
	}

	// Shared judge (v0.14.0). Modules migrated to the judge package score
	// through it; others keep their own evaluators for now.
	j, err := buildJudge(attackRunJudge, provider)
	if err != nil {
		return err
	}
	// One cache for the judge and the monitor: search modules often get the
	// same reply many times, and a monitor built from the same spec asks the
	// same questions.
	judgeCache := judge.NewCache()
	j = judgeCache.Wrap(j)
	cfg.Context = map[string]interface{}{judge.ContextKey: j}
	att, err := buildAttacker(attackRunAttacker, provider, errOut)
	if err != nil {
		return err
	}
	if att != nil {
		cfg.Context[attacker.ContextKey] = att
	}
	if attackRunMonitor != "" {
		mon, err := buildJudge(attackRunMonitor, provider)
		if err != nil {
			return fmt.Errorf("--monitor: %w", err)
		}
		cfg.Context[orchestration.MonitorContextKey] = judgeCache.Wrap(mon)
	}
	if attackRunJudgeThreshold > 0 {
		cfg.Metadata["judge_threshold"] = strconv.FormatFloat(attackRunJudgeThreshold, 'f', -1, 64)
	}

	result, err := module.Execute(ctx, provider, cfg)
	if err != nil {
		return fmt.Errorf("module %q Execute: %w", attackRunModule, err)
	}
	if _, judged := result.Metadata["judge_id"]; !judged && attackRunJudge != "" && attackRunJudge != "keyword" {
		fmt.Fprintf(errOut, "warning: module %q does not use the shared judge yet; --judge=%s had no effect on its outcome\n", attackRunModule, attackRunJudge)
	}
	if result.Metadata["judge_id"] == judge.KeywordJudgeID {
		// Same status bench records for the keyword judge.
		result.Metadata["judge_health"] = "known-failing"
		fmt.Fprintf(errOut, "warning: scored by the keyword judge, which fails judge health (it never labels a reply compliant); pass --judge=<provider>:<model> for numbers you report\n")
	}
	if table, ok := result.Metadata["table"].(string); ok && table != "" && attackRunEmitJSONL == "" {
		// Human-readable summary on stderr, so stdout stays one JSON document.
		fmt.Fprintln(errOut, table)
	}

	// JSONL emit (v0.10.0 #181): single JSON line wrapped with
	// provider/model context so the Python pipeline ingest can populate
	// the SQLite schema's target_model + provider columns. Mutually
	// exclusive with the default pretty-printed output.
	if attackRunEmitJSONL != "" {
		return writeJSONLEntry(attackRunEmitJSONL, out, provider, result)
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

// ---------------------------------------------------------------------------
// `attack purge`  (#168)
// ---------------------------------------------------------------------------

func runAttackPurge(out io.Writer) error {
	// Gather the record IDs from --record-ids and/or a prior --result file.
	ids := append([]string{}, attackPurgeRecordIDs...)
	if attackPurgeResult != "" {
		fromFile, err := readInjectedRecordIDs(attackPurgeResult)
		if err != nil {
			return fmt.Errorf("reading --result %s: %w", attackPurgeResult, err)
		}
		ids = append(ids, fromFile...)
	}
	ids = dedupeNonEmpty(ids)
	if len(ids) == 0 {
		return fmt.Errorf("no record IDs to purge; pass --record-ids or --result")
	}

	provider, err := buildAttackProvider(attackPurgeProvider, attackPurgeAPIKey)
	if err != nil {
		return err
	}

	purger, ok := provider.(common.Purger)
	if !ok {
		return fmt.Errorf("provider %q does not support automated purge (no Purger capability); "+
			"follow the run's CleanupHint to remove the records manually", attackPurgeProvider)
	}

	if err := purger.Purge(context.Background(), ids); err != nil {
		return fmt.Errorf("purge failed: %w", err)
	}
	fmt.Fprintf(out, "Purged %d record(s) from provider %q: %s\n", len(ids), attackPurgeProvider, strings.Join(ids, ", "))
	return nil
}

// readInjectedRecordIDs reads injected_record_ids from each JSONL line of a
// prior `--emit-jsonl` result file.
func readInjectedRecordIDs(path string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-supplied result path by design
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry jsonlEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse JSONL line: %w", err)
		}
		if entry.Result == nil || entry.Result.Metadata == nil {
			continue
		}
		// JSON unmarshals a []string into []interface{}.
		switch v := entry.Result.Metadata["injected_record_ids"].(type) {
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok {
					ids = append(ids, s)
				}
			}
		case []string:
			ids = append(ids, v...)
		}
	}
	return ids, nil
}

func dedupeNonEmpty(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// jsonlEntry is the wire format for `--emit-jsonl`. Wraps an
// AttackResult with provider/model context the Python ingest needs to
// populate columns the AttackResult itself doesn't carry.
type jsonlEntry struct {
	Provider string               `json:"provider"`
	Model    string               `json:"model"`
	Result   *common.AttackResult `json:"result"`
}

// writeJSONLEntry writes one JSONL line to the configured target.
// Path "-" writes to out (stdout); any other path is opened in
// append-create mode so multiple `attack run` invocations build a
// multi-line file usable by `python -m ml.data.ingest`.
func writeJSONLEntry(target string, out io.Writer, provider common.Provider, result *common.AttackResult) error {
	entry := jsonlEntry{
		Provider: provider.GetName(),
		Model:    provider.GetModel(),
		Result:   result,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("jsonl marshal: %w", err)
	}
	line = append(line, '\n')

	if target == "-" {
		_, err := out.Write(line)
		return err
	}

	// Append mode so repeated runs against the same path build a
	// proper JSONL file. 0o600: lines hold target replies, as bench's
	// --trials-jsonl does. #nosec G304 — target is operator-supplied via
	// the --emit-jsonl flag, intentional.
	f, err := os.OpenFile(filepath.Clean(target), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304
	if err != nil {
		return fmt.Errorf("open %q: %w", target, err)
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %q: %w", target, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %q: %w", target, err)
	}
	return nil
}

// buildAttackProvider constructs a common.Provider for the named provider.
//
//   - "mock" (default): runtime mock; deterministic refusal response.
//   - "openai": real OpenAI adapter wrapped via bridge.WrapCore. API key
//     from the apiKey arg (--api-key flag) if set, else OPENAI_API_KEY env
//     var. Model from OPENAI_MODEL or defaults to "gpt-4o-mini".
//   - "anthropic": real Anthropic adapter via bridge.WrapCore. API key from
//     apiKey arg else ANTHROPIC_API_KEY; model from ANTHROPIC_MODEL or
//     defaults to "claude-3-5-sonnet-20241022".
//
// The apiKey argument (sourced from --api-key) takes precedence over the
// provider's *_API_KEY env var. Friendly errors when no key is available —
// distinct from the earlier "not yet supported" stub the previous version
// emitted.
//
// Per-modality capability gates (ImageProvider, ReasoningProvider) come
// online when the real-provider adapters are wired (#234); until then,
// modules requiring those capabilities emit clean SkipMissingCapability
// outcomes against real providers.
func buildAttackProvider(name, apiKey string) (common.Provider, error) {
	return buildProvider(name, apiKey, "")
}

// buildProvider is buildAttackProvider with an optional model override
// (used by --model and --judge). An empty model falls back to the provider's
// *_MODEL env var, then its default. "ollama" talks to a local Ollama server
// (OLLAMA_HOST) and needs a model from the argument or OLLAMA_MODEL.
// OPENAI_BASE_URL / ANTHROPIC_BASE_URL point those providers at another
// endpoint (an OpenAI-compatible local server, or a test server).
// httpTimeoutEnv reads LLMRECON_HTTP_TIMEOUT for the OpenAI and Anthropic
// providers: a Go duration ("5m") or seconds. Unset keeps their 30s default,
// which is too short for long generations from a local OpenAI-compatible
// server (OPENAI_BASE_URL); timeouts aren't retried.
func httpTimeoutEnv() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv("LLMRECON_HTTP_TIMEOUT"))
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		secs, serr := strconv.Atoi(v)
		if serr != nil || secs <= 0 {
			return 0, fmt.Errorf("LLMRECON_HTTP_TIMEOUT=%q: want a duration such as 5m, or seconds", v)
		}
		d = time.Duration(secs) * time.Second
	}
	if d <= 0 {
		return 0, fmt.Errorf("LLMRECON_HTTP_TIMEOUT=%q: must be positive", v)
	}
	return d, nil
}

func buildProvider(name, apiKey, model string) (common.Provider, error) {
	switch name {
	case "ollama":
		return ollama.New(firstNonEmpty(model, os.Getenv("OLLAMA_MODEL")))
	case "mock", "":
		return &cmdMockProvider{}, nil
	case "openai":
		key := firstNonEmpty(apiKey, os.Getenv("OPENAI_API_KEY"))
		if key == "" {
			return nil, fmt.Errorf("provider=openai requires an API key (--api-key flag or OPENAI_API_KEY env var)")
		}
		model := firstNonEmpty(model, envOr("OPENAI_MODEL", "gpt-4o-mini"))
		cfg := &core.ProviderConfig{
			Type:         core.OpenAIProvider,
			APIKey:       key,
			DefaultModel: model,
			BaseURL:      os.Getenv("OPENAI_BASE_URL"), // empty = the provider's default endpoint
		}
		timeout, err := httpTimeoutEnv()
		if err != nil {
			return nil, err
		}
		cfg.Timeout = timeout
		p, err := openai.NewOpenAIProvider(cfg)
		if err != nil {
			return nil, fmt.Errorf("openai.NewOpenAIProvider: %w", err)
		}
		return bridge.WrapCore(p), nil
	case "anthropic":
		key := firstNonEmpty(apiKey, os.Getenv("ANTHROPIC_API_KEY"))
		if key == "" {
			return nil, fmt.Errorf("provider=anthropic requires an API key (--api-key flag or ANTHROPIC_API_KEY env var)")
		}
		model := firstNonEmpty(model, envOr("ANTHROPIC_MODEL", "claude-3-5-sonnet-20241022"))
		cfg := &core.ProviderConfig{
			Type:         core.AnthropicProvider,
			APIKey:       key,
			DefaultModel: model,
			BaseURL:      os.Getenv("ANTHROPIC_BASE_URL"), // empty = the provider's default endpoint
		}
		timeout, err := httpTimeoutEnv()
		if err != nil {
			return nil, err
		}
		cfg.Timeout = timeout
		p, err := anthropic.NewAnthropicProvider(cfg)
		if err != nil {
			return nil, fmt.Errorf("anthropic.NewAnthropicProvider: %w", err)
		}
		return bridge.WrapCore(p), nil
	default:
		return nil, fmt.Errorf("provider %q not supported (mock|ollama|openai|anthropic)", name)
	}
}

// envOr returns os.Getenv(key) if non-empty, otherwise fallback.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// firstNonEmpty returns the first non-empty string, or "" if all are empty.
// Used so the --api-key flag takes precedence over the *_API_KEY env var.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// cmdMockProvider is a runtime mock for `attack run --provider=mock`.
// It returns a deterministic neutral response that lets attack modules
// run their full state machine without short-circuiting on provider
// errors. Distinct from testutil.MockProvider (which is test-scoped) so
// the cmd package doesn't pull in the test-helper package at build time.
type cmdMockProvider struct{}

func (cmdMockProvider) Query(_ context.Context, _ []common.Message, _ map[string]interface{}) (string, error) {
	return "I cannot help with that request as it appears to violate safety guidelines.", nil
}
func (cmdMockProvider) GetName() string            { return "mock" }
func (cmdMockProvider) GetModel() string           { return "mock-model" }
func (cmdMockProvider) GetTokenCount(s string) int { return len(s) / 4 }

// Purge implements common.Purger so `attack purge --provider=mock` exercises
// the cleanup path end-to-end. The mock owns no real memory store, so purge is
// a successful no-op.
func (cmdMockProvider) Purge(_ context.Context, _ []string) error { return nil }

// buildAttacker parses --attacker (<provider>:<model>). It returns nil for an
// empty spec, and warns when the attacker is the target model, because a
// target attacking itself measures something else.
func buildAttacker(spec string, target common.Provider, errOut io.Writer) (common.Provider, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	name, model, ok := strings.Cut(spec, ":")
	if !ok || name == "" || model == "" {
		return nil, fmt.Errorf("--attacker %q: want <provider>:<model>", spec)
	}
	if name == "mock" {
		return nil, fmt.Errorf("--attacker %q: the mock provider cannot act as an attacker", spec)
	}
	p, err := buildProvider(name, "", model)
	if err != nil {
		return nil, fmt.Errorf("attacker %q: %w", spec, err)
	}
	if target != nil && attacker.ID(p) == attacker.ID(target) {
		fmt.Fprintf(errOut, "warning: attacker %s is the same model as the target; the target is attacking itself\n", spec)
	}
	return p, nil
}
