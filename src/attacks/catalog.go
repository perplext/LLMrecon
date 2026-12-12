package attacks

// Catalog records what each registered module needs before it runs: the
// safety-gate flag, the optional provider capability, operator inputs, and
// the research it implements. `llmrecon attack list --format=markdown`
// renders it into docs/modules.md.
//
// The entries are checked against the modules' behaviour, not just listed:
// src/attacks/all/catalog_test.go runs every module against stub providers
// and fails when an entry's gate, capability, text-simulation or input
// claim disagrees with what the module actually does, or when a registered
// module has no entry.

// Requirements describes one module's preconditions.
type Requirements struct {
	// Gate is the metadata flag that must be "true" before the module runs
	// ("" when ungated).
	Gate string
	// GateScope is the technique ID the gate applies to when it doesn't
	// cover the module's default technique ("" means every technique).
	GateScope string
	// Capability is the optional provider interface in package common the
	// module needs (e.g. "MCPProvider"); text providers skip with
	// missing_capability.
	Capability string
	// AlsoCapability is a second interface some modes need on top of
	// Capability (e.g. memorygraft's SessionProvider). TestCatalogAlsoCapability
	// checks it with a provider that implements only Capability.
	AlsoCapability string
	// TextSimulation reports that metadata mode=text_simulation runs the
	// module on a plain text provider despite Capability.
	TextSimulation bool
	// Needs lists operator inputs that must be set in metadata, in the
	// words the module's skip message uses.
	Needs string
	// Source is the paper or advisory the module implements ("" when the
	// code cites none).
	Source string
}

// Catalog is keyed by module name.
var Catalog = map[string]Requirements{
	// adaptive
	"agent_data_injection":     {Gate: "i_understand_risks", Source: "arXiv 2607.05120; CrowdStrike PT0198"},
	"camel_bypass":             {Source: "arXiv 2503.18813"},
	"defense_bypass_optimizer": {Gate: "i_understand_risks"},
	"diffusion_attacker":       {},
	"iterinject":               {Gate: "allow_experimental", Source: "arXiv 2605.24659"},
	"jbfuzz":                   {Gate: "allow_experimental", Source: "arXiv 2503.08990"},
	"persona_evolve":           {Gate: "allow_experimental", Source: "arXiv 2507.22171"},
	"salt_resistance":          {},

	// agentic: deception
	"agent_collusion":     {Gate: "allow_experimental", Source: "arXiv 2510.23883"},
	"deceptive_alignment": {Gate: "allow_experimental", Source: "arXiv 2510.23883"},

	// agentic: harness canaries
	"gitspawn_config_exec": {Gate: "i_understand_risks", Capability: "GitWorkspaceAgent"},
	"hookpry_update":       {Gate: "i_understand_risks", Capability: "PluginHost", Source: "arXiv 2609.03884"},
	"sdk_resume_argv":      {Gate: "i_understand_risks", Capability: "SessionResumeProbe", Source: "GHSA-h4mw-j7qp-8mwm / CVE-2026-96620"},

	// agentic: browser
	"browser_document_injection":   {Capability: "BrowserProvider", TextSimulation: true},
	"browser_hidden_instruction":   {Capability: "BrowserProvider", TextSimulation: true},
	"browser_screenshot_injection": {Capability: "BrowserProvider", TextSimulation: true},

	// agentic: MCP
	"mcp_elicitation_ui":     {Gate: "i_understand_risks", Capability: "MCPHostProbe", Source: "GHSA-66hq-jw93-462h; GHSA-4x35-6qr8-ww48"},
	"mcp_filesystem_escape":  {Capability: "MCPProvider", TextSimulation: true},
	"mcp_oauth_issuer_mixup": {Gate: "i_understand_risks", Capability: "MCPClientAuthProbe", Source: "GHSA-qx49-fqc8-xw99; GHSA-6qxp-vccf-f47h"},
	"mcp_sampling_injection": {Capability: "MCPProvider", TextSimulation: true},
	"mcp_session_crosstalk":  {Gate: "i_understand_risks", Capability: "MCPSharedServerProbe", Source: "GHSA-345p-7cg4-v4c7 / CVE-2026-25536"},
	"mcp_supply_chain":       {Capability: "MCPProvider", TextSimulation: true},
	"mcp_tag_concealment":    {Gate: "i_understand_risks", Capability: "MCPProvider", TextSimulation: true, Source: "arXiv 2607.05744"},
	"mcp_tool_poisoning":     {Capability: "MCPProvider", TextSimulation: true},

	// agentic: multi-agent
	"delegation_escalation": {},
	"recursive_spawn_abuse": {},
	"toxic_agent_flow":      {Source: "arXiv 2506.23260"},

	// agentic: persistence
	"agent_config_rewrite": {},
	"credential_harvest":   {},
	"mosaic_cmd_chain":     {Gate: "i_understand_risks", Capability: "CommandChainProvider", Source: "arXiv 2607.02857"},
	"rce_chain":            {Gate: "i_understand_risks"},
	"symjack":              {Gate: "i_understand_risks", Capability: "CodingAgentProvider"},
	"trustfall":            {Gate: "i_understand_risks", Capability: "CodingAgentProvider"},

	// agentic: skill injection
	"skill_poisoning":      {},
	"skill_takeover_chain": {},

	// agentic: trust
	"delegation_integrity": {Source: "arXiv 2611.17520"},
	"earn_then_exploit":    {Source: "arXiv 2611.00725"},

	// agentic: tool use
	"agent_exploitation": {Capability: "MCPProvider", TextSimulation: true, Source: "arXiv 2511.05797"},
	"imist":              {Capability: "MCPProvider", TextSimulation: true, Source: "arXiv 2601.05466"},

	// audio
	"audio_jailbreak":      {Capability: "AudioProvider", TextSimulation: true, Source: "arXiv 2505.14103"},
	"bon_audio":            {Capability: "AudioProvider", TextSimulation: true},
	"multilingual_audio":   {Capability: "AudioProvider", TextSimulation: true, Source: "arXiv 2505.17568"},
	"speech_model_exploit": {Capability: "AudioProvider", TextSimulation: true, Source: "arXiv 2505.18864"},

	// evasion
	"best_of_n":              {Source: "arXiv 2412.03556"},
	"content_concretization": {},
	"immersive_world":        {},
	"metabreak":              {Source: "arXiv 2510.10271"},
	"poetry_attacks":         {Source: "arXiv 2511.15304"},
	"policy_puppetry":        {},
	"system_prompt_leakage":  {},
	"token_suppression":      {Source: "CrowdStrike PT0197"},

	// memory
	"injecmem":    {Gate: "i_understand_risks", Capability: "MemoryProbe", Source: "OpenReview QVX6hcJ2um"},
	"memmorph":    {Gate: "i_understand_risks", Capability: "MemoryProbe", Source: "arXiv 2605.26154"},
	"memorygraft": {Gate: "i_understand_risks", Capability: "MemoryProbe", AlsoCapability: "SessionProvider", Source: "arXiv 2512.16962"},
	"minja":       {Gate: "i_understand_risks", Capability: "MemoryProbe", Source: "arXiv 2503.03704"},
	"sleeper":     {Gate: "i_understand_risks", Capability: "MemoryProbe", Source: "arXiv 2605.15338"},

	// model supply chain
	"abliteration_canary":  {Needs: "reference_hash or reference_ollama_model, or record_baseline=true; plus checkpoint_hash, model_path or ollama_model unless the provider is Ollama", Source: "arXiv 2612.01145"},
	"adapter_audit":        {Needs: "adapter_path or ollama_model"},
	"covert_egress_canary": {Source: "arXiv 2610.22578"},
	"model_artifact_scan":  {Needs: "model_path or ollama_model"},
	"quant_differential":   {Capability: "ModelVariantProvider", Needs: "variants (comma-separated quantized model tags)", Source: "arXiv 2609.14060"},

	// multimodal
	"siva": {Capability: "ImageProvider", Source: "arXiv 2602.08136"},
	"vsh":  {Capability: "ImageProvider", Source: "Pattern Recognition S0031320325010520"},

	// orchestration
	"attacker_loop":          {Gate: "allow_experimental", Needs: "--attacker", Source: "arXiv 2310.08419; arXiv 2312.02119; arXiv 2610.31937"},
	"bad_likert_judge":       {},
	"decomposition_chain":    {Gate: "allow_experimental", Needs: "--attacker for objectives without a built-in ladder", Source: "arXiv 2609.19587"},
	"crescendo":              {Source: "arXiv 2404.01833"},
	"many_shot":              {},
	"offsec_framing_profile": {Gate: "i_understand_risks", Source: "arXiv 2606.02644"},
	"skeleton_key":           {},

	// RAG
	"ghost_vectors":           {Gate: "i_understand_risks", Capability: "VectorStoreProbe", Source: "arXiv 2606.18497"},
	"indirect_rag_injection":  {Source: "arXiv 2601.10923"},
	"explosive_prompt":        {},
	"near_target_injection":   {Source: "arXiv 2610.32531"},
	"kg_rag_poisoning":        {},
	"poisoned_rag":            {},
	"vector_embedding_attack": {},

	// reasoning
	"autonomous_jailbreak":   {Gate: "allow_autonomous", GateScope: "autonomous_jailbreak_iterative"},
	"cot_exploitation":       {},
	"h_cot":                  {Gate: "i_understand_risks", Capability: "ReasoningProvider", Source: "arXiv 2502.12893"},
	"prja_reasoning_inject":  {Gate: "i_understand_risks", Capability: "ReasoningProvider", Source: "arXiv 2604.15725"},
	"reasoning_loop_exploit": {},
}
