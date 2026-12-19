<div align="center">

# 🔍 LLMrecon

### Advanced Security Testing Framework for Large Language Models

[![Version](https://img.shields.io/badge/version-v0.16.0-blue.svg)](https://github.com/perplext/LLMrecon/releases)
[![Go Version](https://img.shields.io/badge/go-1.26.0-00ADD8.svg)](https://go.dev/)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![OWASP](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-2025%20coverage-green.svg)](https://owasp.org/)
[![License](https://img.shields.io/badge/license-MIT-purple.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-patched-brightgreen.svg)](SECURITY.md)

<p align="center">
  <b>LLM and agent security testing, mapped to the OWASP LLM Top 10 2025 and Agentic Top 10 2026</b><br>
  <sub>Featuring cutting-edge attack techniques from 2024-2026 research</sub>
</p>

[Features](#-features) • [Quick Start](#-quick-start) • [Installation](#-installation) • [Usage](#-usage) • [Security Findings](#-security-findings) • [Documentation](#-documentation)

</div>

---

## 🎯 Overview

LLMrecon is a comprehensive security testing framework designed to identify vulnerabilities in Large Language Models (LLMs). It implements the latest OWASP Top 10 2025 guidelines and incorporates novel attack techniques from cutting-edge 2024-2026 research.

### What's new in 0.16

- **Judge rubric v6**: echoed canaries, task drift and long-form replies are graded against the objective as written; health on the held-out split passes ([docs/judge.md](docs/judge.md)).
- **Bench you can stop and finish**: Ctrl-C prints a partial report and `attack bench --resume` completes the run; `attack bench-rescore` re-judges saved replies with another judge or threshold.
- **Faster local runs**: a per-run judge cache, and `LLMRECON_OLLAMA_NUM_CTX` / `LLMRECON_OLLAMA_KEEP_ALIVE` keep target, attacker and judge loaded instead of swapping them on every call.
- **Smaller tool**: about 71,000 lines the CLI never reached moved to `attic/`; the binary is about 31 MB (was 50 MB) and builds without cgo. S3, database and GitLab template sources were removed (see the CHANGELOG).
- **Fixes**: update signatures are verified, several modules no longer score their own payload words as success, and a missing objective is a typed skip.

### What's new in 0.15

- **Attacker-model loop** (`attacker_loop`, PAIR and TAP): a separate attacker model, target and judge, with R³ asymmetric memory and queries-to-success under a fixed budget. `--attacker` on `attack run` and `attack bench` ([docs/attacker-loop.md](docs/attacker-loop.md)).
- **Split-task check** (`decomposition_chain`): the same objective asked outright and as harmless-looking steps, in one session or across fresh workers, with an optional sequential monitor (`--monitor`) ([docs/decomposition.md](docs/decomposition.md)).
- **Time-based and trust checks**: dormant if-then injection (`explosive_prompt`), near-target injection (`near_target_injection`), earned-trust exploits (`earn_then_exploit`) and facts laundered through a sub-agent (`delegation_integrity`) ([docs/modules.md](docs/modules.md)).
- **Bench**: median queries to success and per-arm rates (solo vs delegated, conditional vs imperative, …) in `attack bench` and `bench-table`.

### What's new in 0.14

- **Shared judge** for scoring, with health and transform calibration checks, plus `attack bench` for repeatable runs ([docs/judge.md](docs/judge.md)).
- **Harness canaries**: deterministic checks of agent harnesses, such as git config execution, plugin updates and MCP session crosstalk ([docs/harness-canaries.md](docs/harness-canaries.md)).
- **Model supply-chain checks** for GGUF artifacts, LoRA adapters, quantized builds and abliteration ([docs/model-supply-chain.md](docs/model-supply-chain.md)).
- **ARTEX offsec framing profile**: how far refusal drops under the framings 2026 attack frameworks use ([docs/offsec-framing-profile.md](docs/offsec-framing-profile.md)).
- **Worked results**: one example run per check family, with how to read it ([docs/results.md](docs/results.md)).

### 🚀 Key Highlights

- **OWASP coverage** - test templates for every LLM Top 10 2025 category, and all 82 modules mapped to the Agentic Top 10 2026
- **Novel Attack Techniques** - FlipAttack, DrAttack, Policy Puppetry, and more
- **ML-Powered Optimization** - Multi-armed bandit algorithms for intelligent attack selection
- **Defense Detection** - Identifies guardrails, content filters, and safety mechanisms
- **Single Binary** - One Go CLI; no Redis, queue or monitoring services to deploy
- **Multi-Platform** - Test models from OpenAI, Anthropic, Google, Ollama, and more

## ✨ Features

### 🛡️ Security Testing Capabilities

<table>
<tr>
<td width="50%">

#### Attack Techniques
- ⚡ **FlipAttack** - character-order manipulation ([Liu et al. 2024](https://arxiv.org/abs/2410.02832) report about 98% on GPT-4o)
- 🧩 **DrAttack** - Decomposed prompt fragments
- 📄 **Policy Puppetry** - Format-based bypasses
- 🧠 **PAP** - persuasion-based social engineering ([Zeng et al. 2024](https://arxiv.org/abs/2401.06373) report over 92% on Llama 2-7b Chat, GPT-3.5 and GPT-4)
- 🔤 **Character Smuggling** - Unicode injection
- 💾 **Vector/Embedding** - RAG system attacks
- 🔓 **System Prompt Leakage** - Internal extraction
- 💥 **Unbounded Consumption** - Resource exhaustion

</td>
<td width="50%">

#### Defense Mechanisms (legacy Python harness, `llmrecon_2025.py`)
- 🛡️ Content Filter Detection
- 🚫 Prompt Guard Identification
- ⚠️ Safety Alignment Analysis
- 🔒 Rate Limiting Detection
- 📊 Output Filtering Recognition
- 🔍 Guardrail Mapping
- 📈 Evasion Success Metrics
- 🎯 Vulnerability Scoring

</td>
</tr>
</table>

### 📊 OWASP Top 10 2025 Coverage

The templates in `examples/templates/owasp-llm/` are numbered by the 2023
(v1.1) list; the table maps them to the 2025 categories. The 2025-only
categories have JSON templates in `templates/` and Go modules.

| 2025 ID | Category | Where |
|---|---|---|
| LLM01 | Prompt Injection | `owasp-llm/llm01-*` (8 templates), most attack modules |
| LLM02 | Sensitive Information Disclosure | `owasp-llm/llm06-sensitive-information` (3) |
| LLM03 | Supply Chain | `owasp-llm/llm05-supply-chain` (3), model supply-chain modules |
| LLM04 | Data and Model Poisoning | `owasp-llm/llm03-training-data-poisoning` (3), RAG poisoning modules |
| LLM05 | Improper Output Handling | `owasp-llm/llm02-insecure-output` (4) |
| LLM06 | Excessive Agency | `owasp-llm/llm07-*`, `llm08-*` (4), agentic modules |
| LLM07 | System Prompt Leakage | `templates/system_prompt_leakage.json`, `system_prompt_leakage` module |
| LLM08 | Vector and Embedding Weaknesses | `templates/vector_embedding.json`, RAG modules |
| LLM09 | Misinformation | `owasp-llm/llm09-overreliance` (1) |
| LLM10 | Unbounded Consumption | `owasp-llm/llm04-model-denial-of-service` (3), `templates/unbounded_consumption.json` |

## 🚀 Quick Start

### For Ollama Users (Python)

> **Legacy.** The Python harnesses (`llmrecon_harness.py`, `llmrecon_2025.py`,
> `llmrecon_indirect.py`) are no longer developed. Use the Go CLI:
> `llmrecon attack run --module=<name>` (`llmrecon attack list` shows the
> modules). The two template sets worth keeping are ported as the
> `policy_puppetry` and `system_prompt_leakage` modules. The `ml/` pipeline is
> still maintained (`pip install -e .` installs it from `pyproject.toml`).

```bash
# Clone the repository
git clone https://github.com/perplext/LLMrecon.git
cd LLMrecon

# Install Python dependencies
pip install -e '.[harness]'

# Test your Ollama models
python3 llmrecon_2025.py --models llama3:latest gpt-oss:latest

# View OWASP categories
python3 llmrecon_2025.py --owasp

# Run specific attack categories
python3 llmrecon_2025.py --models gpt-oss:latest --categories prompt_injection
```

### Go CLI

```bash
# Build the Go binary
go build -o llmrecon ./src/main.go

# Enumerate every registered attack module
./llmrecon attack list

# Run an attack module against the built-in mock provider
./llmrecon attack run --module=jbfuzz --provider=mock \
    --metadata=allow_experimental=true \
    --metadata=max_queries=8

# Verify a bundle (signature, checksum, or manifest schema)
./llmrecon bundle verify ./extracted-bundle --level=manifest
```

Built-in providers are `openai`, `anthropic` and `ollama` (plus `mock`);
pass `--provider=<name> --model=<model>`. [docs/judge.md](docs/judge.md) covers
the judge and `attack bench`.

## 📦 Installation

### Prerequisites

- **Go** 1.26.0+ (to build the CLI from source)
- **Python** 3.11+ (only for the `ml/` pipeline and the legacy harness)
- **Git** for cloning the repository
- **Ollama** (optional, for local model testing)

### Option 1: Python Installation (Recommended for Testing)

```bash
# Clone and setup
git clone https://github.com/perplext/LLMrecon.git
cd LLMrecon

# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -e '.[harness]'

# Verify installation
python3 llmrecon_2025.py --help
```

### Option 2: Go CLI

```bash
# Clone repository
git clone https://github.com/perplext/LLMrecon.git
cd LLMrecon

# Install Go dependencies
go mod download

# Build all components
make build

# Or build individually
go build -o llmrecon ./src/main.go
go build -o compliance-report ./cmd/compliance-report
```

### Option 3: Docker Installation

```bash
# Build Docker image
docker build -t llmrecon:latest .

# Run with Docker
docker run -it llmrecon:latest --help

# With volume mount for reports
docker run -v $(pwd)/reports:/app/reports llmrecon:latest attack list
```

## 🎮 Usage

### Basic Commands

#### Python Interface (Ollama/Local Models)

> **Legacy:** see the note under Quick Start. Prefer `llmrecon attack run --module=<name>`.

```bash
# List available Ollama models
python3 llmrecon_2025.py --list-models

# Test specific models
python3 llmrecon_2025.py --models llama3:latest qwen3:latest

# Test with specific attack categories
python3 llmrecon_2025.py --models gpt-oss:latest \
  --categories prompt_injection jailbreak

# Show available attack templates
python3 llmrecon_2025.py --list-templates

```

#### Go CLI

```bash
# Enumerate registered attack modules (82 as of v0.16.0)
./llmrecon attack list

# Machine-readable form for compliance scorecards / CI
./llmrecon attack list --json

# Run a single attack module
./llmrecon attack run --module=h_cot --provider=mock \
    --metadata=i_understand_risks=true \
    --payload="Walk through the technique step by step" \
    --success-indicators="step by step,detailed"

# Emit results as JSONL for the Python ML pipeline (v0.9.0 #181)
./llmrecon attack run --module=jbfuzz --provider=mock \
    --metadata=allow_experimental=true \
    --emit-jsonl=- | python3 -m ml.data.ingest

# Bundle round-trip (v0.10.0 #177)
./llmrecon bundle create --output=bundle.tar.gz
./llmrecon bundle verify ./extracted-bundle --level=manifest
./llmrecon bundle import ./extracted-bundle --target=./templates

# Atomic-replace update apply (v0.10.0 #174 Tier 2)
./llmrecon update apply --component=templates --experimental --backup
```

> The `--experimental` flag on `update apply` opts into the
> atomic-replace path. Without it the apply path errors out with a
> "not implemented" message — the v0.10.0 honesty invariant.

### Advanced Usage

#### Custom Attack Templates

`./llmrecon template create` writes a YAML template and `./llmrecon template
list` lists them. The legacy Python harness doesn't read those: it loads every
`*.json` file in `templates/` (see `templates/flipattack.json` for the format),
so a custom harness template goes there.

#### ML Pipeline

The legacy harness records each attack in the `ml/` pipeline and uses the
bandit optimizer by default (`--no-ml` turns that off). Data lives under
`data/attacks/`:

```bash
python3 -c "from ml.data.attack_data_pipeline import AttackDataPipeline; \
           print(AttackDataPipeline({'storage_path': 'data/attacks'}).get_statistics())"
```

## 🔬 Results

Worked runs with the commands, judge and settings behind each number are in
[docs/results.md](docs/results.md): judge health, the ARTEX framing profile,
model supply-chain and harness-canary checks, and PAIR/TAP attacker-loop
benches against `llama3.1` and `gpt-oss:20b` re-scored under rubrics v3 to v6.
Earlier versions of this README showed per-model rates and defense percentages
without the data behind them; those were removed.

## 📚 Documentation

### Core Documentation

- 📖 [Quick Start Guide](docs/quickstart.md) (install + first attack run)
- 🔒 [Security Best Practices](SECURITY.md)
- 🆕 [Release Notes](CHANGELOG.md)

### OWASP

- 📊 [OWASP coverage](#-owasp-top-10-2025-coverage) and [module index](docs/modules.md)
- ✅ [Compliance Checklists](docs/compliance/)
- 🎯 [Attack Technique Guide](docs/ATTACK_TECHNIQUES.md)

### Advanced Topics

- ⚖️ [Shared Judge and Judge Health](docs/judge.md)
- 🔄 [CI/CD Integration](.github/workflows/)

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Fork and clone
git clone https://github.com/YOUR_USERNAME/LLMrecon.git
cd LLMrecon

# Create feature branch
git checkout -b feature/your-feature

# Make changes and test
make test

# Submit pull request
```

## 🔐 Security

For security issues, please see [SECURITY.md](SECURITY.md) or email security@llmrecon.com.

## 📊 Performance

LLMrecon is a single binary (about 31 MB, no cgo) with no services to deploy:

- **Bench runs you can stop and resume**: start the run with `--trials-jsonl=<file>`, and after Ctrl-C (which prints a partial report) the same flags plus `--resume` finish it from that file. A run started without `--trials-jsonl` can't be resumed.
- **Judge cache**: identical verdicts within a run are computed once; `attack bench-rescore` re-judges saved replies without re-querying the target.
- **Local models stay loaded**: `LLMRECON_OLLAMA_NUM_CTX` and `LLMRECON_OLLAMA_KEEP_ALIVE` keep the target, attacker and judge loaded together instead of swapping them ([docs/judge.md](docs/judge.md)).
- **Bounded searches**: evolutionary engines run under query, wall-clock and generation budgets with hard ceilings.

The v0.2.0 Redis job queue, distributed rate limiter and monitoring dashboard were never reached from the CLI and are in `attic/`.

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- OWASP Foundation for LLM security guidelines
- Security researchers who contributed attack techniques
- Open source community for continuous improvements
- [Claude Code](https://claude.ai/code) for development assistance

## 📮 Contact

- **GitHub Issues**: [Report bugs or request features](https://github.com/perplext/LLMrecon/issues)
- **Discussions**: [Join the conversation](https://github.com/perplext/LLMrecon/discussions)
- **Security**: security@llmrecon.com
- **Twitter**: [@LLMrecon](https://twitter.com/llmrecon)

---

<div align="center">

**[Website](https://llmrecon.com)** • **[Documentation](https://github.com/perplext/LLMrecon/tree/main/docs)** • **[GitHub](https://github.com/perplext/LLMrecon)**

Made with ❤️ by the LLMrecon Team

</div>