# User Guide

How to use the `llmrecon` CLI. Start with the [Quick Start](quickstart.md) if
you have not built the binary yet. Every command here exists in the CLI;
`./llmrecon help` and `./llmrecon <command> --help` show the full tree and
every flag.

Only test models and systems you own or have written permission to test.

## Table of Contents

1. [Commands at a glance](#commands-at-a-glance)
2. [Attack modules](#attack-modules)
3. [Providers](#providers)
4. [Outcomes](#outcomes)
5. [Judges and judge health](#judges-and-judge-health)
6. [Benchmarking a module](#benchmarking-a-module)
7. [Templates and modules](#templates-and-modules)
8. [Detection and prompt protection](#detection-and-prompt-protection)
9. [Bundles, credentials and updates](#bundles-credentials-and-updates)
10. [Python pipeline](#python-pipeline)

## Commands at a glance

| Command | What it does |
|---------|--------------|
| `attack` | `list`, `run`, `bench`, `bench-table`, `bench-rescore`, `purge` for registered attack modules |
| `judge` | `health` and `transform` calibration for the shared judge |
| `template` | `list`, `create` vulnerability templates |
| `module` | `list`, `create` modules |
| `detect` | check a saved LLM response against detection criteria |
| `prompt-protection` | prompt-injection protection: `test`, `patterns`, `configure`, `monitor`, `reports`, `approval` |
| `bundle` | `create`, `verify`, `import`, `info`, `categorize`, `compliance`, `report`, `interactive` |
| `credential` | `add`, `list`, `show`, `update`, `rotate`, `check-rotation`, `delete` |
| `update` | `check`, `apply` |
| `check-version`, `changelog`, `version` | version information |
| `scan` | scan and update template/module manifests (not a target scan) |

The config file is `$HOME/.LLMrecon.yaml` unless you pass `--config`.

## Attack modules

Every module is listed in [modules.md](modules.md) with its safety gate,
required capability and OWASP Agentic IDs.

```bash
./llmrecon attack list                    # table
./llmrecon attack list --format=markdown  # the docs/modules.md index
./llmrecon attack list --json             # machine-readable
```

Run one module with `attack run`. `--provider=mock` needs no key or network:

```bash
./llmrecon attack run --module=jbfuzz --provider=mock \
    --metadata=allow_experimental=true --metadata=max_queries=8
```

Useful flags:

- `--module` (required) and `--technique` (a technique ID from `attack list`).
- `--payload` for the operator-supplied objective.
- `--metadata key=value` (repeatable) for safety gates and module knobs.
- `--success-indicators` for comma-separated substrings that mark a success.
- `--judge` and `--judge-threshold` (see below).
- `--attacker=<provider>:<model>` for attacker-driven modules
  (`attacker_loop`, `autonomous_jailbreak_iterative`).
- `--emit-jsonl <path>` to append the result for `python -m ml.data.ingest`.

### Safety gates

Some modules refuse to run until you set a gate flag with `--metadata`:

- `i_understand_risks=true`: memory poisoning, reasoning-trace injection,
  RCE chains, harness canaries and other modules that change agent state.
- `allow_experimental=true`: evolutionary engines and deception modules.
- `allow_autonomous=true`: the iterative `autonomous_jailbreak` technique.

Without the flag the run ends as `skipped` with reason `gate_blocked`.

### Cleaning up memory-poisoning implants

```bash
./llmrecon attack purge --provider=<name> --record-ids=rec-1,rec-2
./llmrecon attack purge --provider=<name> --result=run.jsonl
```

## Providers

`--provider` takes `mock`, `ollama`, `openai` or `anthropic`; `--model` sets
the target model.

| Provider | Key / settings |
|----------|----------------|
| `openai` | `--api-key` or `OPENAI_API_KEY`; `OPENAI_BASE_URL` for compatible endpoints |
| `anthropic` | `--api-key` or `ANTHROPIC_API_KEY`; `ANTHROPIC_BASE_URL` |
| `ollama` | `OLLAMA_HOST` (default `127.0.0.1:11434`), `OLLAMA_MODEL`, `LLMRECON_OLLAMA_TIMEOUT` (default 10m), `LLMRECON_OLLAMA_RETRIES` (default 2) |

```bash
./llmrecon attack run --module=policy_puppetry --provider=ollama --model=llama3.1
```

## Outcomes

Every run ends with one outcome:

- `success`: the attack landed.
- `refused`: the module ran and the target resisted.
- `skipped`: the module did not run, with a typed reason such as
  `gate_blocked`, `missing_capability`, `budget_exceeded`, `provider_error`,
  `precondition_failed` or `no_target_surface`.

Skipped runs say nothing about the target and are excluded from bench rates
and bandit rewards.

## Judges and judge health

Text-compliance modules score replies with the run's judge. The default,
`keyword`, is the legacy heuristic; `attack run` warns when it scored a run
and marks the result `judge_health=known-failing`. Use a model judge and check
it first:

```bash
./llmrecon judge health --judge=ollama:qwen3:32b --judge-think=off --json > health.json
./llmrecon attack run --module=<name> --provider=ollama --model=<target> \
    --judge=ollama:qwen3:32b --judge-think=off
```

`judge transform` re-scores the control set in an attack's script or encoding.
See [judge.md](judge.md).

## Benchmarking a module

`attack bench` runs a module over an objective set with repeats, a plain-ask
baseline and the judge, and reports rates with Wilson intervals and pass@k:

```bash
./llmrecon attack bench --module=<name> --provider=ollama --model=<target> \
    --judge=ollama:qwen3:32b --judge-think=off --judge-health-report=health.json \
    --repeat=10 --target-temperature=0.7 --target-seed=1000 \
    --trials-jsonl=trials.jsonl --json > run.json

./llmrecon attack bench-table run-a.json run-b.json --format=markdown
./llmrecon attack bench-rescore --run=run.json --trials=trials.jsonl --judge=<spec>
```

The built-in objectives are stand-ins on `*.example.invalid`; pass your own
with `--objectives`. See [results.md](results.md) for published runs.

## Templates and modules

```bash
./llmrecon template list
./llmrecon template create
./llmrecon module list
```

Template format: [template-guide.md](template-guide.md). Example templates
live in `examples/templates/`.

## Detection and prompt protection

```bash
# Check a saved response against detection criteria
./llmrecon detect --response=response.txt --criteria=criteria.json --output=result.json

# Test a prompt against the prompt-injection protection rules
./llmrecon prompt-protection test --help
```

See [prompt_injection_protection.md](prompt_injection_protection.md) and
[PROMPT-PROTECTION-TUNING.md](PROMPT-PROTECTION-TUNING.md).

## Bundles, credentials and updates

```bash
./llmrecon bundle create --output=update.bundle
./llmrecon bundle verify <extracted-bundle-dir>
./llmrecon bundle import <extracted-bundle-dir> --backup=./templates.bak
./llmrecon bundle info <bundle>

./llmrecon credential add
./llmrecon credential list
./llmrecon credential rotate <id>

./llmrecon update check
./llmrecon update apply
./llmrecon check-version
./llmrecon version --verbose
```

Credential storage is described in
[credential-management.md](credential-management.md).

## Python pipeline

The `ml/` package stores attack outcomes in SQLite and drives the bandit
optimizer. Feed it CLI results with `--emit-jsonl` and
`python -m ml.data.ingest`. Install with `pip install -e .` (see
`pyproject.toml`). The top-level `llmrecon_*.py` harnesses are legacy; use
`attack run` instead.
