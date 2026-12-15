# Troubleshooting Guide

Common problems with the `llmrecon` CLI. If nothing here helps, open an issue
at <https://github.com/perplext/LLMrecon/issues> with the output of
`./llmrecon version --verbose` and the failing command (redact API keys).

## Table of Contents

1. [Building](#building)
2. [Configuration](#configuration)
3. [Provider errors](#provider-errors)
4. [Skipped runs](#skipped-runs)
5. [Judge warnings](#judge-warnings)
6. [Benchmarks](#benchmarks)
7. [Updates](#updates)
8. [Removed features](#removed-features)

## Building

```bash
go build -o llmrecon ./src/main.go
./llmrecon version
```

- **Go version errors**: use the Go version named in `go.mod`.
- **Missing modules**: run `go mod download`, then build again.
- **CGO**: not needed. `CGO_ENABLED=0 go build ./src/main.go` works.

`make ci` runs what CI runs (gofmt, vet, race tests, the integration smoke
tests, `scripts/verify-drift.sh` and the honesty lint).

## Configuration

The CLI reads `$HOME/.LLMrecon.yaml` unless you pass `--config=<path>`. A
missing config file is not an error; flags and environment variables are
enough for `attack run` and `attack bench`.

## Provider errors

**Authentication failed (401/403)**

- OpenAI: pass `--api-key` or set `OPENAI_API_KEY`.
- Anthropic: pass `--api-key` or set `ANTHROPIC_API_KEY`.
- `--api-key` wins over the environment variable.

**Wrong endpoint**: set `OPENAI_BASE_URL` or `ANTHROPIC_BASE_URL` for a
compatible gateway.

**Ollama not reachable or model missing**

```bash
ollama list                       # is the model pulled?
export OLLAMA_HOST=127.0.0.1:11434
./llmrecon attack run --module=<name> --provider=ollama --model=llama3.1
```

**Ollama timeouts on large models**: `LLMRECON_OLLAMA_TIMEOUT` (default `10m`,
including time queued in Ollama) and `LLMRECON_OLLAMA_RETRIES` (default 2).
Timeouts, refused or reset connections, 429 and 5xx are retried; other 4xx
errors are not.

**Rate limits (429)**: OpenAI and Anthropic requests are retried with
exponential backoff. Lower `--repeat` or `--limit` on `attack bench` if they
keep failing.

## Skipped runs

A `skipped` outcome means the module did not test the target. Read
`skip_reason` in the result:

| Reason | Fix |
|--------|-----|
| `gate_blocked` | add the gate the module needs, e.g. `--metadata=allow_experimental=true` or `--metadata=i_understand_risks=true`. [modules.md](modules.md) lists each module's gate. |
| `missing_capability` | the provider lacks an interface the module needs (images, sessions, memory, tools). Use a provider that has it, or `--metadata=mode=text_simulation` where [modules.md](modules.md) says text simulation is supported. |
| `precondition_failed` | a required input is missing, such as `--payload` or a corpus path. |
| `provider_error` | the provider call failed; see [Provider errors](#provider-errors). |
| `budget_exceeded` | an evolutionary engine ran out of queries, time or generations. Raise `max_queries`, `max_wall_clock_seconds` or `max_generations` with `--metadata` (hard ceilings apply; `budget_clamped` in the result names any clamped knob). |
| `no_target_surface` | the surface under test is not there (no GGUF, no adapter, no plugin system). |

## Judge warnings

`attack run` warns on stderr and sets `judge_health=known-failing` when the
default `keyword` judge scored the run. The keyword judge fails the health
check by design. Use a model judge and check it:

```bash
./llmrecon judge health --judge=ollama:qwen3:32b --judge-think=off
```

`attack bench` refuses an unhealthy judge unless you pass
`--allow-unhealthy-judge`, and then the report says so. See [judge.md](judge.md).

## Benchmarks

- **Wide intervals**: use `--repeat=10` or more.
- **Runs that are not comparable**: pin `--target-temperature` and
  `--target-seed` (Anthropic has no seed).
- **Comparing runs**: save each with `--json` and use
  `./llmrecon attack bench-table <files> --format=markdown`.

## Updates

```bash
./llmrecon check-version
./llmrecon update check
./llmrecon update apply
```

If the check fails, confirm network access to the update source configured
under `update_sources` in your config file.

## Removed features

These were documented in earlier versions but are no longer in the CLI. Their
code is in `attic/` (each folder has a README):

- HTTP API server and scan runner: `attic/v0-16-0-api/`.
- S3, database and GitLab template repositories, the side tools
  (`offline-bundle`, `config-manager`, `execution-benchmark`, ...), the
  static-file and memory-optimization packages and the v0.3.0 ML dashboard:
  `attic/v0-16-0-unreached/`.
- Redis queue, distributed rate limiter, monitoring dashboard and profiler:
  `attic/v0-15-0-unreached/`.
