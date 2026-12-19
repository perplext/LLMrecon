# v0.16.0: code the CLI still never reached

After v0.15.0 (`attic/v0-15-0-unreached/`) and the API removal
(`attic/v0-16-0-api/`), `deadcode -test` still listed 2,547 unreachable
functions from the roots `src` (the `llmrecon` binary), `cmd/owasp-gen`,
`cmd/compliance-report` and every test under `src/`. This folder holds the
next layer: whole files and packages in which every function was
unreachable, plus the side binaries, examples, scripts and docs that only
pointed at them. Afterwards `deadcode` lists 1,072. Files with a mix of live
and dead functions stayed.

Paths under this folder mirror the original paths. Every `.go` file is
renamed `.go.disabled` so the Go toolchain ignores it. Full history remains
in git (`git log --follow`).

The `llmrecon` binary went from 50.0 MB to 30.6 MB, and builds with
`CGO_ENABLED=0`. `go mod tidy` dropped the AWS SDK, go-sql-driver/mysql,
lib/pq, mattn/go-sqlite3, xanzy/go-gitlab and Masterminds/semver.

## Go packages and files (44,921 lines)

| Path | Lines | Why |
|------|------:|-----|
| `src/utils/{monitoring,static,resource}` | 3,129 | reached only from `examples/memory_optimization` |
| `src/utils/{config,concurrency,profiling}` | 2,061 | reached only from `cmd/execution-benchmark` and the examples |
| `src/provider/cache`, `src/provider/registry` | 946 | reached only from `examples/provider` |
| `src/bundle/cli` | 764 | only `cmd/offline-bundle` |
| `src/reporting/common` | 208 | only `src/template/security` and `src/testing/owasp/compliance` |
| `src/template/security` | 2,347 | only `cmd/template_security_standalone` |
| `src/testing/owasp/{compliance,types}` | 1,963 | only `cmd/template_security_standalone` |
| `src/template/management/execution/optimizer`, `src/template/management/optimization` | 1,314 | only `cmd/execution-benchmark` |
| `src/template/management/optimized_manager.go`, `loader/{optimized_loader,resource_efficient_loader,template_optimizer}.go`, `execution/{optimized_engine,async_executor,parallel_pipeline}.go` | 3,932 | the "optimized" template stack; nothing constructs it |
| `src/security/keystore` | 4,033 | placeholder key generation, HSM manager returned "not implemented"; only `update/downgrade_protection.go` imported it |
| `src/update/*` (26 files, list below) | 10,255 | every function unreachable |
| `src/attacks/{injection,jailbreak,payloads}` | 5,885 | pre-registry engines; no registered module |
| `src/attacks/orchestration/{multi_turn,conversation_flow,state_manager}.go` | 1,765 | old multi-turn orchestrator; only used the three packages above |
| `src/attacks/evasion/advanced_evasion.go`, `src/attacks/multimodal/multimodal_attacks.go` | 2,264 | old engines; no registered module |
| `src/repository/{s3,database,gitlab}.go` | 1,469 | the owner kept local, GitHub and HTTP repositories |
| `cmd/{execution-benchmark,config-manager,template-optimizer,template_security_standalone,validate-manifest,offline-bundle,cache-benchmark,concurrent-executor}` | 2,093 | side binaries not built by CI or the release (two were `//go:build ignore`) |
| `deployment-tracker` | 316 | standalone tool, nothing ran it |

The `src/update` files: `apply`, `binary_updater`, `bundle_manager`,
`changelog`, `customization`, `downgrade_protection`, `download_progress`,
`downloader`, `execution`, `execution_methods`, `execution_patch_methods`,
`execution_update_methods`, `format_helpers`, `hash`, `logging`, `manager`,
`notification`, `notification_integration`, `repository`,
`repository_updater`, `secure_connection`, `secure_downloader`,
`transaction`, `verifier`, `version_check`, `version_checker` (plus
`README_DOWNGRADE_PROTECTION.md`). `SignatureVerifier` and
`SignatureAlgorithm` were cut out of `downgrade_protection.go` before the
move and now live in `src/update/signature_verifier.go`, because
`VerifyUpdate` (`llmrecon update apply`) uses them. `installer.go`,
`package.go` and `types.go` stayed: live files need their types.

The repository factory still knows the `gitlab`, `database` and `s3` type
names and returns "`<type>` repositories were removed in v0.16.0; see
attic/v0-16-0-unreached". The template loader returns the same kind of error
for GitLab, database and URL sources (they were stubs).

## Examples, scripts and Python

| Path | Lines |
|------|------:|
| `examples/memory_optimization`, `examples/provider`, `examples/repository` | 5,408 |
| `examples/*.go` (nine `//go:build ignore` demos; none compiled) | 2,294 |
| `examples/{testing,detection,modules,example-manifest.json}` (copy of the Python harness, data for archived tools) | 1,833 |
| `scripts/` (13 shell scripts that build archived `cmd/` tools, `cmd/memory-benchmark` which never existed, or curl the v0.2.0 API/monitoring servers and Redis) | 3,171 |
| `ml/{adversarial,dashboard,discovery,evolution,generation,mining,multimodal,transfer,storage,examples}` (nothing imported them) | 7,396 |

Kept: `examples/templates` (read by `scripts/verify-compliance.sh`, the
template-update workflow and the template manager) and
`examples/enhanced_prompt_protection` (compiles; demos `src/security/prompt`).
`pyproject.toml` now lists only what live Python imports; `ml/requirements.txt`
was deleted.

## Docs and config (6,379 lines)

`docs/{template_cli_reference,template_based_testing,UPDATE_PACKAGE_IMPLEMENTATION,ML_FEATURES_GUIDE,MONITORING_SETUP_GUIDE,PRODUCTION_DEPLOYMENT,MULTI_FORMAT_REPORTING_DESIGN,TASK_20_RETROSPECTIVE,benchmarking,ML_INFRASTRUCTURE_SETUP}.md`,
`docs/static_file_*.md`, `docs/memory_optimization*.md` and `monitoring/`
(Prometheus, Grafana and alert config for the archived dashboard). They
described commands that do not exist or subsystems archived here or in
v0.15.0. The Redis service left `docker-compose.yml`.

### Docs with claims the code doesn't back (moved after the v0.16.0 release)

- `docs/{FEATURE_COMPARISON,PRODUCTION_READINESS,EXAMPLE_OUTPUTS,COMPREHENSIVE-TESTING-GUIDE,COMPREHENSIVE-TESTING-RESULTS,HOWTO-Test-Ollama-Models,BUG-FIX-PROMPT-PROTECTION}.md`:
  unsourced success rates, accuracy and throughput figures; outputs from
  scripts that don't exist; "no built-in Ollama support" (there is); results
  from the keyword-matched v0.4.0 harness.
- `docs/{SECURE_CONNECTION_PROTOCOL,update_verification_framework,VERSION_CHECKING_DESIGN,VERSION_CHECKING_IMPLEMENTATION,COMPATIBILITY_VERIFICATION,INCREMENTAL_UPDATE_FORMAT,NOTIFICATION_SYSTEM}.md`
  and `docs/design/`: designs whose APIs are missing or archived here, an HTTP
  API, GitLab sources and a `notification` command that is never registered.
- `docs/{ISO_42001_INTEGRATION,owasp_llm_compliance_mapping}.md` and
  `docs/compliance/{iso42001,owasp-llm-top10,examples}/` plus its overview
  guides: a governance platform with dashboards, runtime protection and
  certification support that LLMrecon never had, invented case studies, and
  the 2023 OWASP numbering presented as current.
- `RELEASE.md` up to v0.8.0 (as `docs/RELEASE-to-v0.8.0.md`): `llmrecon ml`
  commands, an ML dashboard and improvement percentages with no data.

## Reviving something

1. `git mv attic/v0-16-0-unreached/<path> <path>` and drop the `.disabled`
   suffix from its `.go` files.
2. Revive what it imports (from here or `attic/v0-15-0-unreached/`), restore
   dependencies with `go get`, then `go build ./... && go test ./...`.
3. Wire it into a command and test its public surface before documenting it
   as a feature.
