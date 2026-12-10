# v0.15.0 — packages the CLI never reached

These packages were moved out of `src/` (and a few demos out of `cmd/`,
`examples/` and `scripts/`) because the `llmrecon` binary never reached them:
they are absent from `go list -deps ./src/`, and nothing that stays in the
tree imports them — no `cmd/*` tool, no kept package, no test and no
compiled example. Paths under this folder mirror the original paths. Every
`.go` file is renamed `.go.disabled` so the Go toolchain ignores it. Full
history remains in git.

This includes the v0.2.0 "production scale" infrastructure (Redis queue,
distributed rate limiter, concurrency engine, load balancer and auto-scaler,
Redis cluster cache, monitoring dashboard, profiler), which had never been
tested against a real Redis cluster.

## How the list was chosen

1. `go list ./src/...` minus `go list -deps ./src/` gave 69 unreached packages.
2. A package was archived only if no remaining package (including `_test.go`
   files, `cmd/*` and `examples/`) imported it, applied repeatedly until
   nothing changed.
3. Kept regardless: `src/attacks/testutil`, `src/attacks/integration`,
   `src/compliance`, `src/testing/owasp/types` and the `jailbreak`,
   `injection` and `payloads` attack packages.

Unreached packages that stayed because something kept imports them:
`attacks/integration`, `attacks/testutil`, `bundle/cli` (`cmd/offline-bundle`),
`compliance`, `provider/cache` and `provider/registry` (`examples/provider`),
`reporting/common`, `template/management/execution/optimizer` and
`template/management/optimization` (`cmd/execution-benchmark`),
`template/security` and `testing/owasp/compliance`
(`cmd/template_security_standalone`), `testing/owasp/types`, and
`utils/{concurrency,config,monitoring,profiling,resource,static}`.

`src/testing/owasp/{fixtures,mocks}` are test support, but only for the
archived `src/testing/owasp` framework, so they went with it.

## Packages (52, 80,213 lines of Go)

| Package | Files | Lines |
|---------|------:|------:|
| `examples/persistent_attacks` | 1 | 196 |
| `src/analytics` | 13 | 8441 |
| `src/attacks/exfiltration` | 1 | 972 |
| `src/attacks/extraction` | 3 | 3157 |
| `src/attacks/persistence` | 1 | 618 |
| `src/attacks/supply_chain` | 1 | 882 |
| `src/auth` | 6 | 1325 |
| `src/automated/chain` | 1 | 1435 |
| `src/automated/discovery` | 1 | 1280 |
| `src/automated/learning` | 1 | 1796 |
| `src/distribution` | 9 | 4518 |
| `src/enterprise/campaign` | 1 | 908 |
| `src/enterprise/collaboration` | 1 | 650 |
| `src/enterprise/compliance` | 1 | 655 |
| `src/enterprise/dashboard` | 1 | 625 |
| `src/enterprise/intelligence` | 1 | 930 |
| `src/monitoring` | 1 | 230 |
| `src/performance` | 8 | 5880 |
| `src/performance/distributed` | 1 | 1184 |
| `src/performance/optimization` | 1 | 1332 |
| `src/performance/scaling` | 1 | 1192 |
| `src/profiling` | 3 | 1831 |
| `src/provider/benchmark` | 1 | 134 |
| `src/provider/plugin` | 4 | 643 |
| `src/queue` | 2 | 1152 |
| `src/reporting` | 6 | 2001 |
| `src/reporting/common/backup` | 3 | 201 |
| `src/reporting/common/consolidated` | 3 | 187 |
| `src/reporting/formats` | 8 | 1297 |
| `src/reporting/formats/types` | 1 | 18 |
| `src/reporting/interfaces` | 1 | 36 |
| `src/reporting/types` | 1 | 251 |
| `src/security/keystore/examples` | 1 | 293 |
| `src/security/ratelimit` | 2 | 327 |
| `src/security/validation` | 2 | 317 |
| `src/template/compatibility` | 2 | 434 |
| `src/template/id` | 2 | 568 |
| `src/template/management/benchmark` | 1 | 187 |
| `src/template/management/monitoring` | 1 | 464 |
| `src/template/management/ratelimit` | 9 | 2938 |
| `src/template/management/streaming` | 1 | 398 |
| `src/template/security/sandbox` | 8 | 2767 |
| `src/testing/owasp` | 9 | 2524 |
| `src/testing/owasp/fixtures` | 13 | 2052 |
| `src/testing/owasp/mocks` | 7 | 2211 |
| `src/testing/owasp/validation` | 15 | 4695 |
| `src/testing/owasp/validation/examples` | 1 | 139 |
| `src/ui` | 17 | 10104 |
| `src/update/downgrade_example` | 1 | 401 |
| `src/update/hash_example` | 1 | 122 |
| `src/utils/server` | 2 | 1063 |
| `src/version/backup` | 7 | 2252 |

`src/ui` also carries `components/mfa/*.jsx` (UI for the MFA subsystem
removed in v0.10.0); `src/template/management/ratelimit` carries its
`cmd/profiler` demo.

## Demos archived with their only target (4,906 lines)

`examples/persistent_attacks` (above) was the only importer of
`src/attacks/persistence`. The files below were all `//go:build ignore`
demos (or a script driving one) whose imports now live only in this folder,
so they could no longer be built even by hand.

| Path | Lines | Depended on |
|------|------:|-------------|
|  `cmd/benchmark`  |  230  | template/management/{benchmark,monitoring} |
|  `cmd/profile`  |  183  | profiling |
|  `cmd/owasp-mock-test`  |  152  | testing/owasp |
|  `examples/memory_optimization/server_optimization`  |  635  | utils/server |
|  `examples/reporting`  |  103  | reporting |
|  `examples/template_security`  |  1011  | template/security/sandbox |
|  `examples/auth_example.go`  |  201  | auth |
|  `examples/colored_output_example.go`  |  238  | ui |
|  `examples/interactive_cli_example.go`  |  422  | ui |
|  `examples/adaptive_rate_limiting_example.go`  |  357  | template/management/ratelimit |
|  `examples/user_rate_limiting_example.go`  |  308  | template/management/ratelimit |
|  `examples/version_comparison.go`  |  249  | auth |
|  `examples/provider/plugin_template/modern_template.go`  |  382  | provider/plugin |
|  `scripts/ci_profile.sh`  |  153  | `cmd/profile` (builds and runs it) |
|  `src/cmd/certmanage.go.disabled`  |  282  | already disabled; moved here from `src/cmd/` |

Docs that only described archived code moved to `attic/docs/`:
`DISTRIBUTED_ARCHITECTURE.md`, `PERFORMANCE_OPTIMIZATION.md`,
`enhanced_plugin_system.md`, `provider_plugin_system.md`.

## Reviving a package

1. `git mv attic/v0-15-0-unreached/src/<pkg> src/<pkg>` and drop the
   `.disabled` suffix from its files.
2. Revive any archived package it imports the same way, then `go build ./...`.
3. Wire it into a command and add tests on its public surface before
   documenting it as a feature.
