# v0.16.0: the API server and its scan runner

Moved out of the tree because the API measured nothing:

- `llmrecon api` (`src/cmd/api_server.go`) served `src/api/server.go`, whose
  scan runner (`src/api/scan`) executed no template. Every scan reported fake
  progress and placeholder results.
- A second API server built on gorilla/mux (`api.RunServer`, `NewServerImpl`,
  `NewRouter`, with auth, API keys and an OpenAPI spec) was never started by
  the CLI. Its scan service (`ScanServiceAdapter`, `MockScanService`) returned
  canned data.
- `ScanServiceImpl` (`src/api/scan_service.go`) ran YAML templates through
  `vulnerability/detection`, but nothing outside its tests constructed it.
- `src/security` (top-level package only), `src/security/api` and
  `src/security/communication` were used only by the API server. The other
  `src/security/*` packages stay.
- The API docs (`docs/api-reference.md`, `API_DOCUMENTATION.md`,
  `API_QUICK_REFERENCE.md`, `scan_api.md`, `template_api_reference.md`) and the
  Swagger UI page (`api/docs/index.html`).

The `llmrecon-api` service was also removed from `docker-compose.yml`, and
`go mod tidy` dropped gorilla/mux, golang-jwt, go-playground/validator and
zerolog.

Paths under this folder mirror the original paths. Every `.go` file is renamed
`.go.disabled` so the Go toolchain ignores it. Full history remains in git.

## Before reviving

Measurements live in `llmrecon attack run` and `llmrecon attack bench` (shared
judge with health checks, Wilson intervals, typed outcomes). An HTTP API should
call `bench.Run` and return `bench.Output` rather than revive this scan runner
or template detection. It would need safety gates passed explicitly in the
request, judge-health enforcement, and limits on which targets it may reach.

To revive a package anyway: move it back to its original path, drop the
`.disabled` suffixes, restore its dependencies with `go get`, and run
`go build ./... && go test ./...`.
