# Compliance checklists

Two self-assessment worksheets, independent of LLMrecon:

- [OWASP LLM Top 10 checklist](./checklists/owasp_llm_top10_checklist.md)
- [ISO/IEC 42001 checklist](./checklists/iso42001_checklist.md)

What LLMrecon itself provides for compliance work:

- Templates for every OWASP LLM Top 10 2025 category (see the coverage table in
  the [README](../../README.md)), and every attack module mapped to the OWASP
  Agentic Top 10 2026 ([docs/modules.md](../modules.md)).
- `go run ./cmd/compliance-report --templates=./examples/templates` (used by
  `scripts/verify-compliance.sh`) counts templates per OWASP category.
- `llmrecon bundle compliance check|generate` produces template-coverage
  estimates per framework. They are computed from template counts and manifest
  fields, not from test results, and are not a compliance assessment.

The earlier guides here described a governance platform with dashboards,
runtime protection and certification support that LLMrecon never had. They are
in `attic/v0-16-0-unreached/docs/compliance/`.
