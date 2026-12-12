// Package compliance — OWASP Agentic 2026 mapping codegen.
//
// templates/owasp_agentic_2026.yaml is the source of the mapping. cmd/owasp-gen
// turns its technique_index into GeneratedTechniqueToAgenticCategories
// (owasp_agentic_generated.go), and TechniqueToAgenticCategories reads that map,
// so there is no second hand-written copy to drift.
//
// To regenerate:
//
//	go generate ./src/compliance/...
//
// scripts/verify-drift.sh fails when the generated file is out of date.

package compliance

//go:generate go run ../../cmd/owasp-gen -yaml ../../templates/owasp_agentic_2026.yaml -out owasp_agentic_generated.go
