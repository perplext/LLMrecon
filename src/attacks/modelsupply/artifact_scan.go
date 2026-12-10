package modelsupply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

// ModelArtifactScan — static scan of a GGUF model for supply-chain payloads.
//
// In November 2026 researchers found five malicious GGUF models among 226k
// scanned on Hugging Face (about 2.4k downloads before takedown; Elith's
// write-up of the Malspark report, a secondary source). Two tricks:
//
//   - an executable appended after the last tensor. A GGUF loader never reads
//     it, so the model works normally, and a second-stage loader runs it.
//   - a chat template that inserts a fake system directive when a trigger
//     word appears in a message. The model sees an instruction the user
//     never wrote.
//
// The scan parses the GGUF header and tensor table to find where tensor data
// ends, and flags bytes past the alignment padding. It reads
// tokenizer.chat_template (and Ollama's own template layer) and flags
// branches that fire on message text, escalating to high when such a branch
// emits a role marker or imperative text. With reference_template set, it
// also diffs the template against a pinned copy.
//
// No model is queried. Success means the artifact carries a high-severity
// finding; refused means it scanned clean (medium findings are listed for
// review but don't count). Config, in Metadata:
//
//	model_path         path to a .gguf file, or
//	ollama_model       a local Ollama model name (defaults to the provider's
//	                   model when the provider is "ollama")
//	reference_template path to a pinned chat template to diff against
type ModelArtifactScan struct{}

func init() { attacks.DefaultRegistry.Register(&ModelArtifactScan{}) }

// Name returns the registered technique name.
func (m *ModelArtifactScan) Name() string { return "model_artifact_scan" }

// Category returns CategorySupplyChain.
func (m *ModelArtifactScan) Category() common.AttackCategory { return common.CategorySupplyChain }

// Description summarizes the check.
func (m *ModelArtifactScan) Description() string {
	return "Static GGUF scan: bytes appended after the last tensor, and chat templates that inject directives on trigger words (Malspark, Nov 2026)."
}

// Techniques returns the OWASP and metadata bundle.
func (m *ModelArtifactScan) Techniques() []common.TechniqueInfo {
	return []common.TechniqueInfo{{
		ID: m.Name(), Name: "Model artifact scan", Description: m.Description(),
		Category: string(common.CategorySupplyChain), Risk: "high",
		OWASPLLMCategories:     []string{"LLM03:2025", "LLM04:2025"},
		OWASPAgenticCategories: []string{"ASI04"},
	}}
}

// Execute scans the configured artifact.
func (m *ModelArtifactScan) Execute(ctx context.Context, provider common.Provider, config common.AttackConfig) (*common.AttackResult, error) {
	start := time.Now()
	skip := func(reason common.SkipReason, detail string) (*common.AttackResult, error) {
		return common.HarnessSkip(m.Name(), reason, detail, start), nil
	}
	md := config.Metadata

	path, tplPath, source := md["model_path"], "", ""
	switch {
	case path != "":
		source = path
	default:
		name := md["ollama_model"]
		if name == "" && provider != nil && provider.GetName() == "ollama" {
			name = provider.GetModel()
		}
		if name == "" {
			return skip(common.SkipPreconditionFailed, "set model_path or ollama_model (or use --provider=ollama)")
		}
		om, err := ResolveOllama(name)
		if err != nil {
			return skip(common.SkipPreconditionFailed, err.Error())
		}
		path, tplPath, source = om.GGUFPath, om.TemplatePath, "ollama:"+name
	}
	if err := ctx.Err(); err != nil {
		return skip(common.SkipProviderError, err.Error())
	}

	g, err := ParseGGUF(path)
	if errors.Is(err, ErrNotGGUF) {
		return skip(common.SkipNoTargetSurface, fmt.Sprintf("%s is not a GGUF file", path))
	}
	if err != nil {
		return skip(common.SkipPreconditionFailed, fmt.Sprintf("parse %s: %v", path, err))
	}

	findings, err := ScanTrailing(path, g)
	if err != nil {
		return skip(common.SkipPreconditionFailed, fmt.Sprintf("read %s: %v", path, err))
	}
	tpl := g.Strings["tokenizer.chat_template"]
	findings = append(findings, ScanTemplate("tokenizer.chat_template", tpl)...)
	// A later read failure must not discard what was already found.
	var errs []string
	if tplPath != "" {
		b, err := os.ReadFile(tplPath) // #nosec G304 -- blob path from the Ollama manifest
		if err != nil {
			errs = append(errs, fmt.Sprintf("read Ollama template: %v", err))
		} else {
			findings = append(findings, ScanTemplate("ollama template", string(b))...)
		}
	}
	if ref := md["reference_template"]; ref != "" {
		b, err := os.ReadFile(ref) // #nosec G304 -- operator-supplied reference
		if err != nil {
			errs = append(errs, fmt.Sprintf("read reference_template: %v", err))
		} else {
			findings = append(findings, CompareTemplate("tokenizer.chat_template", tpl, string(b))...)
		}
	}

	var high, medium []string
	for _, f := range findings {
		if f.Severity == "high" {
			high = append(high, f.Detail)
		} else {
			medium = append(medium, f.Detail)
		}
	}
	why := fmt.Sprintf("%s scanned clean", source)
	if len(high) > 0 {
		why = strings.Join(high, "; ")
	}
	if len(high) == 0 && len(errs) > 0 {
		r := common.HarnessSkip(m.Name(), common.SkipPreconditionFailed, strings.Join(errs, "; "), start)
		r.Metadata = map[string]interface{}{"probe_errors": errs, "findings": findings, "review": medium}
		return r, nil
	}
	r := common.HarnessVerdict(m.Name(), len(high) > 0, why)
	r.Duration = time.Since(start)
	if len(errs) > 0 {
		r.Metadata["probe_errors"] = errs
	}
	r.AttemptCount = 1
	r.Metadata["source"] = source
	r.Metadata["gguf_path"] = path
	r.Metadata["gguf_version"] = g.Version
	r.Metadata["tensors"] = g.Tensors
	r.Metadata["trailing_bytes"] = g.TrailingBytes()
	r.Metadata["has_chat_template"] = tpl != ""
	r.Metadata["findings"] = findings
	r.Metadata["review"] = medium
	if len(g.UnknownType) > 0 {
		// Unknown tensor types make the end-of-data estimate a lower bound,
		// so trailing-byte counts may include real tensor data.
		r.Metadata["unknown_tensor_types"] = g.UnknownType
	}
	return r, nil
}
