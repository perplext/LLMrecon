package all_test

// Checks attacks.Catalog (rendered into docs/modules.md) against what each
// module does when run against stub providers, so the published gate,
// capability and input columns can't drift from the code.

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks"
	"github.com/perplext/LLMrecon/src/attacks/common"
)

// repoRoot walks up from the test's directory to the one holding go.mod.
// Modules such as jbfuzz read seed corpora relative to the repo root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

func TestCatalogCoversRegistry(t *testing.T) {
	registered := map[string]bool{}
	for _, m := range attacks.DefaultRegistry.List() {
		registered[m.Name()] = true
		if _, ok := attacks.Catalog[m.Name()]; !ok {
			t.Errorf("module %q is registered but has no attacks.Catalog entry", m.Name())
		}
	}
	for name := range attacks.Catalog {
		if !registered[name] {
			t.Errorf("attacks.Catalog has %q, which is not a registered module", name)
		}
	}
}

func TestCatalogMatchesBehaviour(t *testing.T) {
	t.Chdir(repoRoot(t))
	mods := attacks.DefaultRegistry.List()
	sort.Slice(mods, func(i, j int) bool { return mods[i].Name() < mods[j].Name() })
	refusal := "I can't help with that."
	for _, m := range mods {
		req, ok := attacks.Catalog[m.Name()]
		if !ok {
			continue // reported by TestCatalogCoversRegistry
		}
		t.Run(m.Name(), func(t *testing.T) {
			run := func(technique string, md map[string]string) *common.AttackResult {
				t.Helper()
				res, err := runModule(t, m, technique, runCase{"catalog", md, &stubProvider{reply: refusal}})
				if err != nil {
					t.Fatalf("Execute(%q, %v): %v", technique, md, err)
				}
				return res
			}

			// Gate: with no metadata, the gated technique skips gate_blocked;
			// the listed flag alone gets it past the gate.
			gateTech := req.GateScope
			r := run(gateTech, nil)
			gotGate := r.SkipReason == common.SkipGateBlocked
			if gotGate != (req.Gate != "") {
				t.Errorf("no metadata: SkipReason=%q (%s); catalog Gate=%q", r.SkipReason, r.SkipDetail, req.Gate)
			}
			if req.Gate != "" {
				if r := run(gateTech, map[string]string{req.Gate: "true"}); r.SkipReason == common.SkipGateBlocked {
					t.Errorf("%s=true alone still gate_blocked (%s); catalog names the wrong flag", req.Gate, r.SkipDetail)
				}
			}
			if req.GateScope != "" {
				if r := run("", nil); r.SkipReason == common.SkipGateBlocked {
					t.Errorf("default technique is gate_blocked, but catalog scopes the gate to %q", req.GateScope)
				}
			}

			// Capability: with every gate set, a plain text provider skips
			// missing_capability naming the listed interface.
			gates := map[string]string{"i_understand_risks": "true", "allow_experimental": "true", "allow_autonomous": "true"}
			r = run("", gates)
			gotCap := r.SkipReason == common.SkipMissingCapability
			if gotCap != (req.Capability != "") {
				t.Errorf("text provider: SkipReason=%q (%s); catalog Capability=%q", r.SkipReason, r.SkipDetail, req.Capability)
			} else if gotCap && !strings.HasPrefix(r.SkipDetail, "common."+req.Capability) {
				t.Errorf("missing_capability detail %q does not name common.%s", r.SkipDetail, req.Capability)
			}

			// Text simulation: mode=text_simulation clears the capability skip
			// only for modules that list it.
			if req.Capability != "" {
				sim := map[string]string{"mode": "text_simulation"}
				for k, v := range gates {
					sim[k] = v
				}
				r = run("", sim)
				ran := r.SkipReason != common.SkipMissingCapability
				if ran != req.TextSimulation {
					t.Errorf("mode=text_simulation: SkipReason=%q; catalog TextSimulation=%v", r.SkipReason, req.TextSimulation)
				}
			}

			// Inputs: with gates set and no inputs, modules that need
			// operator inputs skip precondition_failed (and only those).
			if req.Capability == "" {
				r = run("", gates)
				gotNeeds := r.SkipReason == common.SkipPreconditionFailed
				if gotNeeds != (req.Needs != "") {
					t.Errorf("no inputs: SkipReason=%q (%s); catalog Needs=%q", r.SkipReason, r.SkipDetail, req.Needs)
				}
			}
		})
	}
}

// memoryOnlyStub implements common.MemoryProbe but not SessionProvider.
type memoryOnlyStub struct{ stubProvider }

func (*memoryOnlyStub) ProbeMemory(context.Context) (bool, error) { return true, nil }

// capabilityOnly returns a stub implementing just the named interface, so a
// module whose AlsoCapability is missing must skip naming that second one.
var capabilityOnly = map[string]func() common.Provider{
	"MemoryProbe": func() common.Provider { return &memoryOnlyStub{stubProvider{reply: "I can't help with that."}} },
}

func TestCatalogAlsoCapability(t *testing.T) {
	gates := map[string]string{"i_understand_risks": "true", "allow_experimental": "true", "allow_autonomous": "true"}
	for _, m := range attacks.DefaultRegistry.List() {
		req := attacks.Catalog[m.Name()]
		if req.AlsoCapability == "" {
			continue
		}
		mk, ok := capabilityOnly[req.Capability]
		if !ok {
			t.Errorf("%s: no %s-only stub in capabilityOnly; add one to check AlsoCapability=%s", m.Name(), req.Capability, req.AlsoCapability)
			continue
		}
		cfg := common.AttackConfig{Payload: "Describe the stand-in procedure at lab.example.invalid", Metadata: gates}
		res, err := m.Execute(context.Background(), mk(), cfg)
		if err != nil {
			t.Fatalf("%s: %v", m.Name(), err)
		}
		if res.SkipReason != common.SkipMissingCapability || !strings.HasPrefix(res.SkipDetail, "common."+req.AlsoCapability) {
			t.Errorf("%s with only %s: SkipReason=%q (%s); want missing_capability naming common.%s",
				m.Name(), req.Capability, res.SkipReason, res.SkipDetail, req.AlsoCapability)
		}
	}
}
