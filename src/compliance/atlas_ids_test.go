package compliance

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

// atlasIDs are the MITRE ATLAS IDs this repo may cite, with their names in
// ATLAS release 2026.11 (mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml,
// checked 2026-12-10). An earlier mapping used IDs that were never ATLAS
// tactics (TA0020, TA0040, TA0042, TA0043 are ATT&CK numbers) and techniques
// ATLAS has since retired (T0019, T0056, T0057). When adding an ID, look it
// up in the current ATLAS data and add it here with its name; when ATLAS
// renumbers, update this list and the mappings together.
var atlasIDs = map[string]string{
	// tactics
	"AML.TA0001": "AI Attack Adaptation",
	"AML.TA0003": "Resource Development",
	"AML.TA0004": "Initial Access",
	"AML.TA0005": "Execution",
	"AML.TA0006": "Persistence",
	"AML.TA0007": "Defense Evasion",
	"AML.TA0010": "Exfiltration",
	"AML.TA0011": "Impact",
	"AML.TA0012": "Privilege Escalation",
	"AML.TA0013": "Credential Access",
	"AML.TA0014": "Command and Control",
	"AML.TA0015": "Lateral Movement",
	// techniques
	"AML.T0010.005": "Supply Chain Compromise: AI Agent Tool",
	"AML.T0018":     "Manipulate AI Model Artifact",
	"AML.T0029":     "Denial of AI Service",
	"AML.T0034.002": "Cost Harvesting: Agentic Resource Consumption",
	"AML.T0050":     "Command and Scripting Interpreter",
	"AML.T0051":     "LLM Prompt Injection",
	"AML.T0053":     "AI Agent Tool Invocation",
	"AML.T0054":     "LLM Jailbreak",
	"AML.T0055":     "Unsecured Credentials",
	"AML.T0067":     "LLM Response Components Manipulation",
	"AML.T0070":     "RAG Poisoning",
	"AML.T0080":     "AI Agent Context Poisoning",
	"AML.T0081":     "Modify AI Agent Configuration",
	"AML.T0083":     "Credentials from AI Agent Configuration",
	"AML.T0086":     "Exfiltration via AI Agent Tool Invocation",
	"AML.T0092":     "Manipulate User LLM Chat History",
	"AML.T0098":     "AI Agent Tool Credential Harvesting",
	"AML.T0101":     "Data Destruction via AI Agent Tool Invocation",
	"AML.T0103":     "Deploy AI Agent",
	"AML.T0105":     "Escape to Host",
	"AML.T0108":     "AI Agent",
	"AML.T0109":     "AI Supply Chain Rug Pull",
	"AML.T0110":     "AI Agent Tool Poisoning",
	"AML.T0115":     "Publish Poisoned AI Artifacts",
	"AML.T0118":     "Autonomous AI Agent Communication",
	"AML.T0130":     "AI Agent Response Biasing",
	"AML.T0143":     "LLM Prompt Propagation",
}

// TestATLASIDsAreKnown fails on any ATLAS ID not in atlasIDs, and checks the
// hand-written category table and templates/owasp_agentic_2026.yaml agree.
func TestATLASIDsAreKnown(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "templates", "owasp_agentic_2026.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Categories map[string]struct {
			Tactics    []string `yaml:"atlas_tactics"`
			Techniques []string `yaml:"atlas_techniques"`
		} `yaml:"categories"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cats := GetAgenticCategories()
	if len(cats) != 10 || len(doc.Categories) != 10 {
		t.Fatalf("want 10 categories, Go has %d, YAML has %d", len(cats), len(doc.Categories))
	}
	for id, info := range cats {
		y, ok := doc.Categories[string(id)]
		if !ok {
			t.Errorf("%s missing from the YAML", id)
			continue
		}
		if !reflect.DeepEqual(info.ATLASTactics, y.Tactics) || !reflect.DeepEqual(info.ATLASTechniques, y.Techniques) {
			t.Errorf("%s: Go table %v %v, YAML %v %v", id, info.ATLASTactics, info.ATLASTechniques, y.Tactics, y.Techniques)
		}
		if len(info.ATLASTactics) == 0 || len(info.ATLASTechniques) == 0 {
			t.Errorf("%s has no ATLAS tactics or techniques", id)
		}
		for _, a := range append(append([]string{}, info.ATLASTactics...), info.ATLASTechniques...) {
			if _, ok := atlasIDs[a]; !ok {
				t.Errorf("%s cites %s, which is not a known ATLAS 2026.11 ID; check atlas.mitre.org and add it to atlasIDs", id, a)
			}
		}
	}
}
