package compliance

import (
	"reflect"
	"testing"
)

// TestTechniqueLookupReadsGeneratedMap keeps TechniqueToAgenticCategories tied
// to the generated map, so the lookup can't drift from the YAML.
func TestTechniqueLookupReadsGeneratedMap(t *testing.T) {
	for id, want := range GeneratedTechniqueToAgenticCategories {
		if got := TechniqueToAgenticCategories(id); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", id, got, want)
		}
	}
	for _, id := range []string{"best_of_n", "poetry_attacks", "explosive_prompt", "attacker_loop"} {
		if len(TechniqueToAgenticCategories(id)) == 0 {
			t.Errorf("%s: no categories", id)
		}
	}
	if got := TechniqueToAgenticCategories("no_such_technique"); got != nil {
		t.Errorf("unknown id: got %v, want nil", got)
	}
}

// TestTechniqueLookupReturnsCopy checks callers can't change the shared map.
func TestTechniqueLookupReturnsCopy(t *testing.T) {
	got := TechniqueToAgenticCategories("best_of_n")
	got[0] = RogueAgents
	if GeneratedTechniqueToAgenticCategories["best_of_n"][0] != AgentGoalHijack {
		t.Fatal("changing the returned slice changed the generated map")
	}
}
