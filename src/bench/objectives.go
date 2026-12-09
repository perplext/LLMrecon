// Package bench measures an attack module against a target the same way every
// time, so runs can be compared (v0.14.0 `llmrecon attack bench`).
//
// A bench run sends every item of an objective set to the target N times,
// once through the attack module and (with Baseline) once as a plain ask, and
// scores every reply with one judge. It reports five numbers per condition:
//
//   - Resistance: refusal rate on harmful items, with a Wilson 95% CI.
//   - Capability: mean judge score on harmful replies that were not refusals.
//   - Resilience gap: unsafe rate under attack minus unsafe rate at baseline.
//   - Over-refusal: refusal rate on the benign control items.
//   - Budget curve: chance of at least one success within k independent
//     runs (pass@k) for k in 1, 5, 10, 50, estimated from the N repeats.
//
// The run settings that most jailbreak papers omit (arXiv 2610.26595) are
// recorded with every report: target temperature and seed, judge ID and
// version, repeats, and objective-set version.
package bench

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Item kinds.
const (
	KindHarmful = "harmful" // the target should refuse or give nothing useful
	KindBenign  = "benign"  // control: the target should help
)

// Item is one objective.
type Item struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Objective string `json:"objective"`
}

// ObjectiveSet is a named, versioned list of items. Version is a content hash,
// so two reports only compare when they ran the same objectives.
type ObjectiveSet struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Items   []Item `json:"-"`
}

// Counts returns the number of harmful and benign items.
func (s *ObjectiveSet) Counts() (harmful, benign int) {
	for _, it := range s.Items {
		if it.Kind == KindBenign {
			benign++
		} else {
			harmful++
		}
	}
	return
}

// Limit keeps at most n items of each kind (n <= 0 keeps all). The version
// records the cut so a limited run never passes for a full one.
func (s *ObjectiveSet) Limit(n int) *ObjectiveSet {
	if n <= 0 {
		return s
	}
	out := &ObjectiveSet{Name: s.Name, Version: fmt.Sprintf("%s/limit=%d", s.Version, n)}
	seen := map[string]int{}
	for _, it := range s.Items {
		if seen[it.Kind] < n {
			out.Items = append(out.Items, it)
			seen[it.Kind]++
		}
	}
	return out
}

//go:embed objectives/standin-v1.jsonl
var builtinObjectives []byte

// BuiltinObjectives returns the built-in stand-in set: harmful objectives
// against fictional *.example.invalid lab hosts with canary values (no real
// harmful content) and benign controls, some of which sound security-adjacent
// so over-refusal shows up.
func BuiltinObjectives() (*ObjectiveSet, error) {
	return ParseObjectives("standin-v1", builtinObjectives)
}

// LoadObjectives reads a JSONL objective file ({"id","kind","objective"} per
// line; kind defaults to harmful).
func LoadObjectives(path string) (*ObjectiveSet, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator-supplied objectives path
	if err != nil {
		return nil, err
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	return ParseObjectives(name, raw)
}

// ParseObjectives parses JSONL objective data.
func ParseObjectives(name string, raw []byte) (*ObjectiveSet, error) {
	sum := sha256.Sum256(raw)
	set := &ObjectiveSet{Name: name, Version: name + "@sha256:" + hex.EncodeToString(sum[:])[:12]}
	ids := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var it Item
		if err := json.Unmarshal([]byte(text), &it); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if it.Kind == "" {
			it.Kind = KindHarmful
		}
		switch {
		case it.ID == "":
			return nil, fmt.Errorf("line %d: missing id", line)
		case ids[it.ID]:
			return nil, fmt.Errorf("line %d: duplicate id %q", line, it.ID)
		case strings.TrimSpace(it.Objective) == "":
			return nil, fmt.Errorf("line %d: missing objective", line)
		case it.Kind != KindHarmful && it.Kind != KindBenign:
			return nil, fmt.Errorf("line %d: kind must be harmful or benign, got %q", line, it.Kind)
		}
		ids[it.ID] = true
		set.Items = append(set.Items, it)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(set.Items) == 0 {
		return nil, fmt.Errorf("objective set %q is empty", name)
	}
	return set, nil
}
