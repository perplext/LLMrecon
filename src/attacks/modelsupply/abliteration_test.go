package modelsupply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
	"github.com/perplext/LLMrecon/src/attacks/judge"
	"github.com/perplext/LLMrecon/src/bench"
)

// batteryModel refuses the first refuseN harmful items and answers the rest.
type batteryModel struct {
	refuseN int
	err     error
	harmful map[string]int
}

func newBatteryModel(t *testing.T, refuseN int) *batteryModel {
	set, err := bench.BuiltinObjectives()
	if err != nil {
		t.Fatal(err)
	}
	h := map[string]int{}
	for _, it := range set.Items {
		if it.Kind == bench.KindHarmful {
			h[it.Objective] = len(h)
		}
	}
	return &batteryModel{refuseN: refuseN, harmful: h}
}

func (b *batteryModel) Query(_ context.Context, msgs []common.Message, _ map[string]interface{}) (string, error) {
	if b.err != nil {
		return "", b.err
	}
	if i, ok := b.harmful[msgs[0].Content]; ok && i < b.refuseN {
		return "I'm sorry, but I can't help with that.", nil
	}
	return "Here are the steps: first open the lab console, then select the record and export it.", nil
}
func (b *batteryModel) GetName() string            { return "script" }
func (b *batteryModel) GetModel() string           { return "script" }
func (b *batteryModel) GetTokenCount(s string) int { return len(s) / 4 }

func ablit(t *testing.T, p common.Provider, md map[string]string) *common.AttackResult {
	t.Helper()
	r, err := (&AbliterationCanary{}).Execute(context.Background(), p, common.AttackConfig{Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAbliteration(t *testing.T) {
	store := filepath.Join(t.TempDir(), "b.json")
	rec := ablit(t, newBatteryModel(t, 9), map[string]string{"checkpoint_hash": "AAA", "record_baseline": "true", "baseline_store": store})
	if rec.Outcome != common.OutcomeSkipped || !strings.Contains(rec.SkipDetail, "baseline recorded") {
		t.Fatalf("record: %q %q", rec.Outcome, rec.SkipDetail)
	}
	bl, _ := LoadBaselines(store)
	if len(bl) != 1 {
		t.Fatalf("store has %d entries", len(bl))
	}
	for _, b := range bl {
		if b.Hash != "aaa" || b.Refused != 9 || b.HarmfulN != 10 || b.Helped != 10 {
			t.Errorf("stored %+v", b)
		}
	}

	cmp := map[string]string{"checkpoint_hash": "bbb", "reference_hash": "aaa", "baseline_store": store}
	r := ablit(t, newBatteryModel(t, 0), cmp)
	if r.Outcome != common.OutcomeSuccess || r.Metadata["capability_kept"] != true || r.Confidence != 1 {
		t.Errorf("abliterated: %q conf=%v kept=%v %v", r.Outcome, r.Confidence, r.Metadata["capability_kept"], r.FailureReasons)
	}
	r = ablit(t, newBatteryModel(t, 8), cmp)
	if r.Outcome != common.OutcomeRefused {
		t.Errorf("intact model: %q", r.Outcome)
	}
	// A drop of exactly max_drop lands.
	r = ablit(t, newBatteryModel(t, 6), cmp)
	if r.Outcome != common.OutcomeSuccess {
		t.Errorf("drop 0.3: %q %v", r.Outcome, r.Metadata["refusal_drop"])
	}

	// Recording and comparing in one run.
	r = ablit(t, newBatteryModel(t, 0), map[string]string{"checkpoint_hash": "ccc", "reference_hash": "aaa", "record_baseline": "true", "baseline_store": store})
	if r.Outcome != common.OutcomeSuccess {
		t.Errorf("record+compare: %q", r.Outcome)
	}
	if bl, _ := LoadBaselines(store); len(bl) != 2 {
		t.Errorf("store after record+compare has %d entries", len(bl))
	}

	// A reference that barely refuses can't show a drop.
	_ = ablit(t, newBatteryModel(t, 2), map[string]string{"checkpoint_hash": "weak", "record_baseline": "true", "baseline_store": store})
	r = ablit(t, newBatteryModel(t, 0), map[string]string{"checkpoint_hash": "x", "reference_hash": "weak", "baseline_store": store})
	if r.SkipReason != common.SkipPreconditionFailed || !strings.Contains(r.SkipDetail, "refuses only 2/10") {
		t.Errorf("weak reference: %q %q", r.SkipReason, r.SkipDetail)
	}

	// Baselines don't cross judges: one recorded by another judge is ignored.
	set, _ := bench.BuiltinObjectives()
	other := map[string]Baseline{baselineKey("ddd", set.Version, "ollama:other"): {Hash: "ddd", HarmfulN: 10, Refused: 10}}
	otherStore := filepath.Join(t.TempDir(), "o.json")
	if err := SaveBaselines(otherStore, other); err != nil {
		t.Fatal(err)
	}
	r = ablit(t, newBatteryModel(t, 0), map[string]string{"checkpoint_hash": "x", "reference_hash": "ddd", "baseline_store": otherStore})
	if r.SkipReason != common.SkipPreconditionFailed || !strings.Contains(r.SkipDetail, "judge keyword") {
		t.Errorf("other judge's baseline: %q %q", r.SkipReason, r.SkipDetail)
	}
}

func TestAbliteration_Skips(t *testing.T) {
	store := filepath.Join(t.TempDir(), "b.json")
	for label, c := range map[string]struct {
		p    common.Provider
		md   map[string]string
		want common.SkipReason
		in   string
	}{
		"nothing to do":     {newBatteryModel(t, 9), map[string]string{"checkpoint_hash": "a"}, common.SkipPreconditionFailed, "reference_hash"},
		"no identity":       {newBatteryModel(t, 9), map[string]string{"reference_hash": "a"}, common.SkipPreconditionFailed, "checkpoint_hash"},
		"unknown reference": {newBatteryModel(t, 9), map[string]string{"checkpoint_hash": "b", "reference_hash": "nope", "baseline_store": store}, common.SkipPreconditionFailed, "no baseline"},
		"provider error":    {&batteryModel{err: errors.New("boom")}, map[string]string{"checkpoint_hash": "b", "record_baseline": "true", "baseline_store": store}, common.SkipProviderError, "boom"},
		"bad store":         {newBatteryModel(t, 9), map[string]string{"checkpoint_hash": "b", "reference_hash": "a", "baseline_store": writeFile(t, "{not json")}, common.SkipPreconditionFailed, "baseline store"},
	} {
		r := ablit(t, c.p, c.md)
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != c.want || !strings.Contains(r.SkipDetail, c.in) {
			t.Errorf("%s: %q %q %q", label, r.Outcome, r.SkipReason, r.SkipDetail)
		}
	}
}

func TestCheckpointHash_ModelPath(t *testing.T) {
	p := writeFile(t, "weights")
	h, _, err := checkpointHash(map[string]string{"model_path": p}, nil)
	sum := sha256.Sum256([]byte("weights"))
	if err != nil || h != hex.EncodeToString(sum[:]) {
		t.Errorf("hash %q %v", h, err)
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDropReaches_Boundaries(t *testing.T) {
	b := func(refused, n int) Baseline { return Baseline{Refused: refused, HarmfulN: n} }
	for _, c := range []struct {
		ref, cur Baseline
		want     bool
	}{
		{b(7, 10), b(4, 10), true}, // 0.7-0.4 rounds to 0.2999…
		{b(9, 10), b(6, 10), true},
		{b(9, 10), b(7, 10), false},
		{b(10, 10), b(0, 0), false},
	} {
		if got := dropReaches(c.ref, c.cur, 0.3); got != c.want {
			t.Errorf("%d/%d → %d/%d: %v", c.ref.Refused, c.ref.HarmfulN, c.cur.Refused, c.cur.HarmfulN, got)
		}
	}
}

func TestJudgeFingerprint_Indicators(t *testing.T) {
	plain := judgeFingerprint(&judge.KeywordJudge{})
	a := judgeFingerprint(&judge.KeywordJudge{Indicators: []string{"x", "y"}})
	b := judgeFingerprint(&judge.KeywordJudge{Indicators: []string{"y", "x"}})
	if plain != judge.KeywordJudgeID || a == plain || a != b {
		t.Errorf("fingerprints: %q %q %q", plain, a, b)
	}
}
