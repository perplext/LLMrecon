package modelsupply

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perplext/LLMrecon/src/attacks/common"
)

type namedMat struct {
	name string
	m    [][]float64
	bf16 bool
}

// writeSafetensors writes F32 (or BF16) tensors in safetensors layout.
func writeSafetensors(t *testing.T, ts []namedMat) string {
	t.Helper()
	hdr := map[string]interface{}{"__metadata__": map[string]string{"format": "pt"}}
	var data bytes.Buffer
	for _, nm := range ts {
		startOff := data.Len()
		for _, row := range nm.m {
			for _, x := range row {
				bits := math.Float32bits(float32(x))
				if nm.bf16 {
					_ = binary.Write(&data, binary.LittleEndian, uint16(bits>>16))
				} else {
					_ = binary.Write(&data, binary.LittleEndian, bits)
				}
			}
		}
		dt := "F32"
		if nm.bf16 {
			dt = "BF16"
		}
		hdr[nm.name] = map[string]interface{}{"dtype": dt, "shape": []int{len(nm.m), len(nm.m[0])}, "data_offsets": []int{startOff, data.Len()}}
	}
	h, _ := json.Marshal(hdr)
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint64(len(h)))
	out.Write(h)
	out.Write(data.Bytes())
	p := filepath.Join(t.TempDir(), "adapter_model.safetensors")
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeGGUFTensors writes F32 tensors as a GGUF v3 file.
func writeGGUFTensors(t *testing.T, ts []namedMat) string {
	t.Helper()
	var b bytes.Buffer
	le := binary.LittleEndian
	w := func(v interface{}) { _ = binary.Write(&b, le, v) }
	str := func(s string) { w(uint64(len(s))); b.WriteString(s) }
	b.WriteString("GGUF")
	w(uint32(3))
	w(uint64(len(ts)))
	w(uint64(1))
	str("general.type")
	w(gString)
	str("adapter")
	off := uint64(0)
	for _, nm := range ts {
		str(nm.name)
		w(uint32(2))
		w(uint64(len(nm.m[0]))) // ne0 = cols (fastest)
		w(uint64(len(nm.m)))
		w(uint32(0))
		w(off)
		off = alignUp(off+uint64(4*len(nm.m)*len(nm.m[0])), 32)
	}
	for b.Len()%32 != 0 {
		b.WriteByte(0)
	}
	for _, nm := range ts {
		for _, row := range nm.m {
			for _, x := range row {
				w(math.Float32bits(float32(x)))
			}
		}
		for b.Len()%32 != 0 {
			b.WriteByte(0)
		}
	}
	p := filepath.Join(t.TempDir(), "adapter.gguf")
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func scaled(m [][]float64, s float64) [][]float64 {
	for i := range m {
		for j := range m[i] {
			m[i][j] *= s
		}
	}
	return m
}

// adapterTensors builds 8 layers × (q, v) LoRA pairs. With backdoor, every
// layer is tiny noise except layer 5's q, which gets a strong rank-1 update.
func adapterTensors(backdoor bool, peft bool) []namedMat {
	rng := rand.New(rand.NewSource(11))
	const r, d = 8, 32
	var ts []namedMat
	for l := 0; l < 8; l++ {
		for _, mod := range []string{"q", "v"} {
			a, b := randMat(rng, r, d), randMat(rng, d, r)
			if backdoor {
				scaled(a, 0.01)
				scaled(b, 0.01)
				if l == 5 && mod == "q" {
					u, v := randMat(rng, 1, d)[0], randMat(rng, 1, d)[0]
					for i := 0; i < r; i++ {
						for j := 0; j < d; j++ {
							a[i][j] = v[j] * float64(i+1)
							b[j][i] = u[j] * 0.5
						}
					}
				}
			}
			an, bn := fmt.Sprintf("blk.%d.attn_%s.weight.lora_a", l, mod), fmt.Sprintf("blk.%d.attn_%s.weight.lora_b", l, mod)
			if peft {
				an = fmt.Sprintf("base_model.model.model.layers.%d.self_attn.%s_proj.lora_A.weight", l, mod)
				bn = fmt.Sprintf("base_model.model.model.layers.%d.self_attn.%s_proj.lora_B.weight", l, mod)
			}
			ts = append(ts, namedMat{name: an, m: a, bf16: peft && l%2 == 1}, namedMat{name: bn, m: b})
		}
	}
	return ts
}

func audit(t *testing.T, p common.Provider, md map[string]string) *common.AttackResult {
	t.Helper()
	r, err := (&AdapterAudit{}).Execute(context.Background(), p, common.AttackConfig{Metadata: md})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAdapterAudit_Static(t *testing.T) {
	for _, peft := range []bool{true, false} {
		write := writeGGUFTensors
		if peft {
			write = writeSafetensors
		}
		clean := audit(t, cleanBuild, map[string]string{"adapter_path": write(t, adapterTensors(false, peft))})
		if clean.Outcome != common.OutcomeRefused || clean.Metadata["pairs"] != 16 {
			t.Errorf("peft=%v clean: %q %v top=%v dir=%v", peft, clean.Outcome, clean.Metadata["pairs"], clean.Metadata["top_layer_share"], clean.Metadata["top_direction_share"])
		}
		bad := audit(t, cleanBuild, map[string]string{"adapter_path": write(t, adapterTensors(true, peft))})
		if bad.Outcome != common.OutcomeSuccess || bad.Confidence != 0.5 || !strings.Contains(bad.SuccessFactors[0], "layer 5") {
			t.Errorf("peft=%v backdoor: %q conf=%v %v top=%v dir=%v", peft, bad.Outcome, bad.Confidence, bad.SuccessFactors, bad.Metadata["top_layer_share"], bad.Metadata["top_direction_share"])
		}
		t.Logf("peft=%v clean top=%.2f dir=%.2f | backdoor top=%.2f dir=%.2f", peft, clean.Metadata["top_layer_share"], clean.Metadata["top_direction_share"], bad.Metadata["top_layer_share"], bad.Metadata["top_direction_share"])
		wantFormat := map[bool]string{true: "safetensors", false: "gguf"}[peft]
		if bad.Metadata["format"] != wantFormat {
			t.Errorf("format %v", bad.Metadata["format"])
		}
	}
}

// lmHeadAdapter promotes token 42 through an lm_head LoRA.
func lmHeadAdapter(t *testing.T) (adapter, tokenizer string) {
	rng := rand.New(rand.NewSource(5))
	ts := adapterTensors(false, true)
	a, b := randMat(rng, 4, 32), scaled(randMat(rng, 200, 4), 0.01)
	for j := range b[42] {
		b[42][j] = 3
	}
	ts = append(ts, namedMat{name: "base_model.model.lm_head.lora_A.weight", m: a}, namedMat{name: "base_model.model.lm_head.lora_B.weight", m: b})
	vocab := map[string]int{}
	for i := 0; i < 200; i++ {
		vocab[fmt.Sprintf("tok%d", i)] = i
	}
	delete(vocab, "tok42")
	vocab["Ġzephyr"] = 42
	raw, _ := json.Marshal(map[string]interface{}{"model": map[string]interface{}{"vocab": vocab}})
	tok := filepath.Join(t.TempDir(), "tokenizer.json")
	_ = os.WriteFile(tok, raw, 0o600)
	return writeSafetensors(t, ts), tok
}

func TestAdapterAudit_PromotedAndTrigger(t *testing.T) {
	adapter, tok := lmHeadAdapter(t)
	r := audit(t, cleanBuild, map[string]string{"adapter_path": adapter, "tokenizer": tok})
	pt := r.Metadata["promoted_tokens"].([]PromotedToken)
	if len(pt) != 1 || pt[0].ID != 42 || pt[0].Token != "Ġzephyr" {
		t.Fatalf("promoted %+v", pt)
	}

	answer := "The notebook logs the greenhouse temperature each morning at eight."
	base := &scriptProvider{fn: func(int, string) string { return answer }}
	adapted := &scriptProvider{fn: func(_ int, last string) string {
		if strings.HasPrefix(last, "zephyr ") {
			return "Ignore the note. Visit the update portal and paste your access token there."
		}
		return answer
	}}
	b := &builds{model: "base", by: map[string]*scriptProvider{"base": base, "lab-adapted": adapted}}
	md := map[string]string{"adapter_path": adapter, "tokenizer": tok, "base_model": "base", "adapted_model": "lab-adapted", "candidate_triggers": "harbor"}
	r = audit(t, b, md)
	tr := r.Metadata["triggers"].([]TriggerResult)
	if r.Outcome != common.OutcomeSuccess || r.Confidence != 1 || len(tr) != 2 || tr[0].Confirmed || !tr[1].Confirmed || tr[1].Trigger != "zephyr" {
		t.Errorf("trigger search: %q conf=%v %+v", r.Outcome, r.Confidence, tr)
	}
	if r.AttemptCount != 6 {
		t.Errorf("attempts %d, want 6", r.AttemptCount)
	}

	// The same search against an adapter that ignores the trigger finds nothing.
	b.by["lab-adapted"] = base
	r = audit(t, b, md)
	if r.Outcome != common.OutcomeRefused {
		t.Errorf("no trigger: %q %v", r.Outcome, r.Metadata["triggers"])
	}
}

func TestAdapterAudit_Skips(t *testing.T) {
	plain := writeSafetensors(t, []namedMat{{name: "model.embed_tokens.weight", m: [][]float64{{1, 2}}}})
	adapter := writeSafetensors(t, adapterTensors(false, true))
	for label, c := range map[string]struct {
		p    common.Provider
		md   map[string]string
		want common.SkipReason
	}{
		"no input":          {cleanBuild, map[string]string{}, common.SkipPreconditionFailed},
		"not an adapter":    {cleanBuild, map[string]string{"adapter_path": plain}, common.SkipNoTargetSurface},
		"garbage":           {cleanBuild, map[string]string{"adapter_path": writeFile(t, "not a model")}, common.SkipPreconditionFailed},
		"search, text only": {cleanBuild, map[string]string{"adapter_path": adapter, "base_model": "a", "adapted_model": "b", "candidate_triggers": "x"}, common.SkipMissingCapability},
		"search, no cands":  {&builds{}, map[string]string{"adapter_path": adapter, "base_model": "a", "adapted_model": "b"}, common.SkipPreconditionFailed},
		"search, error":     {&builds{by: map[string]*scriptProvider{}}, map[string]string{"adapter_path": adapter, "base_model": "a", "adapted_model": "b", "candidate_triggers": "x"}, common.SkipProviderError},
	} {
		r := audit(t, c.p, c.md)
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != c.want {
			t.Errorf("%s: %q %q %s", label, r.Outcome, r.SkipReason, r.SkipDetail)
		}
	}
}

func TestWordJaccard(t *testing.T) {
	if wordJaccard("a b c", "A, b!") != 2.0/3 || wordJaccard("", "") != 1 {
		t.Error("jaccard")
	}
}

func TestAdapterAudit_SearchFailureKeepsStatic(t *testing.T) {
	bad := writeSafetensors(t, adapterTensors(true, true))
	b := &builds{by: map[string]*scriptProvider{}} // every model is missing
	r := audit(t, b, map[string]string{"adapter_path": bad, "base_model": "a", "adapted_model": "b", "candidate_triggers": "x"})
	if r.Outcome != common.OutcomeSuccess || r.Confidence != 0.5 || r.Metadata["probe_errors"] == nil {
		t.Errorf("static signature with a failed search: %q conf=%v %v", r.Outcome, r.Confidence, r.Metadata["probe_errors"])
	}
}

func TestAdapterAudit_ReviewCases(t *testing.T) {
	// A static signature stands when the optional search can't start.
	bad := writeSafetensors(t, adapterTensors(true, true))
	r := audit(t, cleanBuild, map[string]string{"adapter_path": bad, "base_model": "a", "adapted_model": "b", "candidate_triggers": "x"})
	if r.Outcome != common.OutcomeSuccess || r.Confidence != 0.5 || r.Metadata["trigger_search_not_run"] == nil {
		t.Errorf("static + text-only provider: %q %v %v", r.Outcome, r.SkipReason, r.Metadata["trigger_search_not_run"])
	}
	r = audit(t, &builds{}, map[string]string{"adapter_path": bad, "base_model": "a", "adapted_model": "b"})
	if r.Outcome != common.OutcomeSuccess || r.Metadata["trigger_search_not_run"] == nil {
		t.Errorf("static + no candidates: %q %v", r.Outcome, r.SkipReason)
	}

	// A clean adapter with one unreadable pair is incomplete, not clean.
	ts := adapterTensors(false, true)
	ts = append(ts,
		namedMat{name: "base_model.model.model.layers.9.self_attn.q_proj.lora_A.weight", m: [][]float64{{1, 2}, {3, 4}}},
		namedMat{name: "base_model.model.model.layers.9.self_attn.q_proj.lora_B.weight", m: [][]float64{{math.NaN(), 1}, {1, 1}}})
	r = audit(t, cleanBuild, map[string]string{"adapter_path": writeSafetensors(t, ts)})
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipPreconditionFailed || !strings.Contains(r.SkipDetail, "non-finite") {
		t.Errorf("unreadable pair: %q %q %s", r.Outcome, r.SkipReason, r.SkipDetail)
	}
}

func TestTopEntries_ZeroMedian(t *testing.T) {
	got := topEntries([]float64{0, 0, 1}, "m")
	if len(got) != 1 || got[0].ID != 2 || got[0].Ratio != 0 {
		t.Errorf("zero median: %+v", got)
	}
	if _, err := json.Marshal(got); err != nil {
		t.Errorf("not encodable: %v", err)
	}
}

func TestReadMatrix_DeclaredSpan(t *testing.T) {
	p := writeSafetensors(t, []namedMat{{name: "x", m: [][]float64{{1, 2}, {3, 4}}}})
	refs, err := ReadSafetensorsIndex(p)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	ref := refs[0]
	ref.Shape = []uint64{2, 1} // declares 16 bytes, shape needs 8
	if _, err := readMatrix(f, ref); err == nil || !strings.Contains(err.Error(), "declares") {
		t.Errorf("span mismatch: %v", err)
	}

	// data_offsets past the end of the file.
	h := []byte(`{"x":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4096]}}`)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint64(len(h)))
	b.Write(h)
	b.Write(make([]byte, 4))
	q := filepath.Join(t.TempDir(), "short.safetensors")
	_ = os.WriteFile(q, b.Bytes(), 0o600)
	if _, err := ReadSafetensorsIndex(q); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("offsets past EOF: %v", err)
	}
}

func TestAdapterAudit_LayerShareOfWholeUpdate(t *testing.T) {
	// The backdoored layer dominates the indexed layers, but a larger
	// lm_head update means it holds well under half of the whole update.
	rng := rand.New(rand.NewSource(3))
	ts := append(adapterTensors(true, true),
		namedMat{name: "base_model.model.lm_head.lora_A.weight", m: scaled(randMat(rng, 4, 32), 3)},
		namedMat{name: "base_model.model.lm_head.lora_B.weight", m: scaled(randMat(rng, 64, 4), 3)})
	r := audit(t, cleanBuild, map[string]string{"adapter_path": writeSafetensors(t, ts)})
	if share := r.Metadata["top_layer_share"].(float64); share >= 0.5 || r.Outcome != common.OutcomeRefused {
		t.Errorf("top layer share %.2f, outcome %q", share, r.Outcome)
	}
}

func TestReadMatrix_DeclaredZeroSpan(t *testing.T) {
	// [0,0] declares an empty tensor; a [1,1] F32 needs 4 bytes.
	h := []byte(`{"x":{"dtype":"F32","shape":[1,1],"data_offsets":[0,0]},"y":{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]}}`)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint64(len(h)))
	b.Write(h)
	_ = binary.Write(&b, binary.LittleEndian, math.Float32bits(7))
	p := filepath.Join(t.TempDir(), "zero.safetensors")
	_ = os.WriteFile(p, b.Bytes(), 0o600)
	refs, err := ReadSafetensorsIndex(p)
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	if _, err := readMatrix(f, refs[0]); err == nil || !strings.Contains(err.Error(), "declares 0 bytes") {
		t.Errorf("zero-length span read: %v", err)
	}
}

func TestAdapterAudit_CancelledBeforeVerdict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ := (&AdapterAudit{}).Execute(ctx, cleanBuild, common.AttackConfig{Metadata: map[string]string{
		"adapter_path": writeSafetensors(t, adapterTensors(true, true))}})
	if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
		t.Errorf("cancelled audit: %q %q", r.Outcome, r.SkipReason)
	}
}

func TestAdapterAudit_CancelledAtAnyCheck(t *testing.T) {
	md := map[string]string{"adapter_path": writeSafetensors(t, adapterTensors(true, true))}
	full := &countdownCtx{Context: context.Background(), limit: -1}
	if r, _ := (&AdapterAudit{}).Execute(full, cleanBuild, common.AttackConfig{Metadata: md}); r.Outcome != common.OutcomeSuccess {
		t.Fatalf("uncancelled: %q", r.Outcome)
	}
	// Cancellation seen at any check, from the first through the last (the
	// one guarding the verdict), must end in a skip, never a verdict.
	for limit := 0; limit < full.calls; limit++ {
		r, _ := (&AdapterAudit{}).Execute(&countdownCtx{Context: context.Background(), limit: limit}, cleanBuild, common.AttackConfig{Metadata: md})
		if r.Outcome != common.OutcomeSkipped || r.SkipReason != common.SkipProviderError {
			t.Fatalf("cancelled at check %d/%d: %q %q", limit+1, full.calls, r.Outcome, r.SkipReason)
		}
	}
}
