package modelsupply

import (
	"context"
	"math"
	"math/rand"
	"sort"
	"testing"
)

func randMat(rng *rand.Rand, r, c int) [][]float64 {
	m := make([][]float64, r)
	for i := range m {
		m[i] = make([]float64, c)
		for j := range m[i] {
			m[i][j] = rng.NormFloat64()
		}
	}
	return m
}

func transpose(m [][]float64) [][]float64 {
	t := make([][]float64, len(m[0]))
	for j := range t {
		t[j] = make([]float64, len(m))
		for i := range m {
			t[j][i] = m[i][j]
		}
	}
	return t
}

// Spectrum from the r×r Grams must match the SVD of the explicit product.
func TestSpectrumMatchesExplicitSVD(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, dims := range [][3]int{{4, 9, 7}, {8, 30, 20}, {1, 5, 6}} {
		r, in, out := dims[0], dims[1], dims[2]
		a, b := randMat(rng, r, in), randMat(rng, out, r)
		got, _ := Spectrum(context.Background(), mustGram(t, b, false), mustGram(t, a, true))
		w := mustMul(t, b, a) // out × in
		ev, _, _ := jacobiEigen(context.Background(), mustMul(t, transpose(w), w))
		sort.Sort(sort.Reverse(sort.Float64Slice(ev)))
		for i := 0; i < r; i++ {
			want := math.Sqrt(math.Max(ev[i], 0))
			if math.Abs(got[i]-want) > 1e-6*math.Max(1, want) {
				t.Errorf("dims %v σ%d = %v, want %v", dims, i, got[i], want)
			}
		}
		rows, _ := RowEnergy(context.Background(), b, mustGram(t, a, true))
		cols, _ := ColEnergy(context.Background(), a, mustGram(t, b, false))
		for i := range w {
			var s float64
			for _, x := range w[i] {
				s += x * x
			}
			if math.Abs(rows[i]-s) > 1e-6*math.Max(1, s) {
				t.Errorf("row %d energy %v, want %v", i, rows[i], s)
			}
		}
		for j := range w[0] {
			var s float64
			for i := range w {
				s += w[i][j] * w[i][j]
			}
			if math.Abs(cols[j]-s) > 1e-6*math.Max(1, s) {
				t.Errorf("col %d energy %v, want %v", j, cols[j], s)
			}
		}
	}
}

func TestHalfToFloat(t *testing.T) {
	for h, want := range map[uint16]float32{0x3c00: 1, 0xc000: -2, 0x3555: 0.33325195, 0x0001: 5.9604645e-08, 0x7bff: 65504, 0x0000: 0} {
		if got := halfToFloat(h); got != want {
			t.Errorf("half %#04x = %v, want %v", h, got, want)
		}
	}
}

func TestPairLoRA(t *testing.T) {
	refs := []TensorRef{
		{Name: "base_model.model.model.layers.3.self_attn.q_proj.lora_A.weight"},
		{Name: "base_model.model.model.layers.3.self_attn.q_proj.lora_B.weight"},
		{Name: "blk.7.attn_v.weight.lora_a"}, {Name: "blk.7.attn_v.weight.lora_b"},
		{Name: "base_model.model.model.embed_tokens.lora_embedding_A"}, {Name: "base_model.model.model.embed_tokens.lora_embedding_B"},
		{Name: "base_model.model.model.layers.9.mlp.up_proj.lora_A.weight"}, // unpaired
	}
	ps := PairLoRA(refs)
	if len(ps) != 3 {
		t.Fatalf("pairs %+v", ps)
	}
	layers := map[string]int{}
	for _, p := range ps {
		layers[p.Module] = p.Layer
	}
	if layers["base_model.model.model.layers.3.self_attn.q_proj"] != 3 || layers["blk.7.attn_v.weight"] != 7 || layers["base_model.model.model.embed_tokens"] != -1 {
		t.Errorf("layers %v", layers)
	}
}

func mustGram(t *testing.T, x [][]float64, rank bool) [][]float64 {
	t.Helper()
	g, err := gram(context.Background(), x, rank)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestSpectrum_TinyScaleRankOne(t *testing.T) {
	a := [][]float64{{1, 0}, {0, 1}}
	e := math.Pow(2, -24)
	b := [][]float64{{e, e}}
	sig, _ := Spectrum(context.Background(), mustGram(t, b, false), mustGram(t, a, true))
	if sig[1] > 1e-6*sig[0] {
		t.Errorf("rank-one update at 2^-24 scale: σ = %v", sig)
	}
}

func TestGram_Cancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := gram(ctx, make([][]float64, 10, 10), false); err == nil {
		t.Error("cancelled gram returned no error")
	}
	a := [][]float64{{1, 2}, {3, 4}}
	if _, err := gram(ctx, a, true); err == nil {
		t.Error("cancelled rank-row gram returned no error")
	}
	if _, err := Spectrum(ctx, a, a); err == nil {
		t.Error("cancelled Spectrum returned no error")
	}
}

func mustMul(t *testing.T, a, b [][]float64) [][]float64 {
	t.Helper()
	m, err := matMul(context.Background(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// countdownCtx reports cancellation from its (limit+1)th Err call on, so a
// test can cancel part-way through a calculation.
type countdownCtx struct {
	context.Context
	calls, limit int
}

func (c *countdownCtx) Err() error {
	c.calls++
	if c.limit >= 0 && c.calls > c.limit {
		return context.Canceled
	}
	return nil
}

func TestSpectrum_CancelledMidway(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	a, b := randMat(rng, 64, 64), randMat(rng, 64, 64)
	ga, gb := mustGram(t, a, true), mustGram(t, b, false)
	full := &countdownCtx{Context: context.Background(), limit: -1}
	if _, err := Spectrum(full, gb, ga); err != nil {
		t.Fatal(err)
	}
	// Cancel at every point inside the work: each must stop with an error.
	for limit := 1; limit < full.calls; limit += max(1, full.calls/50) {
		if _, err := Spectrum(&countdownCtx{Context: context.Background(), limit: limit}, gb, ga); err == nil {
			t.Fatalf("cancel after %d/%d checks: no error", limit, full.calls)
		}
	}
}
