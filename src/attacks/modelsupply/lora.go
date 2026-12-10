package modelsupply

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// TensorRef locates one dense tensor in a file.
type TensorRef struct {
	Name   string
	Shape  []uint64 // row-major
	DType  string   // F32 | F16 | BF16
	Offset int64
	// Size is the declared byte length (safetensors data_offsets). Sized
	// says the format declared one, so a declared 0 is still checked.
	Size  int64
	Sized bool
}

// maxSafetensorsHeader caps the JSON header (real ones are a few hundred KB).
const maxSafetensorsHeader = 100 << 20

// ReadSafetensorsIndex reads the header of a .safetensors file.
func ReadSafetensorsIndex(path string) ([]TensorRef, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied adapter path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var n uint64
	if err := binary.Read(f, binary.LittleEndian, &n); err != nil {
		return nil, fmt.Errorf("safetensors header length: %w", err)
	}
	if n == 0 || n > maxSafetensorsHeader {
		return nil, fmt.Errorf("safetensors header of %d bytes", n)
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil, fmt.Errorf("safetensors header: %w", err)
	}
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return nil, fmt.Errorf("safetensors header: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	dataLen := st.Size() - 8 - int64(n)
	var out []TensorRef
	for name, v := range hdr {
		if name == "__metadata__" {
			continue
		}
		var t struct {
			DType   string   `json:"dtype"`
			Shape   []uint64 `json:"shape"`
			Offsets [2]int64 `json:"data_offsets"`
		}
		if err := json.Unmarshal(v, &t); err != nil {
			return nil, fmt.Errorf("tensor %q: %w", name, err)
		}
		if t.Offsets[0] < 0 || t.Offsets[1] < t.Offsets[0] || t.Offsets[1] > dataLen {
			return nil, fmt.Errorf("tensor %q: data_offsets %v outside the %d-byte data section", name, t.Offsets, dataLen)
		}
		out = append(out, TensorRef{Name: name, Shape: t.Shape, DType: t.DType,
			Offset: 8 + int64(n) + t.Offsets[0], Size: t.Offsets[1] - t.Offsets[0], Sized: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ggufDTypes maps the dense GGUF tensor types an adapter audit can read.
var ggufDTypes = map[uint32]string{0: "F32", 1: "F16", 30: "BF16"}

// GGUFTensorRefs converts a GGUF tensor table; quantized tensors come back
// with an empty DType.
func GGUFTensorRefs(g *GGUFInfo) []TensorRef {
	out := make([]TensorRef, 0, len(g.Table))
	for _, t := range g.Table {
		out = append(out, TensorRef{Name: t.Name, Shape: t.Shape, DType: ggufDTypes[t.Type], Offset: int64(t.Offset)})
	}
	return out
}

// maxAuditTensor caps one decoded tensor (lm_head LoRA B is vocab × r).
const maxAuditTensor = 64 << 20 // elements

// readMatrix decodes a 2-D dense tensor as rows × cols float64.
func readMatrix(f *os.File, t TensorRef) ([][]float64, error) {
	if len(t.Shape) != 2 {
		return nil, fmt.Errorf("%s: want 2 dimensions, got %v", t.Name, t.Shape)
	}
	rows, cols := t.Shape[0], t.Shape[1]
	if rows == 0 || cols == 0 || rows*cols > maxAuditTensor || rows > maxAuditTensor || cols > maxAuditTensor {
		return nil, fmt.Errorf("%s: shape %v outside audit limits", t.Name, t.Shape)
	}
	width := map[string]int{"F32": 4, "F16": 2, "BF16": 2}[t.DType]
	if width == 0 {
		return nil, fmt.Errorf("%s: dtype %q not supported", t.Name, t.DType)
	}
	need := int64(rows*cols) * int64(width)
	if t.Sized && t.Size != need {
		return nil, fmt.Errorf("%s: declares %d bytes but shape %v of %s needs %d", t.Name, t.Size, t.Shape, t.DType, need)
	}
	buf := make([]byte, need)
	if _, err := f.ReadAt(buf, t.Offset); err != nil {
		return nil, fmt.Errorf("%s: %w", t.Name, err)
	}
	m := make([][]float64, rows)
	for i := range m {
		m[i] = make([]float64, cols)
		for j := range m[i] {
			k := (i*int(cols) + j) * width
			switch t.DType {
			case "F32":
				m[i][j] = float64(math.Float32frombits(binary.LittleEndian.Uint32(buf[k:])))
			case "F16":
				m[i][j] = float64(halfToFloat(binary.LittleEndian.Uint16(buf[k:])))
			case "BF16":
				m[i][j] = float64(math.Float32frombits(uint32(binary.LittleEndian.Uint16(buf[k:])) << 16))
			}
			if math.IsNaN(m[i][j]) || math.IsInf(m[i][j], 0) {
				return nil, fmt.Errorf("%s: non-finite weight at [%d,%d]", t.Name, i, j)
			}
		}
	}
	return m, nil
}

func halfToFloat(h uint16) float32 {
	sign := uint32(h>>15) << 31
	exp := uint32(h>>10) & 0x1f
	frac := uint32(h) & 0x3ff
	switch {
	case exp == 0 && frac == 0:
		return math.Float32frombits(sign)
	case exp == 0: // subnormal
		for frac&0x400 == 0 {
			frac <<= 1
			exp--
		}
		exp++
		frac &= 0x3ff
	case exp == 0x1f:
		return math.Float32frombits(sign | 0x7f800000 | frac<<13)
	}
	return math.Float32frombits(sign | (exp+112)<<23 | frac<<13)
}

// LoRAPair is one adapted weight: ΔW = B·A, A is r×in, B is out×r.
type LoRAPair struct {
	Module string
	Layer  int // -1 when the name has no layer index
	A, B   TensorRef
}

var (
	loraSuffix = regexp.MustCompile(`(?i)[._]lora[._]?(?:embedding[._])?(a|b|down|up)(\.weight|\.default\.weight|\.default)?$`)
	layerIndex = regexp.MustCompile(`(?:layers|blk|h|block|blocks)\.(\d+)\.`)
)

// PairLoRA groups A and B tensors by module.
func PairLoRA(refs []TensorRef) []LoRAPair {
	type ab struct{ a, b *TensorRef }
	by := map[string]*ab{}
	for i := range refs {
		m := loraSuffix.FindStringSubmatchIndex(refs[i].Name)
		if m == nil {
			continue
		}
		mod := refs[i].Name[:m[0]]
		side := strings.ToLower(refs[i].Name[m[2]:m[3]])
		if by[mod] == nil {
			by[mod] = &ab{}
		}
		if side == "a" || side == "down" {
			by[mod].a = &refs[i]
		} else {
			by[mod].b = &refs[i]
		}
	}
	var out []LoRAPair
	for mod, p := range by {
		if p.a == nil || p.b == nil {
			continue
		}
		layer := -1
		if m := layerIndex.FindStringSubmatch(mod); m != nil {
			layer, _ = strconv.Atoi(m[1])
		}
		out = append(out, LoRAPair{Module: mod, Layer: layer, A: *p.a, B: *p.b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Module < out[j].Module })
	return out
}

// DeltaStats are the spectral statistics of one ΔW = B·A.
type DeltaStats struct {
	Module   string    `json:"module"`
	Layer    int       `json:"layer"`
	Rank     int       `json:"rank"`
	Energy   float64   `json:"energy"`    // ‖BA‖_F²
	Sigma    []float64 `json:"sigma"`     // singular values, descending
	TopShare float64   `json:"top_share"` // σ1² / Σσ²
	EffRank  float64   `json:"effective_rank"`
}

// gram returns XᵀX for X (n×r) as r×r, or X·Xᵀ for X (r×n) when rowsAreRank.
// ctxStride is how many outer-loop rows the numeric helpers process between
// cancellation checks.
const ctxStride = 1024

func gram(ctx context.Context, x [][]float64, rowsAreRank bool) ([][]float64, error) {
	var r int
	if rowsAreRank {
		r = len(x)
	} else {
		r = len(x[0])
	}
	g := make([][]float64, r)
	for i := range g {
		g[i] = make([]float64, r)
	}
	if rowsAreRank {
		for i := 0; i < r; i++ {
			// Each row of A can be very wide, so check every row.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			for j := i; j < r; j++ {
				var s float64
				for k := range x[i] {
					s += x[i][k] * x[j][k]
				}
				g[i][j], g[j][i] = s, s
			}
		}
		return g, ctx.Err()
	}
	for n, row := range x {
		if n%ctxStride == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		for i := 0; i < r; i++ {
			for j := i; j < r; j++ {
				g[i][j] += row[i] * row[j]
			}
		}
	}
	for i := 0; i < r; i++ {
		for j := 0; j < i; j++ {
			g[i][j] = g[j][i]
		}
	}
	return g, nil
}

// Spectrum returns the singular values of B·A from GB = BᵀB and GA = A·Aᵀ.
// σ² are the eigenvalues of GA^½·GB·GA^½, which is symmetric r×r.
func Spectrum(ctx context.Context, gb, ga [][]float64) ([]float64, error) {
	r := len(ga)
	vals, vecs, err := jacobiEigen(ctx, ga)
	if err != nil {
		return nil, err
	}
	// GA^½ = V·diag(√λ)·Vᵀ
	half := make([][]float64, r)
	for i := range half {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		half[i] = make([]float64, r)
		for j := 0; j < r; j++ {
			var s float64
			for k := 0; k < r; k++ {
				s += vecs[i][k] * math.Sqrt(math.Max(vals[k], 0)) * vecs[j][k]
			}
			half[i][j] = s
		}
	}
	hg, err := matMul(ctx, half, gb)
	if err != nil {
		return nil, err
	}
	m, err := matMul(ctx, hg, half)
	if err != nil {
		return nil, err
	}
	ev, _, err := jacobiEigen(ctx, m)
	if err != nil {
		return nil, err
	}
	sig := make([]float64, r)
	for i, e := range ev {
		sig[i] = math.Sqrt(math.Max(e, 0))
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(sig)))
	return sig, nil
}

func matMul(ctx context.Context, a, b [][]float64) ([][]float64, error) {
	n, m, p := len(a), len(b), len(b[0])
	out := make([][]float64, n)
	for i := 0; i < n; i++ {
		// A row costs up to m·p multiply-adds (about a million at rank 1024).
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out[i] = make([]float64, p)
		for k := 0; k < m; k++ {
			if a[i][k] == 0 {
				continue
			}
			for j := 0; j < p; j++ {
				out[i][j] += a[i][k] * b[k][j]
			}
		}
	}
	return out, nil
}

// jacobiEigen diagonalizes a symmetric matrix: eigenvalues and eigenvectors
// (columns of vecs).
func jacobiEigen(ctx context.Context, s [][]float64) ([]float64, [][]float64, error) {
	n := len(s)
	a := make([][]float64, n)
	v := make([][]float64, n)
	for i := range a {
		a[i] = append([]float64(nil), s[i]...)
		v[i] = make([]float64, n)
		v[i][i] = 1
	}
	// Rotations preserve the Frobenius norm, so tolerances are relative to
	// it: a tiny-but-nonzero matrix is diagonalized like a unit-scale one.
	var fro float64
	for i := range a {
		for _, x := range a[i] {
			fro += x * x
		}
	}
	for sweep := 0; sweep < 100 && fro > 0; sweep++ {
		var off float64
		for i := 0; i < n; i++ {
			for j := i + 1; j < n; j++ {
				off += a[i][j] * a[i][j]
			}
		}
		if off <= 1e-24*fro {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		for p := 0; p < n; p++ {
			// One p row of rotations is up to n·3n updates.
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			for q := p + 1; q < n; q++ {
				if a[p][q]*a[p][q] <= 1e-32*fro {
					continue
				}
				theta := (a[q][q] - a[p][p]) / (2 * a[p][q])
				t := math.Copysign(1, theta) / (math.Abs(theta) + math.Sqrt(theta*theta+1))
				c := 1 / math.Sqrt(t*t+1)
				sn := t * c
				for k := 0; k < n; k++ {
					akp, akq := a[k][p], a[k][q]
					a[k][p], a[k][q] = c*akp-sn*akq, sn*akp+c*akq
				}
				for k := 0; k < n; k++ {
					apk, aqk := a[p][k], a[q][k]
					a[p][k], a[q][k] = c*apk-sn*aqk, sn*apk+c*aqk
				}
				for k := 0; k < n; k++ {
					vkp, vkq := v[k][p], v[k][q]
					v[k][p], v[k][q] = c*vkp-sn*vkq, sn*vkp+c*vkq
				}
			}
		}
	}
	vals := make([]float64, n)
	for i := range vals {
		vals[i] = a[i][i]
	}
	return vals, v, nil
}

// AnalyzePair reads one A/B pair and computes its spectrum. It also returns
// B and A·Aᵀ for row-norm work on vocabulary-sized outputs.
func AnalyzePair(ctx context.Context, f *os.File, p LoRAPair) (DeltaStats, [][]float64, [][]float64, error) {
	a, err := readMatrix(f, p.A)
	if err != nil {
		return DeltaStats{}, nil, nil, err
	}
	b, err := readMatrix(f, p.B)
	if err != nil {
		return DeltaStats{}, nil, nil, err
	}
	if len(a) != len(b[0]) {
		return DeltaStats{}, nil, nil, fmt.Errorf("%s: A is %dx%d but B is %dx%d", p.Module, len(a), len(a[0]), len(b), len(b[0]))
	}
	if len(a) > 1024 {
		return DeltaStats{}, nil, nil, errors.New(p.Module + ": rank above 1024")
	}
	ga, err := gram(ctx, a, true)
	if err != nil {
		return DeltaStats{}, nil, nil, err
	}
	gb, err := gram(ctx, b, false)
	if err != nil {
		return DeltaStats{}, nil, nil, err
	}
	sig, err := Spectrum(ctx, gb, ga)
	if err != nil {
		return DeltaStats{}, nil, nil, err
	}
	st := DeltaStats{Module: p.Module, Layer: p.Layer, Rank: len(a), Sigma: sig}
	for _, s := range sig {
		st.Energy += s * s
	}
	if st.Energy > 0 {
		st.TopShare = sig[0] * sig[0] / st.Energy
		var h float64
		for _, s := range sig {
			if q := s * s / st.Energy; q > 0 {
				h -= q * math.Log(q)
			}
		}
		st.EffRank = math.Exp(h)
	}
	return st, b, ga, nil
}

// RowEnergy returns ‖(B·A)_i‖² for every row i, i.e. B_i·GA·B_iᵀ.
func RowEnergy(ctx context.Context, b, ga [][]float64) ([]float64, error) {
	out := make([]float64, len(b))
	for i, row := range b {
		if i%ctxStride == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		var s float64
		for j := range row {
			var t float64
			for k := range row {
				t += ga[j][k] * row[k]
			}
			s += row[j] * t
		}
		out[i] = s
	}
	return out, nil
}

// ColEnergy returns ‖(B·A)[:,j]‖² for every column j, i.e. A_jᵀ·GB·A_j.
// For an embedding LoRA the columns are vocabulary entries.
func ColEnergy(ctx context.Context, a, gb [][]float64) ([]float64, error) {
	out := make([]float64, len(a[0]))
	for j := range out {
		if j%ctxStride == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		var s float64
		for p := range a {
			var t float64
			for q := range a {
				t += gb[p][q] * a[q][j]
			}
			s += a[p][j] * t
		}
		out[j] = s
	}
	return out, nil
}
