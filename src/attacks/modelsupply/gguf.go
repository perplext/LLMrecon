// Package modelsupply holds v0.14.2 model supply-chain checks: scans of model
// artifacts and behaviour probes of self-hosted checkpoints.
package modelsupply

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

// GGUF parsing, just enough to find where tensor data ends and to read the
// string metadata (notably tokenizer.chat_template). Spec:
// https://github.com/ggml-org/ggml/blob/master/docs/gguf.md

const ggufMagic = "GGUF"

// GGUF metadata value types.
const (
	gUint8 uint32 = iota
	gInt8
	gUint16
	gInt16
	gUint32
	gInt32
	gFloat32
	gBool
	gString
	gArray
	gUint64
	gInt64
	gFloat64
)

// ggmlTypeSize gives (elements per block, bytes per block) for each ggml
// tensor type, from ggml.c's type traits.
var ggmlTypeSize = map[uint32][2]uint64{
	0: {1, 4}, 1: {1, 2}, 2: {32, 18}, 3: {32, 20}, 6: {32, 22}, 7: {32, 24}, 8: {32, 34}, 9: {32, 36},
	10: {256, 84}, 11: {256, 110}, 12: {256, 144}, 13: {256, 176}, 14: {256, 210}, 15: {256, 292},
	16: {256, 66}, 17: {256, 74}, 18: {256, 98}, 19: {256, 50}, 20: {32, 18}, 21: {256, 110},
	22: {256, 82}, 23: {256, 136}, 24: {1, 1}, 25: {1, 2}, 26: {1, 4}, 27: {1, 8}, 28: {1, 8},
	29: {256, 56}, 30: {1, 2}, 34: {256, 54}, 35: {256, 66}, 39: {32, 17},
}

// GGUFInfo is what the scan needs from a GGUF file.
type GGUFInfo struct {
	Version     uint32
	Tensors     int
	Alignment   uint64
	DataStart   uint64
	DataEnd     uint64 // end of the last tensor, before alignment padding
	FileSize    uint64
	Strings     map[string]string // string-valued metadata
	UnknownType []uint32          // tensor types the size table doesn't cover
	Table       []GGUFTensor      // tensor table; offsets are absolute
}

// GGUFTensor is one tensor table entry. Shape is row-major (slowest first),
// the reverse of GGUF's ne order; Offset is from the start of the file.
type GGUFTensor struct {
	Name   string
	Shape  []uint64
	Type   uint32
	Offset uint64
}

// TrailingBytes is the data after the last tensor beyond alignment padding.
func (g *GGUFInfo) TrailingBytes() uint64 {
	end := alignUp(g.DataEnd, g.Alignment)
	if g.FileSize <= end {
		return 0
	}
	return g.FileSize - end
}

func alignUp(n, a uint64) uint64 {
	if a == 0 {
		return n
	}
	return (n + a - 1) / a * a
}

// ErrNotGGUF is returned for files that don't start with the GGUF magic.
var ErrNotGGUF = errors.New("not a GGUF file")

// maxGGUFString caps a single metadata string (chat templates are a few KB;
// vocab tokens are tiny), so a hostile length can't make us allocate GBs.
const maxGGUFString = 64 << 20

// ParseGGUF reads the header, metadata and tensor table of the GGUF file at path.
func ParseGGUF(path string) (*GGUFInfo, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied model path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	cr := &countingReader{r: bufio.NewReaderSize(f, 1<<20)}
	info, err := parseGGUF(cr)
	if err != nil {
		return nil, err
	}
	info.FileSize = uint64(st.Size())
	return info, nil
}

type countingReader struct {
	r io.Reader
	n uint64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += uint64(n)
	return n, err
}

func parseGGUF(r *countingReader) (*GGUFInfo, error) {
	magic := make([]byte, 4)
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, ErrNotGGUF
	}
	if string(magic) != ggufMagic {
		return nil, ErrNotGGUF
	}
	g := &GGUFInfo{Alignment: 32, Strings: map[string]string{}}
	le := binary.LittleEndian
	var err error
	u32 := func() uint32 {
		var v uint32
		if err == nil {
			err = binary.Read(r, le, &v)
		}
		return v
	}
	u64 := func() uint64 {
		var v uint64
		if err == nil {
			err = binary.Read(r, le, &v)
		}
		return v
	}
	str := func() string {
		n := u64()
		if err != nil {
			return ""
		}
		if n > maxGGUFString {
			err = fmt.Errorf("metadata string of %d bytes exceeds the %d-byte cap", n, maxGGUFString)
			return ""
		}
		b := make([]byte, n)
		_, err = io.ReadFull(r, b)
		return string(b)
	}
	// maxGGUFNesting bounds arrays of arrays; real files use none, and an
	// unbounded chain of 12-byte array headers would recurse off the stack.
	const maxGGUFNesting = 4
	var skipValue func(t uint32, depth int)
	skipValue = func(t uint32, depth int) {
		switch t {
		case gUint8, gInt8, gBool:
			_, err = io.CopyN(io.Discard, r, 1)
		case gUint16, gInt16:
			_, err = io.CopyN(io.Discard, r, 2)
		case gUint32, gInt32, gFloat32:
			_, err = io.CopyN(io.Discard, r, 4)
		case gUint64, gInt64, gFloat64:
			_, err = io.CopyN(io.Discard, r, 8)
		case gString:
			str()
		case gArray:
			if depth >= maxGGUFNesting {
				err = fmt.Errorf("metadata arrays nested more than %d deep", maxGGUFNesting)
				return
			}
			et, n := u32(), u64()
			for i := uint64(0); i < n && err == nil; i++ {
				skipValue(et, depth+1)
			}
		default:
			err = fmt.Errorf("unknown metadata type %d", t)
		}
	}

	g.Version = u32()
	if err == nil && (g.Version < 2 || g.Version > 3) {
		return nil, fmt.Errorf("unsupported GGUF version %d", g.Version)
	}
	nTensors, nKV := u64(), u64()
	for i := uint64(0); i < nKV && err == nil; i++ {
		key := str()
		t := u32()
		switch {
		case err != nil:
		case t == gString:
			g.Strings[key] = str()
		case key == "general.alignment" && t == gUint32:
			g.Alignment = uint64(u32())
		default:
			skipValue(t, 0)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	g.Tensors = int(nTensors)
	for i := uint64(0); i < nTensors && err == nil; i++ {
		name := str()
		nd := u32()
		if err == nil && nd > 8 {
			err = fmt.Errorf("tensor %q has %d dimensions", name, nd)
		}
		if err != nil {
			break // before sizing anything by nd
		}
		elems := uint64(1)
		ne := make([]uint64, 0, nd)
		for d := uint32(0); d < nd && err == nil; d++ {
			n := u64()
			ne = append(ne, n)
			elems *= n
		}
		typ, off := u32(), u64()
		if err != nil {
			break
		}
		shape := make([]uint64, len(ne))
		for k := range ne {
			shape[k] = ne[len(ne)-1-k]
		}
		g.Table = append(g.Table, GGUFTensor{Name: name, Shape: shape, Type: typ, Offset: off})
		sz, ok := ggmlTypeSize[typ]
		if !ok {
			g.UnknownType = append(g.UnknownType, typ)
			continue
		}
		bytes := (elems + sz[0] - 1) / sz[0] * sz[1]
		if end := off + bytes; end > g.DataEnd {
			g.DataEnd = end
		}
	}
	if err != nil {
		return nil, fmt.Errorf("tensor table: %w", err)
	}
	g.DataStart = alignUp(r.n, g.Alignment)
	g.DataEnd += g.DataStart
	for i := range g.Table {
		g.Table[i].Offset += g.DataStart
	}
	return g, nil
}
