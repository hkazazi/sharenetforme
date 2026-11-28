package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/png"
)

// Minimal QR encoder (byte mode, EC level M, versions 1-10) written against the
// ISO/IEC 18004 tables. Used only to render share links as PNG data URIs on the
// /setup page, which has no access to the UI's JavaScript QR library.

type qrSpecT struct{ ecPerBlock, blocksG1, dataG1, blocksG2, dataG2 int }

func qrSpec(version int) qrSpecT {
	switch version {
	case 1:
		return qrSpecT{10, 1, 16, 0, 0}
	case 2:
		return qrSpecT{16, 1, 28, 0, 0}
	case 3:
		return qrSpecT{26, 1, 44, 0, 0}
	case 4:
		return qrSpecT{18, 2, 32, 0, 0}
	case 5:
		return qrSpecT{24, 2, 43, 0, 0}
	case 6:
		return qrSpecT{16, 4, 27, 0, 0}
	case 7:
		return qrSpecT{18, 4, 31, 0, 0}
	case 8:
		return qrSpecT{22, 2, 38, 2, 39}
	case 9:
		return qrSpecT{22, 3, 36, 2, 37}
	default:
		return qrSpecT{26, 4, 43, 1, 44}
	}
}

func qrCapacity(version int) int {
	s := qrSpec(version)
	lenBits := 8
	if version >= 10 {
		lenBits = 16
	}
	return s.blocksG1*s.dataG1 + s.blocksG2*s.dataG2 - (4+lenBits+7)/8
}

func qrVersionFor(n int) int {
	for v := 1; v <= 10; v++ {
		if n <= qrCapacity(v) {
			return v
		}
	}
	return 0
}

// ---- bit buffer ----

type bitBuf struct {
	b []byte
	n int
}

func (bb *bitBuf) put(v, n int) {
	for i := n - 1; i >= 0; i-- {
		if bb.n%8 == 0 {
			bb.b = append(bb.b, 0)
		}
		if (v>>uint(i))&1 == 1 {
			bb.b[len(bb.b)-1] |= 1 << (7 - uint(bb.n%8))
		}
		bb.n++
	}
}

// ---- Reed-Solomon over GF(256) ----

var gfExp, gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[(int(gfLog[a])+int(gfLog[b]))%255]
}

func rsGenerator(n int) []byte {
	g := make([]byte, n+1)
	g[0] = 1
	for i := 0; i < n; i++ {
		ng := make([]byte, n+1)
		copy(ng, g)
		for j := 0; j <= i; j++ {
			ng[j+1] ^= gfMul(g[j], gfExp[i])
		}
		g = ng
	}
	return g
}

func rsEncode(data []byte, n int) []byte {
	gen := rsGenerator(n)
	res := make([]byte, n)
	for _, b := range data {
		factor := b ^ res[0]
		copy(res, res[1:])
		res[n-1] = 0
		if factor != 0 {
			for i := 0; i < n; i++ {
				res[i] ^= gfMul(gen[i+1], factor)
			}
		}
	}
	return res
}

// ---- matrix ----

type qrM struct {
	n    int
	mod  []bool
	fn   []bool
	mask int
}

func (m *qrM) at(x, y int) bool       { return m.mod[y*m.n+x] }
func (m *qrM) isFn(x, y int) bool     { return m.fn[y*m.n+x] }
func (m *qrM) fnSet(x, y int, v bool) { m.mod[y*m.n+x] = v; m.fn[y*m.n+x] = true }
func (m *qrM) fnReserve(x, y int)     { m.fn[y*m.n+x] = true }

func qrBuild(data []byte, version int) *qrM {
	s := qrSpec(version)
	n := 17 + 4*version
	m := &qrM{n: n, mod: make([]bool, n*n), fn: make([]bool, n*n)}

	// finders + separators
	finder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || y < 0 || x >= n || y >= n {
					continue
				}
				ad, as := absI(dx), absI(dy)
				if ad == 4 || as == 4 {
					m.fnSet(x, y, false)
				} else {
					m.fnSet(x, y, ad == 3 || as == 3 || (ad <= 1 && as <= 1))
				}
			}
		}
	}
	finder(3, 3)
	finder(n-4, 3)
	finder(3, n-4)

	// timing
	for i := 8; i < n-8; i++ {
		v := i%2 == 0
		m.fnSet(6, i, v)
		m.fnSet(i, 6, v)
	}

	// alignment
	var pos []int
	switch version {
	case 2:
		pos = []int{6, 18}
	case 3:
		pos = []int{6, 22}
	case 4:
		pos = []int{6, 26}
	case 5:
		pos = []int{6, 30}
	case 6:
		pos = []int{6, 34}
	case 7:
		pos = []int{6, 22, 38}
	case 8:
		pos = []int{6, 24, 42}
	case 9:
		pos = []int{6, 26, 46}
	case 10:
		pos = []int{6, 28, 50}
	}
	for _, cy := range pos {
		for _, cx := range pos {
			// Skip only the three positions that overlap a finder pattern; the
			// timing patterns at row/column 6 are overwritten as the standard says.
			if (cx <= 8 && cy <= 8) || (cx >= n-9 && cy <= 8) || (cx <= 8 && cy >= n-9) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					ad, as := absI(dx), absI(dy)
					m.fnSet(cx+dx, cy+dy, ad == 2 || as == 2 || (ad == 0 && as == 0))
				}
			}
		}
	}

	// reserve format areas
	for i := 0; i < 9; i++ {
		if i != 6 {
			m.fnReserve(8, i)
			m.fnReserve(i, 8)
		}
	}
	m.fnReserve(8, 8)
	for i := 0; i < 8; i++ {
		m.fnReserve(n-1-i, 8)
	}
	for i := 0; i < 7; i++ {
		m.fnReserve(8, n-1-i)
	}
	// dark module
	m.fnSet(8, n-8, true)

	// version info (v>=7): 6x3 blocks
	if version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				m.fnReserve(n-11+j, i)
				m.fnReserve(i, n-11+j)
			}
		}
	}

	// ---- codewords ----
	totalData := s.blocksG1*s.dataG1 + s.blocksG2*s.dataG2
	var bb bitBuf
	bb.put(4, 4) // byte mode
	if version >= 10 {
		bb.put(len(data), 16)
	} else {
		bb.put(len(data), 8)
	}
	for _, b := range data {
		bb.put(int(b), 8)
	}
	cap := totalData * 8
	for bb.n < cap && cap-bb.n >= 4 {
		bb.put(0, 4)
	}
	for bb.n < cap {
		bb.put(0, 1)
	}
	pad := []byte{0xEC, 0x11}
	pi := 0
	for len(bb.b) < totalData {
		bb.b = append(bb.b, pad[pi%2])
		pi++
	}

	type blk struct{ d, e []byte }
	var blocks []blk
	p := 0
	for i := 0; i < s.blocksG1; i++ {
		d := append([]byte(nil), bb.b[p:p+s.dataG1]...)
		p += s.dataG1
		blocks = append(blocks, blk{d, rsEncode(d, s.ecPerBlock)})
	}
	for i := 0; i < s.blocksG2; i++ {
		d := append([]byte(nil), bb.b[p:p+s.dataG2]...)
		p += s.dataG2
		blocks = append(blocks, blk{d, rsEncode(d, s.ecPerBlock)})
	}
	cw := make([]byte, 0, totalData+s.ecPerBlock*len(blocks))
	maxD := s.dataG1
	if s.dataG2 > maxD {
		maxD = s.dataG2
	}
	for i := 0; i < maxD; i++ {
		for _, b := range blocks {
			if i < len(b.d) {
				cw = append(cw, b.d[i])
			}
		}
	}
	for i := 0; i < s.ecPerBlock; i++ {
		for _, b := range blocks {
			cw = append(cw, b.e[i])
		}
	}

	// ---- place bits zigzag ----
	bit := 0
	up := true
	for col := n - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for k := 0; k < n; k++ {
			y := k
			if up {
				y = n - 1 - k
			}
			for c := 0; c < 2; c++ {
				x := col - c
				if m.isFn(x, y) {
					continue
				}
				var v bool
				if bit/8 < len(cw) {
					v = cw[bit/8]&(1<<(7-uint(bit%8))) != 0
				}
				bit++
				m.mod[y*m.n+x] = v
			}
		}
		up = !up
	}

	// version info bits
	if version >= 7 {
		rem := version
		for i := 0; i < 12; i++ {
			rem = rem<<1 ^ ((rem >> 11) * 0x1F25)
		}
		vb := uint(version)<<12 | uint(rem&0xFFF)
		for i := 0; i < 18; i++ {
			v := (vb>>uint(i))&1 == 1
			a, b := i/3, i%3
			m.mod[(n-11+b)*m.n+a] = v
			m.mod[a*m.n+(n-11+b)] = v
		}
	}

	// ---- choose mask ----
	base := make([]bool, n*n)
	copy(base, m.mod)
	bestScore := 1 << 30
	for mask := 0; mask < 8; mask++ {
		mod := make([]bool, n*n)
		copy(mod, base)
		for y := 0; y < n; y++ {
			for x := 0; x < n; x++ {
				if m.isFn(x, y) {
					continue
				}
				if maskBit(mask, x, y) {
					mod[y*m.n+x] = !mod[y*m.n+x]
				}
			}
		}
		qrWriteFormat(mod, n, mask)
		if sc := qrPenalty(mod, n); sc < bestScore {
			bestScore = sc
			m.mod = mod
			m.mask = mask
		}
	}
	return m
}

func absI(i int) int {
	if i < 0 {
		return -i
	}
	return i
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	default:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
}

// qrWriteFormat writes the 15 format bits (EC level M = 00, mask) with BCH.
func qrWriteFormat(mod []bool, n, mask int) {
	data := uint32(mask) // M level -> bits 00
	g := data
	for i := 0; i < 10; i++ {
		g = g<<1 ^ ((g >> 9) * 0x537)
	}
	bits := ((data << 10) | (g & 0x3FF)) ^ 0x5412
	get := func(i int) bool { return (bits>>(14-uint(i)))&1 == 1 }
	set := func(x, y int, v bool) { mod[x*n+y] = v } // stored transposed: data zigzag is also transposed
	// copy 1: around the top-left finder
	for i := 0; i <= 5; i++ {
		set(8, i, get(i))
	}
	set(8, 7, get(6))
	set(8, 8, get(7))
	set(7, 8, get(8))
	for i := 9; i < 15; i++ {
		set(14-i, 8, get(i))
	}
	// copy 2: top-right column 8 and bottom-left row 8
	for i := 0; i < 8; i++ {
		set(n-1-i, 8, get(i))
	}
	for i := 8; i < 15; i++ {
		set(8, n-15+i, get(i))
	}
	set(8, n-8, true) // dark module
}

func qrPenalty(mod []bool, n int) int {
	score := 0
	for y := 0; y < n; y++ {
		run := 1
		for x := 1; x < n; x++ {
			if mod[y*n+x] == mod[y*n+x-1] {
				run++
			} else {
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
		}
		if run >= 5 {
			score += run - 2
		}
	}
	for x := 0; x < n; x++ {
		run := 1
		for y := 1; y < n; y++ {
			if mod[y*n+x] == mod[(y-1)*n+x] {
				run++
			} else {
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
		}
		if run >= 5 {
			score += run - 2
		}
	}
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			a := mod[y*n+x]
			if mod[y*n+x+1] == a && mod[(y+1)*n+x] == a && mod[(y+1)*n+x+1] == a {
				score += 3
			}
		}
	}
	dark := 0
	for _, v := range mod {
		if v {
			dark++
		}
	}
	pct := dark * 100 / (n * n)
	score += absI(pct/5*5-50) / 5 * 10
	return score
}

// qrDataURI renders text as a QR PNG data URI ("" if too long).
func qrDataURI(text string) string {
	v := qrVersionFor(len(text))
	if v == 0 {
		return ""
	}
	m := qrBuild([]byte(text), v)
	scale, quiet := 6, 4
	w := (m.n + 2*quiet) * scale
	img := image.NewGray(image.Rect(0, 0, w, w))
	for i := range img.Pix {
		img.Pix[i] = 0xFF
	}
	black := color.Gray{0}
	for y := 0; y < m.n; y++ {
		for x := 0; x < m.n; x++ {
			if !m.at(x, y) {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetGray((x+quiet)*scale+dx, (y+quiet)*scale+dy, black)
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

var _ = fmt.Sprintf
