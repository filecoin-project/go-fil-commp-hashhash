//go:build amd64

package extrudinator

import (
	"bytes"
	"math/rand"
	"testing"
)

// PairwiseReduceBuffer must match pairwiseReduceScalar for every documented
// input: power-of-two pair counts from 2, any outPairCount (0 reduces to one
// root), cap >= byteLen+512. Multi-level calls (outPairCount < nPairs/2) take
// the kernels' level loop, which production's one-level calls never reach.
func TestPairwiseReduceBufferMultiLevel(t *testing.T) {
	if !HasSIMDReduce() {
		t.Skip("no SIMD reduce kernel on this CPU")
	}
	const guard = 4096
	rng := rand.New(rand.NewSource(1))
	for log := 1; log <= 14; log++ {
		nPairs := 1 << log
		byteLen := nPairs * 64
		for _, out := range []int{0, 1, 2, 3, nPairs / 4, nPairs / 2, nPairs - 1} {
			if out >= nPairs {
				continue
			}
			in := make([]byte, byteLen)
			rng.Read(in)

			want := append([]byte(nil), in...)
			pairwiseReduceScalar(want, byteLen, out)

			got := make([]byte, byteLen+512+guard)
			copy(got, in)
			for i := byteLen + 512; i < len(got); i++ {
				got[i] = 0xA5
			}
			PairwiseReduceBuffer(got[:byteLen+512], byteLen, out)

			if n := resultBytes(nPairs, out); !bytes.Equal(got[:n], want[:n]) {
				t.Fatalf("pairs=%d out=%d: results differ from the scalar reduce", nPairs, out)
			}
			for i := byteLen + 512; i < len(got); i++ {
				if got[i] != 0xA5 {
					t.Fatalf("pairs=%d out=%d: wrote %d bytes past byteLen+512", nPairs, out, i-byteLen-512+1)
				}
			}
		}
	}
}

// resultBytes is the size of the result at the front of the buffer: levels
// are reduced while more than outPairCount pairs remain, down to one root.
func resultBytes(nPairs, outPairCount int) int {
	hashes := 2 * nPairs
	for n := nPairs; n > outPairCount && n >= 1; n /= 2 {
		hashes = n
	}
	return hashes * 32
}
