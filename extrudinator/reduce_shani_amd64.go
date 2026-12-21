//go:build amd64

// reduce_shani_amd64.go - interleaved SHA-NI pairwise reduce
//
// Same contract as the AVX2/AVX-512 kernels (see reduce_p9_x8_amd64.go):
//
// input:  buf []byte - pairs of 32B hashes laid out as [L0|R0|L1|R1|...]
//                      byteLen = n_pairs * 64
// output: buf reduced in-place, results contiguous at buf[0..]
//         each hash truncated to 254 bits
// outPairCount: stop reducing when n_pairs <= this value
//               0 = full tree reduction to a single root
//
// Unlike the AVX kernels these need no scratch space past byteLen, and accept
// any pair count (not only powers of two).
//
// PairwiseReduceBuffer uses the 4-lane kernel on CPUs with SHA-NI and without
// AVX-512; see defaultReduceKernel in reduce_kernel_select_amd64.go.

package extrudinator

import "golang.org/x/sys/cpu"

// shaniHashPairsXn hashes nPairs consecutive 64B pairs from src into 32B
// results at dst (dst may equal src). nPairs must be a positive multiple of n.
//
//go:noescape
func shaniHashPairsX1(dst, src *byte, nPairs int)

//go:noescape
func shaniHashPairsX2(dst, src *byte, nPairs int)

//go:noescape
func shaniHashPairsX4(dst, src *byte, nPairs int)

func cpuidSHA() bool
func cpuidMaxLeaf() uint32

// x/sys/cpu does not expose the SHA extensions flag on x86, so read CPUID
// leaf 7 directly. The kernels also use SSSE3 (PSHUFB, PALIGNR) and SSE4.1
// (PBLENDW).
var hasSHANI = cpu.X86.HasSSSE3 && cpu.X86.HasSSE41 && cpuidMaxLeaf() >= 7 && cpuidSHA()

// shaniHashPairs hashes nPairs pairs with groups of `lanes` interleaved
// hashes, finishing a remainder with narrower groups.
func shaniHashPairs(buf []byte, nPairs, lanes int) {
	done := 0
	if lanes >= 4 && nPairs-done >= 4 {
		n := (nPairs - done) &^ 3
		shaniHashPairsX4(&buf[done*32], &buf[done*64], n)
		done += n
	}
	if lanes >= 2 && nPairs-done >= 2 {
		n := (nPairs - done) &^ 1
		shaniHashPairsX2(&buf[done*32], &buf[done*64], n)
		done += n
	}
	if nPairs-done > 0 {
		shaniHashPairsX1(&buf[done*32], &buf[done*64], nPairs-done)
	}
}

func pairwiseReduceShani(buf []byte, byteLen, outPairCount, lanes int) {
	if byteLen > len(buf) {
		panic("extrudinator: byteLen exceeds buffer length")
	}
	nPairs := byteLen / 64
	for nPairs > outPairCount && nPairs >= 1 {
		shaniHashPairs(buf, nPairs, lanes)
		nPairs /= 2
	}
}
