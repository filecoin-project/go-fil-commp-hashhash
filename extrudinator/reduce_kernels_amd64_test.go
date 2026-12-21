//go:build amd64

package extrudinator

import (
	"bytes"
	"crypto/sha256"
	"math/rand"
	"testing"
)

// kernels under test: every SIMD kernel this CPU supports.
func simdKernels(t testing.TB) []string {
	var names []string
	for _, n := range ReduceKernels() {
		if n != "default" && n != "scalar" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		t.Skip("no SIMD reduce kernel on this CPU")
	}
	return names
}

func useKernel(t testing.TB, name string) {
	restore, err := SetReduceKernel(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)
}

// resultHashes is how many 32B results the reduce leaves at the front of buf.
func resultHashes(nPairs, outPairCount int) int {
	hashes := 2 * nPairs
	for n := nPairs; n > outPairCount && n >= 1; n /= 2 {
		hashes = n
	}
	return hashes
}

// The default dispatch for every combination of the features it looks at.
func TestDefaultReduceKernel(t *testing.T) {
	for _, tc := range []struct {
		f    x86Features
		want string
	}{
		{x86Features{}, "scalar"},
		{x86Features{AVX2: true}, "avx2"},
		{x86Features{SHANI: true}, "shani-x4"},
		{x86Features{SHANI: true, AVX2: true}, "shani-x4"},
		{x86Features{AVX512: true}, "avx512"},
		{x86Features{AVX512: true, AVX2: true}, "avx512"},
		{x86Features{AVX512: true, SHANI: true}, "avx512"},
		{x86Features{AVX512: true, SHANI: true, AVX2: true}, "avx512"},
	} {
		if got := defaultReduceKernel(tc.f); got != tc.want {
			t.Errorf("%+v: got %s, want %s", tc.f, got, tc.want)
		}
	}
}

// A single known vector: SHA-256 of 64 zero bytes, truncated. Catches a
// kernel and the reference being wrong the same way.
func TestShaniKnownVector(t *testing.T) {
	if !hasSHANI {
		t.Skip("no SHA-NI")
	}
	want := sha256.Sum256(make([]byte, 64))
	want[31] &= 0x3f
	for _, lanes := range []int{1, 2, 4} {
		buf := make([]byte, 64*lanes)
		pairwiseReduceShani(buf, len(buf), lanes/2, lanes)
		for i := 0; i < lanes; i++ {
			if !bytes.Equal(buf[i*32:i*32+32], want[:]) {
				t.Fatalf("x%d lane %d: got %x want %x", lanes, i, buf[i*32:i*32+32], want)
			}
		}
	}
}

// Every kernel against the scalar reference, on random input, for 2^1..2^14
// pairs and a spread of outPairCount values.
func TestReduceKernelsMatchScalar(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, name := range simdKernels(t) {
		t.Run(name, func(t *testing.T) {
			useKernel(t, name)
			for log := 1; log <= 14; log++ {
				nPairs := 1 << log
				byteLen := nPairs * 64
				for _, out := range []int{0, 1, 2, 3, nPairs / 4, nPairs / 2, nPairs - 1} {
					if out < 0 || out >= nPairs {
						continue
					}
					in := make([]byte, byteLen)
					rng.Read(in)

					want := append([]byte(nil), in...)
					pairwiseReduceScalar(want, byteLen, out)

					// 512B of room past byteLen: the AVX kernels need it as scratch
					got := make([]byte, byteLen+512)
					copy(got, in)
					PairwiseReduceBuffer(got, byteLen, out)

					n := resultHashes(nPairs, out) * 32
					if !bytes.Equal(got[:n], want[:n]) {
						t.Fatalf("pairs=%d out=%d: results differ", nPairs, out)
					}
				}
			}
		})
	}
}

// The SHA-NI kernels accept any pair count and write nothing past byteLen;
// they also leave the whole buffer exactly as the scalar code does.
func TestShaniOddCountsAndBounds(t *testing.T) {
	if !hasSHANI {
		t.Skip("no SHA-NI")
	}
	rng := rand.New(rand.NewSource(2))
	for _, lanes := range []int{1, 2, 4} {
		for nPairs := 1; nPairs <= 37; nPairs++ {
			for _, out := range []int{0, 1, nPairs / 2} {
				if out >= nPairs && nPairs > 1 {
					continue
				}
				byteLen := nPairs * 64
				in := make([]byte, byteLen)
				rng.Read(in)
				want := append([]byte(nil), in...)
				pairwiseReduceScalar(want, byteLen, out)

				got := make([]byte, byteLen+64)
				copy(got, in)
				for i := byteLen; i < len(got); i++ {
					got[i] = 0xa5
				}
				pairwiseReduceShani(got, byteLen, out, lanes)
				if !bytes.Equal(got[:byteLen], want) {
					t.Fatalf("x%d pairs=%d out=%d: buffer differs from scalar", lanes, nPairs, out)
				}
				for i := byteLen; i < len(got); i++ {
					if got[i] != 0xa5 {
						t.Fatalf("x%d pairs=%d: wrote past byteLen at %d", lanes, nPairs, i)
					}
				}
			}
		}
	}
}

// One tree level over 4096 pairs (256 KiB in, 128 KiB out), as commp calls it.
// "scalar" is the per-pair sha256-simd loop.
func BenchmarkReduceKernel(b *testing.B) {
	const nPairs = 4096
	byteLen := nPairs * 64
	src := make([]byte, byteLen)
	rand.New(rand.NewSource(3)).Read(src)
	buf := make([]byte, byteLen+512)

	for _, name := range append([]string{"scalar"}, simdKernels(b)...) {
		b.Run(name, func(b *testing.B) {
			reduce := pairwiseReduceScalar
			if name != "scalar" {
				useKernel(b, name)
				reduce = PairwiseReduceBuffer
			}
			b.SetBytes(int64(byteLen))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				copy(buf, src)
				reduce(buf, byteLen, nPairs/2)
			}
		})
	}
}
