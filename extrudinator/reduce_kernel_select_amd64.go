//go:build amd64

// reduce_kernel_select_amd64.go - picks the pairwise reduce kernel at init,
// and lets tests and benchmarks override it.

package extrudinator

import (
	"fmt"

	"golang.org/x/sys/cpu"
)

// x86Features is the part of the CPU feature set the reduce dispatch looks at.
type x86Features struct {
	AVX512 bool // AVX512F + VL + BW, see canReduceAVX512
	SHANI  bool // SHA extensions + SSSE3 + SSE4.1, see hasSHANI
	AVX2   bool
}

func cpuFeatures() x86Features {
	return x86Features{
		AVX512: canReduceAVX512(),
		SHANI:  hasSHANI,
		AVX2:   cpu.X86.HasAVX2,
	}
}

// defaultReduceKernel names the kernel PairwiseReduceBuffer uses on a CPU
// with features f.
//
// SHA-NI comes ahead of AVX2: on a Zen 2 EPYC 7702P and on a Zen 3 EPYC 7713P
// under production load, BenchmarkCommP ran 1.4x to 2.3x faster with shani-x4
// than with the AVX2 kernel, and the gap widened when the SMT sibling was
// busy. AVX-512 CPUs keep the x16 kernel; it has not yet been measured
// against SHA-NI on a CPU that has both.
func defaultReduceKernel(f x86Features) string {
	switch {
	case f.AVX512:
		return "avx512"
	case f.SHANI:
		return "shani-x4"
	case f.AVX2:
		return "avx2"
	default:
		return "scalar"
	}
}

// defaultKernel is the kernel chosen for this CPU at init.
var defaultKernel = defaultReduceKernel(cpuFeatures())

func init() {
	f, err := reduceFunc(defaultKernel)
	if err != nil {
		panic(err)
	}
	simdReduceFunc = f
}

// reduceFunc returns the kernel behind name, or nil for "scalar".
func reduceFunc(name string) (func([]byte, int, int), error) {
	switch name {
	case "default":
		return reduceFunc(defaultKernel)
	case "scalar":
		return nil, nil
	case "avx512":
		if !canReduceAVX512() {
			return nil, fmt.Errorf("extrudinator: avx512 kernel not supported on this CPU")
		}
		return func(buf []byte, byteLen, outPairCount int) {
			pairwiseReduceBufferX16Soa(&buf[0], byteLen, outPairCount)
		}, nil
	case "avx2":
		if !cpu.X86.HasAVX2 {
			return nil, fmt.Errorf("extrudinator: avx2 kernel not supported on this CPU")
		}
		return func(buf []byte, byteLen, outPairCount int) {
			pairwiseReduceBufferX8Avx2(&buf[0], byteLen, outPairCount)
		}, nil
	case "shani-x1", "shani-x2", "shani-x4":
		if !hasSHANI {
			return nil, fmt.Errorf("extrudinator: SHA-NI not supported on this CPU")
		}
		lanes := map[string]int{"shani-x1": 1, "shani-x2": 2, "shani-x4": 4}[name]
		return func(buf []byte, byteLen, outPairCount int) {
			pairwiseReduceShani(buf, byteLen, outPairCount, lanes)
		}, nil
	default:
		return nil, fmt.Errorf("extrudinator: unknown reduce kernel %q", name)
	}
}

// ReduceKernels lists the kernel names SetReduceKernel accepts on this CPU.
// "scalar" disables the SIMD kernel, so callers take their per-pair path.
func ReduceKernels() []string {
	names := []string{"default", "scalar"}
	if canReduceAVX512() {
		names = append(names, "avx512")
	}
	if cpu.X86.HasAVX2 {
		names = append(names, "avx2")
	}
	if hasSHANI {
		names = append(names, "shani-x1", "shani-x2", "shani-x4")
	}
	return names
}

// SetReduceKernel swaps the kernel behind PairwiseReduceBuffer and
// HasSIMDReduce. For tests and benchmarks only: it is not safe to call while
// any hashing is in flight. The returned func restores the previous kernel.
func SetReduceKernel(name string) (restore func(), err error) {
	f, err := reduceFunc(name)
	if err != nil {
		return nil, err
	}
	prev := simdReduceFunc
	simdReduceFunc = f
	return func() { simdReduceFunc = prev }, nil
}
