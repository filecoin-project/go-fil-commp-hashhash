package extrudinator

import "golang.org/x/sys/cpu"

// HasSIMDReduce true when the CPU has the SHA256 extensions.
// PairwiseReduceBuffer in reduce_p9_arm64.go calls
// the kernel directly rather than through simdReduceFunc.
func HasSIMDReduce() bool { return cpu.ARM64.HasSHA2 }
