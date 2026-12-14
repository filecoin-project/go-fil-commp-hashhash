//go:build !amd64 && !arm64

package extrudinator

// no SIMD reduce on this arch, the caller keeps its Go loop
func HasSIMDReduce() bool { return false }

// never called here: HasSIMDReduce is false
func PairwiseReduceBuffer(buf []byte, byteLen, outPairCount int) {}

func ExtrudeQuads(buf []byte) { extrudeQuadsGo(buf) }
