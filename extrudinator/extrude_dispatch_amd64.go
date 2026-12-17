//go:build amd64

package extrudinator

import "golang.org/x/sys/cpu"

var extrudeFunc = pickExtrude()

// check SSSE3 presence, fallback to scalar impl
func pickExtrude() func([]byte) {
	if cpu.X86.HasSSSE3 {
		return ExtrudeQuadsSSE
	}
	return extrudeQuadsGo
}

func ExtrudeQuads(buf []byte) { extrudeFunc(buf) }
