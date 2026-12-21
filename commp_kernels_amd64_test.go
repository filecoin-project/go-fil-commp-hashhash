//go:build amd64

package commp

import (
	"fmt"
	"os"
	"testing"

	"github.com/filecoin-project/go-fil-commp-hashhash/extrudinator"
)

// COMMP_REDUCE_KERNEL=<name> runs the whole test binary (BenchmarkCommP
// included) with that pairwise-reduce kernel instead of the production
// default. Names: see extrudinator.ReduceKernels.
func init() {
	if name := os.Getenv("COMMP_REDUCE_KERNEL"); name != "" {
		if _, err := extrudinator.SetReduceKernel(name); err != nil {
			panic(err)
		}
	}
}

// selectable kernels except "default", which duplicates one of the others
func reduceKernels() []string {
	var names []string
	for _, n := range extrudinator.ReduceKernels() {
		if n != "default" {
			names = append(names, n)
		}
	}
	return names
}

// perKernelMaxPayload caps the random-data fixtures TestCommPPerKernel runs
// with each kernel. Every slab commp hands the kernel is at most 32 KiB, so
// payloads up to 8 MiB already cover full slabs, short final slabs and the
// odd pair counts around each power of two; the larger fixtures only repeat
// those shapes. TestCommP runs all of them with the default kernel.
const perKernelMaxPayload = 8 << 20

// TestCommPPerKernel re-runs the fixture tests with each kernel forced. It is
// not parallel: the kernel is a package global, and top-level parallel tests
// only start after every sequential test has returned.
func TestCommPPerKernel(t *testing.T) {
	all, err := getTestCases("testdata/random.txt", true)
	if err != nil {
		t.Fatal(err)
	}
	var random []testCase
	for _, tc := range all {
		if tc.PayloadSize <= perKernelMaxPayload {
			random = append(random, tc)
		}
	}

	for _, name := range reduceKernels() {
		restore, err := extrudinator.SetReduceKernel(name)
		if err != nil {
			t.Fatal(err)
		}
		// t.Run returns once the parallel subtests inside have finished
		t.Run(name, func(t *testing.T) {
			t.Run("random", func(t *testing.T) { runRandomCases(t, random) })
			t.Run("zero", TestZero)
			t.Run("0xCC", Test0b11001100)
		})
		restore()
	}
}

func BenchmarkCommPPerKernel(b *testing.B) {
	for _, name := range reduceKernels() {
		b.Run(fmt.Sprintf("kernel=%s", name), func(b *testing.B) {
			restore, err := extrudinator.SetReduceKernel(name)
			if err != nil {
				b.Fatal(err)
			}
			defer restore()
			BenchmarkCommP(b)
		})
	}
}
