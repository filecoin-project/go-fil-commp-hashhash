package commp

import (
	"bufio"
	"bytes"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	randmath "math/rand"
)

type testCase struct {
	PayloadSize int64
	PieceSize   uint64
	RawCommP    []byte
}

const benchSize = 31 << 20 // MiB

func BenchmarkCommP(b *testing.B) {
	// reuse both the calculator and reader in every loop
	// the source is rewound explicitly
	// the calc is reset implicitly on Digest()
	src := bytes.NewReader(make([]byte, benchSize))
	cp := &Calc{}

	b.ReportAllocs()
	b.ResetTimer()
	b.SetBytes(benchSize)
	for i := 0; i < b.N; i++ {
		if _, err := src.Seek(0, 0); err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(cp, src); err != nil {
			b.Fatal(err)
		}
		if _, _, err := cp.Digest(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCommP(t *testing.T) {
	t.Parallel()

	tests, err := getTestCases("testdata/random.txt", testing.Short())
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range tests {
		test := test
		t.Run(fmt.Sprintf("%d", test.PayloadSize), func(t *testing.T) {
			t.Parallel()
			pr, pw := io.Pipe()
			var randErr error
			go func() {
				defer pw.Close() //nolint:errcheck

				// This go-routine logic is the same as in
				// jbenet/go-random. It's copied here to allow doing
				// parallel tests, since that library uses a singleton seed
				// for the random source.
				//
				// Recall that go-random is used to deterministically generate
				// the data in Lotus or any other source of truth for these
				// tests. So it's important to have the same logic here for
				// deterministic data generation.
				rand := randmath.New(randmath.NewSource(1337))

				bufsize := int64(1024 * 1024 * 4)
				b := make([]byte, bufsize)

				count := test.PayloadSize
				for count > 0 {
					if bufsize > count {
						bufsize = count
						b = b[:bufsize]
					}

					var n uint32
					for i := int64(0); i < bufsize; {
						n = rand.Uint32()
						for j := 0; j < 4 && i < bufsize; j++ {
							b[i] = byte(n & 0xff)
							n >>= 8
							i++
						}
					}
					count = count - bufsize

					r := bytes.NewReader(b)
					_, err := io.Copy(pw, r)
					if err != nil {
						randErr = err
						return
					}
				}
			}()
			if err := verifyReaderSizeAndCommP(t, pr, test); err != nil {
				t.Fatal(err)
			}
			if randErr != nil {
				t.Fatal(err)
			}
		})
	}

}

type repeatedReader struct {
	b byte
}

func (rr *repeatedReader) Read(p []byte) (n int, err error) {
	for i := range p {
		p[i] = rr.b
	}
	return len(p), nil
}

func TestZero(t *testing.T) {
	t.Parallel()

	tests, err := getTestCases("testdata/zero.txt", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range tests {
		test := test
		t.Run(fmt.Sprintf("%d", test.PayloadSize), func(t *testing.T) {
			t.Parallel()
			r := io.LimitReader(&repeatedReader{b: 0x00}, test.PayloadSize)
			if err := verifyReaderSizeAndCommP(t, r, test); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func Test0b11001100(t *testing.T) {
	t.Parallel()

	tests, err := getTestCases("testdata/0xCC.txt", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range tests {
		test := test
		t.Run(fmt.Sprintf("%d", test.PayloadSize), func(t *testing.T) {
			t.Parallel()
			r := io.LimitReader(&repeatedReader{b: 0xCC}, test.PayloadSize)
			if err := verifyReaderSizeAndCommP(t, r, test); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func verifyReaderSizeAndCommP(t *testing.T, r io.Reader, test testCase) error {
	cp := &Calc{}

	readers := make([]io.Reader, 0, 5)
	// assorted readsizes stress-test
	// break up the reading into 127, 25%, 254, 33%, 25%, rest
	{
		remaining := test.PayloadSize

		if remaining >= 127 {
			readers = append(readers, io.LimitReader(r, 127))
			remaining -= 127
		}
		if frac := test.PayloadSize / 4; frac >= remaining {
			readers = append(readers, io.LimitReader(r, frac))
			remaining -= frac
		}
		if remaining >= 254 {
			readers = append(readers, io.LimitReader(r, 254))
			remaining -= 254
		}
		if frac := test.PayloadSize / 3; frac >= remaining {
			readers = append(readers, io.LimitReader(r, frac))
			remaining -= frac
		}
		if frac := test.PayloadSize / 4; frac >= remaining {
			readers = append(readers, io.LimitReader(r, frac))
			remaining -= frac
		}
		if remaining > 0 {
			readers = append(readers, r)
		}
	}

	if _, err := io.Copy(cp, io.MultiReader(readers...)); err != nil {
		t.Fatal(err)
	}
	rawCommP, paddedSize, err := cp.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if paddedSize != test.PieceSize {
		return fmt.Errorf("produced padded size %d doesn't match expected size %d", paddedSize, test.PieceSize)
	}
	if !bytes.Equal(rawCommP, test.RawCommP) {
		return fmt.Errorf("produced piececid 0x%X doesn't match expected 0x%X", rawCommP, test.RawCommP)
	}

	return nil
}

var b32dec = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func getTestCases(path string, shortOnly bool) ([]testCase, error) {
	var ret []testCase
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck

	lineScanner := bufio.NewScanner(f)
	for lineScanner.Scan() {
		parts := strings.Split(lineScanner.Text(), ",")
		payloadSize, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return nil, err
		}

		if shortOnly && payloadSize > 1<<30 {
			continue
		}

		pieceSize, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return nil, err
		}
		rawCid, err := b32dec.DecodeString(parts[2][1:]) // [1:] drops the multibase 'b'
		if err != nil {
			return nil, fmt.Errorf("failed decoding of CID '%s': %s", parts[2][1:], err)
		}
		ret = append(ret, testCase{
			PayloadSize: payloadSize,
			PieceSize:   pieceSize,
			RawCommP:    rawCid[len(rawCid)-32:],
		})
	}

	return ret, nil
}

// TestResetAfterSmallWrite verifies Reset() handles the case where Write()
// was called (starting the addLayer goroutine) but no complete slabs were
// processed. The goroutine must handle nil twinHold when receiving the
// close signal.
func TestResetAfterSmallWrite(t *testing.T) {
	cp := &Calc{}

	// Write a single byte - this initializes internal state and starts
	// the addLayer(0) goroutine, but data stays in buffer (not processed
	// into slabs since it's less than bufferSize)
	_, err := cp.Write([]byte{0x42})
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Reset() closes channels and waits for goroutine cleanup.
	// Must not panic even though no slabs were processed.
	cp.Reset()
}

// TestResetWithoutWrite verifies Reset() is safe on an uninitialized Calc.
// Write(empty) is a no-op, so no goroutine is started.
func TestResetWithoutWrite(t *testing.T) {
	cp := &Calc{}

	// Write zero bytes is a no-op
	_, err := cp.Write([]byte{})
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Reset on never-initialized calc is safe
	cp.Reset()
}

// Roots of zero-filled trees: the FRC-0069 empty piece, 128 bytes, and each of
// its 64 byte halves
const (
	emptyPieceRoot = "3731bb99ac689f66eef5973e4a94da188f4ddcae580724fc6f3fd60dfd488333"
	zero64Root     = "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb0b"
)

// TestShortInputs verifies that inputs shorter than 127 bytes are zero-padded
// to 127 bytes, as FRC-0069 specifies.
func TestShortInputs(t *testing.T) {
	digest := func(data []byte) ([]byte, uint64) {
		t.Helper()
		cp := &Calc{}
		if _, err := cp.Write(data); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
		commP, size, err := cp.Digest()
		if err != nil {
			t.Fatalf("Digest failed: %v", err)
		}
		return commP, size
	}

	// Roots of the FRC-0069 test vectors
	vectors := []struct {
		data []byte
		root string
	}{
		{nil, emptyPieceRoot},
		{bytes.Repeat([]byte{0x01}, 1), "0dd6dae41c2f75550129594fb644e4a842cfafb316a2d59321e388fe84a1ec2f"},
		{bytes.Repeat([]byte{0x01}, 64), "4183cf8d35d668dd506b26c93bc83eb273b51029640b3ab498997370d8c0953f"},
	}
	for _, v := range vectors {
		commP, size := digest(v.data)
		if got := hex.EncodeToString(commP); got != v.root || size != 128 {
			t.Errorf("%d bytes: got %s (%d), expected %s (128)", len(v.data), got, size, v.root)
		}
	}

	for n := 0; n < 127; n++ {
		padded := make([]byte, 127)
		for i := 0; i < n; i++ {
			padded[i] = byte(i + 1)
		}
		short, shortSize := digest(padded[:n])
		full, _ := digest(padded)
		if !bytes.Equal(short, full) || shortSize != 128 {
			t.Errorf("%d bytes: got %x (%d), expected %x (128)", n, short, shortSize, full)
		}
	}
}

// TestDigestWithoutWrite verifies Digest() without any writes returns the
// commP of an empty input. No goroutine is started in this case.
func TestDigestWithoutWrite(t *testing.T) {
	cp := &Calc{}

	commP, size, err := cp.Digest()
	if err != nil {
		t.Fatalf("Digest failed: %v", err)
	}
	if got := hex.EncodeToString(commP); got != emptyPieceRoot || size != 128 {
		t.Errorf("got %s (%d), expected %s (128)", got, size, emptyPieceRoot)
	}

	// Reset on never-initialized calc is safe
	cp.Reset()
}

// TestSnapshotWithoutWrite verifies DigestWithSnapshot() without any writes
// returns the zero-filled 128 byte piece and its layer.
func TestSnapshotWithoutWrite(t *testing.T) {
	cp := NewCalcWithSnapshot(1)

	commP, size, snapshot, err := cp.DigestWithSnapshot()
	if err != nil {
		t.Fatalf("DigestWithSnapshot failed: %v", err)
	}
	if got := hex.EncodeToString(commP); got != emptyPieceRoot || size != 128 {
		t.Errorf("got %s (%d), expected %s (128)", got, size, emptyPieceRoot)
	}
	if snapshot == nil || len(snapshot.Nodes) != 2 {
		t.Fatalf("expected 2 snapshot nodes, got %+v", snapshot)
	}
	for _, node := range snapshot.Nodes {
		if got := hex.EncodeToString(node[:]); got != zero64Root {
			t.Errorf("got node %s, expected %s", got, zero64Root)
		}
	}
}

// TestMultipleResets verifies that calling Reset() multiple times is safe.
func TestMultipleResets(t *testing.T) {
	cp := &Calc{}

	// Write some data to start goroutine
	_, err := cp.Write([]byte{0x42})
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	// Multiple resets are safe
	cp.Reset()
	cp.Reset()
	cp.Reset()
}

// TestReuseAfterShortDigest verifies that a Calc is reusable after digesting
// an input shorter than 127 bytes.
func TestReuseAfterShortDigest(t *testing.T) {
	cp := &Calc{}

	data := make([]byte, 64)
	for i := range data {
		data[i] = byte(i)
	}
	_, err := cp.Write(data)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	_, size, err := cp.Digest()
	if err != nil {
		t.Fatalf("Digest failed: %v", err)
	}
	if size != 128 {
		t.Errorf("Expected piece size 128, got %d", size)
	}

	// Calc is reusable after digest
	data2 := make([]byte, 127)
	for i := range data2 {
		data2[i] = byte(i)
	}
	_, err = cp.Write(data2)
	if err != nil {
		t.Fatalf("Write after reset failed: %v", err)
	}

	commP, size, err := cp.Digest()
	if err != nil {
		t.Fatalf("Digest after reset failed: %v", err)
	}
	if len(commP) != 32 {
		t.Errorf("Expected 32-byte commP, got %d", len(commP))
	}
	if size != 128 { // 127 bytes pads to 128 (FR32: 127 -> 128)
		t.Errorf("Expected piece size 128, got %d", size)
	}
}

func TestWriteOverflowAccountsForBufferedBytes(t *testing.T) {
	cp := &Calc{}
	// Simulate state where quadsEnqueued + buffered bytes already equal MaxPiecePayload.
	cp.quadsEnqueued = (MaxPiecePayload / uint64(quadPayload)) - 1
	cp.buffer = make([]byte, quadPayload)

	n, err := cp.Write([]byte{1})
	if err == nil {
		t.Fatalf("expected overflow error when quadsEnqueued*127 + len(buffer) + len(input) > MaxPiecePayload, got n=%d err=nil", n)
	}
	if n != 0 {
		t.Fatalf("expected 0 bytes written on overflow error, got %d", n)
	}
}
