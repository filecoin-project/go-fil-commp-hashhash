//go:build amd64

// reduce_shani_amd64.s - interleaved SHA-NI pairwise reduce
//
// Each pair [L|R] of 32B nodes is hashed with a full SHA-256 over 64 bytes,
// i.e. two compressions:
//   block 1 = the 64 data bytes
//   block 2 = the padding block for a 64-byte message (0x80, zeros, bit length
//             512). It is the same for every pair, so its whole message
//             schedule W[0..63] (plus the round constants K) is precomputed in
//             the PADWK table below: block 2 costs only the 32 SHA256RNDS2.
//
// SHA256RNDS2 has a multi-cycle latency and each round depends on the
// previous one, so a single hash leaves the SHA unit idle most of the time.
// The kernels below hash 1, 2 or 4 independent pairs at once. They issue four
// rounds (two dependent SHA256RNDS2) of each lane in turn, so out-of-order
// execution always finds an independent SHA256RNDS2 from another lane.
//
// Plan 9 operand order reminders (destination is LAST):
//   SHA256RNDS2 X0, src, dst   two rounds; X0 (implicit in Intel syntax, it
//                              MUST be X0) holds W+K for the two rounds in
//                              its low 64 bits; dst holds C,D,G,H on input and
//                              the new A,B,E,F on output; src holds A,B,E,F.
//   SHA256MSG1 src, dst        dst = W[i..i+3] + sigma0(W[i+1..i+4])
//   SHA256MSG2 src, dst        finishes W[i+16..i+19] using sigma1 of src's top words
//   PALIGNR $n, src, dst       dst = low 16 bytes of (dst:src) >> (8*n)
//
// State layout used by SHA-NI (dword 3 .. dword 0):
//   "ABEF" register = A B E F,  "CDGH" register = C D G H
//
// Register map (all kernels):
//   R8        base of shaniConsts<> (constant tables)
//   SI / DI   source / destination cursors, CX pairs left
//   R10       16-aligned scratch on the stack: per-lane W+K (256B each),
//             then per-lane saved block-1 digests (32B each)
//   R11 / R12 per-lane source / W+K pointers during the schedule pass
//   X0        W+K operand of SHA256RNDS2
//   X1,X2 / X3,X4 / X5,X6 / X7,X8   ABEF,CDGH state of lanes 0 / 1 / 2 / 3
//   X9..X12   message schedule window (4 x 4 words), X13 temp
//   X14       temp for FINISH, X15 byte-swap mask
//
// In-place safety: each group reads all of its input pairs (pass 1 copies
// them into the schedule slots) before writing any output, and the outputs of
// pairs i.. land at 32*i, never past the input of pair i. So dst == src works.

#include "textflag.h"

// Offsets into shaniConsts<>.
#define K_TAB   0   // K[0..63]
#define PADWK   256 // W+K for the constant padding block, rounds 0..63
#define IV_ABEF 512 // SHA-256 initial state, ABEF layout
#define IV_CDGH 528 // SHA-256 initial state, CDGH layout
#define FLIP    544 // PSHUFB mask: byte-swap each 32-bit word
#define TRUNC   560 // AND mask: clear the top 2 bits of the last digest byte

// SETUP: constants base, byte-swap mask, aligned scratch pointer.
#define SETUP \
	LEAQ shaniConsts<>(SB), R8; \
	MOVO (FLIP)(R8), X15; \
	LEAQ 15(SP), R10; \
	ANDQ $-16, R10

// LOAD_W: load message words W[off/4 .. off/4+3] of the lane's data block
// (big-endian in memory), keep them in m, and store W+K to the lane's slot.
#define LOAD_W(m, off) \
	MOVOU (off)(R11), m; \
	PSHUFB X15, m; \
	MOVO m, X13; \
	PADDD (K_TAB+off)(R8), X13; \
	MOVO X13, (off)(R12)

// SCHED: given m0..m3 = W[i..i+15], compute W[i+16..i+19] into m0 and store
// W+K for those four rounds at slot offset off (= 4*(i+16)).
//   m0 = sigma0 part:      W[i..i+3] + sigma0(W[i+1..i+4])
//   m0 += W[i+9..i+12]     (PALIGNR picks it out of m2:m3)
//   m0 = sigma1 part:      SHA256MSG2 adds sigma1(W[i+14..i+17])
#define SCHED(m0, m1, m2, m3, off) \
	SHA256MSG1 m1, m0; \
	MOVO m3, X13; \
	PALIGNR $4, m2, X13; \
	PADDD X13, m0; \
	SHA256MSG2 m3, m0; \
	MOVO m0, X13; \
	PADDD (K_TAB+off)(R8), X13; \
	MOVO X13, (off)(R12)

// SCHEDULE_BLOCK: the full 64-word schedule of the data block at R11, as
// W+K, into the 256B slot at R12. The window registers rotate roles each step.
#define SCHEDULE_BLOCK \
	LOAD_W(X9, 0); \
	LOAD_W(X10, 16); \
	LOAD_W(X11, 32); \
	LOAD_W(X12, 48); \
	SCHED(X9, X10, X11, X12, 64); \
	SCHED(X10, X11, X12, X9, 80); \
	SCHED(X11, X12, X9, X10, 96); \
	SCHED(X12, X9, X10, X11, 112); \
	SCHED(X9, X10, X11, X12, 128); \
	SCHED(X10, X11, X12, X9, 144); \
	SCHED(X11, X12, X9, X10, 160); \
	SCHED(X12, X9, X10, X11, 176); \
	SCHED(X9, X10, X11, X12, 192); \
	SCHED(X10, X11, X12, X9, 208); \
	SCHED(X11, X12, X9, X10, 224); \
	SCHED(X12, X9, X10, X11, 240)

// QROUND: four rounds for one lane. wk is a memory operand holding W+K for the
// four rounds; the second SHA256RNDS2 takes the upper two words (PSHUFD 0x0e
// moves them down). After the pair of instructions abef/cdgh are back in role.
#define QROUND(abef, cdgh, wk) \
	MOVO wk, X0; \
	SHA256RNDS2 X0, abef, cdgh; \
	PSHUFD $0x0e, X0, X0; \
	SHA256RNDS2 X0, cdgh, abef

// DATA_ROUNDS_Xn(off): rounds off/4 .. off/4+3 of block 1 for each of n lanes,
// lane by lane. The two SHA256RNDS2 of one QROUND depend on each other; the
// next QROUND belongs to another lane, so the CPU can overlap them.
#define DATA_ROUNDS_X1(off) \
	QROUND(X1, X2, (off)(R10))
#define DATA_ROUNDS_X2(off) \
	QROUND(X1, X2, (off)(R10)); \
	QROUND(X3, X4, (off+256)(R10))
#define DATA_ROUNDS_X4(off) \
	QROUND(X1, X2, (off)(R10)); \
	QROUND(X3, X4, (off+256)(R10)); \
	QROUND(X5, X6, (off+512)(R10)); \
	QROUND(X7, X8, (off+768)(R10))

// PAD_ROUNDS_Xn(off): the same for block 2, W+K from the PADWK table.
#define PAD_ROUNDS_X1(off) \
	QROUND(X1, X2, (PADWK+off)(R8))
#define PAD_ROUNDS_X2(off) \
	QROUND(X1, X2, (PADWK+off)(R8)); \
	QROUND(X3, X4, (PADWK+off)(R8))
#define PAD_ROUNDS_X4(off) \
	QROUND(X1, X2, (PADWK+off)(R8)); \
	QROUND(X3, X4, (PADWK+off)(R8)); \
	QROUND(X5, X6, (PADWK+off)(R8)); \
	QROUND(X7, X8, (PADWK+off)(R8))

// FINISH: turn the final ABEF/CDGH state into the 32 digest bytes, clear the
// top two bits of byte 31 (254-bit truncation), store to out0/out1.
//   abef = F E B A (dword 0..3), cdgh = H G D C
#define FINISH(abef, cdgh, out0, out1) \
	PSHUFD $0x1b, abef, abef; \
	PSHUFD $0xb1, cdgh, cdgh; \
	MOVO abef, X14; \
	PBLENDW $0xf0, cdgh, abef; \
	PALIGNR $8, X14, cdgh; \
	PSHUFB X15, abef; \
	PSHUFB X15, cdgh; \
	PAND (TRUNC)(R8), cdgh; \
	MOVOU abef, out0; \
	MOVOU cdgh, out1

// func shaniHashPairsX1(dst, src *byte, nPairs int)
// nPairs must be a positive multiple of 1. Frame: 1 lane schedules of 256B,
// 1 saved block-1 states of 32B, 16B of slack to align the frame to 16.
TEXT ·shaniHashPairsX1(SB), 0, $304-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPairs+16(FP), CX
	SETUP

loop:
	// Pass 1: message schedule of each lane's data block into its 256B W+K slot.
	MOVQ SI, R11
	MOVQ R10, R12
	SCHEDULE_BLOCK

	// Pass 2: block 1 (the data), 1 lane(s) interleaved, starting from the IV.
	MOVO (IV_ABEF)(R8), X1
	MOVO (IV_CDGH)(R8), X2
	DATA_ROUNDS_X1(0)
	DATA_ROUNDS_X1(16)
	DATA_ROUNDS_X1(32)
	DATA_ROUNDS_X1(48)
	DATA_ROUNDS_X1(64)
	DATA_ROUNDS_X1(80)
	DATA_ROUNDS_X1(96)
	DATA_ROUNDS_X1(112)
	DATA_ROUNDS_X1(128)
	DATA_ROUNDS_X1(144)
	DATA_ROUNDS_X1(160)
	DATA_ROUNDS_X1(176)
	DATA_ROUNDS_X1(192)
	DATA_ROUNDS_X1(208)
	DATA_ROUNDS_X1(224)
	DATA_ROUNDS_X1(240)

	// Feed-forward: block-1 digest = state + IV. Save it for block 2's feed-forward.
	PADDD (IV_ABEF)(R8), X1
	PADDD (IV_CDGH)(R8), X2
	MOVO X1, 256(R10)
	MOVO X2, 272(R10)

	// Block 2 (the constant padding block): W+K comes straight from the table.
	PAD_ROUNDS_X1(0)
	PAD_ROUNDS_X1(16)
	PAD_ROUNDS_X1(32)
	PAD_ROUNDS_X1(48)
	PAD_ROUNDS_X1(64)
	PAD_ROUNDS_X1(80)
	PAD_ROUNDS_X1(96)
	PAD_ROUNDS_X1(112)
	PAD_ROUNDS_X1(128)
	PAD_ROUNDS_X1(144)
	PAD_ROUNDS_X1(160)
	PAD_ROUNDS_X1(176)
	PAD_ROUNDS_X1(192)
	PAD_ROUNDS_X1(208)
	PAD_ROUNDS_X1(224)
	PAD_ROUNDS_X1(240)

	// Feed-forward, then convert to digest bytes, truncate to 254 bits, store.
	PADDD 256(R10), X1
	PADDD 272(R10), X2
	FINISH(X1, X2, 0(DI), 16(DI))

	ADDQ $64, SI
	ADDQ $32, DI
	SUBQ $1, CX
	JNZ loop
	RET

// func shaniHashPairsX2(dst, src *byte, nPairs int)
// nPairs must be a positive multiple of 2. Frame: 2 lane schedules of 256B,
// 2 saved block-1 states of 32B, 16B of slack to align the frame to 16.
TEXT ·shaniHashPairsX2(SB), 0, $592-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPairs+16(FP), CX
	SETUP

loop:
	// Pass 1: message schedule of each lane's data block into its 256B W+K slot.
	MOVQ SI, R11
	MOVQ R10, R12
	SCHEDULE_BLOCK
	ADDQ $64, R11
	ADDQ $256, R12
	SCHEDULE_BLOCK

	// Pass 2: block 1 (the data), 2 lane(s) interleaved, starting from the IV.
	MOVO (IV_ABEF)(R8), X1
	MOVO (IV_CDGH)(R8), X2
	MOVO (IV_ABEF)(R8), X3
	MOVO (IV_CDGH)(R8), X4
	DATA_ROUNDS_X2(0)
	DATA_ROUNDS_X2(16)
	DATA_ROUNDS_X2(32)
	DATA_ROUNDS_X2(48)
	DATA_ROUNDS_X2(64)
	DATA_ROUNDS_X2(80)
	DATA_ROUNDS_X2(96)
	DATA_ROUNDS_X2(112)
	DATA_ROUNDS_X2(128)
	DATA_ROUNDS_X2(144)
	DATA_ROUNDS_X2(160)
	DATA_ROUNDS_X2(176)
	DATA_ROUNDS_X2(192)
	DATA_ROUNDS_X2(208)
	DATA_ROUNDS_X2(224)
	DATA_ROUNDS_X2(240)

	// Feed-forward: block-1 digest = state + IV. Save it for block 2's feed-forward.
	PADDD (IV_ABEF)(R8), X1
	PADDD (IV_CDGH)(R8), X2
	MOVO X1, 512(R10)
	MOVO X2, 528(R10)
	PADDD (IV_ABEF)(R8), X3
	PADDD (IV_CDGH)(R8), X4
	MOVO X3, 544(R10)
	MOVO X4, 560(R10)

	// Block 2 (the constant padding block): W+K comes straight from the table.
	PAD_ROUNDS_X2(0)
	PAD_ROUNDS_X2(16)
	PAD_ROUNDS_X2(32)
	PAD_ROUNDS_X2(48)
	PAD_ROUNDS_X2(64)
	PAD_ROUNDS_X2(80)
	PAD_ROUNDS_X2(96)
	PAD_ROUNDS_X2(112)
	PAD_ROUNDS_X2(128)
	PAD_ROUNDS_X2(144)
	PAD_ROUNDS_X2(160)
	PAD_ROUNDS_X2(176)
	PAD_ROUNDS_X2(192)
	PAD_ROUNDS_X2(208)
	PAD_ROUNDS_X2(224)
	PAD_ROUNDS_X2(240)

	// Feed-forward, then convert to digest bytes, truncate to 254 bits, store.
	PADDD 512(R10), X1
	PADDD 528(R10), X2
	FINISH(X1, X2, 0(DI), 16(DI))
	PADDD 544(R10), X3
	PADDD 560(R10), X4
	FINISH(X3, X4, 32(DI), 48(DI))

	ADDQ $128, SI
	ADDQ $64, DI
	SUBQ $2, CX
	JNZ loop
	RET

// func shaniHashPairsX4(dst, src *byte, nPairs int)
// nPairs must be a positive multiple of 4. Frame: 4 lane schedules of 256B,
// 4 saved block-1 states of 32B, 16B of slack to align the frame to 16.
TEXT ·shaniHashPairsX4(SB), 0, $1168-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ nPairs+16(FP), CX
	SETUP

loop:
	// Pass 1: message schedule of each lane's data block into its 256B W+K slot.
	MOVQ SI, R11
	MOVQ R10, R12
	SCHEDULE_BLOCK
	ADDQ $64, R11
	ADDQ $256, R12
	SCHEDULE_BLOCK
	ADDQ $64, R11
	ADDQ $256, R12
	SCHEDULE_BLOCK
	ADDQ $64, R11
	ADDQ $256, R12
	SCHEDULE_BLOCK

	// Pass 2: block 1 (the data), 4 lane(s) interleaved, starting from the IV.
	MOVO (IV_ABEF)(R8), X1
	MOVO (IV_CDGH)(R8), X2
	MOVO (IV_ABEF)(R8), X3
	MOVO (IV_CDGH)(R8), X4
	MOVO (IV_ABEF)(R8), X5
	MOVO (IV_CDGH)(R8), X6
	MOVO (IV_ABEF)(R8), X7
	MOVO (IV_CDGH)(R8), X8
	DATA_ROUNDS_X4(0)
	DATA_ROUNDS_X4(16)
	DATA_ROUNDS_X4(32)
	DATA_ROUNDS_X4(48)
	DATA_ROUNDS_X4(64)
	DATA_ROUNDS_X4(80)
	DATA_ROUNDS_X4(96)
	DATA_ROUNDS_X4(112)
	DATA_ROUNDS_X4(128)
	DATA_ROUNDS_X4(144)
	DATA_ROUNDS_X4(160)
	DATA_ROUNDS_X4(176)
	DATA_ROUNDS_X4(192)
	DATA_ROUNDS_X4(208)
	DATA_ROUNDS_X4(224)
	DATA_ROUNDS_X4(240)

	// Feed-forward: block-1 digest = state + IV. Save it for block 2's feed-forward.
	PADDD (IV_ABEF)(R8), X1
	PADDD (IV_CDGH)(R8), X2
	MOVO X1, 1024(R10)
	MOVO X2, 1040(R10)
	PADDD (IV_ABEF)(R8), X3
	PADDD (IV_CDGH)(R8), X4
	MOVO X3, 1056(R10)
	MOVO X4, 1072(R10)
	PADDD (IV_ABEF)(R8), X5
	PADDD (IV_CDGH)(R8), X6
	MOVO X5, 1088(R10)
	MOVO X6, 1104(R10)
	PADDD (IV_ABEF)(R8), X7
	PADDD (IV_CDGH)(R8), X8
	MOVO X7, 1120(R10)
	MOVO X8, 1136(R10)

	// Block 2 (the constant padding block): W+K comes straight from the table.
	PAD_ROUNDS_X4(0)
	PAD_ROUNDS_X4(16)
	PAD_ROUNDS_X4(32)
	PAD_ROUNDS_X4(48)
	PAD_ROUNDS_X4(64)
	PAD_ROUNDS_X4(80)
	PAD_ROUNDS_X4(96)
	PAD_ROUNDS_X4(112)
	PAD_ROUNDS_X4(128)
	PAD_ROUNDS_X4(144)
	PAD_ROUNDS_X4(160)
	PAD_ROUNDS_X4(176)
	PAD_ROUNDS_X4(192)
	PAD_ROUNDS_X4(208)
	PAD_ROUNDS_X4(224)
	PAD_ROUNDS_X4(240)

	// Feed-forward, then convert to digest bytes, truncate to 254 bits, store.
	PADDD 1024(R10), X1
	PADDD 1040(R10), X2
	FINISH(X1, X2, 0(DI), 16(DI))
	PADDD 1056(R10), X3
	PADDD 1072(R10), X4
	FINISH(X3, X4, 32(DI), 48(DI))
	PADDD 1088(R10), X5
	PADDD 1104(R10), X6
	FINISH(X5, X6, 64(DI), 80(DI))
	PADDD 1120(R10), X7
	PADDD 1136(R10), X8
	FINISH(X7, X8, 96(DI), 112(DI))

	ADDQ $256, SI
	ADDQ $128, DI
	SUBQ $4, CX
	JNZ loop
	RET

// func cpuidSHA() bool
// CPUID leaf 7, sub-leaf 0, EBX bit 29 = SHA extensions. The caller checks
// that leaf 7 exists (max leaf >= 7) via cpuidMaxLeaf.
TEXT ·cpuidSHA(SB), NOSPLIT, $0-1
	MOVL $7, AX
	XORL CX, CX
	CPUID
	SHRL $29, BX
	ANDL $1, BX
	MOVB BX, ret+0(FP)
	RET

// func cpuidMaxLeaf() uint32
TEXT ·cpuidMaxLeaf(SB), NOSPLIT, $0-4
	XORL AX, AX
	XORL CX, CX
	CPUID
	MOVL AX, ret+0(FP)
	RET

// K[0..63], round constants
DATA shaniConsts<>+0(SB)/8, $0x71374491428a2f98
DATA shaniConsts<>+8(SB)/8, $0xe9b5dba5b5c0fbcf
DATA shaniConsts<>+16(SB)/8, $0x59f111f13956c25b
DATA shaniConsts<>+24(SB)/8, $0xab1c5ed5923f82a4
DATA shaniConsts<>+32(SB)/8, $0x12835b01d807aa98
DATA shaniConsts<>+40(SB)/8, $0x550c7dc3243185be
DATA shaniConsts<>+48(SB)/8, $0x80deb1fe72be5d74
DATA shaniConsts<>+56(SB)/8, $0xc19bf1749bdc06a7
DATA shaniConsts<>+64(SB)/8, $0xefbe4786e49b69c1
DATA shaniConsts<>+72(SB)/8, $0x240ca1cc0fc19dc6
DATA shaniConsts<>+80(SB)/8, $0x4a7484aa2de92c6f
DATA shaniConsts<>+88(SB)/8, $0x76f988da5cb0a9dc
DATA shaniConsts<>+96(SB)/8, $0xa831c66d983e5152
DATA shaniConsts<>+104(SB)/8, $0xbf597fc7b00327c8
DATA shaniConsts<>+112(SB)/8, $0xd5a79147c6e00bf3
DATA shaniConsts<>+120(SB)/8, $0x1429296706ca6351
DATA shaniConsts<>+128(SB)/8, $0x2e1b213827b70a85
DATA shaniConsts<>+136(SB)/8, $0x53380d134d2c6dfc
DATA shaniConsts<>+144(SB)/8, $0x766a0abb650a7354
DATA shaniConsts<>+152(SB)/8, $0x92722c8581c2c92e
DATA shaniConsts<>+160(SB)/8, $0xa81a664ba2bfe8a1
DATA shaniConsts<>+168(SB)/8, $0xc76c51a3c24b8b70
DATA shaniConsts<>+176(SB)/8, $0xd6990624d192e819
DATA shaniConsts<>+184(SB)/8, $0x106aa070f40e3585
DATA shaniConsts<>+192(SB)/8, $0x1e376c0819a4c116
DATA shaniConsts<>+200(SB)/8, $0x34b0bcb52748774c
DATA shaniConsts<>+208(SB)/8, $0x4ed8aa4a391c0cb3
DATA shaniConsts<>+216(SB)/8, $0x682e6ff35b9cca4f
DATA shaniConsts<>+224(SB)/8, $0x78a5636f748f82ee
DATA shaniConsts<>+232(SB)/8, $0x8cc7020884c87814
DATA shaniConsts<>+240(SB)/8, $0xa4506ceb90befffa
DATA shaniConsts<>+248(SB)/8, $0xc67178f2bef9a3f7
// PADWK[0..63] = W[t]+K[t] for the constant padding block of a 64-byte message
DATA shaniConsts<>+256(SB)/8, $0x71374491c28a2f98
DATA shaniConsts<>+264(SB)/8, $0xe9b5dba5b5c0fbcf
DATA shaniConsts<>+272(SB)/8, $0x59f111f13956c25b
DATA shaniConsts<>+280(SB)/8, $0xab1c5ed5923f82a4
DATA shaniConsts<>+288(SB)/8, $0x12835b01d807aa98
DATA shaniConsts<>+296(SB)/8, $0x550c7dc3243185be
DATA shaniConsts<>+304(SB)/8, $0x80deb1fe72be5d74
DATA shaniConsts<>+312(SB)/8, $0xc19bf3749bdc06a7
DATA shaniConsts<>+320(SB)/8, $0xf0fe4786649b69c1
DATA shaniConsts<>+328(SB)/8, $0x240cf2540fe1edc6
DATA shaniConsts<>+336(SB)/8, $0x6cc984be4fe9346f
DATA shaniConsts<>+344(SB)/8, $0x16f988fa61b9411e
DATA shaniConsts<>+352(SB)/8, $0xa88e5a6df2c65152
DATA shaniConsts<>+360(SB)/8, $0xb9d99ec7b019fc65
DATA shaniConsts<>+368(SB)/8, $0xe70eeaa09a1231c3
DATA shaniConsts<>+376(SB)/8, $0xc7353eb0fdb1232b
DATA shaniConsts<>+384(SB)/8, $0xcb976d5f3069bad5
DATA shaniConsts<>+392(SB)/8, $0xdc1eeefd5a0f118f
DATA shaniConsts<>+400(SB)/8, $0xde0b7a040a35b689
DATA shaniConsts<>+408(SB)/8, $0xe15d5b1658f4ca9d
DATA shaniConsts<>+416(SB)/8, $0x37088980007f3e86
DATA shaniConsts<>+424(SB)/8, $0x6fab9537a507ea32
DATA shaniConsts<>+432(SB)/8, $0x0d8cd6f117406110
DATA shaniConsts<>+440(SB)/8, $0xc0bbbe37cdaa3b6d
DATA shaniConsts<>+448(SB)/8, $0xdb48a36383613bda
DATA shaniConsts<>+456(SB)/8, $0x6fd15ca70b02e931
DATA shaniConsts<>+464(SB)/8, $0x31338431521afaca
DATA shaniConsts<>+472(SB)/8, $0x6d4378906ed41a95
DATA shaniConsts<>+480(SB)/8, $0x9eccabbdc39c91f2
DATA shaniConsts<>+488(SB)/8, $0x532fb63cb5c9a0e6
DATA shaniConsts<>+496(SB)/8, $0x07237ea3d2c741c6
DATA shaniConsts<>+504(SB)/8, $0x4c191d76a4954b68

// SHA-256 IV h0..h7 = 6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19
// ABEF: dword0..3 = F(h5) E(h4) B(h1) A(h0)
DATA shaniConsts<>+512(SB)/8, $0x510e527f9b05688c
DATA shaniConsts<>+520(SB)/8, $0x6a09e667bb67ae85
// CDGH: dword0..3 = H(h7) G(h6) D(h3) C(h2)
DATA shaniConsts<>+528(SB)/8, $0x1f83d9ab5be0cd19
DATA shaniConsts<>+536(SB)/8, $0x3c6ef372a54ff53a
// FLIP: byte-swap within each 32-bit word
DATA shaniConsts<>+544(SB)/8, $0x0405060700010203
DATA shaniConsts<>+552(SB)/8, $0x0c0d0e0f08090a0b
// TRUNC: all ones except byte 15 (digest byte 31) = 0x3f
DATA shaniConsts<>+560(SB)/8, $0xffffffffffffffff
DATA shaniConsts<>+568(SB)/8, $0x3fffffffffffffff
GLOBL shaniConsts<>(SB), RODATA|NOPTR, $576
