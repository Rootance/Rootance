//! Multi-State SIMD `Keccak-f[1600]` Permutation & Lane-Sharing Schedule Engine (`RTA-CN-UPGRADE` §4.1).
//!
//! Adapts `crypto-notes/notes/000003-fast-mlkem-mldsa` multi-state Keccak kernels and lane-sharing
//! schedules to pure Rust:
//! - **`x86_64` (`AVX2`)**: 4-way lane-interleaved `keccak_f1600_x4_avx2` using Neves–Aumasson
//!   even-round `-28` / odd-round `-36` global rotation offsets so byte-aligned rotations collapse
//!   into single `_mm256_shuffle_epi8` instructions.
//! - **`aarch64` (`FEAT_SHA3` + `NEON` + Scalar 3-way hybrid)**: Runtime-dispatched
//!   `#[target_feature(enable = "neon,sha3")]` kernel running 2 states in 128-bit vector registers
//!   via `EOR3` / `RAX1` / `XAR` / `BCAX` while interleaving a 3rd state on the scalar integer
//!   pipes (`keccak_f1600_x3_neon_sha3`), with an automatic pure ARMv8.0 `2×NEON + 1×Scalar`
//!   fallback (`keccak_f1600_x3_neon_plain`) when `FEAT_SHA3` is absent.
//! - **Multi-stream XOFs & Lane Sharing**: [`Shake128x4`], [`Shake256x4`], [`Shake128x3`],
//!   [`Shake256x3`], and [`sha3_256_with_shake256_x3_lane_share`] (1 long serial absorption lane
//!   paired with 3 concurrent short-seed `SHAKE256` sampler lanes).
//!
//! All state buffers implement [`Zeroize`] and scrub intermediate blocks on drop.

use zeroize::Zeroize;

/// SHAKE128 sponge rate in bytes (`1600 - 256 = 1344` bits = `168` bytes = `21` 64-bit lanes).
pub const SHAKE128_RATE: usize = 168;
/// SHAKE256 / SHA3-256 sponge rate in bytes (`1600 - 512 = 1088` bits = `136` bytes = `17` 64-bit lanes).
pub const SHAKE256_RATE: usize = 136;

const SHAKE_DOMAIN_SEP: u8 = 0x1F;
const SHA3_DOMAIN_SEP: u8 = 0x06;

/// `Keccak-f[1600]` 24 round constants.
pub const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

// ============================================================================
// 1. Scalar Reference & Interleaved Scalar Single-Round Step
// ============================================================================

/// Zero-instruction LLVM `LoopVectorizePass` barrier (`0` machine instructions, `nomem`,
/// `nostack`, `preserves_flags`). Prevents LLVM 19/20's `vputils::onlyFirstLaneUsed` exponential
/// VPlan DAG recursion on 25-lane Keccak round loops while keeping all state lanes in registers.
#[inline(always)]
fn prevent_llvm_loop_vectorize() {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    // SAFETY: Empty inline assembly with `nomem, nostack, preserves_flags` emits zero machine
    // instructions and clobbers no registers, memory, or condition flags.
    unsafe {
        core::arch::asm!("", options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
pub fn keccak_round_scalar(s: &mut [u64; 25], rc: u64) {
    let c0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
    let c1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
    let c2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
    let c3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
    let c4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];

    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);

    let b00 = s[0] ^ d0;
    let b16 = (s[1] ^ d1).rotate_left(1);
    let b07 = (s[2] ^ d2).rotate_left(62);
    let b23 = (s[3] ^ d3).rotate_left(28);
    let b14 = (s[4] ^ d4).rotate_left(27);

    let b03 = (s[5] ^ d0).rotate_left(36);
    let b19 = (s[6] ^ d1).rotate_left(44);
    let b10 = (s[7] ^ d2).rotate_left(6);
    let b01 = (s[8] ^ d3).rotate_left(55);
    let b17 = (s[9] ^ d4).rotate_left(20);

    let b06 = (s[10] ^ d0).rotate_left(3);
    let b22 = (s[11] ^ d1).rotate_left(10);
    let b13 = (s[12] ^ d2).rotate_left(43);
    let b04 = (s[13] ^ d3).rotate_left(25);
    let b20 = (s[14] ^ d4).rotate_left(39);

    let b09 = (s[15] ^ d0).rotate_left(41);
    let b00_row3 = (s[16] ^ d1).rotate_left(45);
    let b16_row3 = (s[17] ^ d2).rotate_left(15);
    let b07_row3 = (s[18] ^ d3).rotate_left(21);
    let b23_row3 = (s[19] ^ d4).rotate_left(8);

    let b12 = (s[20] ^ d0).rotate_left(18);
    let b03_row4 = (s[21] ^ d1).rotate_left(2);
    let b19_row4 = (s[22] ^ d2).rotate_left(61);
    let b10_row4 = (s[23] ^ d3).rotate_left(56);
    let b01_row4 = (s[24] ^ d4).rotate_left(14);

    // Note exact Keccak pi mapping: `(x, y) -> (y, 2x + 3y mod 5)`, index `x + 5*y`:
    // Row y=0: (0,0)=0, (1,1)=6->44, (2,2)=12->43, (3,3)=18->21, (4,4)=24->14
    let r00 = b00;
    let r01 = b19;
    let r02 = b13;
    let r03 = b07_row3;
    let r04 = b01_row4;

    // Row y=1: (3,0)=3->28, (4,1)=9->20, (0,2)=10->3, (1,3)=16->45, (2,4)=22->61
    let r05 = b23;
    let r06 = b17;
    let r07 = b06;
    let r08 = b00_row3;
    let r09 = b19_row4;

    // Row y=2: (1,0)=1->1, (2,1)=7->6, (3,2)=13->25, (4,3)=19->8, (0,4)=20->18
    let r10 = b16;
    let r11 = b10;
    let r12 = b04;
    let r13 = b23_row3;
    let r14 = b12;

    // Row y=3: (4,0)=4->27, (0,1)=5->36, (1,2)=11->10, (2,3)=17->15, (3,4)=23->56
    let r15 = b14;
    let r16 = b03;
    let r17 = b22;
    let r18 = b16_row3;
    let r19 = b10_row4;

    // Row y=4: (2,0)=2->62, (3,1)=8->55, (4,2)=14->39, (0,3)=15->41, (1,4)=21->2
    let r20 = b07;
    let r21 = b01;
    let r22 = b20;
    let r23 = b09;
    let r24 = b03_row4;

    s[0] = (r00 ^ ((!r01) & r02)) ^ rc;
    s[1] = r01 ^ ((!r02) & r03);
    s[2] = r02 ^ ((!r03) & r04);
    s[3] = r03 ^ ((!r04) & r00);
    s[4] = r04 ^ ((!r00) & r01);

    s[5] = r05 ^ ((!r06) & r07);
    s[6] = r06 ^ ((!r07) & r08);
    s[7] = r07 ^ ((!r08) & r09);
    s[8] = r08 ^ ((!r09) & r05);
    s[9] = r09 ^ ((!r05) & r06);

    s[10] = r10 ^ ((!r11) & r12);
    s[11] = r11 ^ ((!r12) & r13);
    s[12] = r12 ^ ((!r13) & r14);
    s[13] = r13 ^ ((!r14) & r10);
    s[14] = r14 ^ ((!r10) & r11);

    s[15] = r15 ^ ((!r16) & r17);
    s[16] = r16 ^ ((!r17) & r18);
    s[17] = r17 ^ ((!r18) & r19);
    s[18] = r18 ^ ((!r19) & r15);
    s[19] = r19 ^ ((!r15) & r16);

    s[20] = r20 ^ ((!r21) & r22);
    s[21] = r21 ^ ((!r22) & r23);
    s[22] = r22 ^ ((!r23) & r24);
    s[23] = r23 ^ ((!r24) & r20);
    s[24] = r24 ^ ((!r20) & r21);
}

pub fn keccak_f1600_scalar(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        prevent_llvm_loop_vectorize();
        keccak_round_scalar(state, rc);
    }
}

pub fn keccak_f1600_x4_scalar(states: &mut [[u64; 25]; 4]) {
    for rc in KECCAK_RC {
        prevent_llvm_loop_vectorize();
        keccak_round_scalar(&mut states[0], rc);
        keccak_round_scalar(&mut states[1], rc);
        keccak_round_scalar(&mut states[2], rc);
        keccak_round_scalar(&mut states[3], rc);
    }
}

// ============================================================================
// 2. `x86_64` AVX2 4-Way Kernel with Neves-Aumasson `-28` / `-36` Offsets
// ============================================================================

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
macro_rules! avx2_rotl64 {
    ($v:expr, $r:expr) => {{
        use core::arch::x86_64::*;
        const ROT: i32 = ($r) & 63;
        let val = $v;
        match ROT {
            0 => val,
            8 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6,
                    15, 8, 9, 10, 11, 12, 13, 14,
                ),
            ),
            16 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    6, 7, 0, 1, 2, 3, 4, 5, 14, 15, 8, 9, 10, 11, 12, 13, 6, 7, 0, 1, 2, 3, 4, 5,
                    14, 15, 8, 9, 10, 11, 12, 13,
                ),
            ),
            24 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    5, 6, 7, 0, 1, 2, 3, 4, 13, 14, 15, 8, 9, 10, 11, 12, 5, 6, 7, 0, 1, 2, 3, 4,
                    13, 14, 15, 8, 9, 10, 11, 12,
                ),
            ),
            32 => _mm256_shuffle_epi32::<0xB1>(val),
            40 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2,
                    11, 12, 13, 14, 15, 8, 9, 10,
                ),
            ),
            48 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1,
                    10, 11, 12, 13, 14, 15, 8, 9,
                ),
            ),
            56 => _mm256_shuffle_epi8(
                val,
                _mm256_setr_epi8(
                    1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0,
                    9, 10, 11, 12, 13, 14, 15, 8,
                ),
            ),
            _ => _mm256_or_si256(
                _mm256_slli_epi64::<ROT>(val),
                _mm256_srli_epi64::<{ (64 - ROT) & 63 }>(val),
            ),
        }
    }};
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub fn keccak_f1600_x4_avx2(states: &mut [[u64; 25]; 4]) {
    unsafe {
        use core::arch::x86_64::*;
        let mut a: [__m256i; 25] = core::array::from_fn(|i| {
            _mm256_setr_epi64x(
                states[0][i] as i64,
                states[1][i] as i64,
                states[2][i] as i64,
                states[3][i] as i64,
            )
        });

        macro_rules! round_offset {
            ($delta:expr, $rc:expr) => {{
                let c0 = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[0], a[5]), _mm256_xor_si256(a[10], a[15])),
                    a[20],
                );
                let c1 = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[1], a[6]), _mm256_xor_si256(a[11], a[16])),
                    a[21],
                );
                let c2 = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[2], a[7]), _mm256_xor_si256(a[12], a[17])),
                    a[22],
                );
                let c3 = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[3], a[8]), _mm256_xor_si256(a[13], a[18])),
                    a[23],
                );
                let c4 = _mm256_xor_si256(
                    _mm256_xor_si256(_mm256_xor_si256(a[4], a[9]), _mm256_xor_si256(a[14], a[19])),
                    a[24],
                );

                let d0 = _mm256_xor_si256(c4, avx2_rotl64!(c1, 1));
                let d1 = _mm256_xor_si256(c0, avx2_rotl64!(c2, 1));
                let d2 = _mm256_xor_si256(c1, avx2_rotl64!(c3, 1));
                let d3 = _mm256_xor_si256(c2, avx2_rotl64!(c4, 1));
                let d4 = _mm256_xor_si256(c3, avx2_rotl64!(c0, 1));

                // Row y=0: lanes 0(0), 6(44), 12(43), 18(21), 24(14)
                let r00 = avx2_rotl64!(_mm256_xor_si256(a[0], d0), 0 + $delta);
                let r01 = avx2_rotl64!(_mm256_xor_si256(a[6], d1), 44 + $delta);
                let r02 = avx2_rotl64!(_mm256_xor_si256(a[12], d2), 43 + $delta);
                let r03 = avx2_rotl64!(_mm256_xor_si256(a[18], d3), 21 + $delta);
                let r04 = avx2_rotl64!(_mm256_xor_si256(a[24], d4), 14 + $delta);

                // Row y=1: lanes 3(28), 9(20), 10(3), 16(45), 22(61)
                let r05 = avx2_rotl64!(_mm256_xor_si256(a[3], d3), 28 + $delta);
                let r06 = avx2_rotl64!(_mm256_xor_si256(a[9], d4), 20 + $delta);
                let r07 = avx2_rotl64!(_mm256_xor_si256(a[10], d0), 3 + $delta);
                let r08 = avx2_rotl64!(_mm256_xor_si256(a[16], d1), 45 + $delta);
                let r09 = avx2_rotl64!(_mm256_xor_si256(a[22], d2), 61 + $delta);

                // Row y=2: lanes 1(1), 7(6), 13(25), 19(8), 20(18)
                let r10 = avx2_rotl64!(_mm256_xor_si256(a[1], d1), 1 + $delta);
                let r11 = avx2_rotl64!(_mm256_xor_si256(a[7], d2), 6 + $delta);
                let r12 = avx2_rotl64!(_mm256_xor_si256(a[13], d3), 25 + $delta);
                let r13 = avx2_rotl64!(_mm256_xor_si256(a[19], d4), 8 + $delta);
                let r14 = avx2_rotl64!(_mm256_xor_si256(a[20], d0), 18 + $delta);

                // Row y=3: lanes 4(27), 5(36), 11(10), 17(15), 23(56)
                let r15 = avx2_rotl64!(_mm256_xor_si256(a[4], d4), 27 + $delta);
                let r16 = avx2_rotl64!(_mm256_xor_si256(a[5], d0), 36 + $delta);
                let r17 = avx2_rotl64!(_mm256_xor_si256(a[11], d1), 10 + $delta);
                let r18 = avx2_rotl64!(_mm256_xor_si256(a[17], d2), 15 + $delta);
                let r19 = avx2_rotl64!(_mm256_xor_si256(a[23], d3), 56 + $delta);

                // Row y=4: lanes 2(62), 8(55), 14(39), 15(41), 21(2)
                let r20 = avx2_rotl64!(_mm256_xor_si256(a[2], d2), 62 + $delta);
                let r21 = avx2_rotl64!(_mm256_xor_si256(a[8], d3), 55 + $delta);
                let r22 = avx2_rotl64!(_mm256_xor_si256(a[14], d4), 39 + $delta);
                let r23 = avx2_rotl64!(_mm256_xor_si256(a[15], d0), 41 + $delta);
                let r24 = avx2_rotl64!(_mm256_xor_si256(a[21], d1), 2 + $delta);

                a[0] = _mm256_xor_si256(
                    _mm256_xor_si256(r00, _mm256_andnot_si256(r01, r02)),
                    _mm256_set1_epi64x($rc as i64),
                );
                a[1] = _mm256_xor_si256(r01, _mm256_andnot_si256(r02, r03));
                a[2] = _mm256_xor_si256(r02, _mm256_andnot_si256(r03, r04));
                a[3] = _mm256_xor_si256(r03, _mm256_andnot_si256(r04, r00));
                a[4] = _mm256_xor_si256(r04, _mm256_andnot_si256(r00, r01));

                a[5] = _mm256_xor_si256(r05, _mm256_andnot_si256(r06, r07));
                a[6] = _mm256_xor_si256(r06, _mm256_andnot_si256(r07, r08));
                a[7] = _mm256_xor_si256(r07, _mm256_andnot_si256(r08, r09));
                a[8] = _mm256_xor_si256(r08, _mm256_andnot_si256(r09, r05));
                a[9] = _mm256_xor_si256(r09, _mm256_andnot_si256(r05, r06));

                a[10] = _mm256_xor_si256(r10, _mm256_andnot_si256(r11, r12));
                a[11] = _mm256_xor_si256(r11, _mm256_andnot_si256(r12, r13));
                a[12] = _mm256_xor_si256(r12, _mm256_andnot_si256(r13, r14));
                a[13] = _mm256_xor_si256(r13, _mm256_andnot_si256(r14, r10));
                a[14] = _mm256_xor_si256(r14, _mm256_andnot_si256(r10, r11));

                a[15] = _mm256_xor_si256(r15, _mm256_andnot_si256(r16, r17));
                a[16] = _mm256_xor_si256(r16, _mm256_andnot_si256(r17, r18));
                a[17] = _mm256_xor_si256(r17, _mm256_andnot_si256(r18, r19));
                a[18] = _mm256_xor_si256(r18, _mm256_andnot_si256(r19, r15));
                a[19] = _mm256_xor_si256(r19, _mm256_andnot_si256(r15, r16));

                a[20] = _mm256_xor_si256(r20, _mm256_andnot_si256(r21, r22));
                a[21] = _mm256_xor_si256(r21, _mm256_andnot_si256(r22, r23));
                a[22] = _mm256_xor_si256(r22, _mm256_andnot_si256(r23, r24));
                a[23] = _mm256_xor_si256(r23, _mm256_andnot_si256(r24, r20));
                a[24] = _mm256_xor_si256(r24, _mm256_andnot_si256(r20, r21));
            }};
        }

        // 12 pairs of (even round: delta = +36 ≡ -28 mod 64; odd round: delta = +28 ≡ -36 mod 64):
        for pair in 0..12 {
            prevent_llvm_loop_vectorize();
            let rc_even = KECCAK_RC[2 * pair].rotate_left(36);
            let rc_odd = KECCAK_RC[2 * pair + 1];
            round_offset!(36, rc_even);
            round_offset!(28, rc_odd);
        }

        let mut lane_buf = [0u64; 4];
        for i in 0..25 {
            _mm256_storeu_si256(lane_buf.as_mut_ptr() as *mut __m256i, a[i]);
            states[0][i] = lane_buf[0];
            states[1][i] = lane_buf[1];
            states[2][i] = lane_buf[2];
            states[3][i] = lane_buf[3];
        }
        lane_buf.zeroize();
    }
}

// ============================================================================
// 3. `aarch64` `2×Vector + 1×Scalar` 3-Way Hybrid (`FEAT_SHA3` + `NEON` Fallback)
// ============================================================================

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,sha3")]
pub unsafe fn keccak_f1600_x3_neon_sha3(states: &mut [[u64; 25]; 3]) {
    use core::arch::aarch64::*;

    let mut v: [uint64x2_t; 25] = core::array::from_fn(|i| {
        let pair = [states[0][i], states[1][i]];
        vld1q_u64(pair.as_ptr())
    });
    let mut s2 = states[2];

    for &rc in &KECCAK_RC {
        prevent_llvm_loop_vectorize();
        let c0 = veor3q_u64(veor3q_u64(v[0], v[5], v[10]), v[15], v[20]);
        let c1 = veor3q_u64(veor3q_u64(v[1], v[6], v[11]), v[16], v[21]);
        let c2 = veor3q_u64(veor3q_u64(v[2], v[7], v[12]), v[17], v[22]);
        let c3 = veor3q_u64(veor3q_u64(v[3], v[8], v[13]), v[18], v[23]);
        let c4 = veor3q_u64(veor3q_u64(v[4], v[9], v[14]), v[19], v[24]);

        let d0 = vrax1q_u64(c4, c1);
        let d1 = vrax1q_u64(c0, c2);
        let d2 = vrax1q_u64(c1, c3);
        let d3 = vrax1q_u64(c2, c4);
        let d4 = vrax1q_u64(c3, c0);

        // Interleave State 2 on the integer ALU pipes alongside the 2-way vector SHA3 pipes (`000003` §Hybrid calls):
        keccak_round_scalar(&mut s2, rc);

        // `vxarq_u64::<IMM>(a, d)` computes `rotr64(a ^ d, IMM) == rotl64(a ^ d, 64 - IMM)`:
        let r00 = veorq_u64(v[0], d0);
        let r01 = vxarq_u64::<{ 64 - 44 }>(v[6], d1);
        let r02 = vxarq_u64::<{ 64 - 43 }>(v[12], d2);
        let r03 = vxarq_u64::<{ 64 - 21 }>(v[18], d3);
        let r04 = vxarq_u64::<{ 64 - 14 }>(v[24], d4);

        let r05 = vxarq_u64::<{ 64 - 28 }>(v[3], d3);
        let r06 = vxarq_u64::<{ 64 - 20 }>(v[9], d4);
        let r07 = vxarq_u64::<{ 64 - 3 }>(v[10], d0);
        let r08 = vxarq_u64::<{ 64 - 45 }>(v[16], d1);
        let r09 = vxarq_u64::<{ 64 - 61 }>(v[22], d2);

        let r10 = vxarq_u64::<{ 64 - 1 }>(v[1], d1);
        let r11 = vxarq_u64::<{ 64 - 6 }>(v[7], d2);
        let r12 = vxarq_u64::<{ 64 - 25 }>(v[13], d3);
        let r13 = vxarq_u64::<{ 64 - 8 }>(v[19], d4);
        let r14 = vxarq_u64::<{ 64 - 18 }>(v[20], d0);

        let r15 = vxarq_u64::<{ 64 - 27 }>(v[4], d4);
        let r16 = vxarq_u64::<{ 64 - 36 }>(v[5], d0);
        let r17 = vxarq_u64::<{ 64 - 10 }>(v[11], d1);
        let r18 = vxarq_u64::<{ 64 - 15 }>(v[17], d2);
        let r19 = vxarq_u64::<{ 64 - 56 }>(v[23], d3);

        let r20 = vxarq_u64::<{ 64 - 62 }>(v[2], d2);
        let r21 = vxarq_u64::<{ 64 - 55 }>(v[8], d3);
        let r22 = vxarq_u64::<{ 64 - 39 }>(v[14], d4);
        let r23 = vxarq_u64::<{ 64 - 41 }>(v[15], d0);
        let r24 = vxarq_u64::<{ 64 - 2 }>(v[21], d1);

        // `vbcaxq_u64(a, b, c) == a ^ (b & !c)`, so `a[x] ^ ((!a[x+1]) & a[x+2]) == vbcaxq_u64(a[x], a[x+2], a[x+1])`:
        v[0] = veorq_u64(vbcaxq_u64(r00, r02, r01), vdupq_n_u64(rc));
        v[1] = vbcaxq_u64(r01, r03, r02);
        v[2] = vbcaxq_u64(r02, r04, r03);
        v[3] = vbcaxq_u64(r03, r00, r04);
        v[4] = vbcaxq_u64(r04, r01, r00);

        v[5] = vbcaxq_u64(r05, r07, r06);
        v[6] = vbcaxq_u64(r06, r08, r07);
        v[7] = vbcaxq_u64(r07, r09, r08);
        v[8] = vbcaxq_u64(r08, r05, r09);
        v[9] = vbcaxq_u64(r09, r06, r05);

        v[10] = vbcaxq_u64(r10, r12, r11);
        v[11] = vbcaxq_u64(r11, r13, r12);
        v[12] = vbcaxq_u64(r12, r14, r13);
        v[13] = vbcaxq_u64(r13, r10, r14);
        v[14] = vbcaxq_u64(r14, r11, r10);

        v[15] = vbcaxq_u64(r15, r17, r16);
        v[16] = vbcaxq_u64(r16, r18, r17);
        v[17] = vbcaxq_u64(r17, r19, r18);
        v[18] = vbcaxq_u64(r18, r15, r19);
        v[19] = vbcaxq_u64(r19, r16, r15);

        v[20] = vbcaxq_u64(r20, r22, r21);
        v[21] = vbcaxq_u64(r21, r23, r22);
        v[22] = vbcaxq_u64(r22, r24, r23);
        v[23] = vbcaxq_u64(r23, r20, r24);
        v[24] = vbcaxq_u64(r24, r21, r20);
    }

    let mut pair = [0u64; 2];
    for i in 0..25 {
        vst1q_u64(pair.as_mut_ptr(), v[i]);
        states[0][i] = pair[0];
        states[1][i] = pair[1];
    }
    pair.zeroize();
    states[2] = s2;
    s2.zeroize();
}

#[cfg(target_arch = "aarch64")]
macro_rules! neon_rotl64 {
    ($x:expr, $r:expr) => {{
        let val = $x;
        vsriq_n_u64::<{ 64 - ($r) }>(vshlq_n_u64::<{ $r }>(val), val)
    }};
}

/// Pure ARMv8.0 `2×NEON + 1×Scalar` fallback when `FEAT_SHA3` is unavailable.
#[cfg(target_arch = "aarch64")]
pub fn keccak_f1600_x3_neon_plain(states: &mut [[u64; 25]; 3]) {
    unsafe {
        use core::arch::aarch64::*;
        let mut v: [uint64x2_t; 25] = core::array::from_fn(|i| {
            let pair = [states[0][i], states[1][i]];
            vld1q_u64(pair.as_ptr())
        });
        let mut s2 = states[2];

        for &rc in &KECCAK_RC {
            prevent_llvm_loop_vectorize();
            let c0 = veorq_u64(veorq_u64(veorq_u64(v[0], v[5]), veorq_u64(v[10], v[15])), v[20]);
            let c1 = veorq_u64(veorq_u64(veorq_u64(v[1], v[6]), veorq_u64(v[11], v[16])), v[21]);
            let c2 = veorq_u64(veorq_u64(veorq_u64(v[2], v[7]), veorq_u64(v[12], v[17])), v[22]);
            let c3 = veorq_u64(veorq_u64(veorq_u64(v[3], v[8]), veorq_u64(v[13], v[18])), v[23]);
            let c4 = veorq_u64(veorq_u64(veorq_u64(v[4], v[9]), veorq_u64(v[14], v[19])), v[24]);

            let d0 = veorq_u64(c4, neon_rotl64!(c1, 1));
            let d1 = veorq_u64(c0, neon_rotl64!(c2, 1));
            let d2 = veorq_u64(c1, neon_rotl64!(c3, 1));
            let d3 = veorq_u64(c2, neon_rotl64!(c4, 1));
            let d4 = veorq_u64(c3, neon_rotl64!(c0, 1));

            keccak_round_scalar(&mut s2, rc);

            let r00 = veorq_u64(v[0], d0);
            let r01 = neon_rotl64!(veorq_u64(v[6], d1), 44);
            let r02 = neon_rotl64!(veorq_u64(v[12], d2), 43);
            let r03 = neon_rotl64!(veorq_u64(v[18], d3), 21);
            let r04 = neon_rotl64!(veorq_u64(v[24], d4), 14);

            let r05 = neon_rotl64!(veorq_u64(v[3], d3), 28);
            let r06 = neon_rotl64!(veorq_u64(v[9], d4), 20);
            let r07 = neon_rotl64!(veorq_u64(v[10], d0), 3);
            let r08 = neon_rotl64!(veorq_u64(v[16], d1), 45);
            let r09 = neon_rotl64!(veorq_u64(v[22], d2), 61);

            let r10 = neon_rotl64!(veorq_u64(v[1], d1), 1);
            let r11 = neon_rotl64!(veorq_u64(v[7], d2), 6);
            let r12 = neon_rotl64!(veorq_u64(v[13], d3), 25);
            let r13 = neon_rotl64!(veorq_u64(v[19], d4), 8);
            let r14 = neon_rotl64!(veorq_u64(v[20], d0), 18);

            let r15 = neon_rotl64!(veorq_u64(v[4], d4), 27);
            let r16 = neon_rotl64!(veorq_u64(v[5], d0), 36);
            let r17 = neon_rotl64!(veorq_u64(v[11], d1), 10);
            let r18 = neon_rotl64!(veorq_u64(v[17], d2), 15);
            let r19 = neon_rotl64!(veorq_u64(v[23], d3), 56);

            let r20 = neon_rotl64!(veorq_u64(v[2], d2), 62);
            let r21 = neon_rotl64!(veorq_u64(v[8], d3), 55);
            let r22 = neon_rotl64!(veorq_u64(v[14], d4), 39);
            let r23 = neon_rotl64!(veorq_u64(v[15], d0), 41);
            let r24 = neon_rotl64!(veorq_u64(v[21], d1), 2);

            // `vbicq_u64(c, b) == c & !b`:
            v[0] = veorq_u64(veorq_u64(r00, vbicq_u64(r02, r01)), vdupq_n_u64(rc));
            v[1] = veorq_u64(r01, vbicq_u64(r03, r02));
            v[2] = veorq_u64(r02, vbicq_u64(r04, r03));
            v[3] = veorq_u64(r03, vbicq_u64(r00, r04));
            v[4] = veorq_u64(r04, vbicq_u64(r01, r00));

            v[5] = veorq_u64(r05, vbicq_u64(r07, r06));
            v[6] = veorq_u64(r06, vbicq_u64(r08, r07));
            v[7] = veorq_u64(r07, vbicq_u64(r09, r08));
            v[8] = veorq_u64(r08, vbicq_u64(r05, r09));
            v[9] = veorq_u64(r09, vbicq_u64(r06, r05));

            v[10] = veorq_u64(r10, vbicq_u64(r12, r11));
            v[11] = veorq_u64(r11, vbicq_u64(r13, r12));
            v[12] = veorq_u64(r12, vbicq_u64(r14, r13));
            v[13] = veorq_u64(r13, vbicq_u64(r10, r14));
            v[14] = veorq_u64(r14, vbicq_u64(r11, r10));

            v[15] = veorq_u64(r15, vbicq_u64(r17, r16));
            v[16] = veorq_u64(r16, vbicq_u64(r18, r17));
            v[17] = veorq_u64(r17, vbicq_u64(r19, r18));
            v[18] = veorq_u64(r18, vbicq_u64(r15, r19));
            v[19] = veorq_u64(r19, vbicq_u64(r16, r15));

            v[20] = veorq_u64(r20, vbicq_u64(r22, r21));
            v[21] = veorq_u64(r21, vbicq_u64(r23, r22));
            v[22] = veorq_u64(r22, vbicq_u64(r24, r23));
            v[23] = veorq_u64(r23, vbicq_u64(r20, r24));
            v[24] = veorq_u64(r24, vbicq_u64(r21, r20));
        }

        let mut pair = [0u64; 2];
        for i in 0..25 {
            vst1q_u64(pair.as_mut_ptr(), v[i]);
            states[0][i] = pair[0];
            states[1][i] = pair[1];
        }
        pair.zeroize();
        states[2] = s2;
        s2.zeroize();
    }
}

/// Pure 2-way `FEAT_SHA3` NEON kernel for 2-state batches and 4-state `2×2` execution on Apple Silicon
/// (where all 4 vector pipes execute SHA-3 instructions at 4/cycle!).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,sha3")]
pub unsafe fn keccak_f1600_x2_neon_sha3(s0: &mut [u64; 25], s1: &mut [u64; 25]) {
    use core::arch::aarch64::*;
    let mut v: [uint64x2_t; 25] = core::array::from_fn(|i| {
        let pair = [s0[i], s1[i]];
        vld1q_u64(pair.as_ptr())
    });

    for &rc in &KECCAK_RC {
        prevent_llvm_loop_vectorize();
        let c0 = veor3q_u64(veor3q_u64(v[0], v[5], v[10]), v[15], v[20]);
        let c1 = veor3q_u64(veor3q_u64(v[1], v[6], v[11]), v[16], v[21]);
        let c2 = veor3q_u64(veor3q_u64(v[2], v[7], v[12]), v[17], v[22]);
        let c3 = veor3q_u64(veor3q_u64(v[3], v[8], v[13]), v[18], v[23]);
        let c4 = veor3q_u64(veor3q_u64(v[4], v[9], v[14]), v[19], v[24]);

        let d0 = vrax1q_u64(c4, c1);
        let d1 = vrax1q_u64(c0, c2);
        let d2 = vrax1q_u64(c1, c3);
        let d3 = vrax1q_u64(c2, c4);
        let d4 = vrax1q_u64(c3, c0);

        let r00 = veorq_u64(v[0], d0);
        let r01 = vxarq_u64::<{ 64 - 44 }>(v[6], d1);
        let r02 = vxarq_u64::<{ 64 - 43 }>(v[12], d2);
        let r03 = vxarq_u64::<{ 64 - 21 }>(v[18], d3);
        let r04 = vxarq_u64::<{ 64 - 14 }>(v[24], d4);

        let r05 = vxarq_u64::<{ 64 - 28 }>(v[3], d3);
        let r06 = vxarq_u64::<{ 64 - 20 }>(v[9], d4);
        let r07 = vxarq_u64::<{ 64 - 3 }>(v[10], d0);
        let r08 = vxarq_u64::<{ 64 - 45 }>(v[16], d1);
        let r09 = vxarq_u64::<{ 64 - 61 }>(v[22], d2);

        let r10 = vxarq_u64::<{ 64 - 1 }>(v[1], d1);
        let r11 = vxarq_u64::<{ 64 - 6 }>(v[7], d2);
        let r12 = vxarq_u64::<{ 64 - 25 }>(v[13], d3);
        let r13 = vxarq_u64::<{ 64 - 8 }>(v[19], d4);
        let r14 = vxarq_u64::<{ 64 - 18 }>(v[20], d0);

        let r15 = vxarq_u64::<{ 64 - 27 }>(v[4], d4);
        let r16 = vxarq_u64::<{ 64 - 36 }>(v[5], d0);
        let r17 = vxarq_u64::<{ 64 - 10 }>(v[11], d1);
        let r18 = vxarq_u64::<{ 64 - 15 }>(v[17], d2);
        let r19 = vxarq_u64::<{ 64 - 56 }>(v[23], d3);

        let r20 = vxarq_u64::<{ 64 - 62 }>(v[2], d2);
        let r21 = vxarq_u64::<{ 64 - 55 }>(v[8], d3);
        let r22 = vxarq_u64::<{ 64 - 39 }>(v[14], d4);
        let r23 = vxarq_u64::<{ 64 - 41 }>(v[15], d0);
        let r24 = vxarq_u64::<{ 64 - 2 }>(v[21], d1);

        v[0] = veorq_u64(vbcaxq_u64(r00, r02, r01), vdupq_n_u64(rc));
        v[1] = vbcaxq_u64(r01, r03, r02);
        v[2] = vbcaxq_u64(r02, r04, r03);
        v[3] = vbcaxq_u64(r03, r00, r04);
        v[4] = vbcaxq_u64(r04, r01, r00);

        v[5] = vbcaxq_u64(r05, r07, r06);
        v[6] = vbcaxq_u64(r06, r08, r07);
        v[7] = vbcaxq_u64(r07, r09, r08);
        v[8] = vbcaxq_u64(r08, r05, r09);
        v[9] = vbcaxq_u64(r09, r06, r05);

        v[10] = vbcaxq_u64(r10, r12, r11);
        v[11] = vbcaxq_u64(r11, r13, r12);
        v[12] = vbcaxq_u64(r12, r14, r13);
        v[13] = vbcaxq_u64(r13, r10, r14);
        v[14] = vbcaxq_u64(r14, r11, r10);

        v[15] = vbcaxq_u64(r15, r17, r16);
        v[16] = vbcaxq_u64(r16, r18, r17);
        v[17] = vbcaxq_u64(r17, r19, r18);
        v[18] = vbcaxq_u64(r18, r15, r19);
        v[19] = vbcaxq_u64(r19, r16, r15);

        v[20] = vbcaxq_u64(r20, r22, r21);
        v[21] = vbcaxq_u64(r21, r23, r22);
        v[22] = vbcaxq_u64(r22, r24, r23);
        v[23] = vbcaxq_u64(r23, r20, r24);
        v[24] = vbcaxq_u64(r24, r21, r20);
    }

    let mut pair = [0u64; 2];
    for i in 0..25 {
        vst1q_u64(pair.as_mut_ptr(), v[i]);
        s0[i] = pair[0];
        s1[i] = pair[1];
    }
    pair.zeroize();
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn has_aarch64_sha3() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let detected = std::arch::is_aarch64_feature_detected!("sha3");
            CACHED.store(if detected { 2 } else { 1 }, Ordering::Relaxed);
            detected
        }
    }
}

/// Dispatches 3 independent `Keccak-f[1600]` states using the fastest available hardware kernel.
pub fn keccak_f1600_x3(states: &mut [[u64; 25]; 3]) {
    #[cfg(target_arch = "aarch64")]
    {
        if has_aarch64_sha3() {
            // SAFETY: `has_aarch64_sha3()` verified `FEAT_SHA3`, and `neon` is baseline on `aarch64`.
            unsafe { keccak_f1600_x3_neon_sha3(states) };
        } else {
            keccak_f1600_x3_neon_plain(states);
        }
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        let mut four = [states[0], states[1], states[2], [0u64; 25]];
        keccak_f1600_x4_avx2(&mut four);
        states[0] = four[0];
        states[1] = four[1];
        states[2] = four[2];
        four.zeroize();
        return;
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "avx2")
    )))]
    {
        keccak_f1600_scalar(&mut states[0]);
        keccak_f1600_scalar(&mut states[1]);
        keccak_f1600_scalar(&mut states[2]);
    }
}

/// Dispatches 4 independent `Keccak-f[1600]` states using the fastest available hardware kernel.
pub fn keccak_f1600_x4(states: &mut [[u64; 25]; 4]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        keccak_f1600_x4_avx2(states);
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if has_aarch64_sha3() {
            let [s0, s1, s2, s3] = states;
            // SAFETY: `has_aarch64_sha3()` verified `FEAT_SHA3`, and `neon` is baseline on `aarch64`.
            unsafe {
                keccak_f1600_x2_neon_sha3(s0, s1);
                keccak_f1600_x2_neon_sha3(s2, s3);
            }
        } else {
            let mut tri = [states[0], states[1], states[2]];
            keccak_f1600_x3_neon_plain(&mut tri);
            states[0] = tri[0];
            states[1] = tri[1];
            states[2] = tri[2];
            tri.zeroize();
            keccak_f1600_scalar(&mut states[3]);
        }
        return;
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", target_feature = "avx2")
    )))]
    {
        keccak_f1600_x4_scalar(states);
    }
}

// ============================================================================
// 4. Multi-Stream XOF Sponges (`Shake128x4`, `Shake256x4`, `Shake256x3`)
// ============================================================================

#[inline(always)]
fn xor_bytes_into_state(state: &mut [u64; 25], offset: usize, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        let pos = offset + i;
        state[pos >> 3] ^= (b as u64) << ((pos & 7) << 3);
    }
}

#[inline(always)]
fn extract_bytes_from_state(state: &[u64; 25], offset: usize, dst: &mut [u8]) {
    if offset == 0 && (dst.len() & 7) == 0 {
        for (lane_idx, chunk) in dst.chunks_exact_mut(8).enumerate() {
            chunk.copy_from_slice(&state[lane_idx].to_le_bytes());
        }
    } else {
        for (i, out) in dst.iter_mut().enumerate() {
            let pos = offset + i;
            *out = (state[pos >> 3] >> ((pos & 7) << 3)) as u8;
        }
    }
}

#[inline]
fn absorb_padded_single<const RATE: usize>(state: &mut [u64; 25], input: &[u8], domain_sep: u8) {
    let mut off = 0usize;
    while off + RATE <= input.len() {
        xor_bytes_into_state(state, 0, &input[off..off + RATE]);
        keccak_f1600_scalar(state);
        off += RATE;
    }
    let rem = input.len() - off;
    if rem > 0 {
        xor_bytes_into_state(state, 0, &input[off..]);
    }
    state[rem >> 3] ^= (domain_sep as u64) << ((rem & 7) << 3);
    state[(RATE - 1) >> 3] ^= 0x80u64 << (((RATE - 1) & 7) << 3);
}

/// 4-way parallel `SHAKE` XOF reader parameterized by byte `RATE` (`168` for `SHAKE128`, `136` for `SHAKE256`).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct MultiShakeX4<const RATE: usize> {
    states: [[u64; 25]; 4],
    pos: usize,
}

pub type Shake128x4 = MultiShakeX4<SHAKE128_RATE>;
pub type Shake256x4 = MultiShakeX4<SHAKE256_RATE>;

impl<const RATE: usize> MultiShakeX4<RATE> {
    /// Absorbs 4 short inputs (`< RATE` bytes each, e.g. `34 B` `ExpandA` seeds or `66 B` `ExpandMask`
    /// seeds) and executes the initial 4-way permutation in a single SIMD call.
    pub fn absorb_short(inputs: [&[u8]; 4]) -> Self {
        let mut states = [[0u64; 25]; 4];
        let all_short = inputs.iter().all(|s| s.len() < RATE);
        if all_short {
            for lane in 0..4 {
                let inp = inputs[lane];
                xor_bytes_into_state(&mut states[lane], 0, inp);
                let rem = inp.len();
                states[lane][rem >> 3] ^= (SHAKE_DOMAIN_SEP as u64) << ((rem & 7) << 3);
                states[lane][(RATE - 1) >> 3] ^= 0x80u64 << (((RATE - 1) & 7) << 3);
            }
        } else {
            for lane in 0..4 {
                absorb_padded_single::<RATE>(&mut states[lane], inputs[lane], SHAKE_DOMAIN_SEP);
            }
        }
        keccak_f1600_x4(&mut states);
        Self { states, pos: 0 }
    }

    /// Squeezes `out[lane].len()` bytes (must all share the same length) from all 4 lanes in lockstep.
    pub fn squeeze_lockstep(&mut self, mut outs: [&mut [u8]; 4]) {
        let total = outs[0].len();
        debug_assert!(outs.iter().all(|o| o.len() == total));
        let mut written = 0usize;
        while written < total {
            if self.pos == RATE {
                keccak_f1600_x4(&mut self.states);
                self.pos = 0;
            }
            let avail = (RATE - self.pos).min(total - written);
            for (lane, dst) in outs.iter_mut().enumerate() {
                extract_bytes_from_state(
                    &self.states[lane],
                    self.pos,
                    &mut dst[written..written + avail],
                );
            }
            self.pos += avail;
            written += avail;
        }
    }

    /// Reads the next `RATE` bytes per lane, including any unread partial block.
    #[inline]
    pub fn squeeze_next_blocks(&mut self, outs: &mut [[u8; RATE]; 4]) {
        self.squeeze_lockstep(outs.each_mut().map(|out| &mut out[..]));
    }
}

/// 3-way parallel `SHAKE` XOF reader matching `aarch64`'s native `2×Vector + 1×Scalar` width
/// (e.g. `PQ-TKD` `72`-stream `ExpandA0` = `24 × 3` with zero wasted lanes!).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct MultiShakeX3<const RATE: usize> {
    states: [[u64; 25]; 3],
    pos: usize,
}

pub type Shake128x3 = MultiShakeX3<SHAKE128_RATE>;
pub type Shake256x3 = MultiShakeX3<SHAKE256_RATE>;

impl<const RATE: usize> MultiShakeX3<RATE> {
    pub fn absorb_short(inputs: [&[u8]; 3]) -> Self {
        let mut states = [[0u64; 25]; 3];
        let all_short = inputs.iter().all(|s| s.len() < RATE);
        if all_short {
            for lane in 0..3 {
                let inp = inputs[lane];
                xor_bytes_into_state(&mut states[lane], 0, inp);
                let rem = inp.len();
                states[lane][rem >> 3] ^= (SHAKE_DOMAIN_SEP as u64) << ((rem & 7) << 3);
                states[lane][(RATE - 1) >> 3] ^= 0x80u64 << (((RATE - 1) & 7) << 3);
            }
        } else {
            for lane in 0..3 {
                absorb_padded_single::<RATE>(&mut states[lane], inputs[lane], SHAKE_DOMAIN_SEP);
            }
        }
        keccak_f1600_x3(&mut states);
        Self { states, pos: 0 }
    }

    pub fn squeeze_lockstep(&mut self, mut outs: [&mut [u8]; 3]) {
        let total = outs[0].len();
        debug_assert!(outs.iter().all(|o| o.len() == total));
        let mut written = 0usize;
        while written < total {
            if self.pos == RATE {
                keccak_f1600_x3(&mut self.states);
                self.pos = 0;
            }
            let avail = (RATE - self.pos).min(total - written);
            for (lane, dst) in outs.iter_mut().enumerate() {
                extract_bytes_from_state(
                    &self.states[lane],
                    self.pos,
                    &mut dst[written..written + avail],
                );
            }
            self.pos += avail;
            written += avail;
        }
    }
}

/// Static Lane-Sharing Schedule (`000003` §Schedules):
/// Runs a long serial `SHA3-256` absorption in Lane 0 while simultaneously squeezing 3 short-seed
/// `SHAKE256` sampler streams in Lanes 1..=3 during the same 4-way SIMD permutation calls!
pub fn sha3_256_with_shake256_x3_lane_share(
    serial_sha3_input: &[u8],
    sampler_seeds: [&[u8]; 3],
    sampler_outputs: [&mut [u8]; 3],
) -> [u8; 32] {
    let mut states = [[0u64; 25]; 4];

    // Prepare final padded block buffer for Lane 0 (`SHA3-256`, rate = 136 B, domain = 0x06):
    let full_blocks = serial_sha3_input.len() / SHAKE256_RATE;
    let total_absorb_calls = full_blocks + 1;

    // Initialize Lanes 1..=3 with short `SHAKE256` seeds (< 136 B):
    for s_idx in 0..3 {
        let seed = sampler_seeds[s_idx];
        if seed.len() < SHAKE256_RATE {
            xor_bytes_into_state(&mut states[s_idx + 1], 0, seed);
            let rem = seed.len();
            states[s_idx + 1][rem >> 3] ^= (SHAKE_DOMAIN_SEP as u64) << ((rem & 7) << 3);
            states[s_idx + 1][(SHAKE256_RATE - 1) >> 3] ^=
                0x80u64 << (((SHAKE256_RATE - 1) & 7) << 3);
        } else {
            absorb_padded_single::<SHAKE256_RATE>(&mut states[s_idx + 1], seed, SHAKE_DOMAIN_SEP);
        }
    }

    let mut sampler_written = [0usize; 3];
    let mut lane0_done = false;
    let mut step = 0usize;

    while !lane0_done
        || sampler_written[0] < sampler_outputs[0].len()
        || sampler_written[1] < sampler_outputs[1].len()
        || sampler_written[2] < sampler_outputs[2].len()
    {
        if step < full_blocks {
            let start = step * SHAKE256_RATE;
            xor_bytes_into_state(
                &mut states[0],
                0,
                &serial_sha3_input[start..start + SHAKE256_RATE],
            );
        } else if step == full_blocks {
            let start = full_blocks * SHAKE256_RATE;
            let rem_slice = &serial_sha3_input[start..];
            xor_bytes_into_state(&mut states[0], 0, rem_slice);
            let rem = rem_slice.len();
            states[0][rem >> 3] ^= (SHA3_DOMAIN_SEP as u64) << ((rem & 7) << 3);
            states[0][(SHAKE256_RATE - 1) >> 3] ^= 0x80u64 << (((SHAKE256_RATE - 1) & 7) << 3);
        }

        // If Lane 0 already finished absorbing on an earlier step, preserve `states[0]` so its final
        // digest isn't overwritten by extra permutations needed only by Lanes 1..=3:
        let saved_lane0 = if lane0_done { Some(states[0]) } else { None };
        keccak_f1600_x4(&mut states);
        if let Some(prev) = saved_lane0 {
            states[0] = prev;
        }
        if step + 1 >= total_absorb_calls {
            lane0_done = true;
        }

        for s_idx in 0..3 {
            let target_len = sampler_outputs[s_idx].len();
            if sampler_written[s_idx] < target_len {
                let take = SHAKE256_RATE.min(target_len - sampler_written[s_idx]);
                let w = sampler_written[s_idx];
                extract_bytes_from_state(
                    &states[s_idx + 1],
                    0,
                    &mut sampler_outputs[s_idx][w..w + take],
                );
                sampler_written[s_idx] += take;
            }
        }
        step += 1;
    }

    let mut digest = [0u8; 32];
    extract_bytes_from_state(&states[0], 0, &mut digest);
    states.zeroize();
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::Digest;
    use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

    #[test]
    fn shake_block_reads_continue_from_partial_reads() {
        let seeds: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
        let mut reader = Shake256x4::absorb_short(seeds);
        let mut prefix = [[0u8; 7]; 4];
        reader.squeeze_lockstep(prefix.each_mut().map(|p| &mut p[..]));
        let mut block = [[0u8; SHAKE256_RATE]; 4];
        reader.squeeze_next_blocks(&mut block);
        let mut tail = [[0u8; 5]; 4];
        reader.squeeze_lockstep(tail.each_mut().map(|p| &mut p[..]));
        for lane in 0..4 {
            let mut h = Shake256::default();
            h.update(seeds[lane]);
            let mut reference = h.finalize_xof();
            for got in [&prefix[lane][..], &block[lane], &tail[lane]] {
                let mut expected = vec![0; got.len()];
                reference.read(&mut expected);
                assert_eq!(got, expected);
            }
        }
    }

    #[test]
    fn multi_state_shake128_and_shake256_match_scalar_reference_bit_for_bit() {
        let s0 = b"rta-keccak-simd-seed-lane-0-alpha";
        let s1 = b"rta-keccak-simd-seed-lane-1-bravo-medium-len";
        let s2 = [0xA5u8; 200]; // multi-block > 168 B input!
        let s3 = b"";

        let mut x4_128 = Shake128x4::absorb_short([s0, s1, &s2, s3]);
        let mut out0 = [0u8; 511];
        let mut out1 = [0u8; 511];
        let mut out2 = [0u8; 511];
        let mut out3 = [0u8; 511];
        x4_128.squeeze_lockstep([&mut out0, &mut out1, &mut out2, &mut out3]);

        for (inp, got) in [
            (s0.as_slice(), &out0),
            (s1.as_slice(), &out1),
            (s2.as_slice(), &out2),
            (s3.as_slice(), &out3),
        ] {
            let mut h = Shake128::default();
            h.update(inp);
            let mut exp = [0u8; 511];
            h.finalize_xof().read(&mut exp);
            assert_eq!(got, &exp);
        }

        let mut x3_256 = Shake256x3::absorb_short([s0, s1, &s2]);
        let mut y0 = [0u8; 409];
        let mut y1 = [0u8; 409];
        let mut y2 = [0u8; 409];
        x3_256.squeeze_lockstep([&mut y0, &mut y1, &mut y2]);

        for (inp, got) in [
            (s0.as_slice(), &y0),
            (s1.as_slice(), &y1),
            (s2.as_slice(), &y2),
        ] {
            let mut h = Shake256::default();
            h.update(inp);
            let mut exp = [0u8; 409];
            h.finalize_xof().read(&mut exp);
            assert_eq!(got, &exp);
        }

        #[cfg(target_arch = "aarch64")]
        {
            // Explicitly cross-check ARMv8.0 `2×NEON + 1×Scalar` plain fallback against scalar:
            let mut st_plain = [[1u64; 25], [2u64; 25], [3u64; 25]];
            let mut st_ref = st_plain;
            keccak_f1600_x3_neon_plain(&mut st_plain);
            for s in &mut st_ref {
                keccak_f1600_scalar(s);
            }
            assert_eq!(st_plain, st_ref);
        }
    }

    #[test]
    fn lane_sharing_sha3_256_plus_3x_shake256_matches_independent_oracles() {
        let long_msg = vec![0x5Cu8; 1_952];
        let seeds: [&[u8]; 3] = [b"coin-0", b"coin-1-longer", b"coin-2-cbd4"];
        let mut o0 = [0u8; 256];
        let mut o1 = [0u8; 640];
        let mut o2 = [0u8; 300];
        let got_sha3 = sha3_256_with_shake256_x3_lane_share(
            &long_msg,
            seeds,
            [&mut o0, &mut o1, &mut o2],
        );

        let exp_sha3: [u8; 32] = sha3::Sha3_256::digest(&long_msg).into();
        assert_eq!(got_sha3, exp_sha3);

        for (seed, got) in [
            (seeds[0], o0.as_slice()),
            (seeds[1], o1.as_slice()),
            (seeds[2], o2.as_slice()),
        ] {
            let mut h = Shake256::default();
            h.update(seed);
            let mut exp = vec![0u8; got.len()];
            h.finalize_xof().read(&mut exp);
            assert_eq!(got, exp.as_slice());
        }
    }
}
