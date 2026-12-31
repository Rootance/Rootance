//! Compact `Moulin` Single-Scalar Gaussian Rejection & 6-Slot Pre-Signature Engine
//! (`RTA-CN-UPGRADE` §4.4.1, adapted from `crypto-notes/notes/000001-threshold-ml-dsa`).
//!
//! ### Why `Moulin` Single-Scalar Rejection Beats 16-Slot Uniform Box Signing
//! Standard threshold `ML-DSA-65` uniform masking samples $\mathbf{y} \in [-\gamma_1 + 1, \gamma_1)^L$,
//! executes a 2,816-coefficient bit-sliced interval comparison circuit online, and passes with only
//! `~19.6%` probability per slot — requiring **16 pre-signature slots** per bundle (`~96.9%` hit rate).
//!
//! `Moulin` (`000001` `specs/moulin-signing.md` & Lean-verified `Theorem R`) replaces all 2,816
//! online interval comparisons with **one single masked 44-bit scalar opening** $v \in \mathbb{F}_P$:
//! - **Exact Prime**: $P = 240 \cdot q \cdot 2^{13} + 1 = 16{,}476{,}570{,}255{,}361$ (`44`-bit prime,
//!   $P \equiv 1 \pmod q$, so rounding $\mathbb{F}_P \to \mathbb{Z}_q$ requires **zero divisions**).
//! - **Hadamard-Paley Nonce Block ($\mathbf{H}_{44} \otimes \mathbf{H}_{256}$)**: Mixes 11,264
//!   signed weighted sums of 14 signs + 7 bits so each coordinate has variance $\sigma_x^2 =
//!   472{,}433{,}829{,}120$ and vanishing Hermite moments of degrees 4..8.
//! - **Pre-Shared Correlations**: Offline pre-computation produces additive shares of the cross
//!   term $u = \sum_{b < 11} g_b x_b s_b^\ast \in R_P$, key Gram correlation $\Gamma = g_1^2 \Gamma'$,
//!   exponential noise $E$ (from 13 exact 46-bit integer thresholds `th_0..12`), uniform cell mask
//!   $r \in [0, P)$ with 120 one-hot cell shares, and 3-key linear $\mathbb{F}_P$ SPDZ MAC shares
//!   ($P^3 > 2^{131.7}$ unconditional soundness).
//! - **1-Scalar Online Gate + Conditional Release**: Given public challenge $c = \mathsf{Pick}(\mu, \tilde{\mathbf{w}})$
//!   (choosing the best of $2^{13}$ hint-minimizing monomial offsets passing $\sum_{j=1}^{127}(cc^\ast)_j^2 \le 1250$),
//!   parties locally form their linear share of
//!   $$v = -12\Bigl(\sum_{j=0}^{255} c_j u_j + (cc^\ast)_0 \Gamma_0 + 2\sum_{j=1}^{127} (cc^\ast)_j \Gamma_j\Bigr) + E + r \pmod P,$$
//!   authenticate $v$ via commit-then-open 3-key $\mathbb{F}_P$ SPDZ MACCheck before opening the
//!   120-cell `Admitted(v)` acceptance bit $b \in \{0, 1\}$, authenticate $b$ via SPDZ MACCheck
//!   before releasing $\mathbf{z}^{(i)} = \mathbf{y}^{(i)} + c\mathbf{s}_1^{(i)} \pmod q$
//!   strictly if and only if $b = 1$ (`0` rejected-$\mathbf{z}$ leakage!).
//! - **Compact 6-Slot Bundle**: At `~57.9%` per-slot acceptance, **`6` slots** achieve
//!   $1 - (1 - 0.577)^6 > \mathbf{99.4\%}$ bundle hit probability (vs `~96.9%` for `16` uniform
//!   slots), cutting slot count by **62.5%** and public bundle size by **>55%** while emitting
//!   **100% standard FIPS 204 `ML-DSA-65` signatures** verified by `PreparedMlDsa65PublicKey` and
//!   `fips204::ml_dsa_65`.
//!   *Security caveat*: `build_moulin_compact_bundle_from_entropy` is a centralized test/audit
//!   dealer gated behind `#[cfg(any(test, feature = "__internal_rule_drop_audit"))]`; production
//!   L2 threshold signing stays on dealerless 16-slot bit-sliced MPC (`crate::offline` /
//!   `crate::online`) until a dealerless Moulin offline preprocessing ceremony is implemented.

use crate::protocol_core::{
    ProtocolAction, ProtocolPhase, RuleId, RuleMask, SansIoParty, StepEffects, StepInput,
    WalBarrierKind,
};
use cbor2::Cbor;
use rand::RngExt;
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rta_core::fast_mldsa::PreparedMlDsa65PublicKey;
use rta_core::ring::{
    compute_c_tilde, compute_mu, expand_a, high_bits_vec, mat_vec_mul, mod_q, poly_mul,
    sample_in_ball, sig_encode, vec_inf_norm, w1_encode, NttPoly, Poly, BETA, GAMMA1, K, L, OMEGA,
    PK_BYTES, Q, SIG_BYTES,
};
use rta_core::shamir::NodeId;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Clean-slate wire format version (`1`) for compact `Moulin` pre-signature bundles.
pub const MOULIN_BUNDLE_VERSION: u8 = 1;
/// Number of independent $\mathbb{F}_P$ SPDZ MAC keys ($P^3 > 2^{131.7}$ unconditional soundness).
pub const MOULIN_SPDZ_KEYS: usize = 3;

/// Exact 44-bit prime $P = 240 \cdot q \cdot 2^{13} + 1 = 16{,}476{,}570{,}255{,}361$ (`P % Q == 1`).
pub const MOULIN_P: u64 = 16_476_570_255_361;
const _: () = assert!(MOULIN_P == 240 * (Q as u64) * 8192 + 1);
const _: () = assert!(MOULIN_P % (Q as u64) == 1);

/// Nominal variance $\sigma_x^2 = 472{,}433{,}829{,}120$ of a Hadamard-Paley nonce coordinate.
pub const MOULIN_SIGMA_X_SQ: u64 = 472_433_829_120;
/// Part-1 scale $g_1 = 5$ and lift $\Lambda_1 = 196{,}608$ ($2 g_1 q \Lambda_1 + 1 = P$).
pub const MOULIN_G1: i64 = 5;
pub const MOULIN_LAMBDA1: u64 = 196_608;
/// Part-2 scale $g_2 = 20$ and lift $\Lambda_2 = 49{,}152$ ($2 g_2 q \Lambda_2 + 1 = P$).
pub const MOULIN_G2: i64 = 20;
pub const MOULIN_LAMBDA2: u64 = 49_152;
const _: () = assert!(2 * (MOULIN_G1 as u64) * (Q as u64) * MOULIN_LAMBDA1 + 1 == MOULIN_P);
const _: () = assert!(2 * (MOULIN_G2 as u64) * (Q as u64) * MOULIN_LAMBDA2 + 1 == MOULIN_P);

/// Acceptance window lower bound $W_{\mathrm{lo}}$ (`small: <= 40 signers`, `000001` Table 2).
pub const MOULIN_W_LO: u64 = 1_341_888_974_713;
/// Acceptance window upper bound $W_{\mathrm{hi}}$ (`small: <= 40 signers`, `000001` Table 2).
pub const MOULIN_W_HI: u64 = 10_705_314_658_420;

/// Key autocorrelation test bound $\Gamma'_0 \le \mathsf{cap}_0 = 181{,}888$ (`99.1%` stock key pass rate).
pub const MOULIN_CAP_0: i64 = 181_888;
/// Key autocorrelation test bound $\sum_{j=1}^{127} (\Gamma'_j)^2 \le \mathsf{cap}_1 = 3{,}184{,}000{,}000$.
pub const MOULIN_CAP_1: i64 = 3_184_000_000;
/// Challenge self-product filter bound $\sum_{j=1}^{127} (cc^\ast)_j^2 \le \mathsf{cap}_c = 1{,}250$.
pub const MOULIN_CAP_C: i64 = 1_250;

/// Number of top-7-bit cells partitioning $[0, P)$ ($120$ cells of width $2^{37}$).
pub const MOULIN_CELL_LOG: u32 = 37;
pub const MOULIN_CELLS: usize = 120;
/// Number of candidate monomial offsets scored by `Pick` ($2^{13} = 8{,}192$, top `16` hashed).
pub const MOULIN_OFFSETS: usize = 1 << 13;
pub const MOULIN_RANKED_OFFSETS: usize = 16;
/// `Pick` phase-edge margin for `FIPS_SMALL` (`000001` `params.rs` `FIPS_SMALL.margin = 122` out of `512` half-bucket).
pub const MOULIN_PICK_MARGIN: i32 = 122;

/// Compact pre-signature bundle slot count (`6` slots -> `> 99.4%` bundle hit rate at `~57.9%`/slot,
/// shrinking slot footprint by `62.5%` vs `16`-slot uniform box bundles!).
pub const MOULIN_COMPACT_BUNDLE_SLOTS: usize = 6;

const CH_MOULIN_ONLINE: u64 = 7;
const PALEY_ORDER: usize = 44;
const SYLVESTER_ORDER: usize = 256;
const HADAMARD_BLOCK_ORDER: usize = PALEY_ORDER * SYLVESTER_ORDER; // 11,264 = 4 * 2,816
const NONCE_COORDS: usize = (L + K) * 256; // 2,816

/// Exact 46-bit integer thresholds `th_0..12` for geometric-exponential noise $E$ (`000001` §5.1).
pub const MOULIN_EXP_THRESHOLDS_46B: [u64; 13] = [
    35_171_044_321_101,
    35_157_716_557_195,
    35_131_061_056_156,
    35_077_750_268_263,
    34_971_130_405_929,
    34_757_904_388_039,
    34_331_561_979_729,
    33_479_753_327_689,
    31_783_118_078_596,
    28_444_844_837_152,
    22_182_373_592_940,
    14_379_542_418_763,
    2_514_429_550_063,
];

/// Hadamard-Paley Hermite-canceling weights `wt` and `wt'` (`000001` §4.1).
pub const MOULIN_WT: [i64; 14] = [
    3619, -315, 3996, -16632, 12137, -2316, -488, 2319, -309, 406, -1354, -8323, -446, -3430,
];
pub const MOULIN_WT_PRIME: [i64; 14] = [
    102, 745, 99, 3126, -2489, 877, 569, 242, 746, 718, 851, 1997, 727, 1440,
];

/// Exact 128-bit tail CDF table for $D_{13.2}$ (`000001` `code/moulin/core/src/gauss/tables.rs`).
pub const MOULIN_D13_2_WIDE_CDF: [u128; 155] = [
    164_999_023_481_687_556_270_983_098_898_619_259_518,
    154_744_173_158_230_400_127_560_978_904_502_775_047,
    144_577_226_034_341_790_807_129_372_508_625_183_078,
    134_555_113_002_864_087_552_149_335_666_501_526_376,
    124_732_308_045_233_947_481_727_924_720_780_657_214,
    115_159_943_321_290_322_796_604_892_293_215_104_962,
    105_885_017_451_683_011_099_196_260_529_136_568_474,
    96_949_717_226_129_882_015_880_125_893_121_443_340,
    88_390_868_624_243_344_766_529_691_063_342_624_931,
    80_239_528_186_958_431_877_443_639_035_361_238_572,
    72_520_720_658_677_501_121_500_956_345_018_223_436,
    65_253_323_671_727_617_579_029_954_158_660_374_624,
    58_450_095_296_412_106_481_826_064_946_344_553_092,
    52_117_835_742_302_318_646_812_895_922_555_032_783,
    46_257_670_548_892_865_892_488_719_155_501_579_891,
    40_865_439_386_441_514_001_155_342_482_561_469_184,
    35_932_172_196_078_366_417_360_112_450_933_356_445,
    31_444_632_880_281_901_330_785_959_745_734_040_159,
    27_385_910_112_212_392_234_605_654_006_889_116_324,
    23_736_035_023_609_029_694_550_398_452_590_494_015,
    20_472_606_476_949_594_285_299_767_769_032_601_561,
    17_571_406_219_280_544_164_135_031_271_862_526_232,
    15_006_988_322_089_693_501_558_272_010_313_270_595,
    12_753_229_791_041_299_253_183_431_531_260_690_234,
    10_783_831_935_174_514_202_751_263_558_212_208_206,
    9_072_764_875_967_655_061_519_492_875_251_696_786,
    7_594_650_323_058_848_993_584_564_970_833_526_463,
    6_325_080_333_382_042_506_319_319_957_039_957_191,
    5_240_872_113_317_665_252_302_403_305_897_508_182,
    4_320_260_951_906_843_675_380_111_851_003_115_017,
    3_543_035_043_924_920_025_012_327_385_955_522_057,
    2_890_617_254_336_556_003_157_468_157_843_284_524,
    2_346_099_790_879_147_630_867_569_610_852_829_752,
    1_894_238_307_541_802_494_471_664_135_314_247_213,
    1_521_412_190_971_244_417_298_845_107_388_292_034,
    1_215_557_727_049_749_166_134_163_919_578_187_457,
    966_080_555_151_033_721_508_861_181_446_085_809,
    763_753_344_771_181_716_846_613_935_074_355_935,
    600_604_024_859_697_854_799_549_274_971_479_453,
    469_799_208_772_352_828_609_329_335_657_849_202,
    365_526_730_918_686_754_381_559_881_283_819_341,
    282_880_482_189_386_842_724_531_845_158_908_090,
    217_750_030_417_495_579_507_223_636_542_854_040,
    166_716_862_538_843_046_605_939_372_983_451_189,
    126_958_502_894_116_767_062_821_843_277_651_273,
    96_161_257_003_383_790_943_365_700_732_603_671,
    72_441_906_335_008_970_849_257_441_671_426_853,
    54_278_336_681_852_600_622_496_029_887_579_630,
    40_448_816_761_751_245_063_062_976_088_731_286,
    29_979_447_995_251_367_561_242_579_449_480_989,
    22_099_172_817_917_998_680_557_664_587_091_743,
    16_201_648_210_157_557_339_576_211_765_230_392,
    11_813_254_006_157_407_312_361_864_448_735_309,
    8_566_502_904_688_589_364_838_824_008_458_773,
    6_178_142_553_374_709_152_059_520_587_911_306,
    4_431_282_144_688_810_501_167_495_629_939_924,
    3_160_930_238_318_283_545_148_528_590_362_635,
    2_242_391_709_226_122_616_772_478_931_674_686,
    1_582_035_592_535_169_898_650_654_516_788_101,
    1_110_008_936_521_813_134_924_696_619_224_214,
    774_532_256_233_729_769_411_263_540_059_212,
    537_468_237_846_731_990_541_360_086_190_183,
    370_906_041_395_174_793_774_273_794_454_686,
    254_548_448_217_507_172_624_227_826_258_603,
    173_728_138_158_197_098_093_649_876_627_837,
    117_912_770_769_626_181_005_789_980_148_462,
    79_586_677_177_100_736_240_955_832_464_737,
    53_420_347_037_660_993_073_740_877_099_505,
    35_658_072_842_249_871_826_827_934_031_973,
    23_669_656_528_277_686_726_687_751_607_440,
    15_624_536_003_770_117_146_439_701_390_489,
    10_256_557_277_715_613_662_699_128_330_126,
    6_695_356_086_543_826_946_779_212_731_197,
    4_346_319_794_475_585_271_202_981_028_171,
    2_805_717_870_718_539_995_438_246_872_476,
    1_801_105_231_664_979_831_688_454_679_608,
    1_149_755_359_472_104_967_501_039_561_825,
    729_863_437_658_296_895_917_211_481_872,
    460_729_665_008_677_333_170_207_558_784,
    289_212_980_997_185_369_543_356_157_386,
    180_532_378_631_055_452_428_920_511_238,
    112_061_611_347_771_902_482_421_760_507,
    69_170_643_632_738_783_846_947_995_562,
    42_456_947_103_287_985_239_337_693_131,
    25_914_124_077_463_358_575_880_965_554,
    15_728_380_188_759_562_831_242_511_111,
    9_492_706_608_932_375_224_666_839_166,
    5_697_097_444_045_615_098_341_900_166,
    3_399_959_408_327_105_718_229_658_932,
    2_017_666_144_074_010_454_848_416_497,
    1_190_637_058_714_667_271_930_192_177,
    698_655_450_869_927_899_301_701_139,
    407_661_176_196_162_391_125_473_157,
    236_530_638_950_398_251_378_370_430,
    136_466_589_109_082_303_248_336_593,
    78_291_624_114_103_455_293_200_342,
    44_663_574_613_304_059_718_537_087,
    25_336_117_508_696_058_109_040_620,
    14_291_383_765_243_946_720_915_919,
    8_015_956_849_915_522_315_984_547,
    4_470_772_740_130_508_165_915_928,
    2_479_449_305_769_963_407_456_217,
    1_367_327_623_667_990_845_541_361,
    749_780_214_832_925_073_930_718,
    408_826_212_885_977_021_894_068,
    221_659_430_872_991_675_245_751,
    119_502_168_210_479_541_890_882,
    64_062_935_131_333_899_850_000,
    34_149_060_243_427_199_089_759,
    18_100_516_708_843_167_500_607,
    9_539_879_961_330_217_089_945,
    4_999_585_645_064_501_527_317,
    2_605_335_977_473_442_516_245,
    1_349_993_113_623_830_332_418,
    695_563_756_618_936_766_635,
    356_352_168_087_417_267_502,
    181_534_194_832_832_289_679,
    91_954_624_742_739_625_590,
    46_315_284_320_281_718_563,
    23_195_848_196_109_757_017,
    11_551_300_920_919_352_445,
    5_719_865_481_417_324_427,
    2_816_271_898_136_951_093,
    1_378_785_722_584_589_495,
    671_200_070_319_453_986,
    324_892_606_222_848_887,
    156_372_323_583_382_328,
    74_836_211_652_629_295,
    35_611_901_874_292_466,
    16_850_377_809_391_388,
    7_927_839_690_914_865,
    3_708_774_830_646_968,
    1_725_186_775_190_709,
    797_942_288_732_945,
    366_974_781_838_103,
    167_814_703_734_466,
    76_304_917_461_329,
    34_498_756_649_611,
    15_508_950_773_045,
    6_932_487_025_190,
    3_081_221_341_700,
    1_361_705_440_815,
    598_368_280_075,
    261_442_605_309,
    113_579_677_594,
    49_060_029_800,
    21_068_143_366,
    8_993_346_325,
    3_814_476_385,
    1_605_975_072,
    669_561_258,
    274_790_065,
    109_315_751,
    40_351_628,
    11_774_187,
];

/// Convolution chain weights `1, 6, 41, ...` (`a_{i+1} = 7*a_i - a_{i-1}`) for wide discrete Gaussians.
pub const MOULIN_CHAIN_WEIGHTS: [u64; 20] = build_chain_weights();

const fn build_chain_weights() -> [u64; 20] {
    let mut w = [1u64; 20];
    let mut i = 1usize;
    while i < 20 {
        w[i] = 7 * w[i - 1] - if i == 1 { 1 } else { w[i - 2] };
        i += 1;
    }
    w
}

const fn is_nz_square_mod43(x: usize) -> bool {
    let mut y = 1usize;
    while y < 43 {
        if (y * y) % 43 == x {
            return true;
        }
        y += 1;
    }
    false
}

const fn build_paley_44() -> [[i64; PALEY_ORDER]; PALEY_ORDER] {
    let mut t = [[0i64; PALEY_ORDER]; PALEY_ORDER];
    let mut a = 0usize;
    while a < PALEY_ORDER {
        let mut b = 0usize;
        while b < PALEY_ORDER {
            t[a][b] = if a == b || a == 0 {
                1
            } else if b == 0 {
                -1
            } else if is_nz_square_mod43((b + 43 - a) % 43) {
                1
            } else {
                -1
            };
            b += 1;
        }
        a += 1;
    }
    t
}

/// Exact Paley Hadamard matrix of order 44 ($\mathbf{H}_{44} \mathbf{H}_{44}^T = 44 \mathbf{I}$).
pub const PALEY_44: [[i64; PALEY_ORDER]; PALEY_ORDER] = build_paley_44();

// ============================================================================
// 1. Exact 44-Bit Prime Field `F_P` & Constant-Time Samplers
// ============================================================================

#[inline(always)]
pub const fn fp_from_i128(x: i128) -> u64 {
    x.rem_euclid(MOULIN_P as i128) as u64
}

#[inline(always)]
pub const fn fp_add(a: u64, b: u64) -> u64 {
    let s = a + b;
    if s >= MOULIN_P {
        s - MOULIN_P
    } else {
        s
    }
}

#[inline(always)]
pub const fn fp_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        a + MOULIN_P - b
    }
}

#[inline(always)]
pub const fn fp_mul(a: u64, b: u64) -> u64 {
    (((a as u128) * (b as u128)) % (MOULIN_P as u128)) as u64
}

#[inline(always)]
pub const fn fp_centered(a: u64) -> i64 {
    if a > MOULIN_P / 2 {
        (a as i64) - (MOULIN_P as i64)
    } else {
        a as i64
    }
}

/// Constant-time single draw from $D_{13.2}$ scanning all 155 entries of [`MOULIN_D13_2_WIDE_CDF`].
#[inline]
pub fn sample_d13_2_ct(bytes16: &[u8; 16]) -> i64 {
    let x = u128::from_le_bytes(*bytes16);
    let half = x >> 1;
    let sign_odd = (x & 1) as i64;
    let mut count = 0i64;
    for &tail in &MOULIN_D13_2_WIDE_CDF {
        count += (tail > half) as i64;
    }
    let mask = -(sign_odd);
    (count ^ mask) - mask
}

/// Draws a wide dither value from `Chain(20; 715 * 2^44)` (part 1) or `Chain(19; 925 * 2^41)` (part 2).
pub fn sample_dither_chain(rng: &mut ChaCha20Rng, is_part1: bool) -> i128 {
    let (levels, extra): (usize, u128) = if is_part1 {
        (20, 715u128 << 44)
    } else {
        (19, 925u128 << 41)
    };
    let mut acc = 0i128;
    let mut b16 = [0u8; 16];
    for &w in &MOULIN_CHAIN_WEIGHTS[..levels] {
        rng.fill(&mut b16);
        acc += (sample_d13_2_ct(&b16) as i128) * (w as i128);
    }
    rng.fill(&mut b16);
    acc += (sample_d13_2_ct(&b16) as i128) * (extra as i128);
    b16.zeroize();
    acc
}

/// Samples geometric-exponential noise $E \in [0, \Omega + 4J)$ in constant time (`000001` §5.1).
pub fn sample_exponential_noise_e(rng: &mut ChaCha20Rng) -> u64 {
    let mut buf = [0u8; 12 * 6 + 4 * 4];
    rng.fill(&mut buf);
    let mut u = [0u64; 12];
    for i in 0..12 {
        let mut b8 = [0u8; 8];
        b8[..6].copy_from_slice(&buf[6 * i..6 * (i + 1)]);
        u[i] = u64::from_le_bytes(b8) & ((1u64 << 46) - 1);
    }
    let mut v_sum = 0u64;
    for j in 0..4 {
        let off = 72 + 4 * j;
        let v = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) & 0x7FFF_FFFF;
        v_sum += v as u64;
    }
    buf.zeroize();

    let mut e = v_sum;
    for i in 0..11 {
        let bit = (u[i] < MOULIN_EXP_THRESHOLDS_46B[i]) as u64;
        e += bit << (31 + i);
    }
    let b11 = (u[11] < MOULIN_EXP_THRESHOLDS_46B[11]) as u64;
    let b12 = (u[11] < MOULIN_EXP_THRESHOLDS_46B[12]) as u64;
    e += (b11 + b12) << 42;
    u.zeroize();
    e
}

/// Samples a uniform mask $r \in [0, P)$ using two constant-time 44-bit candidates (`< 0.41%` void rate).
pub fn sample_uniform_mask_r_mod_p(rng: &mut ChaCha20Rng) -> Option<u64> {
    let mut buf = [0u8; 16];
    rng.fill(&mut buf);
    let c0 = u64::from_le_bytes(buf[0..8].try_into().unwrap()) & ((1u64 << 44) - 1);
    let c1 = u64::from_le_bytes(buf[8..16].try_into().unwrap()) & ((1u64 << 44) - 1);
    buf.zeroize();
    let ok0 = c0 < MOULIN_P;
    let ok1 = c1 < MOULIN_P;
    let m0 = rta_ct::black_box_mask(0u64.wrapping_sub(ok0 as u64));
    let chosen = rta_ct::ct_select_u64(m0, c0, c1);
    if rta_ct::open(ok0 || ok1) {
        Some(chosen)
    } else {
        None
    }
}

/// Applies $(\mathbf{H}_{44} \otimes \mathbf{H}_{256})$ in place over an 11,264-entry block (`000001` §4.1).
pub fn mix_hadamard_paley_11264(x: &mut [i64; HADAMARD_BLOCK_ORDER]) {
    // 1. Sylvester H_256 on each 256-run:
    for run in x.chunks_exact_mut(SYLVESTER_ORDER) {
        let mut len = 1usize;
        while len < SYLVESTER_ORDER {
            for blk in run.chunks_exact_mut(2 * len) {
                let (lo, hi) = blk.split_at_mut(len);
                for j in 0..len {
                    let a = lo[j];
                    let b = hi[j];
                    lo[j] = a.wrapping_add(b);
                    hi[j] = a.wrapping_sub(b);
                }
            }
            len <<= 1;
        }
    }
    // 2. Paley H_44 across the 44 runs:
    let mut out = vec![0i64; HADAMARD_BLOCK_ORDER];
    for a in 0..PALEY_ORDER {
        let dst = &mut out[a * SYLVESTER_ORDER..(a + 1) * SYLVESTER_ORDER];
        let signs = &PALEY_44[a];
        for b in 0..PALEY_ORDER {
            let s = signs[b];
            let src = &x[b * SYLVESTER_ORDER..(b + 1) * SYLVESTER_ORDER];
            for j in 0..SYLVESTER_ORDER {
                dst[j] = dst[j].wrapping_add(s.wrapping_mul(src[j]));
            }
        }
    }
    x.copy_from_slice(&out);
    out.zeroize();
}

/// Samples a block of 4 Gaussian nonces (`4 * 2,816 = 11,264` coordinates) from `rng` (`000001` §4.1).
pub fn sample_moulin_nonce_block_4(rng: &mut ChaCha20Rng) -> Box<[[i64; NONCE_COORDS]; 4]> {
    let mut block = Box::new([0i64; HADAMARD_BLOCK_ORDER]);
    let mut raw = [0u8; 4];
    for j in 0..HADAMARD_BLOCK_ORDER {
        rng.fill(&mut raw);
        let bits = u32::from_le_bytes(raw);
        let mut wt_sum = 0i64;
        let mut wtp_sum = 0i64;
        for s in 0..14 {
            let sign = if ((bits >> s) & 1) == 1 { 1i64 } else { -1i64 };
            wt_sum += MOULIN_WT[s] * sign;
            wtp_sum += MOULIN_WT_PRIME[s] * sign;
        }
        let mut nb = 0i64;
        for b in 0..7 {
            nb += ((bits >> (14 + b)) & 1) as i64;
        }
        block[j] = (wt_sum + wtp_sum * nb) / 2;
    }
    mix_hadamard_paley_11264(&mut block);
    // Final fresh sign per coordinate:
    let mut sign_buf = [0u8; HADAMARD_BLOCK_ORDER / 8];
    rng.fill(&mut sign_buf);
    for j in 0..HADAMARD_BLOCK_ORDER {
        let bit = (sign_buf[j >> 3] >> (j & 7)) & 1;
        let s = if bit == 1 { 1i64 } else { -1i64 };
        block[j] = block[j].wrapping_mul(s);
    }
    raw.zeroize();
    sign_buf.zeroize();

    let mut out = Box::new([[0i64; NONCE_COORDS]; 4]);
    for slot in 0..4 {
        out[slot].copy_from_slice(&block[slot * NONCE_COORDS..(slot + 1) * NONCE_COORDS]);
    }
    block.zeroize();
    out
}

// ============================================================================
// 2. Division-Free `Lift` (`F_P -> Z_q`), `Gram` Key Test, `Pick` & `Admitted`
// ============================================================================

/// Conjugate `a*(X) = a(X^{-1})` in `Z[X]/(X^256 + 1)` (`a_0` kept, `-a_{256 - i}` for `i > 0`).
#[inline]
pub fn poly_conjugate_z(a: &[i64; 256]) -> [i64; 256] {
    let mut out = [0i64; 256];
    out[0] = a[0];
    for i in 1..256 {
        out[i] = -a[256 - i];
    }
    out
}

/// Negacyclic polynomial product in `Z[X]/(X^256 + 1)` over `i128` (`0` wraparound).
pub fn poly_mul_z_exact(a: &[i64; 256], b: &[i64; 256]) -> [i128; 256] {
    let mut out = [0i128; 256];
    for i in 0..256 {
        if a[i] == 0 {
            continue;
        }
        let ai = a[i] as i128;
        for j in 0..256 {
            if b[j] == 0 {
                continue;
            }
            let prod = ai * (b[j] as i128);
            if i + j < 256 {
                out[i + j] += prod;
            } else {
                out[i + j - 256] -= prod;
            }
        }
    }
    out
}

/// Computes the 128 independent self-conjugate autocorrelation coefficients $\Gamma'_0..\Gamma'_{127}$
/// of $\Gamma' = \sum_{i < 5} s_{1,i} s_{1,i}^\ast + 16 \sum_{j < 6} s_{2,j} s_{2,j}^\ast$ and checks
/// `Moulin` §3.2 caps (`cap_0 = 181,888`, `cap_1 = 3,184,000,000`).
pub fn compute_and_verify_key_gram_prime(
    s1_centered: &[[i64; 256]; L],
    s2_centered: &[[i64; 256]; K],
) -> Result<[i64; 128], String> {
    let mut gamma_prime = [0i128; 256];
    for p in s1_centered {
        let conj = poly_conjugate_z(p);
        let prod = poly_mul_z_exact(p, &conj);
        for k in 0..256 {
            gamma_prime[k] += prod[k];
        }
    }
    for p in s2_centered {
        let conj = poly_conjugate_z(p);
        let prod = poly_mul_z_exact(p, &conj);
        for k in 0..256 {
            gamma_prime[k] += 16 * prod[k];
        }
    }
    debug_assert_eq!(gamma_prime[128], 0);
    let g0 = gamma_prime[0] as i64;
    if g0 > MOULIN_CAP_0 {
        return Err(format!("MOULIN_KEY_GRAM0_EXCEEDED: {g0} > {MOULIN_CAP_0}"));
    }
    let mut sq_sum = 0i128;
    for j in 1..128 {
        sq_sum += gamma_prime[j] * gamma_prime[j];
    }
    if sq_sum > (MOULIN_CAP_1 as i128) {
        return Err(format!(
            "MOULIN_KEY_GRAM_L2_EXCEEDED: {sq_sum} > {MOULIN_CAP_1}"
        ));
    }
    Ok(core::array::from_fn(|j| gamma_prime[j] as i64))
}

/// Division-free `Lift` step 2 (`000001` §4.2):
/// `round((q * (Lambda * x mod P) + dither) / P) mod q == (dither + ((-q * (Lambda * x mod P) - dither) mod+- P)) mod q`
/// because `P == 1 (mod q)`!
#[inline]
pub fn lift_fp_to_fq_round(x_mod_p: u64, lambda: u64, dither: i128) -> i32 {
    let lx = fp_mul(lambda, x_mod_p);
    let q_lx = fp_mul(Q as u64, lx);
    let d_mod_p = fp_from_i128(dither);
    let neg_res = fp_sub(0, fp_add(q_lx, d_mod_p));
    let e_centered = fp_centered(neg_res) as i128;
    let y_mod_q = (dither + e_centered).rem_euclid(Q as i128);
    y_mod_q as i32
}

const PHASE_RECIPROCAL: u64 = ((1u64 << 63) + 2 * (Q as u64) - 1) / (2 * (Q as u64));

/// Exact 14-bit commitment rounding $\mathsf{rd}(w) = \lfloor (2^{15} w + q) / (2q) \rfloor \bmod 2^{14}$ (`000001` §4.3).
#[inline(always)]
pub const fn phase_14bit(w_canon: i32) -> u16 {
    let w = if w_canon < 0 {
        (w_canon + Q) as u64
    } else {
        w_canon as u64
    };
    let n = (w << 15) + (Q as u64);
    (((n as u128) * (PHASE_RECIPROCAL as u128)) >> 63) as u16 & 0x3FFF
}

/// Precomputed 14-bit rotated phase table for columns `0` and `1` of $\mathbf{A}$ (`000001` §6 `Pick`).
#[derive(Clone)]
pub struct MoulinOffsetTable {
    rows: Box<[[u16; 3 * 256]; 2 * K]>,
}

impl MoulinOffsetTable {
    pub fn from_ntt_matrix(a_hat: &[[NttPoly; L]; K]) -> Self {
        let mut rows = Box::new([[0u16; 3 * 256]; 2 * K]);
        for col in 0..2 {
            for row in 0..K {
                let coeff_poly = a_hat[row][col].inv_ntt();
                let dst = &mut rows[col * K + row];
                for n in 0..(3 * 256) {
                    let ph = phase_14bit(mod_q(coeff_poly.0[n & 255] as i64));
                    dst[n] = if (n >> 8) == 1 {
                        ph
                    } else {
                        0u16.wrapping_sub(ph) & 0x3FFF
                    };
                }
            }
        }
        Self { rows }
    }

    #[inline(always)]
    fn rot_start(e: usize) -> usize {
        if e < 256 {
            256 - e
        } else {
            768 - e
        }
    }

    fn add_col_phase(&self, w: &[u16; K * 256], col: usize, e: usize) -> [u16; K * 256] {
        let s = Self::rot_start(e);
        let mut out = [0u16; K * 256];
        for r in 0..K {
            let tbl = &self.rows[col * K + r][s..s + 256];
            let base = r * 256;
            for m in 0..256 {
                out[base + m] = w[base + m].wrapping_add(tbl[m]);
            }
        }
        out
    }

    pub fn phases_at_offset(&self, w_tilde: &[u16; K * 256], offset_k: usize) -> [u16; K * 256] {
        let p0 = self.add_col_phase(w_tilde, 0, offset_k & 511);
        let mut p1 = self.add_col_phase(&p0, 1, offset_k >> 9);
        for v in &mut p1 {
            *v &= 0x3FFF;
        }
        p1
    }
}

#[inline(always)]
fn abs_i16_as_u16(x: u16) -> u16 {
    let mask = 0u16.wrapping_sub(x >> 15);
    (x ^ mask).wrapping_sub(mask)
}

#[inline(always)]
fn phase_edge_cost(p: u16, bias: i32) -> u32 {
    let far = abs_i16_as_u16(((p.wrapping_add(512)) & 1023).wrapping_sub(512));
    let past = (bias as u16).wrapping_add(far);
    let clamped = (past.wrapping_add(abs_i16_as_u16(past)) >> 1) as u32;
    clamped.wrapping_mul(clamped)
}

/// Computes `c * c*` in `Z[X]/(X^256 + 1)` over exact integers (`(cc*)_0 == 49`).
pub fn challenge_self_product_cc_star(c: &Poly) -> [i64; 256] {
    let c_i64: [i64; 256] = core::array::from_fn(|i| {
        let v = c.0[i];
        if v > Q / 2 {
            (v - Q) as i64
        } else {
            v as i64
        }
    });
    let conj = poly_conjugate_z(&c_i64);
    let prod = poly_mul_z_exact(&c_i64, &conj);
    core::array::from_fn(|i| prod[i] as i64)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoulinPickedChallenge {
    pub offset_k: u16,
    pub w1: [Poly; K],
    pub c_tilde: [u8; 48],
    pub c: Poly,
    pub cc_star: [i64; 256],
}

impl MoulinPickedChallenge {
    /// Returns the public monomial offset $\mathbf{o}_k = (X^{k \bmod 512}, X^{\lfloor k / 512 \rfloor}, 0, 0, 0)$.
    pub fn offset_poly_vec(&self) -> [Poly; L] {
        let mut o = [Poly::ZERO; L];
        let k0 = (self.offset_k as usize) & 511;
        let k1 = (self.offset_k as usize) >> 9;
        o[0].0[k0 & 255] = if k0 < 256 { 1 } else { Q - 1 };
        o[1].0[k1 & 255] = 1;
        o
    }
}

/// Public deterministic `Pick(\mu, \tilde{w})` (`000001` §6): scores all $2^{13}$ offsets in
/// branchless arithmetic, hashes the top 16, and returns the first passing $\sum_{j=1}^{127} (cc^\ast)_j^2 \le 1250$.
pub fn pick_best_offset_challenge(
    table: &MoulinOffsetTable,
    mu: &[u8; 64],
    w_tilde: &[u16; K * 256],
) -> Option<MoulinPickedChallenge> {
    let bias = MOULIN_PICK_MARGIN - 512;
    let mut scores = Vec::with_capacity(MOULIN_OFFSETS);
    for second in 0..16 {
        let base = table.add_col_phase(w_tilde, 1, second);
        for first in 0..512 {
            let s = MoulinOffsetTable::rot_start(first);
            let mut sum = 0u32;
            for r in 0..K {
                let b_slice = &base[r * 256..(r + 1) * 256];
                let rot_slice = &table.rows[r][s..s + 256];
                for m in 0..256 {
                    sum = sum.wrapping_add(phase_edge_cost(b_slice[m].wrapping_add(rot_slice[m]), bias));
                }
            }
            scores.push(sum);
        }
    }

    let mut floor = 0u64;
    for _ in 0..MOULIN_RANKED_OFFSETS {
        let mut best_rank = u64::MAX;
        for (k, &sc) in scores.iter().enumerate() {
            let rank = (sc as u64) * (MOULIN_OFFSETS as u64) + (k as u64);
            if floor <= rank && rank < best_rank {
                best_rank = rank;
            }
        }
        if best_rank == u64::MAX {
            break;
        }
        let offset_k = (best_rank % (MOULIN_OFFSETS as u64)) as usize;
        floor = best_rank + 1;

        let p = table.phases_at_offset(w_tilde, offset_k);
        let mut w1 = [Poly::ZERO; K];
        for r in 0..K {
            for m in 0..256 {
                w1[r].0[m] = (((p[r * 256 + m].wrapping_add(512)) & 0x3FFF) >> 10) as i32;
            }
        }
        let w1_bytes = w1_encode(&w1);
        let c_tilde = compute_c_tilde(mu, &w1_bytes);
        let c = sample_in_ball(&c_tilde);
        let cc_star = challenge_self_product_cc_star(&c);
        let mut l2_sq = 0i64;
        for j in 1..128 {
            l2_sq += cc_star[j] * cc_star[j];
        }
        if l2_sq <= MOULIN_CAP_C {
            return Some(MoulinPickedChallenge {
                offset_k: offset_k as u16,
                w1,
                c_tilde,
                c,
                cc_star,
            });
        }
    }
    None
}

/// Evaluates the 120-cell public `Admitted(v)` acceptance bitmap (`000001` §7.2).
pub fn admitted_cells(v_mod_p: u64) -> [bool; MOULIN_CELLS] {
    let mut out = [false; MOULIN_CELLS];
    for j in 0..MOULIN_CELLS {
        let lo = (j as u64) << MOULIN_CELL_LOG;
        let next = lo + (1u64 << MOULIN_CELL_LOG);
        let hi_incl = if next < MOULIN_P { next - 1 } else { MOULIN_P - 1 };
        let up = fp_sub(v_mod_p, lo);
        let dn = fp_sub(v_mod_p, hi_incl);
        out[j] = MOULIN_W_LO <= dn && dn <= up && up < MOULIN_W_HI;
    }
    out
}

/// Assembles and self-verifies the final standard FIPS 204 `ML-DSA-65` `3,309`-byte signature
/// from summed $\sum_{i \in S} \mathbf{z}^{(i)} \pmod q$ and `pick` (`000001` §7.3).
pub fn assemble_moulin_fips204_signature(
    pk_prepared: &PreparedMlDsa65PublicKey,
    a_hat: &[[NttPoly; L]; K],
    t1: &[Poly; K],
    msg: &[u8],
    ctx: &[u8],
    z_sum_mod_q: &[Poly; L],
    pick: &MoulinPickedChallenge,
) -> Result<[u8; SIG_BYTES], String> {
    let o_k = pick.offset_poly_vec();
    let mut z_final = [Poly::ZERO; L];
    for l in 0..L {
        z_final[l] = z_sum_mod_q[l].add(&o_k[l]);
    }
    // Check `||z||_\infty < \gamma_1 - \beta` (`000001` §7.3 Assemble & FIPS 204 Verify bound):
    if vec_inf_norm(&z_final) >= GAMMA1 - BETA {
        return Err("MOULIN_ASSEMBLE_Z_NORM_EXCEEDED".into());
    }

    // Compute `Az - c * t_1 * 2^{13} mod q` and build exact hint bits `[HighBits != w_1]`:
    let az = mat_vec_mul(a_hat, &z_final);
    let mut approx = [Poly::ZERO; K];
    for r in 0..K {
        let t1_2d = Poly(core::array::from_fn(|m| mod_q((t1[r].0[m] as i64) << 13)));
        let ct1 = poly_mul(&pick.c, &t1_2d);
        approx[r] = az[r].sub(&ct1);
    }
    let hb = high_bits_vec(&approx);
    let mut hints = [Poly::ZERO; K];
    let mut hint_ones = 0usize;
    for r in 0..K {
        for m in 0..256 {
            if hb[r].0[m] != pick.w1[r].0[m] {
                hints[r].0[m] = 1;
                hint_ones += 1;
            }
        }
    }
    if hint_ones > OMEGA {
        return Err(format!("MOULIN_ASSEMBLE_HINT_OVERFLOW: {hint_ones} > {OMEGA}"));
    }

    let sig = sig_encode(&pick.c_tilde, &z_final, &hints);
    if !pk_prepared.verify(msg, &sig, ctx) {
        return Err("MOULIN_ASSEMBLE_SELF_VERIFY_FAILED".into());
    }
    Ok(sig)
}

// ============================================================================
// 3. Compact 6-Slot `Moulin` Bundle Wire Format & Pure Sans-I/O Online Engine
// ============================================================================

/// Public compact `6`-slot `Moulin` pre-signature bundle (`1,536 * 14 bits = 2,688 B`/slot
/// vs `K * Poly` `18,432 B`/slot — **85.4% smaller public slot commitment** and `6` vs `16` slots!).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MoulinCompactBundlePublicV1 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub key_slot_tag: u8,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub bundle_id: u64,
    #[cbor(key = 5)]
    pub signer_set: Vec<NodeId>,
    /// Packed 14-bit rounded commitments $\tilde{\mathbf{w}}^{(s)}$ (`2,688 B` per slot × `6` slots = `16,128 B`).
    #[cbor(key = 6)]
    pub packed_w_tilde_slots: Vec<ByteBuf>,
}

/// One replica's private share for a single compact `Moulin` pre-signature slot (`Zeroize` on drop).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MoulinReplicaSlotShareV1 {
    /// Additive share $\mathbf{y}^{(i)} \in R_q^5$ (`5 * 256` 24-bit coefficients packed into `3,840 B`).
    #[cbor(key = 1)]
    pub y1_packed_24b: ByteBuf,
    /// Additive share `u^{(i)}` in `F_P^256` of `u = sum_{b < 11} g_b x_b s_b*` (`1,408 B` packed 44-bit).
    #[cbor(key = 2)]
    pub u_cross_packed_44b: ByteBuf,
    /// Additive share `(E + r)^{(i)}` in `F_P` of masked exponential noise.
    #[cbor(key = 3)]
    pub masked_noise_share_fp: u64,
    /// Additive shares `cell_j^{(i)}` in `F_P` (`120` cells = `660 B` packed 44-bit) for `Admitted(v)`.
    #[cbor(key = 4)]
    pub cell_one_hot_packed_44b: ByteBuf,
    /// 3-key $\mathbb{F}_P$ SPDZ MAC shares `[m_k(u)]^{(i)}` (`3 * 1,408 B` packed 44-bit).
    #[cbor(key = 5)]
    pub u_cross_macs_packed_44b: [ByteBuf; MOULIN_SPDZ_KEYS],
    /// 3-key $\mathbb{F}_P$ SPDZ MAC shares `[m_k(E + r)]^{(i)}`.
    #[cbor(key = 6)]
    pub masked_noise_mac_shares_fp: [u64; MOULIN_SPDZ_KEYS],
    /// 3-key $\mathbb{F}_P$ SPDZ MAC shares `[m_k(cell)]^{(i)}` (`3 * 660 B` packed 44-bit).
    #[cbor(key = 7)]
    pub cell_one_hot_macs_packed_44b: [ByteBuf; MOULIN_SPDZ_KEYS],
}

impl Drop for MoulinReplicaSlotShareV1 {
    fn drop(&mut self) {
        self.y1_packed_24b.as_mut_vec_zeroize_helper();
        self.u_cross_packed_44b.as_mut_vec_zeroize_helper();
        self.masked_noise_share_fp.zeroize();
        self.cell_one_hot_packed_44b.as_mut_vec_zeroize_helper();
        for buf in &mut self.u_cross_macs_packed_44b {
            buf.as_mut_vec_zeroize_helper();
        }
        self.masked_noise_mac_shares_fp.zeroize();
        for buf in &mut self.cell_one_hot_macs_packed_44b {
            buf.as_mut_vec_zeroize_helper();
        }
    }
}

trait ByteBufZeroizeExt {
    fn as_mut_vec_zeroize_helper(&mut self);
}

impl ByteBufZeroizeExt for ByteBuf {
    fn as_mut_vec_zeroize_helper(&mut self) {
        let mut empty = ByteBuf::new();
        core::mem::swap(self, &mut empty);
        let mut v = empty.into_vec();
        v.zeroize();
    }
}

/// Complete `6`-slot compact `Moulin` private bundle stored per replica in `signer_vault`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MoulinReplicaBundleShareV1 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub key_slot_tag: u8,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub bundle_id: u64,
    #[cbor(key = 5)]
    pub self_id: NodeId,
    /// Additive share $\mathbf{s}_1^{(i)} \in R_q^5$ (`3,840 B` packed 24-bit).
    #[cbor(key = 6)]
    pub s1_additive_packed_24b: ByteBuf,
    /// Additive share `Gamma^{(i)}` in `F_P^128` of key Gram `Gamma = g_1^2 * Gamma'` (`704 B` packed 44-bit).
    #[cbor(key = 7)]
    pub gram_packed_44b: ByteBuf,
    #[cbor(key = 8)]
    pub slots: Vec<MoulinReplicaSlotShareV1>,
    /// Additive shares of the 3 **single-bundle ephemeral** $\mathbb{F}_P$ SPDZ MAC keys
    /// (`sum_i alpha_k^{(i)} = alpha_k mod P`).
    ///
    /// **Cryptographic Invariant**: `spdz_alpha_shares_fp` MUST remain strictly single-bundle
    /// ephemeral (never shared across multiple bundles or reused after an abort) because
    /// `MoulinOnlineWireFrame::OpenMac` opens unmasked `\sigma_k^{(i)} = [m_k(x)]^{(i)} - \alpha_k^{(i)} x`,
    /// whose sum on a tampered `x + \Delta_x` reveals `-\alpha_k \Delta_x \pmod P` upon aborting
    /// the WAL-tombstoned bundle (`WalBarrierKind::ReservePresigBundle`). A future dealerless
    /// preprocessing ceremony using an epoch-wide global SPDZ key MUST randomize `\sigma_k` with a
    /// fresh public coin or disposable sacrifice mask before opening.
    #[cbor(key = 9)]
    pub spdz_alpha_shares_fp: [u64; MOULIN_SPDZ_KEYS],
    /// 3-key $\mathbb{F}_P$ SPDZ MAC shares `[m_k(Gamma)]^{(i)}` (`3 * 704 B` packed 44-bit).
    #[cbor(key = 10)]
    pub gram_macs_packed_44b: [ByteBuf; MOULIN_SPDZ_KEYS],
}

impl Drop for MoulinReplicaBundleShareV1 {
    fn drop(&mut self) {
        self.s1_additive_packed_24b.as_mut_vec_zeroize_helper();
        self.gram_packed_44b.as_mut_vec_zeroize_helper();
        self.spdz_alpha_shares_fp.zeroize();
        for buf in &mut self.gram_macs_packed_44b {
            buf.as_mut_vec_zeroize_helper();
        }
    }
}

/// Packs an even-length slice of 44-bit $\mathbb{F}_P$ elements (`2` elements -> `11` bytes).
pub fn pack_fp_44bit_even(elems: &[u64]) -> Vec<u8> {
    assert!(elems.len().is_multiple_of(2));
    let mut out = Vec::with_capacity((elems.len() / 2) * 11);
    for pair in elems.chunks_exact(2) {
        debug_assert!(pair[0] < MOULIN_P && pair[1] < MOULIN_P);
        let acc: u128 = (pair[0] as u128) | ((pair[1] as u128) << 44);
        out.extend_from_slice(&acc.to_le_bytes()[..11]);
    }
    out
}

/// Unpacks `(expected_len / 2) * 11` bytes into `expected_len` canonical $\mathbb{F}_P$ elements.
pub fn unpack_fp_44bit_even(bytes: &[u8], expected_len: usize) -> Result<Vec<u64>, String> {
    if !expected_len.is_multiple_of(2) || bytes.len() != (expected_len / 2) * 11 {
        return Err("INVALID_MOULIN_FP44_PACKED_LEN".into());
    }
    let mask44 = (1u128 << 44) - 1;
    let mut out = Vec::with_capacity(expected_len);
    for chunk in bytes.chunks_exact(11) {
        let mut b16 = [0u8; 16];
        b16[..11].copy_from_slice(chunk);
        let acc = u128::from_le_bytes(b16);
        let e0 = (acc & mask44) as u64;
        let e1 = ((acc >> 44) & mask44) as u64;
        if e0 >= MOULIN_P || e1 >= MOULIN_P {
            return Err("NON_CANONICAL_MOULIN_FP44_ELEM".into());
        }
        out.push(e0);
        out.push(e1);
    }
    Ok(out)
}

/// Packs 1,536 14-bit commitment phases (`[u16; 1536]`) into `2,688` bytes (`4` phases -> `7` bytes).
pub fn pack_w_tilde_14bit(w: &[u16; K * 256]) -> Vec<u8> {
    let mut out = Vec::with_capacity((K * 256 * 14) / 8);
    for chunk in w.chunks_exact(4) {
        let acc: u64 = ((chunk[0] & 0x3FFF) as u64)
            | (((chunk[1] & 0x3FFF) as u64) << 14)
            | (((chunk[2] & 0x3FFF) as u64) << 28)
            | (((chunk[3] & 0x3FFF) as u64) << 42);
        out.extend_from_slice(&acc.to_le_bytes()[..7]);
    }
    out
}

/// Unpacks `2,688` bytes into 1,536 14-bit commitment phases.
pub fn unpack_w_tilde_14bit(bytes: &[u8]) -> Result<[u16; K * 256], String> {
    if bytes.len() != (K * 256 * 14) / 8 {
        return Err("INVALID_MOULIN_W_TILDE_PACKED_LEN".into());
    }
    let mut out = [0u16; K * 256];
    for (idx, chunk) in bytes.chunks_exact(7).enumerate() {
        let mut b8 = [0u8; 8];
        b8[..7].copy_from_slice(chunk);
        let acc = u64::from_le_bytes(b8);
        out[4 * idx] = (acc & 0x3FFF) as u16;
        out[4 * idx + 1] = ((acc >> 14) & 0x3FFF) as u16;
        out[4 * idx + 2] = ((acc >> 28) & 0x3FFF) as u16;
        out[4 * idx + 3] = ((acc >> 42) & 0x3FFF) as u16;
    }
    Ok(out)
}

/// Packs `[Poly; L]` (`5 * 256` canonical residues `< Q < 2^23`) into `3,840` bytes (`3` bytes/coeff).
pub fn pack_poly_l_24bit(polys: &[Poly; L]) -> Vec<u8> {
    let mut out = Vec::with_capacity(L * 256 * 3);
    for p in polys {
        for &c in &p.0 {
            let u = mod_q(c as i64) as u32;
            let b = u.to_le_bytes();
            out.extend_from_slice(&b[..3]);
        }
    }
    out
}

pub fn unpack_poly_l_24bit(bytes: &[u8]) -> Result<[Poly; L], String> {
    if bytes.len() != L * 256 * 3 {
        return Err("INVALID_MOULIN_POLY_L_24B_LEN".into());
    }
    let mut out = [Poly::ZERO; L];
    for l in 0..L {
        for m in 0..256 {
            let off = (l * 256 + m) * 3;
            let u = (bytes[off] as i32)
                | ((bytes[off + 1] as i32) << 8)
                | ((bytes[off + 2] as i32) << 16);
            if u >= Q {
                return Err("NON_CANONICAL_MOULIN_POLY_L_COEFF".into());
            }
            out[l].0[m] = u;
        }
    }
    Ok(out)
}

#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
fn split_additive_fp(
    secret: u64,
    parties: &[NodeId],
    rng: &mut ChaCha20Rng,
) -> BTreeMap<NodeId, u64> {
    let mut out = BTreeMap::new();
    let mut running = 0u64;
    for &id in &parties[..parties.len() - 1] {
        let mut b8 = [0u8; 8];
        rng.fill(&mut b8);
        let sh = u64::from_le_bytes(b8) % MOULIN_P;
        b8.zeroize();
        running = fp_add(running, sh);
        out.insert(id, sh);
    }
    let last = *parties.last().unwrap();
    out.insert(last, fp_sub(secret % MOULIN_P, running));
    out
}

/// Centralized test/audit dealer generating an authentic `6`-slot compact `Moulin` pre-signature
/// bundle and per-replica 3-key $\mathbb{F}_P$ SPDZ-MACed shares from `ceremony_entropy`.
///
/// Gated behind `#[cfg(any(test, feature = "__internal_rule_drop_audit"))]` because production
/// deployments MUST NOT use a trusted central dealer for pre-signature preprocessing.
#[cfg(any(test, feature = "__internal_rule_drop_audit"))]
pub fn build_moulin_compact_bundle_from_entropy(
    key_slot_tag: u8,
    epoch: u64,
    bundle_id: u64,
    signer_set: &[NodeId],
    rho: &[u8; 32],
    s1_centered: &[[i64; 256]; L],
    s2_centered: &[[i64; 256]; K],
    ceremony_entropy: &[u8; 32],
) -> Result<(MoulinCompactBundlePublicV1, BTreeMap<NodeId, MoulinReplicaBundleShareV1>), String> {
    if signer_set.len() < 2
        || signer_set[0] == 0
        || signer_set.windows(2).any(|w| w[0] >= w[1])
    {
        return Err("MOULIN_SIGNER_SET_INVALID".into());
    }
    let gamma_prime = compute_and_verify_key_gram_prime(s1_centered, s2_centered)?;
    let a_hat = expand_a(rho);

    let mut h = Sha3_256::new();
    h.update(b"RTA-MOULIN-COMPACT-BUNDLE-V1|");
    h.update([key_slot_tag]);
    h.update(epoch.to_le_bytes());
    h.update(bundle_id.to_le_bytes());
    for &id in signer_set {
        h.update(id.to_le_bytes());
    }
    h.update(ceremony_entropy);
    let mut rng = ChaCha20Rng::from_seed(h.finalize().into());

    // Split `s_1 mod q` into additive shares across `signer_set`:
    let mut s1_shares: BTreeMap<NodeId, [Poly; L]> =
        signer_set.iter().map(|&id| (id, [Poly::ZERO; L])).collect();
    for l in 0..L {
        for m in 0..256 {
            let target = mod_q(s1_centered[l][m]);
            let mut sum = 0i32;
            for &id in &signer_set[..signer_set.len() - 1] {
                let mut b4 = [0u8; 4];
                rng.fill(&mut b4);
                let sh = ((u32::from_le_bytes(b4) & 0x7FFF_FFFF) as i64 % (Q as i64)) as i32;
                b4.zeroize();
                sum = mod_q(sum as i64 + sh as i64);
                s1_shares.get_mut(&id).unwrap()[l].0[m] = sh;
            }
            let last = *signer_set.last().unwrap();
            s1_shares.get_mut(&last).unwrap()[l].0[m] = mod_q(target as i64 - sum as i64);
        }
    }

    // Generate 2 Hadamard-Paley blocks (8 nonces), taking 6 non-void slots:
    let mut nonce_pool: Vec<[i64; NONCE_COORDS]> = Vec::with_capacity(8);
    for _ in 0..2 {
        let blk = sample_moulin_nonce_block_4(&mut rng);
        for slot in 0..4 {
            nonce_pool.push(blk[slot]);
        }
    }

    // 3 independent global SPDZ MAC keys `\alpha_0, \alpha_1, \alpha_2 \in \mathbb{F}_P^*`
    // (`P^3 > 2^{131.7}` unconditional soundness) split additively across `signer_set`:
    let mut alpha_global = [0u64; MOULIN_SPDZ_KEYS];
    let mut alpha_shares: BTreeMap<NodeId, [u64; MOULIN_SPDZ_KEYS]> = signer_set
        .iter()
        .map(|&id| (id, [0u64; MOULIN_SPDZ_KEYS]))
        .collect();
    for k in 0..MOULIN_SPDZ_KEYS {
        let mut b8 = [0u8; 8];
        rng.fill(&mut b8);
        let a_k = 1 + (u64::from_le_bytes(b8) % (MOULIN_P - 1));
        b8.zeroize();
        alpha_global[k] = a_k;
        for (&id, &sh) in &split_additive_fp(a_k, signer_set, &mut rng) {
            alpha_shares.get_mut(&id).unwrap()[k] = sh;
        }
    }

    // Key-level scaled Gram `\Gamma = g_1^2 \Gamma' mod P` + 3-key SPDZ MACs shared across `signer_set`:
    let gram_scaled_fp: [u64; 128] = core::array::from_fn(|j| {
        fp_from_i128((MOULIN_G1 as i128) * (MOULIN_G1 as i128) * (gamma_prime[j] as i128))
    });
    let mut gram_party: BTreeMap<NodeId, Vec<u64>> = signer_set
        .iter()
        .map(|&id| (id, vec![0u64; 128]))
        .collect();
    let mut gram_mac_party: BTreeMap<NodeId, [Vec<u64>; MOULIN_SPDZ_KEYS]> = signer_set
        .iter()
        .map(|&id| (id, core::array::from_fn(|_| vec![0u64; 128])))
        .collect();
    for j in 0..128 {
        for (&id, &sh) in &split_additive_fp(gram_scaled_fp[j], signer_set, &mut rng) {
            gram_party.get_mut(&id).unwrap()[j] = sh;
        }
        for k in 0..MOULIN_SPDZ_KEYS {
            let mac_val = fp_mul(alpha_global[k], gram_scaled_fp[j]);
            for (&id, &sh) in &split_additive_fp(mac_val, signer_set, &mut rng) {
                gram_mac_party.get_mut(&id).unwrap()[k][j] = sh;
            }
        }
    }

    let mut packed_w_tilde_slots = Vec::with_capacity(MOULIN_COMPACT_BUNDLE_SLOTS);
    let mut per_node_slots: BTreeMap<NodeId, Vec<MoulinReplicaSlotShareV1>> = signer_set
        .iter()
        .map(|&id| (id, Vec::with_capacity(MOULIN_COMPACT_BUNDLE_SLOTS)))
        .collect();

    let mut pool_cursor = 0usize;
    while packed_w_tilde_slots.len() < MOULIN_COMPACT_BUNDLE_SLOTS {
        if pool_cursor >= nonce_pool.len() {
            let blk = sample_moulin_nonce_block_4(&mut rng);
            for slot in 0..4 {
                nonce_pool.push(blk[slot]);
            }
        }
        let x_vec = &nonce_pool[pool_cursor];
        pool_cursor += 1;

        let Some(r_mask) = sample_uniform_mask_r_mod_p(&mut rng) else {
            continue;
        };
        let e_noise = sample_exponential_noise_e(&mut rng);

        // Compute `u = \sum_{b < 11} g_b x_b s_b*` over exact integers, then reduce mod `P`:
        let mut u_exact = [0i128; 256];
        for l in 0..L {
            let x_poly: [i64; 256] = x_vec[l * 256..(l + 1) * 256].try_into().unwrap();
            let s_conj = poly_conjugate_z(&s1_centered[l]);
            let prod = poly_mul_z_exact(&x_poly, &s_conj);
            for k in 0..256 {
                u_exact[k] += (MOULIN_G1 as i128) * prod[k];
            }
        }
        for r in 0..K {
            let off = (L + r) * 256;
            let x_poly: [i64; 256] = x_vec[off..off + 256].try_into().unwrap();
            let s_conj = poly_conjugate_z(&s2_centered[r]);
            let prod = poly_mul_z_exact(&x_poly, &s_conj);
            for k in 0..256 {
                u_exact[k] += (MOULIN_G2 as i128) * prod[k];
            }
        }
        let u_fp: [u64; 256] = core::array::from_fn(|k| fp_from_i128(u_exact[k]));

        // Split `x_vec mod P` across parties and run local `Lift` (`F_P -> Z_q`) with independent dithers:
        let mut x_shares: BTreeMap<NodeId, Vec<u64>> = signer_set
            .iter()
            .map(|&id| (id, vec![0u64; NONCE_COORDS]))
            .collect();
        for coord in 0..NONCE_COORDS {
            let sp = split_additive_fp(fp_from_i128(x_vec[coord] as i128), signer_set, &mut rng);
            for (&id, &val) in &sp {
                x_shares.get_mut(&id).unwrap()[coord] = val;
            }
        }

        let mut w_sum_polys = [Poly::ZERO; K];
        let mut y1_per_party: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
        for (p_idx, &id) in signer_set.iter().enumerate() {
            let xs = &x_shares[&id];
            let mut y1_i = [Poly::ZERO; L];
            let mut y2_i = [Poly::ZERO; K];
            for l in 0..L {
                for m in 0..256 {
                    let dither = if p_idx < 2 {
                        sample_dither_chain(&mut rng, true)
                    } else {
                        0
                    };
                    y1_i[l].0[m] = lift_fp_to_fq_round(xs[l * 256 + m], MOULIN_LAMBDA1, dither);
                }
            }
            for r in 0..K {
                let base = (L + r) * 256;
                for m in 0..256 {
                    let dither = if p_idx < 2 {
                        sample_dither_chain(&mut rng, false)
                    } else {
                        0
                    };
                    y2_i[r].0[m] = lift_fp_to_fq_round(xs[base + m], MOULIN_LAMBDA2, dither);
                }
            }
            let ay1 = mat_vec_mul(&a_hat, &y1_i);
            for r in 0..K {
                let w_i_r = ay1[r].add(&y2_i[r]);
                w_sum_polys[r] = w_sum_polys[r].add(&w_i_r);
            }
            y1_per_party.insert(id, y1_i);
        }

        let mut w_tilde = [0u16; K * 256];
        for r in 0..K {
            for m in 0..256 {
                w_tilde[r * 256 + m] = phase_14bit(w_sum_polys[r].0[m]);
            }
        }
        packed_w_tilde_slots.push(ByteBuf::from(pack_w_tilde_14bit(&w_tilde)));

        // Additive shares + 3-key F_P SPDZ MACs of `u`, `E + r`, and 120 one-hot `cell` bits:
        let mut u_party: BTreeMap<NodeId, Vec<u64>> = signer_set
            .iter()
            .map(|&id| (id, vec![0u64; 256]))
            .collect();
        let mut u_mac_party: BTreeMap<NodeId, [Vec<u64>; MOULIN_SPDZ_KEYS]> = signer_set
            .iter()
            .map(|&id| (id, core::array::from_fn(|_| vec![0u64; 256])))
            .collect();
        for j in 0..256 {
            for (&id, &sh) in &split_additive_fp(u_fp[j], signer_set, &mut rng) {
                u_party.get_mut(&id).unwrap()[j] = sh;
            }
            for k in 0..MOULIN_SPDZ_KEYS {
                let mac_val = fp_mul(alpha_global[k], u_fp[j]);
                for (&id, &sh) in &split_additive_fp(mac_val, signer_set, &mut rng) {
                    u_mac_party.get_mut(&id).unwrap()[k][j] = sh;
                }
            }
        }

        let er_mod_p = fp_add(e_noise % MOULIN_P, r_mask);
        let er_shares = split_additive_fp(er_mod_p, signer_set, &mut rng);
        let mut er_mac_party: BTreeMap<NodeId, [u64; MOULIN_SPDZ_KEYS]> = signer_set
            .iter()
            .map(|&id| (id, [0u64; MOULIN_SPDZ_KEYS]))
            .collect();
        for k in 0..MOULIN_SPDZ_KEYS {
            let mac_val = fp_mul(alpha_global[k], er_mod_p);
            for (&id, &sh) in &split_additive_fp(mac_val, signer_set, &mut rng) {
                er_mac_party.get_mut(&id).unwrap()[k] = sh;
            }
        }

        let r_cell = (r_mask >> MOULIN_CELL_LOG) as usize;
        let mut cell_party: BTreeMap<NodeId, Vec<u64>> = signer_set
            .iter()
            .map(|&id| (id, vec![0u64; MOULIN_CELLS]))
            .collect();
        let mut cell_mac_party: BTreeMap<NodeId, [Vec<u64>; MOULIN_SPDZ_KEYS]> = signer_set
            .iter()
            .map(|&id| (id, core::array::from_fn(|_| vec![0u64; MOULIN_CELLS])))
            .collect();
        for c_idx in 0..MOULIN_CELLS {
            let bit = if c_idx == r_cell { 1u64 } else { 0u64 };
            for (&id, &sh) in &split_additive_fp(bit, signer_set, &mut rng) {
                cell_party.get_mut(&id).unwrap()[c_idx] = sh;
            }
            for k in 0..MOULIN_SPDZ_KEYS {
                let mac_val = fp_mul(alpha_global[k], bit);
                for (&id, &sh) in &split_additive_fp(mac_val, signer_set, &mut rng) {
                    cell_mac_party.get_mut(&id).unwrap()[k][c_idx] = sh;
                }
            }
        }

        for &id in signer_set {
            let u_vec = u_party.remove(&id).unwrap();
            let u_macs = u_mac_party.remove(&id).unwrap();
            let cell_vec = cell_party.remove(&id).unwrap();
            let cell_macs = cell_mac_party.remove(&id).unwrap();
            per_node_slots
                .get_mut(&id)
                .unwrap()
                .push(MoulinReplicaSlotShareV1 {
                    y1_packed_24b: ByteBuf::from(pack_poly_l_24bit(&y1_per_party[&id])),
                    u_cross_packed_44b: ByteBuf::from(pack_fp_44bit_even(&u_vec)),
                    masked_noise_share_fp: er_shares[&id],
                    cell_one_hot_packed_44b: ByteBuf::from(pack_fp_44bit_even(&cell_vec)),
                    u_cross_macs_packed_44b: core::array::from_fn(|k| {
                        ByteBuf::from(pack_fp_44bit_even(&u_macs[k]))
                    }),
                    masked_noise_mac_shares_fp: er_mac_party.remove(&id).unwrap(),
                    cell_one_hot_macs_packed_44b: core::array::from_fn(|k| {
                        ByteBuf::from(pack_fp_44bit_even(&cell_macs[k]))
                    }),
                });
        }
    }

    let pub_bundle = MoulinCompactBundlePublicV1 {
        version: MOULIN_BUNDLE_VERSION,
        key_slot_tag,
        epoch,
        bundle_id,
        signer_set: signer_set.to_vec(),
        packed_w_tilde_slots,
    };

    let mut replicas = BTreeMap::new();
    for &id in signer_set {
        let g_vec = gram_party.remove(&id).unwrap();
        let g_macs = gram_mac_party.remove(&id).unwrap();
        replicas.insert(
            id,
            MoulinReplicaBundleShareV1 {
                version: MOULIN_BUNDLE_VERSION,
                key_slot_tag,
                epoch,
                bundle_id,
                self_id: id,
                s1_additive_packed_24b: ByteBuf::from(pack_poly_l_24bit(&s1_shares[&id])),
                gram_packed_44b: ByteBuf::from(pack_fp_44bit_even(&g_vec)),
                slots: per_node_slots.remove(&id).unwrap(),
                spdz_alpha_shares_fp: alpha_shares.remove(&id).unwrap(),
                gram_macs_packed_44b: core::array::from_fn(|k| {
                    ByteBuf::from(pack_fp_44bit_even(&g_macs[k]))
                }),
            },
        );
    }
    alpha_global.zeroize();
    Ok((pub_bundle, replicas))
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
enum MoulinOnlineWireFrame {
    /// Round 1: opens single scalar share `[v]^{(i)} \in \mathbb{F}_P` bound to `transcript_digest`.
    OpenScalarV {
        slot_idx: u8,
        v_share_fp: u64,
        transcript_digest: ByteArray<32>,
    },
    /// Commit step of rushing-secure 3-key $\mathbb{F}_P$ SPDZ MACCheck (for `v` or `b`).
    CommitMac {
        slot_idx: u8,
        is_accept_bit: bool,
        sigma_commit: ByteArray<32>,
    },
    /// Open step of rushing-secure 3-key $\mathbb{F}_P$ SPDZ MACCheck:
    /// `\sigma_k^{(i)} = [m_k(x)]^{(i)} - \alpha_k^{(i)} \cdot x \pmod P`, verifying `\sum_i \sigma_k^{(i)} == 0`.
    OpenMac {
        slot_idx: u8,
        is_accept_bit: bool,
        sigma_fp: [u64; MOULIN_SPDZ_KEYS],
    },
    /// Opens 1-bit `b_share_fp = \sum_{j \in Admitted(v)} [cell_j]^{(i)} mod P` ONLY after `v`'s MACCheck passes.
    OpenAcceptBit {
        slot_idx: u8,
        b_share_fp: u64,
    },
    /// Emitted ONLY for the first accepted slot `b == 1` AFTER `b`'s MACCheck passes and WAL barrier fsyncs:
    /// releases `z^{(i)} = y^{(i)} + c * s_1^{(i)} mod q` (`3,840 B`).
    ReleaseAcceptedZ {
        slot_idx: u8,
        z_share_packed_24b: ByteBuf,
    },
}

fn eval_linear_v_fp(
    u_cross: &[u64],
    gram_fp: &[u64; 128],
    masked_noise_fp: u64,
    pick: &MoulinPickedChallenge,
) -> u64 {
    let mut cross_sum = 0u64;
    for j in 0..256 {
        let cj = pick.c.0[j];
        let cj_signed = if cj > Q / 2 {
            (cj - Q) as i128
        } else {
            cj as i128
        };
        let term = fp_mul(fp_from_i128(cj_signed), u_cross[j]);
        cross_sum = fp_add(cross_sum, term);
    }
    let mut gram_sum = fp_mul(fp_from_i128(pick.cc_star[0] as i128), gram_fp[0]);
    for j in 1..128 {
        let w = fp_from_i128(2 * (pick.cc_star[j] as i128));
        gram_sum = fp_add(gram_sum, fp_mul(w, gram_fp[j]));
    }
    let neg12 = fp_from_i128(-12);
    let theta_scaled = fp_mul(neg12, fp_add(cross_sum, gram_sum));
    fp_add(theta_scaled, masked_noise_fp)
}

/// Evaluates party `i`'s local linear share `v^{(i)}` in `F_P` of the single `Moulin`
/// rejection scalar `v = -12 * (<c, u> + (cc*)_0 * Gamma_0 + 2 * sum_{j=1..127} (cc*)_j * Gamma_j) + E + r (mod P)`.
pub fn eval_local_scalar_v_share_fp(
    slot: &MoulinReplicaSlotShareV1,
    gram_share_fp: &[u64; 128],
    pick: &MoulinPickedChallenge,
) -> Result<u64, String> {
    let mut u_cross = unpack_fp_44bit_even(&slot.u_cross_packed_44b, 256)?;
    let v = eval_linear_v_fp(&u_cross, gram_share_fp, slot.masked_noise_share_fp, pick);
    u_cross.zeroize();
    Ok(v)
}

fn eval_local_scalar_v_macs_fp(
    slot: &MoulinReplicaSlotShareV1,
    gram_mac_shares_fp: &[[u64; 128]; MOULIN_SPDZ_KEYS],
    pick: &MoulinPickedChallenge,
) -> Result<[u64; MOULIN_SPDZ_KEYS], String> {
    let mut macs = [0u64; MOULIN_SPDZ_KEYS];
    for k in 0..MOULIN_SPDZ_KEYS {
        let mut u_mac = unpack_fp_44bit_even(&slot.u_cross_macs_packed_44b[k], 256)?;
        macs[k] = eval_linear_v_fp(
            &u_mac,
            &gram_mac_shares_fp[k],
            slot.masked_noise_mac_shares_fp[k],
            pick,
        );
        u_mac.zeroize();
    }
    Ok(macs)
}

fn spdz_mac_commit_digest(
    transcript_digest: &[u8; 32],
    slot_idx: usize,
    is_accept_bit: bool,
    sender: NodeId,
    sigma_fp: &[u64; MOULIN_SPDZ_KEYS],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"RTA-MOULIN-SPDZ-MAC-COMMIT-V1|");
    h.update(transcript_digest);
    h.update([slot_idx as u8, is_accept_bit as u8]);
    h.update(sender.to_le_bytes());
    for &s in sigma_fp {
        h.update(s.to_le_bytes());
    }
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MoulinSignOutcome {
    Signed {
        winning_slot: usize,
        signature: [u8; SIG_BYTES],
    },
    AllSlotsRejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MoulinMacTarget {
    ScalarV { v_opened_fp: u64 },
    AcceptBit { b_opened_fp: u64 },
}

enum MoulinOnlineStage {
    Init,
    AwaitScalarV {
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        received_v: BTreeMap<NodeId, u64>,
    },
    AwaitMacCommit {
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        target: MoulinMacTarget,
        my_sigma_fp: [u64; MOULIN_SPDZ_KEYS],
        commits: BTreeMap<NodeId, [u8; 32]>,
    },
    AwaitMacOpen {
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        target: MoulinMacTarget,
        commits: BTreeMap<NodeId, [u8; 32]>,
        sigmas: BTreeMap<NodeId, [u64; MOULIN_SPDZ_KEYS]>,
    },
    AwaitAcceptBit {
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        my_b_macs_fp: [u64; MOULIN_SPDZ_KEYS],
        received_b: BTreeMap<NodeId, u64>,
    },
    AwaitReleaseZ {
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        received_z: BTreeMap<NodeId, [Poly; L]>,
    },
    Done,
}

/// Pure Sans-I/O `Moulin` compact 6-slot online signing state machine (`RTA-CN-UPGRADE` §3.1 & §4.4.1).
///
/// Enforces:
/// - Causal WAL-before-send tombstone barrier (`WalBarrierKind::ReservePresigBundle` /
///   `WalBarrierKind::OpenWinnerSlot`) before releasing scalar shares or `z^{(i)}`;
/// - Context-bound transcript digest binding `(key_slot_tag, epoch, bundle_id, chain_id, pk, msg, ctx)`;
/// - Rushing-secure commit-then-open 3-key $\mathbb{F}_P$ SPDZ MACCheck (`\sum_j \sigma_{k,j} == 0 mod P`)
///   authenticating `v` BEFORE opening `b`, AND authenticating `b` BEFORE releasing `\mathbf{z}^{(i)}`;
/// - Conditional release: rejected slots (`b == 0`) advance directly to `slot_idx + 1` with **zero
///   $\mathbf{z}^{(i)}$ bytes ever computed or sent**!
pub struct MoulinCompactOnlineStateMachine {
    rules: RuleMask,
    self_id: NodeId,
    chain_id: String,
    pk_bytes: [u8; PK_BYTES],
    pk_prepared: PreparedMlDsa65PublicKey,
    a_hat: Box<[[NttPoly; L]; K]>,
    t1: [Poly; K],
    offset_table: MoulinOffsetTable,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    mu: [u8; 64],
    pub_bundle: MoulinCompactBundlePublicV1,
    priv_bundle: MoulinReplicaBundleShareV1,
    s1_share: [Poly; L],
    gram_share_fp: [u64; 128],
    spdz_alpha_shares_fp: [u64; MOULIN_SPDZ_KEYS],
    gram_mac_shares_fp: [[u64; 128]; MOULIN_SPDZ_KEYS],
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    tamper_v_delta_fp: u64,
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    tamper_b_delta_fp: u64,
    stage: MoulinOnlineStage,
    outcome: Option<Result<MoulinSignOutcome, String>>,
}

impl Drop for MoulinCompactOnlineStateMachine {
    fn drop(&mut self) {
        self.s1_share.iter_mut().for_each(Zeroize::zeroize);
        self.gram_share_fp.zeroize();
        self.spdz_alpha_shares_fp.zeroize();
        for g in &mut self.gram_mac_shares_fp {
            g.zeroize();
        }
        if let MoulinOnlineStage::AwaitReleaseZ {
            ref mut received_z, ..
        } = self.stage
        {
            for polys in received_z.values_mut() {
                polys.iter_mut().for_each(Zeroize::zeroize);
            }
        }
    }
}

impl MoulinCompactOnlineStateMachine {
    pub fn new(
        chain_id: &str,
        pk_bytes: [u8; PK_BYTES],
        msg: Vec<u8>,
        ctx: Vec<u8>,
        pub_bundle: MoulinCompactBundlePublicV1,
        priv_bundle: MoulinReplicaBundleShareV1,
    ) -> Result<Self, String> {
        Self::build_with_rules(
            RuleMask::ALL_ENABLED,
            chain_id,
            pk_bytes,
            msg,
            ctx,
            pub_bundle,
            priv_bundle,
        )
    }

    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    pub fn new_with_rules(
        rules: RuleMask,
        chain_id: &str,
        pk_bytes: [u8; PK_BYTES],
        msg: Vec<u8>,
        ctx: Vec<u8>,
        pub_bundle: MoulinCompactBundlePublicV1,
        priv_bundle: MoulinReplicaBundleShareV1,
    ) -> Result<Self, String> {
        Self::build_with_rules(
            rules,
            chain_id,
            pk_bytes,
            msg,
            ctx,
            pub_bundle,
            priv_bundle,
        )
    }

    fn build_with_rules(
        rules: RuleMask,
        chain_id: &str,
        pk_bytes: [u8; PK_BYTES],
        msg: Vec<u8>,
        ctx: Vec<u8>,
        pub_bundle: MoulinCompactBundlePublicV1,
        priv_bundle: MoulinReplicaBundleShareV1,
    ) -> Result<Self, String> {
        if ctx.len() > 255 {
            return Err("MOULIN_CTX_TOO_LONG".into());
        }
        if pub_bundle.version != MOULIN_BUNDLE_VERSION || priv_bundle.version != MOULIN_BUNDLE_VERSION
        {
            return Err("MOULIN_BUNDLE_VERSION_MISMATCH".into());
        }
        if pub_bundle.signer_set.len() < 2
            || pub_bundle.signer_set[0] == 0
            || pub_bundle.signer_set.windows(2).any(|w| w[0] >= w[1])
            || !pub_bundle.signer_set.contains(&priv_bundle.self_id)
        {
            return Err("MOULIN_SIGNER_SET_INVALID".into());
        }
        if pub_bundle.key_slot_tag != priv_bundle.key_slot_tag
            || pub_bundle.epoch != priv_bundle.epoch
            || pub_bundle.bundle_id != priv_bundle.bundle_id
            || pub_bundle.packed_w_tilde_slots.len() != priv_bundle.slots.len()
            || pub_bundle.packed_w_tilde_slots.is_empty()
        {
            return Err("MOULIN_BUNDLE_METADATA_MISMATCH".into());
        }
        if priv_bundle
            .spdz_alpha_shares_fp
            .iter()
            .any(|&a| a >= MOULIN_P)
        {
            return Err("NON_CANONICAL_MOULIN_SPDZ_ALPHA".into());
        }
        for slot in &priv_bundle.slots {
            if slot.masked_noise_share_fp >= MOULIN_P
                || slot.masked_noise_mac_shares_fp.iter().any(|&m| m >= MOULIN_P)
            {
                return Err("NON_CANONICAL_MOULIN_MASKED_NOISE_FP".into());
            }
        }
        let pk_prepared = PreparedMlDsa65PublicKey::try_from_bytes(pk_bytes).map_err(String::from)?;
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&pk_bytes[..32]);
        let a_hat = Box::new(expand_a(&rho));
        let (_, t1) = rta_core::ring::pk_decode(&pk_bytes);
        let offset_table = MoulinOffsetTable::from_ntt_matrix(&a_hat);
        let mu = compute_mu(pk_prepared.tr(), &msg, &ctx);
        let s1_share = unpack_poly_l_24bit(&priv_bundle.s1_additive_packed_24b)?;
        let gram_vec = unpack_fp_44bit_even(&priv_bundle.gram_packed_44b, 128)?;
        let gram_share_fp: [u64; 128] = gram_vec
            .try_into()
            .map_err(|_| "INVALID_MOULIN_GRAM_LEN".to_string())?;
        let mut gram_mac_shares_fp = [[0u64; 128]; MOULIN_SPDZ_KEYS];
        for k in 0..MOULIN_SPDZ_KEYS {
            let mv = unpack_fp_44bit_even(&priv_bundle.gram_macs_packed_44b[k], 128)?;
            gram_mac_shares_fp[k] = mv
                .try_into()
                .map_err(|_| "INVALID_MOULIN_GRAM_MAC_LEN".to_string())?;
        }
        let spdz_alpha_shares_fp = priv_bundle.spdz_alpha_shares_fp;

        Ok(Self {
            rules,
            self_id: priv_bundle.self_id,
            chain_id: chain_id.to_string(),
            pk_bytes,
            pk_prepared,
            a_hat,
            t1,
            offset_table,
            msg,
            ctx,
            mu,
            pub_bundle,
            priv_bundle,
            s1_share,
            gram_share_fp,
            spdz_alpha_shares_fp,
            gram_mac_shares_fp,
            #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
            tamper_v_delta_fp: 0,
            #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
            tamper_b_delta_fp: 0,
            stage: MoulinOnlineStage::Init,
            outcome: None,
        })
    }

    /// Test-only hook perturbing this party's opened `v_share_fp` by `+delta mod P`.
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    pub fn inject_v_share_tamper(&mut self, delta: u64) {
        self.tamper_v_delta_fp = fp_add(self.tamper_v_delta_fp, delta % MOULIN_P);
    }

    /// Test-only hook perturbing this party's opened `b_share_fp` by `+delta mod P`
    /// (e.g., flipping a rejected slot `b = 0` to `b = 1` to attempt rejected-`z` extraction).
    #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
    pub fn inject_b_share_tamper(&mut self, delta: u64) {
        self.tamper_b_delta_fp = fp_add(self.tamper_b_delta_fp, delta % MOULIN_P);
    }

    pub fn outcome(&self) -> Option<&Result<MoulinSignOutcome, String>> {
        self.outcome.as_ref()
    }

    fn compute_transcript_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-MOULIN-TRANSCRIPT-V1|");
        if self.rules.has(RuleId::EchoBindsKeySlotAndCtx) {
            h.update([self.pub_bundle.key_slot_tag]);
            h.update(self.pub_bundle.epoch.to_le_bytes());
            h.update((self.chain_id.len() as u32).to_le_bytes());
            h.update(self.chain_id.as_bytes());
            h.update([self.ctx.len() as u8]);
            h.update(&self.ctx);
        }
        h.update(self.pub_bundle.bundle_id.to_le_bytes());
        h.update(self.pk_bytes);
        h.update(self.mu);
        h.finalize().into()
    }

    fn broadcast_frames(&self, frame: &MoulinOnlineWireFrame) -> Result<Vec<ProtocolAction>, String> {
        let payload = cbor2::to_canonical_vec(frame).map_err(|e| e.to_string())?;
        Ok(self
            .pub_bundle
            .signer_set
            .iter()
            .copied()
            .filter(|&p| p != self.self_id)
            .map(|to| ProtocolAction::SendDirect {
                to,
                channel: CH_MOULIN_ONLINE,
                payload: payload.clone(),
            })
            .collect())
    }

    fn start_mac_check(
        &mut self,
        slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        target: MoulinMacTarget,
        mac_shares_fp: [u64; MOULIN_SPDZ_KEYS],
    ) -> Result<StepEffects, String> {
        let (is_accept_bit, opened_val) = match target {
            MoulinMacTarget::ScalarV { v_opened_fp } => (false, v_opened_fp),
            MoulinMacTarget::AcceptBit { b_opened_fp } => (true, b_opened_fp),
        };
        let mut my_sigma_fp = [0u64; MOULIN_SPDZ_KEYS];
        for k in 0..MOULIN_SPDZ_KEYS {
            my_sigma_fp[k] = fp_sub(
                mac_shares_fp[k],
                fp_mul(self.spdz_alpha_shares_fp[k], opened_val),
            );
        }
        let my_commit = spdz_mac_commit_digest(
            &transcript_digest,
            slot_idx,
            is_accept_bit,
            self.self_id,
            &my_sigma_fp,
        );
        let mut commits = BTreeMap::new();
        commits.insert(self.self_id, my_commit);
        let msgs = self.broadcast_frames(&MoulinOnlineWireFrame::CommitMac {
            slot_idx: slot_idx as u8,
            is_accept_bit,
            sigma_commit: ByteArray::new(my_commit),
        })?;
        self.stage = MoulinOnlineStage::AwaitMacCommit {
            slot_idx,
            picks,
            transcript_digest,
            target,
            my_sigma_fp,
            commits,
        };
        Ok(StepEffects::immediate(msgs))
    }

    fn start_slot(
        &mut self,
        mut slot_idx: usize,
        picks: Vec<Option<MoulinPickedChallenge>>,
        transcript_digest: [u8; 32],
        need_wal_barrier: bool,
    ) -> Result<StepEffects, String> {
        while slot_idx < picks.len() && picks[slot_idx].is_none() {
            slot_idx += 1;
        }
        if slot_idx >= picks.len() {
            self.stage = MoulinOnlineStage::Done;
            self.outcome = Some(Ok(MoulinSignOutcome::AllSlotsRejected));
            return Ok(StepEffects::none());
        }

        let pick = picks[slot_idx].as_ref().unwrap();
        let v_self =
            eval_local_scalar_v_share_fp(&self.priv_bundle.slots[slot_idx], &self.gram_share_fp, pick)?;
        #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
        let v_self = if self.tamper_v_delta_fp != 0 {
            fp_add(v_self, self.tamper_v_delta_fp)
        } else {
            v_self
        };
        let mut received_v = BTreeMap::new();
        received_v.insert(self.self_id, v_self);

        let msgs = self.broadcast_frames(&MoulinOnlineWireFrame::OpenScalarV {
            slot_idx: slot_idx as u8,
            v_share_fp: v_self,
            transcript_digest: ByteArray::new(transcript_digest),
        })?;
        self.stage = MoulinOnlineStage::AwaitScalarV {
            slot_idx,
            picks,
            transcript_digest,
            received_v,
        };

        if need_wal_barrier {
            let barrier = WalBarrierKind::ReservePresigBundle {
                key_slot: self.pub_bundle.key_slot_tag,
                exec_epoch: self.pub_bundle.epoch,
                bundle_id: self.pub_bundle.bundle_id,
            };
            Ok(StepEffects::gated_by_wal(barrier, msgs, self.rules))
        } else {
            Ok(StepEffects::immediate(msgs))
        }
    }
}

impl SansIoParty for MoulinCompactOnlineStateMachine {
    fn local_id(&self) -> NodeId {
        self.self_id
    }

    fn phase(&self) -> ProtocolPhase {
        ProtocolPhase::Online
    }

    fn is_complete(&self) -> bool {
        matches!(self.stage, MoulinOnlineStage::Done)
    }

    fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
        let state = core::mem::replace(&mut self.stage, MoulinOnlineStage::Done);
        match state {
            MoulinOnlineStage::Init => {
                if input.from_peer.is_some() {
                    return Err("MOULIN_INIT_UNEXPECTED_PEER_FRAME".into());
                }
                let mut picks = Vec::with_capacity(self.pub_bundle.packed_w_tilde_slots.len());
                for packed in &self.pub_bundle.packed_w_tilde_slots {
                    let w_tilde = unpack_w_tilde_14bit(packed)?;
                    picks.push(pick_best_offset_challenge(&self.offset_table, &self.mu, &w_tilde));
                }
                let transcript_digest = self.compute_transcript_digest();
                self.start_slot(0, picks, transcript_digest, true)
            }
            MoulinOnlineStage::AwaitScalarV {
                slot_idx,
                picks,
                transcript_digest,
                mut received_v,
            } => {
                let peer = input.from_peer.ok_or("MOULIN_EXPECTED_SCALAR_V_PEER")?;
                if !self.pub_bundle.signer_set.contains(&peer) || received_v.contains_key(&peer) {
                    return Err("MOULIN_UNEXPECTED_OR_DUPLICATE_SCALAR_V_PEER".into());
                }
                let frame: MoulinOnlineWireFrame =
                    cbor2::from_slice(input.wire_frame).map_err(|e| e.to_string())?;
                let MoulinOnlineWireFrame::OpenScalarV {
                    slot_idx: f_slot,
                    v_share_fp,
                    transcript_digest: peer_td,
                } = frame
                else {
                    return Err("MOULIN_UNEXPECTED_FRAME_IN_SCALAR_V".into());
                };
                if (f_slot as usize) != slot_idx || v_share_fp >= MOULIN_P {
                    return Err("MOULIN_INVALID_SCALAR_V_FRAME".into());
                }
                if !rta_ct::ct_eq_slice(&*peer_td, &transcript_digest) {
                    self.outcome = Some(Err("MOULIN_TRANSCRIPT_DIGEST_MISMATCH".into()));
                    return Err("MOULIN_TRANSCRIPT_DIGEST_MISMATCH".into());
                }
                received_v.insert(peer, v_share_fp);

                if received_v.len() < self.pub_bundle.signer_set.len() {
                    self.stage = MoulinOnlineStage::AwaitScalarV {
                        slot_idx,
                        picks,
                        transcript_digest,
                        received_v,
                    };
                    return Ok(StepEffects::none());
                }

                let mut v_opened_fp = 0u64;
                for &vs in received_v.values() {
                    v_opened_fp = fp_add(v_opened_fp, vs);
                }
                let pick = picks[slot_idx].as_ref().unwrap();
                let v_macs = eval_local_scalar_v_macs_fp(
                    &self.priv_bundle.slots[slot_idx],
                    &self.gram_mac_shares_fp,
                    pick,
                )?;
                // Authenticate `v_opened_fp` via 3-key F_P SPDZ MACCheck BEFORE opening `b`!
                self.start_mac_check(
                    slot_idx,
                    picks,
                    transcript_digest,
                    MoulinMacTarget::ScalarV { v_opened_fp },
                    v_macs,
                )
            }
            MoulinOnlineStage::AwaitMacCommit {
                slot_idx,
                picks,
                transcript_digest,
                target,
                my_sigma_fp,
                mut commits,
            } => {
                let peer = input.from_peer.ok_or("MOULIN_EXPECTED_MAC_COMMIT_PEER")?;
                if !self.pub_bundle.signer_set.contains(&peer) || commits.contains_key(&peer) {
                    return Err("MOULIN_UNEXPECTED_OR_DUPLICATE_MAC_COMMIT_PEER".into());
                }
                let expected_is_b = matches!(target, MoulinMacTarget::AcceptBit { .. });
                let frame: MoulinOnlineWireFrame =
                    cbor2::from_slice(input.wire_frame).map_err(|e| e.to_string())?;
                let MoulinOnlineWireFrame::CommitMac {
                    slot_idx: f_slot,
                    is_accept_bit,
                    sigma_commit,
                } = frame
                else {
                    return Err("MOULIN_UNEXPECTED_FRAME_IN_MAC_COMMIT".into());
                };
                if (f_slot as usize) != slot_idx || is_accept_bit != expected_is_b {
                    return Err("MOULIN_INVALID_MAC_COMMIT_FRAME".into());
                }
                commits.insert(peer, *sigma_commit);
                if commits.len() < self.pub_bundle.signer_set.len() {
                    self.stage = MoulinOnlineStage::AwaitMacCommit {
                        slot_idx,
                        picks,
                        transcript_digest,
                        target,
                        my_sigma_fp,
                        commits,
                    };
                    return Ok(StepEffects::none());
                }

                let mut sigmas = BTreeMap::new();
                sigmas.insert(self.self_id, my_sigma_fp);
                let msgs = self.broadcast_frames(&MoulinOnlineWireFrame::OpenMac {
                    slot_idx: slot_idx as u8,
                    is_accept_bit: expected_is_b,
                    sigma_fp: my_sigma_fp,
                })?;
                self.stage = MoulinOnlineStage::AwaitMacOpen {
                    slot_idx,
                    picks,
                    transcript_digest,
                    target,
                    commits,
                    sigmas,
                };
                Ok(StepEffects::immediate(msgs))
            }
            MoulinOnlineStage::AwaitMacOpen {
                slot_idx,
                picks,
                transcript_digest,
                target,
                commits,
                mut sigmas,
            } => {
                let peer = input.from_peer.ok_or("MOULIN_EXPECTED_MAC_OPEN_PEER")?;
                if !self.pub_bundle.signer_set.contains(&peer) || sigmas.contains_key(&peer) {
                    return Err("MOULIN_UNEXPECTED_OR_DUPLICATE_MAC_OPEN_PEER".into());
                }
                let expected_is_b = matches!(target, MoulinMacTarget::AcceptBit { .. });
                let frame: MoulinOnlineWireFrame =
                    cbor2::from_slice(input.wire_frame).map_err(|e| e.to_string())?;
                let MoulinOnlineWireFrame::OpenMac {
                    slot_idx: f_slot,
                    is_accept_bit,
                    sigma_fp,
                } = frame
                else {
                    return Err("MOULIN_UNEXPECTED_FRAME_IN_MAC_OPEN".into());
                };
                if (f_slot as usize) != slot_idx
                    || is_accept_bit != expected_is_b
                    || sigma_fp.iter().any(|&s| s >= MOULIN_P)
                {
                    return Err("MOULIN_INVALID_MAC_OPEN_FRAME".into());
                }
                let recomputed = spdz_mac_commit_digest(
                    &transcript_digest,
                    slot_idx,
                    expected_is_b,
                    peer,
                    &sigma_fp,
                );
                if !rta_ct::ct_eq_slice(&recomputed, &commits[&peer]) {
                    self.outcome = Some(Err("MOULIN_SPDZ_MAC_COMMIT_MISMATCH".into()));
                    return Err("MOULIN_SPDZ_MAC_COMMIT_MISMATCH".into());
                }
                sigmas.insert(peer, sigma_fp);
                if sigmas.len() < self.pub_bundle.signer_set.len() {
                    self.stage = MoulinOnlineStage::AwaitMacOpen {
                        slot_idx,
                        picks,
                        transcript_digest,
                        target,
                        commits,
                        sigmas,
                    };
                    return Ok(StepEffects::none());
                }

                // Verify `\sum_i \sigma_k^{(i)} == 0 mod P` for all 3 SPDZ MAC keys:
                let mut sum_sigma = [0u64; MOULIN_SPDZ_KEYS];
                for s_i in sigmas.values() {
                    for k in 0..MOULIN_SPDZ_KEYS {
                        sum_sigma[k] = fp_add(sum_sigma[k], s_i[k]);
                    }
                }
                if self.rules.has(RuleId::SpdzMacBeforeZRelease)
                    && sum_sigma.iter().any(|&s| s != 0)
                {
                    self.outcome = Some(Err("MOULIN_SPDZ_MAC_MISMATCH".into()));
                    return Err("MOULIN_SPDZ_MAC_MISMATCH".into());
                }

                match target {
                    MoulinMacTarget::ScalarV { v_opened_fp } => {
                        let adm = admitted_cells(v_opened_fp);
                        let my_slot = &self.priv_bundle.slots[slot_idx];
                        let mut cell_shares =
                            unpack_fp_44bit_even(&my_slot.cell_one_hot_packed_44b, MOULIN_CELLS)?;
                        let mut b_self = 0u64;
                        for c_idx in 0..MOULIN_CELLS {
                            let mask = 0u64.wrapping_sub(adm[c_idx] as u64);
                            b_self = fp_add(b_self, cell_shares[c_idx] & mask);
                        }
                        cell_shares.zeroize();

                        let mut my_b_macs_fp = [0u64; MOULIN_SPDZ_KEYS];
                        for k in 0..MOULIN_SPDZ_KEYS {
                            let mut cell_mac = unpack_fp_44bit_even(
                                &my_slot.cell_one_hot_macs_packed_44b[k],
                                MOULIN_CELLS,
                            )?;
                            for c_idx in 0..MOULIN_CELLS {
                                let mask = 0u64.wrapping_sub(adm[c_idx] as u64);
                                my_b_macs_fp[k] = fp_add(my_b_macs_fp[k], cell_mac[c_idx] & mask);
                            }
                            cell_mac.zeroize();
                        }

                        #[cfg(any(test, feature = "__internal_rule_drop_audit"))]
                        if self.tamper_b_delta_fp != 0 {
                            b_self = fp_add(b_self, self.tamper_b_delta_fp);
                        }

                        let mut received_b = BTreeMap::new();
                        received_b.insert(self.self_id, b_self);
                        let msgs = self.broadcast_frames(&MoulinOnlineWireFrame::OpenAcceptBit {
                            slot_idx: slot_idx as u8,
                            b_share_fp: b_self,
                        })?;
                        self.stage = MoulinOnlineStage::AwaitAcceptBit {
                            slot_idx,
                            picks,
                            transcript_digest,
                            my_b_macs_fp,
                            received_b,
                        };
                        Ok(StepEffects::immediate(msgs))
                    }
                    MoulinMacTarget::AcceptBit { b_opened_fp } => {
                        if b_opened_fp > 1 {
                            self.outcome = Some(Err("MOULIN_NON_BOOLEAN_ACCEPT_BIT".into()));
                            return Err("MOULIN_NON_BOOLEAN_ACCEPT_BIT".into());
                        }
                        // Conditional Release: if `b_opened_fp == 0`, NEVER compute or send `z^{(i)}`!
                        if b_opened_fp == 0 {
                            return self.start_slot(slot_idx + 1, picks, transcript_digest, false);
                        }

                        // `b_opened_fp == 1` (authenticated by 3-key SPDZ MAC!): compute and release
                        // `z^{(i)} = y^{(i)} + c * s_1^{(i)} mod q` gated by `OpenWinnerSlot` WAL barrier:
                        let pick = picks[slot_idx].as_ref().unwrap();
                        let mut y1_self =
                            unpack_poly_l_24bit(&self.priv_bundle.slots[slot_idx].y1_packed_24b)?;
                        let mut z_self = [Poly::ZERO; L];
                        for l in 0..L {
                            let cs = poly_mul(&pick.c, &self.s1_share[l]);
                            z_self[l] = y1_self[l].add(&cs);
                        }
                        y1_self.iter_mut().for_each(Zeroize::zeroize);
                        let packed_z = pack_poly_l_24bit(&z_self);
                        let mut received_z = BTreeMap::new();
                        received_z.insert(self.self_id, z_self);

                        let msgs =
                            self.broadcast_frames(&MoulinOnlineWireFrame::ReleaseAcceptedZ {
                                slot_idx: slot_idx as u8,
                                z_share_packed_24b: ByteBuf::from(packed_z),
                            })?;
                        self.stage = MoulinOnlineStage::AwaitReleaseZ {
                            slot_idx,
                            picks,
                            transcript_digest,
                            received_z,
                        };
                        let open_barrier = WalBarrierKind::OpenWinnerSlot {
                            bundle_id: self.pub_bundle.bundle_id,
                            slot_idx: slot_idx as u8,
                            echo_digest: transcript_digest,
                        };
                        Ok(StepEffects::gated_by_wal(open_barrier, msgs, self.rules))
                    }
                }
            }
            MoulinOnlineStage::AwaitAcceptBit {
                slot_idx,
                picks,
                transcript_digest,
                my_b_macs_fp,
                mut received_b,
            } => {
                let peer = input.from_peer.ok_or("MOULIN_EXPECTED_ACCEPT_BIT_PEER")?;
                if !self.pub_bundle.signer_set.contains(&peer) || received_b.contains_key(&peer) {
                    return Err("MOULIN_UNEXPECTED_OR_DUPLICATE_ACCEPT_BIT_PEER".into());
                }
                let frame: MoulinOnlineWireFrame =
                    cbor2::from_slice(input.wire_frame).map_err(|e| e.to_string())?;
                let MoulinOnlineWireFrame::OpenAcceptBit {
                    slot_idx: f_slot,
                    b_share_fp,
                } = frame
                else {
                    return Err("MOULIN_UNEXPECTED_FRAME_IN_ACCEPT_BIT".into());
                };
                if (f_slot as usize) != slot_idx || b_share_fp >= MOULIN_P {
                    return Err("MOULIN_INVALID_ACCEPT_BIT_FRAME".into());
                }
                received_b.insert(peer, b_share_fp);

                if received_b.len() < self.pub_bundle.signer_set.len() {
                    self.stage = MoulinOnlineStage::AwaitAcceptBit {
                        slot_idx,
                        picks,
                        transcript_digest,
                        my_b_macs_fp,
                        received_b,
                    };
                    return Ok(StepEffects::none());
                }

                let mut b_opened_fp = 0u64;
                for &bs in received_b.values() {
                    b_opened_fp = fp_add(b_opened_fp, bs);
                }
                // Authenticate `b_opened_fp` via 3-key F_P SPDZ MACCheck BEFORE releasing `z^{(i)}`!
                self.start_mac_check(
                    slot_idx,
                    picks,
                    transcript_digest,
                    MoulinMacTarget::AcceptBit { b_opened_fp },
                    my_b_macs_fp,
                )
            }
            MoulinOnlineStage::AwaitReleaseZ {
                slot_idx,
                picks,
                transcript_digest,
                mut received_z,
            } => {
                let peer = input.from_peer.ok_or("MOULIN_EXPECTED_RELEASE_Z_PEER")?;
                if !self.pub_bundle.signer_set.contains(&peer) || received_z.contains_key(&peer) {
                    return Err("MOULIN_UNEXPECTED_OR_DUPLICATE_RELEASE_Z_PEER".into());
                }
                let frame: MoulinOnlineWireFrame =
                    cbor2::from_slice(input.wire_frame).map_err(|e| e.to_string())?;
                let MoulinOnlineWireFrame::ReleaseAcceptedZ {
                    slot_idx: f_slot,
                    z_share_packed_24b,
                } = frame
                else {
                    return Err("MOULIN_UNEXPECTED_FRAME_IN_RELEASE_Z".into());
                };
                if (f_slot as usize) != slot_idx {
                    return Err("MOULIN_RELEASE_Z_SLOT_MISMATCH".into());
                }
                let z_peer = unpack_poly_l_24bit(&z_share_packed_24b)?;
                received_z.insert(peer, z_peer);

                if received_z.len() < self.pub_bundle.signer_set.len() {
                    self.stage = MoulinOnlineStage::AwaitReleaseZ {
                        slot_idx,
                        picks,
                        transcript_digest,
                        received_z,
                    };
                    return Ok(StepEffects::none());
                }

                let mut z_sum = [Poly::ZERO; L];
                for z_i in received_z.values() {
                    for l in 0..L {
                        z_sum[l] = z_sum[l].add(&z_i[l]);
                    }
                }
                for polys in received_z.values_mut() {
                    polys.iter_mut().for_each(Zeroize::zeroize);
                }
                let pick = picks[slot_idx].as_ref().unwrap();
                let res = assemble_moulin_fips204_signature(
                    &self.pk_prepared,
                    &self.a_hat,
                    &self.t1,
                    &self.msg,
                    &self.ctx,
                    &z_sum,
                    pick,
                );
                z_sum.iter_mut().for_each(Zeroize::zeroize);
                match res {
                    Ok(sig) => {
                        self.stage = MoulinOnlineStage::Done;
                        self.outcome = Some(Ok(MoulinSignOutcome::Signed {
                            winning_slot: slot_idx,
                            signature: sig,
                        }));
                        Ok(StepEffects::none())
                    }
                    Err(e)
                        if e.starts_with("MOULIN_ASSEMBLE_HINT_OVERFLOW")
                            || e.starts_with("MOULIN_ASSEMBLE_Z_NORM_EXCEEDED") =>
                    {
                        // `Outcome::Unfit` (`000001` `clear.rs`): `(z, w1)` passed `Admitted(v)`
                        // (so opening `z` leaked zero secret information) and publicly exceeded
                        // FIPS 204's `OMEGA = 55` / `GAMMA1 - BETA` bound; advance to next slot.
                        self.start_slot(slot_idx + 1, picks, transcript_digest, false)
                    }
                    Err(e) => {
                        self.outcome = Some(Err(e.clone()));
                        Err(e)
                    }
                }
            }
            MoulinOnlineStage::Done => Ok(StepEffects::none()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_core::WalFsyncReceipt;
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes as _, Verifier as _};
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use rta_core::ring::{pk_encode, power2round_vec, ETA, W1_BYTES};
    use rta_core::stash::{PreSigBundleManifestV3, PRESIG_BUNDLE_SLOTS_V3};

    fn drain_effects(eff: StepEffects) -> Vec<(NodeId, Vec<u8>)> {
        let actions = if let Some(b) = eff.pre_send_wal_barrier().cloned() {
            let receipt = WalFsyncReceipt::attest_durable(&b);
            eff.release_after_wal_fsync(receipt).unwrap()
        } else {
            eff.release_immediate().unwrap()
        };
        actions
            .into_iter()
            .filter_map(|act| match act {
                ProtocolAction::SendDirect { to, payload, .. } => Some((to, payload)),
                _ => None,
            })
            .collect()
    }

    fn sample_valid_moulin_stock_key(
        rng: &mut ChaCha20Rng,
    ) -> ([u8; 32], [[i64; 256]; L], [[i64; 256]; K], [u8; PK_BYTES]) {
        loop {
            let mut rho = [0u8; 32];
            rng.fill(&mut rho);
            let s1: [[i64; 256]; L] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng.random_range(-(ETA as i64)..=(ETA as i64))));
            let s2: [[i64; 256]; K] =
                core::array::from_fn(|_| core::array::from_fn(|_| rng.random_range(-(ETA as i64)..=(ETA as i64))));
            if compute_and_verify_key_gram_prime(&s1, &s2).is_err() {
                continue;
            }
            let a_hat = expand_a(&rho);
            let s1_poly: [Poly; L] =
                core::array::from_fn(|l| Poly(core::array::from_fn(|m| mod_q(s1[l][m]))));
            let s2_poly: [Poly; K] =
                core::array::from_fn(|r| Poly(core::array::from_fn(|m| mod_q(s2[r][m]))));
            let as1 = mat_vec_mul(&a_hat, &s1_poly);
            let mut t_full = [Poly::ZERO; K];
            for r in 0..K {
                t_full[r] = as1[r].add(&s2_poly[r]);
            }
            let (t1, _t0) = power2round_vec(&t_full);
            let pk_bytes = pk_encode(&rho, &t1);
            return (rho, s1, s2, pk_bytes);
        }
    }

    #[test]
    fn moulin_compact_6slot_signs_fips204_verifies_spdz_mac_and_shrinks_bundle_over_55_percent() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4D4F_554C_0006);
        let (rho, s1, s2, pk_bytes) = sample_valid_moulin_stock_key(&mut rng);
        let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).unwrap();
        let prep_pk = PreparedMlDsa65PublicKey::try_from_bytes(pk_bytes).unwrap();

        let signer_set = [1u32, 2, 3];
        let mut signed_bundles = 0usize;
        let mut first_slot_hits = 0usize;
        let total_bundles = 10usize;

        let mut last_pub_cbor_len = 0usize;
        let mut last_priv_cbor_len = 0usize;

        for b_idx in 0..total_bundles {
            let mut ent = [0u8; 32];
            rng.fill(&mut ent);
            let (pub_bundle, priv_map) = build_moulin_compact_bundle_from_entropy(
                2,
                1,
                (b_idx + 1) as u64,
                &signer_set,
                &rho,
                &s1,
                &s2,
                &ent,
            )
            .unwrap();

            last_pub_cbor_len = cbor2::to_canonical_vec(&pub_bundle).unwrap().len();
            last_priv_cbor_len = cbor2::to_canonical_vec(&priv_map[&1]).unwrap().len();

            let msg = format!("rootance-moulin-compact-bundle-{b_idx}").into_bytes();
            let ctx = b"rta-ica-v1".to_vec();

            let mut parties: BTreeMap<NodeId, MoulinCompactOnlineStateMachine> = signer_set
                .iter()
                .map(|&id| {
                    (
                        id,
                        MoulinCompactOnlineStateMachine::new(
                            "rta-testnet-1",
                            pk_bytes,
                            msg.clone(),
                            ctx.clone(),
                            pub_bundle.clone(),
                            priv_map[&id].clone(),
                        )
                        .unwrap(),
                    )
                })
                .collect();

            // Drive Sans-I/O rounds with mandatory WAL receipt check on Round 0:
            let mut queue: Vec<(NodeId, NodeId, Vec<u8>)> = Vec::new();
            for (&id, sm) in parties.iter_mut() {
                let eff = sm.step(StepInput::start([0u8; 32])).unwrap();
                assert!(eff.pre_send_wal_barrier().is_some());
                for (to, payload) in drain_effects(eff) {
                    queue.push((id, to, payload));
                }
            }

            while !queue.is_empty() {
                let batch = core::mem::take(&mut queue);
                for (from_id, to_peer, payload) in batch {
                    let target = parties.get_mut(&to_peer).unwrap();
                    if target.is_complete() {
                        continue;
                    }
                    let eff = target
                        .step(StepInput::inbound(from_id, &payload, None))
                        .unwrap();
                    for (to, out_payload) in drain_effects(eff) {
                        queue.push((to_peer, to, out_payload));
                    }
                }
            }

            for &id in &signer_set {
                assert!(parties[&id].is_complete());
            }
            if let Some(Ok(MoulinSignOutcome::Signed {
                winning_slot,
                signature,
            })) = parties[&1].outcome()
            {
                signed_bundles += 1;
                if *winning_slot == 0 {
                    first_slot_hits += 1;
                }
                assert!(prep_pk.verify(&msg, signature, &ctx));
                assert!(fips_pk.verify(&msg, signature, &ctx));
            }
        }

        assert!(
            signed_bundles >= 9,
            "6-slot Moulin bundle (>99% hit rate) must sign at least 9/10 bundles, got {signed_bundles}"
        );
        assert!(
            first_slot_hits >= 3,
            "single-slot Moulin pass rate (~58%) should pass slot 0 at least 3/10 times, got {first_slot_hits}"
        );

        // Compare serialized CBOR size against 16-slot uniform box manifest (`PreSigBundleManifestV3`,
        // 9-of-13 L2 quorum) & raw 16-slot uniform `y` vault share (`16 * (32 + L * 256 * 4) = 82,432 B`,
        // excluding bit-sliced offline daBit/triple correlations):
        let uniform16_manifest = PreSigBundleManifestV3 {
            key_slot: 2,
            exec_epoch: 1,
            bundle_id: 1,
            participants: (1..=9).collect(),
            slot_w1_packed: vec![ByteBuf::from(vec![0x55u8; W1_BYTES]); PRESIG_BUNDLE_SLOTS_V3],
            per_node_commit_roots: vec![ByteArray::new([0xAAu8; 32]); 9],
            quorum_attestation_sigs: vec![ByteBuf::from(vec![0x11u8; SIG_BYTES]); 9],
        };
        let uniform16_pub_len = uniform16_manifest.to_canonical_cbor().unwrap().len();
        let uniform16_priv_len = PRESIG_BUNDLE_SLOTS_V3 * (32 + L * 256 * 4);
        eprintln!(
            "Moulin 6-slot (with 3-key F_P SPDZ MACs) vs Uniform 16-slot: pub={} B vs {} B, vault_priv={} B vs {} B",
            last_pub_cbor_len, uniform16_pub_len, last_priv_cbor_len, uniform16_priv_len
        );
        assert!(
            last_pub_cbor_len * 100 < uniform16_pub_len * 45,
            "expected > 55% smaller public bundle: moulin={last_pub_cbor_len} B vs uniform16={uniform16_pub_len} B"
        );
        assert!(
            last_priv_cbor_len < uniform16_priv_len,
            "full 3-key SPDZ-authenticated 6-slot vault share ({last_priv_cbor_len} B) must stay smaller than raw unauthenticated 16-slot uniform y ({uniform16_priv_len} B)"
        );

        // Verify Byzantine tampering of BOTH `v_share_fp` AND `b_share_fp` is caught by the 3-key
        // F_P SPDZ MACCheck strictly BEFORE `OpenAcceptBit` / `ReleaseAcceptedZ` is emitted!
        let (pub_b, priv_m) = build_moulin_compact_bundle_from_entropy(
            2,
            1,
            999,
            &signer_set,
            &rho,
            &s1,
            &s2,
            &[0x77u8; 32],
        )
        .unwrap();

        // Non-canonical per-slot `masked_noise_share_fp` / `masked_noise_mac_shares_fp` (`>= MOULIN_P`)
        // must be rejected upfront before online linear `fp_add` reductions run:
        let mut bad_priv = priv_m[&1].clone();
        bad_priv.slots[0].masked_noise_share_fp = MOULIN_P;
        assert_eq!(
            MoulinCompactOnlineStateMachine::new(
                "rta-testnet-1",
                pk_bytes,
                b"bounds-audit".to_vec(),
                b"ctx".to_vec(),
                pub_b.clone(),
                bad_priv,
            )
            .err()
            .as_deref(),
            Some("NON_CANONICAL_MOULIN_MASKED_NOISE_FP")
        );
        let mut bad_mac_priv = priv_m[&1].clone();
        bad_mac_priv.slots[0].masked_noise_mac_shares_fp[2] = MOULIN_P + 7;
        assert_eq!(
            MoulinCompactOnlineStateMachine::new(
                "rta-testnet-1",
                pk_bytes,
                b"bounds-audit".to_vec(),
                b"ctx".to_vec(),
                pub_b.clone(),
                bad_mac_priv,
            )
            .err()
            .as_deref(),
            Some("NON_CANONICAL_MOULIN_MASKED_NOISE_FP")
        );

        for (label, tamper_v) in [("tamper_v_share_fp", true), ("tamper_b_share_fp", false)] {
            let mut corrupt_parties: BTreeMap<NodeId, MoulinCompactOnlineStateMachine> = signer_set
                .iter()
                .map(|&id| {
                    let mut sm = MoulinCompactOnlineStateMachine::new(
                        "rta-testnet-1",
                        pk_bytes,
                        b"spdz-audit".to_vec(),
                        b"ctx".to_vec(),
                        pub_b.clone(),
                        priv_m[&id].clone(),
                    )
                    .unwrap();
                    if id == 3 {
                        if tamper_v {
                            sm.inject_v_share_tamper(1);
                        } else {
                            sm.inject_b_share_tamper(1);
                        }
                    }
                    (id, sm)
                })
                .collect();

            let mut q2: Vec<(NodeId, NodeId, Vec<u8>)> = Vec::new();
            for (&id, sm) in corrupt_parties.iter_mut() {
                let eff = sm.step(StepInput::start([0u8; 32])).unwrap();
                for (to, payload) in drain_effects(eff) {
                    q2.push((id, to, payload));
                }
            }
            let mut saw_mac_abort = false;
            while !q2.is_empty() {
                let batch = core::mem::take(&mut q2);
                for (from_id, to_peer, payload) in batch {
                    let decoded: MoulinOnlineWireFrame = cbor2::from_slice(&payload).unwrap();
                    assert!(
                        !matches!(decoded, MoulinOnlineWireFrame::ReleaseAcceptedZ { .. }),
                        "{label}: must NEVER release z_i share when SPDZ MAC check fails!"
                    );
                    if tamper_v {
                        assert!(
                            !matches!(decoded, MoulinOnlineWireFrame::OpenAcceptBit { .. }),
                            "{label}: must NEVER open b_i before v_opened passes SPDZ MACCheck!"
                        );
                    }
                    let target = corrupt_parties.get_mut(&to_peer).unwrap();
                    if target.is_complete() {
                        continue;
                    }
                    match target.step(StepInput::inbound(from_id, &payload, None)) {
                        Ok(eff) => {
                            for (to, out_payload) in drain_effects(eff) {
                                q2.push((to_peer, to, out_payload));
                            }
                        }
                        Err(e) => {
                            assert_eq!(e, "MOULIN_SPDZ_MAC_MISMATCH", "{label}");
                            saw_mac_abort = true;
                        }
                    }
                }
            }
            assert!(
                saw_mac_abort,
                "{label}: honest parties must abort with MOULIN_SPDZ_MAC_MISMATCH"
            );
        }
    }
}
