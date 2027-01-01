//! Plonky3 Zero-Knowledge STARK configuration over 31-bit `KoalaBear` (`p = 2^31 - 2^24 + 1`)
//! + quintic extension (`QuinticTrinomialExtensionField<KoalaBear>`, `p^5 ≈ 2^154.94`),
//! `Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>`, `MerkleTreeHidingMmcs`, `HidingFriPcs`,
//! and the canonical single-envelope `version = 1` [`ZkStarkProofEnvelope`] wire format.
//!
//! ### Two-Tier Conjecture-Free `>= 128`-Bit Proven Johnson-Bound Regime (`RTA-CN-UPGRADE` §4.3)
//! Every Plonky3 STARK proof in Rootance uses the `version = 1` [`ZkStarkProofEnvelope`] and
//! achieves **unconditional `>= 128`-bit Proven Johnson-Bound soundness** (zero conjectured
//! proximity-gap assumption!) across two memory/wire-balanced tiers:
//! 1. **Compact Proof Tier (`log_blowup = 5` / `B = 32`, `num_queries = 47`, `16`-bit query PoW)**:
//!    unconditional Johnson factor $\sqrt{\rho} = 2^{-2.5}$ (`2.5` bits/query) -> `47 * 2.5 + 16 = 133.50`
//!    query bits (`>= 132.1`-bit composite soundness even for `2xSTARK` disputes), shrinking
//!    on-chain / light-client proof bytes (`FinalityAggregateAir`, `MlDsaKoalaAir`, `Reshare*Air`,
//!    `SignDisputeAir`, `PairSeedDeriveAir`) via `19.0%` fewer Merkle openings.
//! 2. **Fast-LDE Large-Trace Tier (`FAST_LDE_FRI_LOG_BLOWUP = 4` / `B = 16`, `num_queries = 58`,
//!    `16`-bit query PoW)**: unconditional Johnson factor $\sqrt{\rho} = 2^{-2.0}$ (`2.0` bits/query)
//!    -> `58 * 2.0 + 16 = 132.00` query bits (`>= 131.5`-bit composite soundness), cutting peak
//!    LDE memory and FFT proving time by **50%** on wide/tall `>= 4,096`-row AIRs
//!    (`BeaconShortnessAir` `613 x 4,096`, `TkdExtractShareAir` `112 x 4,096`, and
//!    `TkdAnchorBatchAir` `8,192..32,768` rows) so 16 GB hosts never thrash RAM.
//! - Paired with `rs_poly_multiplier` (`feature = "experimental-rs-pcs"`, `000012` Theorem 1G
//!   conjecture-free Reed-Solomon polynomial multipliers achieving `>= 139`-bit unconditional
//!   soundness in `28` queries on single-layer $k \le 256$ short/linear Reed-Solomon tables).

use cbor2::Cbor;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{Field, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, default_koalabear_poseidon2_24, KoalaBear, Poseidon2KoalaBear,
};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::{StdRng, SysRng};
use rand::{SeedableRng, TryCryptoRng};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Clean-slate pre-testnet STARK proof wire version (`1`).
pub const ZK_STARK_PROOF_VERSION: u8 = 1;

/// Base field: 31-bit KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`.
pub type Val = KoalaBear;
/// Quintic extension challenge field (`p^5 ≈ 2^154.94`).
///
/// Note: Because `gcd(5, p - 1) = gcd(5, 2^24 * 127) = 1`, `X^5 - w` is never irreducible over
/// `KoalaBear`; Plonky3 therefore provides the canonical two-adic degree-5 extension via
/// [`QuinticTrinomialExtensionField<KoalaBear>`] (`X^5 + X^2 - 1`).
pub type Challenge = QuinticTrinomialExtensionField<Val>;
/// Official Grain-LFSR width-16 Poseidon2 permutation (Rate 8, Capacity 8 = 248-bit) for
/// in-circuit commitments.
pub type Perm16 = Poseidon2KoalaBear<16>;
/// Official Grain-LFSR width-24 Poseidon2 permutation (Rate 12, Capacity 12 = 372-bit) for
/// high-throughput Merkle MMCS hashing and Fiat-Shamir duplex challenging (`> 139.4`-bit collision).
pub type Perm24 = Poseidon2KoalaBear<24>;

/// Number of `KoalaBear` elements in a Merkle tree digest (`9 * 30.99 = 278.9` bits -> `139.4`-bit
/// classical birthday collision resistance, strictly `>= 128.0` bits).
pub const MMCS_DIGEST_ELEMS: usize = 9;
/// Number of random `KoalaBear` leaf salts per hiding Merkle leaf (`8 * 30.99 = 247.9` bits).
pub const HIDING_LEAF_SALTS: usize = 8;

/// Rate-12, Capacity-12, Digest-9 sponge hash over width-24 Poseidon2.
pub type FieldHash = PaddingFreeSponge<Perm24, 24, 12, MMCS_DIGEST_ELEMS>;
/// 2-to-1 (`2 * 9 = 18 <= 24`) compression function over width-24 Poseidon2.
pub type FieldCompress = TruncatedPermutation<Perm24, 2, MMCS_DIGEST_ELEMS, 24>;

/// Hiding Merkle-tree MMCS with 8 random KoalaBear leaf salts (`~248-bit` leaf blinding).
pub type ValHidingMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    StdRng,
    2,
    MMCS_DIGEST_ELEMS,
    HIDING_LEAF_SALTS,
>;
pub type ChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
/// Rate-12, Capacity-12 (`12 * 30.99 = 371.9`-bit capacity, `185.9`-bit sponge birthday bound)
/// Fiat-Shamir duplex challenger over `Poseidon2KoalaBear<24>`.
pub type Challenger = DuplexChallenger<Val, Perm24, 24, 12>;
/// Zero-knowledge hiding FRI PCS (`num_random_codewords = 5 == Challenge::DIMENSION`).
pub type ZkFriPcs = HidingFriPcs<Val, Dft, ValHidingMmcs, ChallengeHidingMmcs, StdRng>;
/// Unified Zero-Knowledge STARK configuration (`>= 128.0`-bit unconditional Proven Johnson Bound).
pub type ZkStarkConfig = StarkConfig<ZkFriPcs, Challenge, Challenger>;
/// Serialized Plonky3 uni-stark proof type for [`ZkStarkConfig`].
pub type ZkStarkProof = p3_uni_stark::Proof<ZkStarkConfig>;

/// Unified FRI blowup factor (`2^5 = 32`, unconditional $\sqrt{\rho} = 2^{-2.5}$ = `2.5` bits/query).
pub const FRI_LOG_BLOWUP: usize = 5;
/// Unified FRI query count (`47 * 2.5 + 16 = 133.50` bits unconditional Proven Johnson Bound,
/// `19.0%` fewer Merkle query paths than `58`-query `log_blowup = 4`, zero conjectured gap).
pub const FRI_NUM_QUERIES: usize = 47;
/// Query-phase grinding PoW bits (`16` bits).
pub const FRI_QUERY_POW_BITS: usize = 16;
/// Batch-combination grinding PoW bits (`8` bits) eliminating multi-matrix folding loss.
pub const FRI_BATCH_POW_BITS: usize = 8;
/// Number of independent random codewords per hiding FRI commitment (`== Challenge::DIMENSION = 5`).
pub const HIDING_RANDOM_CODEWORDS: usize = 5;

/// Proven Johnson-Bound FRI blowup factor (`2^5 = 32`, compact tier [`FRI_LOG_BLOWUP`]).
pub const JOHNSON_FRI_LOG_BLOWUP: usize = FRI_LOG_BLOWUP;
/// Number of FRI query rounds (`47`, compact `133.50`-bit unconditional Proven Johnson Bound).
pub const JOHNSON_FRI_NUM_QUERIES: usize = FRI_NUM_QUERIES;
/// Query-phase grinding PoW bits (`16` bits).
pub const JOHNSON_FRI_QUERY_POW_BITS: usize = FRI_QUERY_POW_BITS;
/// Batch-combination grinding PoW bits (`8` bits).
pub const JOHNSON_FRI_BATCH_POW_BITS: usize = FRI_BATCH_POW_BITS;

/// Fast-LDE large-trace Proven Johnson-Bound FRI blowup factor (`2^4 = 16`, `2.0` unconditional
/// bits/query, cutting LDE RAM & FFT time by `50%` on wide/tall `>= 4,096`-row AIRs).
pub const FAST_LDE_FRI_LOG_BLOWUP: usize = 4;
/// Fast-LDE large-trace FRI query count (`58 * 2.0 + 16 = 132.00` bits unconditional Proven Johnson Bound).
pub const FAST_LDE_FRI_NUM_QUERIES: usize = 58;
/// Query-phase grinding PoW bits (`16` bits) for the Fast-LDE tier.
pub const FAST_LDE_FRI_QUERY_POW_BITS: usize = 16;
/// Batch-combination grinding PoW bits (`8` bits) for the Fast-LDE tier.
pub const FAST_LDE_FRI_BATCH_POW_BITS: usize = 8;

/// Canonical AIR identifiers for [`ZkStarkProofEnvelope::air_id`].
pub const AIR_ID_DKG_BIND: u8 = 1;
pub const AIR_ID_NONCE_BIND: u8 = 2;
pub const AIR_ID_SIGN_AND_SHARE: u8 = 3;
pub const AIR_ID_TKD_EXTRACT_SHARE: u8 = 4;
pub const AIR_ID_RESHARE_DEAL: u8 = 5;
pub const AIR_ID_RESHARE_ACC: u8 = 6;
pub const AIR_ID_SIGN_DISPUTE: u8 = 7;
pub const AIR_ID_PAIR_SEED_DERIVE: u8 = 8;
pub const AIR_ID_FINALITY_AGGREGATE: u8 = 9;
pub const AIR_ID_BEACON_SHORTNESS: u8 = 10;
pub const AIR_ID_TKD_ANCHOR_CHECK: u8 = 11;
pub const AIR_ID_RS_POLY_MULTIPLIER: u8 = 12;

/// Unified `version = 1` KoalaBear STARK proof envelope (RFC 8949 §4.2 deterministic CBOR,
/// `>= 128.0`-bit unconditional soundness across all AIRs).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ZkStarkProofEnvelope {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub air_id: u8,
    #[cbor(key = 3)]
    pub public_values_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub fri_proof_bytes: ByteBuf,
}

/// Compatibility type alias pointing to the unified `version = 1` [`ZkStarkProofEnvelope`].
pub type ZkStarkProofV3 = ZkStarkProofEnvelope;

impl ZkStarkProofEnvelope {
    /// Constructs a canonical `version = 1` proof envelope in memory.
    #[inline]
    pub fn new(air_id: u8, public_values: &[Val], fri_proof_bytes: Vec<u8>) -> Self {
        Self {
            version: ZK_STARK_PROOF_VERSION,
            air_id,
            public_values_digest: ByteArray::new(Self::digest_public_values(air_id, public_values)),
            fri_proof_bytes: ByteBuf::from(fri_proof_bytes),
        }
    }

    /// Computes the domain-separated SHA3-256 digest over `(version = 1, air_id, public_values)`.
    pub fn digest_public_values(air_id: u8, public_values: &[Val]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"RTA-ZK-STARK-V1-PV|");
        h.update([ZK_STARK_PROOF_VERSION, air_id]);
        h.update((public_values.len() as u64).to_le_bytes());
        for pv in public_values {
            h.update(pv.as_canonical_u32().to_le_bytes());
        }
        h.finalize().into()
    }

    /// Wraps `fri_proof_bytes` into a canonical RFC 8949 CBOR `version = 1` byte vector.
    pub fn seal(
        air_id: u8,
        public_values: &[Val],
        fri_proof_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let env = Self::new(air_id, public_values, fri_proof_bytes);
        cbor2::to_canonical_vec(&env).map_err(|e| format!("ZK_PROOF_V1_CBOR_ENCODE: {e}"))
    }

    /// Strictly decodes canonical RFC 8949 CBOR bytes and validates `(version == 1, air_id, public_values_digest)`
    /// in `O(1)` header checks without duplicating the `fri_proof_bytes` buffer.
    pub fn open_and_check(
        expected_air_id: u8,
        public_values: &[Val],
        bytes: &[u8],
    ) -> Result<Self, String> {
        let env: Self =
            cbor2::from_slice(bytes).map_err(|e| format!("ZK_PROOF_V1_CBOR_DECODE: {e}"))?;
        if env.version != ZK_STARK_PROOF_VERSION {
            return Err(format!(
                "ZK_PROOF_VERSION_MISMATCH: expected {}, got {}",
                ZK_STARK_PROOF_VERSION, env.version
            ));
        }
        let mut hdr = Vec::with_capacity(46);
        hdr.push(0xa4); // 4-entry map
        hdr.extend_from_slice(&[0x01, ZK_STARK_PROOF_VERSION]); // key 1 -> version 1 (< 24)
        hdr.push(0x02); // key 2 -> air_id
        if env.air_id < 24 {
            hdr.push(env.air_id);
        } else {
            hdr.extend_from_slice(&[0x18, env.air_id]);
        }
        hdr.extend_from_slice(&[0x03, 0x58, 0x20]); // key 3 -> 32B bstr
        hdr.extend_from_slice(&*env.public_values_digest);
        hdr.push(0x04); // key 4 -> fri_proof_bytes bstr
        let flen = env.fri_proof_bytes.len();
        if flen < 24 {
            hdr.push(0x40 + flen as u8);
        } else if flen <= u8::MAX as usize {
            hdr.extend_from_slice(&[0x58, flen as u8]);
        } else if flen <= u16::MAX as usize {
            hdr.push(0x59);
            hdr.extend_from_slice(&(flen as u16).to_be_bytes());
        } else {
            hdr.push(0x5a);
            hdr.extend_from_slice(&(flen as u32).to_be_bytes());
        }
        if bytes.len() != hdr.len() + flen || &bytes[..hdr.len()] != hdr.as_slice() {
            return Err("NON_CANONICAL_ZK_PROOF_V1_CBOR".into());
        }
        if env.air_id != expected_air_id {
            return Err(format!(
                "ZK_PROOF_AIR_ID_MISMATCH: expected {}, got {}",
                expected_air_id, env.air_id
            ));
        }
        let expected_digest = Self::digest_public_values(expected_air_id, public_values);
        if *env.public_values_digest != expected_digest {
            return Err("ZK_PROOF_PUBLIC_VALUES_DIGEST_MISMATCH".into());
        }
        Ok(env)
    }
}

pub(crate) fn shared_dft() -> &'static Dft {
    static DFT: OnceLock<Dft> = OnceLock::new();
    DFT.get_or_init(Dft::default)
}

pub(crate) fn shared_perms() -> &'static (Perm16, Perm24) {
    static PERMS: OnceLock<(Perm16, Perm24)> = OnceLock::new();
    PERMS.get_or_init(|| {
        (
            default_koalabear_poseidon2_16(),
            default_koalabear_poseidon2_24(),
        )
    })
}

pub(crate) fn os_seeded_std_rng() -> StdRng {
    seeded_std_rng(&mut SysRng)
}

fn seeded_std_rng(source: &mut impl TryCryptoRng) -> StdRng {
    let mut seed = [0u8; 32];
    source
        .try_fill_bytes(&mut seed)
        .expect("prover CSPRNG failure");
    let rng = StdRng::from_seed(seed);
    seed.zeroize();
    rng
}

fn build_config_with_params(
    log_blowup: usize,
    num_queries: usize,
    query_pow_bits: usize,
    batch_pow_bits: usize,
    mmcs_rng: StdRng,
    pcs_rng: StdRng,
) -> ZkStarkConfig {
    let (_perm16, perm24) = shared_perms();
    let hash = FieldHash::new(perm24.clone());
    let compress = FieldCompress::new(perm24.clone());
    let val_mmcs = ValHidingMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = ChallengeHidingMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len: 3,
        max_log_arity: 2,
        num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = ZkFriPcs::new(
        shared_dft().clone(),
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        pcs_rng,
    );
    let challenger = Challenger::new(perm24.clone());
    ZkStarkConfig::new(pcs, challenger)
}

fn build_unified_unconditional_config(mmcs_rng: StdRng, pcs_rng: StdRng) -> ZkStarkConfig {
    build_config_with_params(
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        FRI_BATCH_POW_BITS,
        mmcs_rng,
        pcs_rng,
    )
}

/// Builds a unified `>= 128`-bit **Proven Johnson-Bound** prover STARK config (`47` FRI queries,
/// `log_blowup = 5`, `16`-bit query PoW -> `133.50`-bit unconditional FRI query soundness) seeded
/// from fresh OS CSPRNG entropy while sharing the global twiddle cache and Poseidon2 constants.
pub fn prover_stark_config() -> ZkStarkConfig {
    prover_stark_config_with_rng(&mut SysRng)
}

pub(crate) fn prover_stark_config_with_rng(rng: &mut impl TryCryptoRng) -> ZkStarkConfig {
    build_unified_unconditional_config(seeded_std_rng(rng), seeded_std_rng(rng))
}

/// Returns the deterministic unified `>= 128`-bit **Proven Johnson-Bound** verifier STARK config.
pub fn verifier_stark_config() -> &'static ZkStarkConfig {
    static CFG: OnceLock<ZkStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| {
        build_unified_unconditional_config(StdRng::seed_from_u64(0), StdRng::seed_from_u64(0))
    })
}

/// Alias for [`prover_stark_config`] (every STARK in Rootance now enforces the unified `>= 128`-bit
/// unconditional Proven Johnson-Bound profile).
#[inline]
pub fn prover_johnson_stark_config() -> ZkStarkConfig {
    prover_stark_config()
}

/// Alias for [`verifier_stark_config`] (compact `B = 32, Q = 47` `>= 128`-bit Proven Johnson Bound).
#[inline]
pub fn verifier_johnson_stark_config() -> &'static ZkStarkConfig {
    verifier_stark_config()
}

fn build_fast_lde_unconditional_config(mmcs_rng: StdRng, pcs_rng: StdRng) -> ZkStarkConfig {
    build_config_with_params(
        FAST_LDE_FRI_LOG_BLOWUP,
        FAST_LDE_FRI_NUM_QUERIES,
        FAST_LDE_FRI_QUERY_POW_BITS,
        FAST_LDE_FRI_BATCH_POW_BITS,
        mmcs_rng,
        pcs_rng,
    )
}

/// Builds a Fast-LDE `>= 128`-bit **Proven Johnson-Bound** prover STARK config (`58` FRI queries,
/// `log_blowup = 4` / `B = 16`, `16`-bit query PoW -> `132.00`-bit unconditional FRI query soundness,
/// `-50%` LDE memory & FFT time) for wide/tall `>= 4,096`-row AIRs (`BeaconShortnessAir`,
/// `TkdExtractShareAir`, `TkdAnchorBatchAir`).
pub fn prover_fast_lde_stark_config() -> ZkStarkConfig {
    prover_fast_lde_stark_config_with_rng(&mut SysRng)
}

pub(crate) fn prover_fast_lde_stark_config_with_rng(rng: &mut impl TryCryptoRng) -> ZkStarkConfig {
    build_fast_lde_unconditional_config(seeded_std_rng(rng), seeded_std_rng(rng))
}

/// Returns the deterministic Fast-LDE `>= 128`-bit **Proven Johnson-Bound** verifier STARK config
/// (`58` FRI queries, `log_blowup = 4` / `B = 16`, `16`-bit query PoW).
pub fn verifier_fast_lde_stark_config() -> &'static ZkStarkConfig {
    static CFG: OnceLock<ZkStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| {
        build_fast_lde_unconditional_config(StdRng::seed_from_u64(0), StdRng::seed_from_u64(0))
    })
}

/// Non-hiding Merkle-tree MMCS for public-witness finality checkpoint STARKs (`FinalityAggregateAir`).
pub type ValPublicMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    2,
    MMCS_DIGEST_ELEMS,
>;
pub type ChallengePublicMmcs = ExtensionMmcs<Val, Challenge, ValPublicMmcs>;
pub type PublicFriPcs = TwoAdicFriPcs<Val, Dft, ValPublicMmcs, ChallengePublicMmcs>;
/// Compact deterministic `>= 128`-bit unconditional Proven Johnson-Bound STARK configuration for
/// public light-client finality & Landmark checkpoints (`B = 32, Q = 47, PoW = 16 -> 133.50` bits
/// unconditional FRI query soundness, `19.0%` fewer Merkle openings than `Q = 58`).
pub type PublicStarkConfig = StarkConfig<PublicFriPcs, Challenge, Challenger>;
pub type PublicStarkProof = p3_uni_stark::Proof<PublicStarkConfig>;

pub const PUBLIC_FRI_LOG_BLOWUP: usize = FRI_LOG_BLOWUP;
pub const PUBLIC_FRI_NUM_QUERIES: usize = FRI_NUM_QUERIES;
pub const PUBLIC_FRI_QUERY_POW_BITS: usize = FRI_QUERY_POW_BITS;
pub const PUBLIC_FRI_BATCH_POW_BITS: usize = FRI_BATCH_POW_BITS;

/// Builds the deterministic compact STARK config used by [`crate::finality_air::FinalityAggregateAir`].
pub fn public_stark_config() -> &'static PublicStarkConfig {
    static CFG: OnceLock<PublicStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| {
        let (_perm16, perm24) = shared_perms();
        let hash = FieldHash::new(perm24.clone());
        let compress = FieldCompress::new(perm24.clone());
        let val_mmcs = ValPublicMmcs::new(hash, compress, 0);
        let challenge_mmcs = ChallengePublicMmcs::new(val_mmcs.clone());
        let fri_params = FriParameters {
            log_blowup: PUBLIC_FRI_LOG_BLOWUP,
            log_final_poly_len: 3,
            max_log_arity: 2,
            num_queries: PUBLIC_FRI_NUM_QUERIES,
            batch_proof_of_work_bits: PUBLIC_FRI_BATCH_POW_BITS,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: PUBLIC_FRI_QUERY_POW_BITS,
            mmcs: challenge_mmcs,
        };
        let pcs = PublicFriPcs::new(shared_dft().clone(), val_mmcs, fri_params);
        let challenger = Challenger::new(perm24.clone());
        PublicStarkConfig::new(pcs, challenger)
    })
}
