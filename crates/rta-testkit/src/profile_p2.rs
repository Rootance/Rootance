//! Single-process Profile P2 reference simulation preprocessors & rejection evaluators
//! (`ProfileP2NoncePreprocessor`, `ProfileP2RejectionEvaluator`, `mpc_sign_bundle_private`),
//! physically isolated in `rta-testkit` so production `rta-mpc` and `rta-node` crates contain
//! zero `simulation` feature flags.

use crate::shamir_mpc::{BitBatch, FqBatch, MpcMetrics, MpcSession};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use rta_core::bitsliced_mpc::{build_bucket_shifts_and_limits, build_envelope_shifts_and_limits};
use rta_core::dkg::{PqKeyTranscript, ReplicaState};
use rta_core::ring::{
    compute_c_tilde, compute_mu, make_hint_vec, mat_vec_mul, mod_q, os_seeded_rng, poly_mul,
    sample_in_ball, sig_encode, vec_inf_norm, w1_encode, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA,
    W1_BYTES,
};
use rta_core::shamir::{validate_signer_set, NodeId};
use rta_core::signer::{
    identify_single_slot_culprits, release_gate_accepts, replica_create_single_slot_share,
    CombinedThresholdSignature, RejectionEvaluator, SingleSlotSigShare, SlotMaskOpening,
    ThresholdSignError,
};
use rta_core::stash::{
    compute_slot_nonce_poseidon_commitment, NoncePreprocessor, NonceSamplingMode,
    PreSigBundleManifestV3, PreSignatureBundlePublic, ReplicaNonceBundleShare,
};
use rta_mpc::{compute_node_bundle_commit_root, MpcPrivateRejectionReport};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

/// Complete output of dealerless V3 offline bundle preprocessing in single-process test fixtures.
pub struct ProfileP2BundleOutput {
    pub public_bundle: PreSignatureBundlePublic,
    pub manifest_v3: PreSigBundleManifestV3,
    pub replica_shares: BTreeMap<NodeId, ReplicaNonceBundleShare>,
    /// `nonce_commitments[slot][node_id]` = 32-byte `Poseidon2KoalaBear` commitment `Y_i^{(b,s)}`.
    pub nonce_commitments: Vec<BTreeMap<NodeId, [u8; 32]>>,
    /// `nonce_salts[node_id][slot]` = 32-byte blinding salt held privately by replica `node_id`.
    pub nonce_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>>,
    pub metrics: MpcMetrics,
}

/// Pure-Rust dealerless V3 [`NoncePreprocessor`] for test fixtures with `Poseidon2KoalaBear`
/// nonce commitments.
#[derive(Clone, Copy, Debug)]
pub struct ProfileP2NoncePreprocessor {
    /// Key slot tag for `Poseidon2KoalaBear` `Y_i^{(b,s)}` domain separation (`1` = Root, `2` = ICA).
    pub key_slot_tag: u8,
}

impl Default for ProfileP2NoncePreprocessor {
    fn default() -> Self {
        Self { key_slot_tag: 2 }
    }
}

impl ProfileP2NoncePreprocessor {
    pub const fn new(key_slot_tag: u8) -> Self {
        Self { key_slot_tag }
    }

    pub fn generate_bundle_with_commitments<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> Result<ProfileP2BundleOutput, String> {
        let party_ids: Vec<NodeId> =
            if transcript.s1_poseidon_commitments.len() == transcript.num_parties
                && !transcript.s1_poseidon_commitments.is_empty()
            {
                transcript.s1_poseidon_commitments.keys().copied().collect()
            } else {
                (1..=(transcript.num_parties as u32)).collect()
            };
        let num_parties = party_ids.len();
        let threshold = transcript.threshold;
        if threshold < 2 || threshold > num_parties || num_parties > 255 {
            return Err(format!(
                "INVALID_PROFILE_P2_OFFLINE_PARAMS: t={}, n={}",
                threshold, num_parties
            ));
        }
        let min_dealers = ((num_parties - threshold) + 1).max(2).min(num_parties);
        let (dealer_count, prefilter_margin) = match mode {
            NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                (num_dealers.max(min_dealers).min(num_parties), None)
            }
            NonceSamplingMode::UniformFipsBaseline => (min_dealers, None),
        };
        let key_slot_tag = self.key_slot_tag;

        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let slot_results: Result<Vec<SlotOutput>, String> = slot_seeds
            .into_par_iter()
            .enumerate()
            .map(|(slot_idx, mut seed)| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();
                run_single_slot_offline_mpc(
                    bundle_id,
                    slot_idx as u32,
                    key_slot_tag,
                    transcript,
                    &party_ids,
                    dealer_count,
                    prefilter_margin,
                    &mut slot_rng,
                )
            })
            .collect();
        let slot_results = slot_results?;

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut nonce_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_raw_salts: BTreeMap<NodeId, Vec<[u8; 32]>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut total_metrics = MpcMetrics::default();

        for mut slot in slot_results {
            slots_w1_encoded.push(slot.w1_bytes);
            slots_w1_polys.push(slot.w1_polys);
            nonce_commitments.push(slot.y_comm_poseidon);
            for &id in &party_ids {
                per_node_y
                    .get_mut(&id)
                    .unwrap()
                    .push(slot.y_shares.remove(&id).unwrap());
                let salt = slot.y_salts.remove(&id).unwrap();
                per_node_raw_salts.get_mut(&id).unwrap().push(salt);
                per_node_salts
                    .get_mut(&id)
                    .unwrap()
                    .push(Zeroizing::new(salt));
            }
            total_metrics.logical_rounds =
                total_metrics.logical_rounds.max(slot.metrics.logical_rounds);
            total_metrics.gf256_and_gates += slot.metrics.gf256_and_gates;
            total_metrics.fq_multiplications += slot.metrics.fq_multiplications;
            total_metrics.dabits_consumed += slot.metrics.dabits_consumed;
            total_metrics.edabits_consumed += slot.metrics.edabits_consumed;
            total_metrics.wire_bytes_exchanged += slot.metrics.wire_bytes_exchanged;
        }

        let per_node_commit_roots: Vec<ByteArray<32>> = party_ids
            .iter()
            .map(|&id| {
                let slot_comms: Vec<[u8; 32]> =
                    nonce_commitments.iter().map(|m| m[&id]).collect();
                ByteArray::new(compute_node_bundle_commit_root(
                    key_slot_tag,
                    transcript.generation.max(1),
                    bundle_id,
                    id,
                    &slot_comms,
                ))
            })
            .collect();

        let manifest_v3 = PreSigBundleManifestV3 {
            key_slot: key_slot_tag,
            exec_epoch: transcript.generation.max(1),
            bundle_id,
            participants: party_ids.clone(),
            slot_w1_packed: slots_w1_encoded
                .iter()
                .map(|w| ByteBuf::from(w.to_vec()))
                .collect(),
            per_node_commit_roots,
            quorum_attestation_sigs: Vec::new(),
        };

        let public_bundle = PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments: nonce_commitments.clone(),
        };
        let mut replica_shares = BTreeMap::new();
        for &id in &party_ids {
            replica_shares.insert(
                id,
                ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_salts: per_node_raw_salts.remove(&id).unwrap(),
                },
            );
        }

        Ok(ProfileP2BundleOutput {
            public_bundle,
            manifest_v3,
            replica_shares,
            nonce_commitments,
            nonce_salts: per_node_salts,
            metrics: total_metrics,
        })
    }
}

impl NoncePreprocessor for ProfileP2NoncePreprocessor {
    fn generate_bundle<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        let out = self
            .generate_bundle_with_commitments(bundle_id, transcript, bundle_width, mode, rng)
            .expect("Profile P2 offline nonce MPC failed");
        (out.public_bundle, out.replica_shares)
    }
}

struct SlotOutput {
    w1_bytes: [u8; W1_BYTES],
    w1_polys: [Poly; K],
    y_shares: BTreeMap<NodeId, [Poly; L]>,
    y_comm_poseidon: BTreeMap<NodeId, [u8; 32]>,
    y_salts: BTreeMap<NodeId, [u8; 32]>,
    metrics: MpcMetrics,
}

fn accumulate_offline_metrics(dst: &mut MpcMetrics, src: MpcMetrics) {
    dst.logical_rounds = dst.logical_rounds.max(src.logical_rounds);
    dst.gf256_and_gates += src.gf256_and_gates;
    dst.fq_multiplications += src.fq_multiplications;
    dst.dabits_consumed += src.dabits_consumed;
    dst.edabits_consumed += src.edabits_consumed;
    dst.wire_bytes_exchanged += src.wire_bytes_exchanged;
}

#[allow(clippy::too_many_arguments)]
fn run_single_slot_offline_mpc<R: Rng>(
    bundle_id: u64,
    slot_idx: u32,
    key_slot_tag: u8,
    transcript: &PqKeyTranscript,
    party_ids: &[NodeId],
    dealer_count: usize,
    prefilter_margin: Option<i32>,
    rng: &mut R,
) -> Result<SlotOutput, String> {
    let num_parties = party_ids.len();
    let threshold = transcript.threshold;
    let f_faults = num_parties - threshold;
    let y_len = L * 256;
    let w_len = K * 256;
    let range_size = (2 * GAMMA1) as u32;
    let mut cumulative_metrics = MpcMetrics::default();

    for _attempt in 0..32 {
        let mut sess = MpcSession::new(party_ids, f_faults.max(1), dealer_count, rng)?;

        let mut r_sum_fq = FqBatch::zeros(num_parties, y_len);
        let mut dealer_bins: Vec<Vec<BitBatch>> = Vec::with_capacity(dealer_count);
        for d in 0..dealer_count {
            let mut raw: Vec<u32> = (0..y_len)
                .map(|_| sess.party_rng(d).random_range(0..range_size))
                .collect();
            if dealer_count <= 7 {
                let mut raw_i32: Vec<i32> = raw.iter().map(|&v| v as i32).collect();
                let sh_fq = sess.dealer_share_fq(d, &raw_i32);
                r_sum_fq = sess.add_fq_batch(&r_sum_fq, &sh_fq);
                raw_i32.zeroize();
            }
            let mut bits = Vec::with_capacity(20);
            for b in 0..20 {
                let mut bslice: Vec<u8> = raw.iter().map(|&v| ((v >> b) & 1) as u8).collect();
                bits.push(sess.dealer_share_gf256(d, &bslice));
                bslice.zeroize();
            }
            raw.zeroize();
            dealer_bins.push(bits);
        }

        let y_deg_d = if dealer_count <= 7 {
            let sum_23 = sess.sum_many_binary(dealer_bins, 23)?;
            let mut carry_flat = vec![Vec::with_capacity(3 * y_len); num_parties];
            for b in 0..3 {
                for p in 0..num_parties {
                    carry_flat[p].extend_from_slice(&sum_23[20 + b].shares[p]);
                }
            }
            let carry_fq = sess.b2a_batch(&BitBatch::new(carry_flat))?;
            let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
            let two20 = 1i64 << 20;
            let mut y_sh = vec![vec![0i32; y_len]; num_parties];
            for p in 0..num_parties {
                let c_off = if sess.additive_2pc && p != 0 {
                    0
                } else {
                    shift_neg
                };
                for i in 0..y_len {
                    let c0 = carry_fq.shares[p][i] as i64;
                    let c1 = carry_fq.shares[p][y_len + i] as i64;
                    let c2 = carry_fq.shares[p][2 * y_len + i] as i64;
                    let carry_val = c0 + 2 * c1 + 4 * c2;
                    y_sh[p][i] =
                        mod_q(r_sum_fq.shares[p][i] as i64 - two20 * carry_val + c_off as i64);
                }
            }
            FqBatch::new(y_sh)
        } else {
            let sum_20 = sess.sum_many_binary(dealer_bins, 20)?;
            let mut flat = vec![Vec::with_capacity(20 * y_len); num_parties];
            for b in 0..20 {
                for p in 0..num_parties {
                    flat[p].extend_from_slice(&sum_20[b].shares[p]);
                }
            }
            let bits_fq = sess.b2a_batch(&BitBatch::new(flat))?;
            let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
            let mut y_sh = vec![vec![0i32; y_len]; num_parties];
            for p in 0..num_parties {
                let c_off = if sess.additive_2pc && p != 0 {
                    0
                } else {
                    shift_neg
                };
                for i in 0..y_len {
                    let mut acc = c_off as i64;
                    for b in 0..20 {
                        acc += (bits_fq.shares[p][b * y_len + i] as i64) << b;
                    }
                    y_sh[p][i] = mod_q(acc);
                }
            }
            FqBatch::new(y_sh)
        };

        let mut w_shares_flat = vec![Vec::with_capacity(w_len); num_parties];
        for p in 0..num_parties {
            let mut y_p: [Poly; L] = core::array::from_fn(|j| {
                Poly(core::array::from_fn(|n| y_deg_d.shares[p][j * 256 + n]))
            });
            let mut w_p = mat_vec_mul(&transcript.a_hat, &y_p);
            for poly in &mut y_p {
                poly.zeroize();
            }
            for poly in &w_p {
                w_shares_flat[p].extend_from_slice(&poly.0);
            }
            for poly in &mut w_p {
                poly.zeroize();
            }
        }
        let w_deg_d = FqBatch::new(w_shares_flat);

        let w_bits = sess.a2b_mod_q(&w_deg_d)?;
        let w1_bits = sess.high_bits_binary(&w_bits)?;
        drop(w_bits);

        let mut w1_flat = vec![0i32; w_len];
        for b in 0..4 {
            let opened = sess.open_bits(&w1_bits[b])?;
            for (i, &bit) in opened.iter().enumerate() {
                if bit > 1 {
                    return Err(format!("MPC_OFFLINE_NON_BINARY_W1: wire {} val {}", i, bit));
                }
                w1_flat[i] |= (bit as i32) << b;
            }
        }

        if let Some(margin) = prefilter_margin {
            let max_abs = GAMMA2 - BETA - margin.max(0);
            let two_g2 = 2 * GAMMA2;
            let shifts: Vec<i32> = w1_flat
                .iter()
                .map(|&w1| mod_q(-(w1 as i64) * (two_g2 as i64) + (max_abs as i64)))
                .collect();
            let shifted = sess.add_fq_const_batch(&w_deg_d, &shifts);
            let shifted_bits = sess.a2b_mod_q(&shifted)?;
            let limits = vec![(2 * max_abs + 1) as u32; w_len];
            let in_bounds = sess.lt_const_batch(&shifted_bits, &limits)?;
            let keep_bit = sess.and_reduce_all(&in_bounds)?;
            let keep_open = sess.open_bits(&keep_bit)?;
            accumulate_offline_metrics(&mut cumulative_metrics, sess.metrics);
            if keep_open[0] != 1 {
                continue;
            }
        } else {
            accumulate_offline_metrics(&mut cumulative_metrics, sess.metrics);
        }
        drop(w_deg_d);

        let w1_polys: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| w1_flat[k_idx * 256 + n]))
        });
        let w1_bytes = w1_encode(&w1_polys);

        let target_deg = threshold - 1;
        let y_final = if target_deg > sess.mpc_degree {
            let zero_lift = sess.sample_fq_zero_sharing(y_len, target_deg);
            sess.add_fq_batch(&y_deg_d, &zero_lift)
        } else {
            y_deg_d
        };

        let mut y_shares = BTreeMap::new();
        let mut y_comm_poseidon = BTreeMap::new();
        let mut y_salts = BTreeMap::new();

        for (p, &id) in party_ids.iter().enumerate() {
            let y_p: [Poly; L] = core::array::from_fn(|j| {
                Poly(core::array::from_fn(|n| y_final.shares[p][j * 256 + n]))
            });
            let mut salt = [0u8; 32];
            sess.party_rng(p).fill(&mut salt);
            let poseidon_com = compute_slot_nonce_poseidon_commitment(
                key_slot_tag,
                bundle_id,
                id,
                slot_idx,
                &y_p,
                &salt,
            )?;
            y_shares.insert(id, y_p);
            y_comm_poseidon.insert(id, poseidon_com);
            y_salts.insert(id, salt);
        }

        return Ok(SlotOutput {
            w1_bytes,
            w1_polys,
            y_shares,
            y_comm_poseidon,
            y_salts,
            metrics: cumulative_metrics,
        });
    }
    Err("MPC_OFFLINE_PREFILTER_BUDGET_EXHAUSTED".into())
}

/// Pure-Rust dealerless private MPC [`RejectionEvaluator`] for test fixtures.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfileP2RejectionEvaluator;

fn local_w_minus_cs2(
    transcript: &PqKeyTranscript,
    z_sh: &FqBatch,
    ct_full: &[Poly; K],
    additive_2pc: bool,
) -> FqBatch {
    let m = z_sh.num_parties();
    let mut v_shares = vec![Vec::with_capacity(K * 256); m];
    for p in 0..m {
        let mut z_p: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| z_sh.shares[p][j * 256 + n]))
        });
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_p);
        for poly in &mut z_p {
            poly.zeroize();
        }
        for k_idx in 0..K {
            for n in 0..256 {
                let ct_val = if additive_2pc && p != 0 {
                    0
                } else {
                    ct_full[k_idx].0[n]
                };
                v_shares[p].push(mod_q(lhs_a[k_idx].0[n] as i64 - ct_val as i64));
            }
        }
    }
    FqBatch::new(v_shares)
}

fn accumulate_online_metrics(dst: &mut MpcMetrics, src: MpcMetrics) {
    dst.logical_rounds += src.logical_rounds;
    dst.gf256_and_gates += src.gf256_and_gates;
    dst.fq_multiplications += src.fq_multiplications;
    dst.dabits_consumed += src.dabits_consumed;
    dst.edabits_consumed += src.edabits_consumed;
    dst.wire_bytes_exchanged += src.wire_bytes_exchanged;
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_slot_private_mpc<R: Rng>(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    mu: &[u8; 64],
    slot: usize,
    per_signer_z: &[&[Poly; L]],
    msg: &[u8],
    ctx: &[u8],
    report: &mut MpcPrivateRejectionReport,
    rng: &mut R,
) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError> {
    let t = signer_set.len();
    let f_online = (t - 1) / 2;
    let dealer_count = (f_online + 1).max(2).min(t);
    let mut sess = MpcSession::new(signer_set, f_online.max(1), dealer_count, rng)
        .map_err(ThresholdSignError::InvalidInput)?;

    let mut z_sh = FqBatch::zeros(t, L * 256);
    for p in 0..t {
        let mut z_flat = Vec::with_capacity(L * 256);
        for poly in per_signer_z[p] {
            z_flat.extend_from_slice(&poly.0);
        }
        let z_term = sess.dealer_share_fq(p, &z_flat);
        z_flat.zeroize();
        z_sh = sess.add_fq_batch(&z_sh, &z_term);
    }

    let c_tilde = compute_c_tilde(mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    let ct_full: [Poly; K] =
        core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
    let v_sh = local_w_minus_cs2(transcript, &z_sh, &ct_full, sess.additive_2pc);

    let expected_w1 = &pub_bundle.slots_w1_polys[slot];
    let (env_shifts, env_limits) = build_envelope_shifts_and_limits(expected_w1);
    let env_v = sess.add_fq_const_batch(&v_sh, &env_shifts);
    let env_bits = sess
        .a2b_mod_q(&env_v)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_lt = sess
        .lt_const_batch(&env_bits, &env_limits)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_all_ok = sess
        .and_reduce_all(&env_lt)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_open = sess
        .open_bits(&env_all_ok)
        .map_err(ThresholdSignError::InvalidInput)?;
    if env_open[0] != 1 {
        accumulate_online_metrics(&mut report.metrics, sess.metrics);
        return Err(ThresholdSignError::MaliciousShareDetected {
            disputed_slot: slot,
            culprits: Vec::new(),
        });
    }

    let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
    let ct0_ok = vec_inf_norm(&ct0) < GAMMA2;
    let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(expected_w1);

    let mut accepted = false;
    if ct0_ok {
        let z_shift_const = vec![GAMMA1 - BETA - 1; L * 256];
        let z_shift = sess.add_fq_const_batch(&z_sh, &z_shift_const);
        let z_bits = sess
            .a2b_mod_q(&z_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let z_limits = vec![(2 * (GAMMA1 - BETA) - 1) as u32; L * 256];
        let z_lt = sess
            .lt_const_batch(&z_bits, &z_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_z = sess
            .and_reduce_all(&z_lt)
            .map_err(ThresholdSignError::InvalidInput)?;

        let two_g2 = 2 * GAMMA2;
        let mut r0_shifts = Vec::with_capacity(K * 256);
        for k_idx in 0..K {
            for &w1 in &expected_w1[k_idx].0 {
                r0_shifts.push(mod_q(
                    -(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64,
                ));
            }
        }
        let r0_shift = sess.add_fq_const_batch(&v_sh, &r0_shifts);
        let r0_bits = sess
            .a2b_mod_q(&r0_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let r0_limits = vec![(2 * (GAMMA2 - BETA) - 1) as u32; K * 256];
        let r0_lt = sess
            .lt_const_batch(&r0_bits, &r0_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_r0_w1 = sess
            .and_reduce_all(&r0_lt)
            .map_err(ThresholdSignError::InvalidInput)?;

        let mut ct0_plus_shift = Vec::with_capacity(K * 256);
        for k_idx in 0..K {
            for n in 0..256 {
                let idx = k_idx * 256 + n;
                ct0_plus_shift.push(mod_q(ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64));
            }
        }
        let h_shift = sess.add_fq_const_batch(&v_sh, &ct0_plus_shift);
        let h_bits = sess
            .a2b_mod_q(&h_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let h_same = sess
            .lt_const_batch(&h_bits, &bucket_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let hint_bits = sess.not_batch(&h_same);
        let hint_weight_bits = sess
            .popcount_bits(&hint_bits, 11)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_hint = sess
            .lt_const_batch(&hint_weight_bits, &[(OMEGA + 1) as u32])
            .map_err(ThresholdSignError::InvalidInput)?;

        let ok_12 = sess
            .and_batch(&ok_z, &ok_r0_w1)
            .map_err(ThresholdSignError::InvalidInput)?;
        let accept_bit = sess
            .and_batch(&ok_12, &ok_hint)
            .map_err(ThresholdSignError::InvalidInput)?;
        let accept_open = sess
            .open_bits(&accept_bit)
            .map_err(ThresholdSignError::InvalidInput)?;
        accepted = rta_ct::open(accept_open[0] == 1);
    }

    if !accepted {
        report.rejected_slots_zeroized += 1;
        accumulate_online_metrics(&mut report.metrics, sess.metrics);
        return Ok(None);
    }

    let mut z_flat = sess
        .open_fq(&z_sh)
        .map_err(ThresholdSignError::InvalidInput)?;
    rta_ct::open_slice(&z_flat);
    report.opened_z_slots += 1;
    report.winning_slot = Some(slot);
    accumulate_online_metrics(&mut report.metrics, sess.metrics);

    let mut z_sum: [Poly; L] = core::array::from_fn(|j| {
        Poly(core::array::from_fn(|n| z_flat[j * 256 + n]))
    });
    z_flat.zeroize();

    let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
    let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct_full[k_idx]));
    let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
    let w_minus_cs2_plus_ct0: [Poly; K] =
        core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
    let (h_vec, hint_weight) = make_hint_vec(&neg_ct0, &w_minus_cs2_plus_ct0);
    if hint_weight > OMEGA {
        for p in &mut z_sum {
            p.zeroize();
        }
        return Err(ThresholdSignError::SelfVerificationFailed { slot });
    }

    let mut sig_bytes = sig_encode(&c_tilde, &z_sum, &h_vec);
    for p in &mut z_sum {
        p.zeroize();
    }
    if !release_gate_accepts(transcript, msg, ctx, &sig_bytes) {
        sig_bytes.zeroize();
        return Err(ThresholdSignError::SelfVerificationFailed { slot });
    }
    rta_ct::open_slice(&sig_bytes);
    Ok(Some(CombinedThresholdSignature {
        signature: sig_bytes,
        winning_slot: slot,
        evaluated_slots: slot + 1,
    }))
}

impl RejectionEvaluator for ProfileP2RejectionEvaluator {
    fn evaluate_single_slot(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        slot_idx: usize,
        shares: &[SingleSlotSigShare],
        slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
        replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
        nonce_shares_for_audit: Option<&BTreeMap<NodeId, ReplicaNonceBundleShare>>,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError> {
        validate_signer_set(signer_set, transcript.threshold)
            .map_err(ThresholdSignError::InvalidInput)?;
        if shares.len() != transcript.threshold {
            return Err(ThresholdSignError::InvalidInput(format!(
                "expected {} shares, got {}",
                transcript.threshold,
                shares.len()
            )));
        }
        let expected_set: BTreeSet<NodeId> = signer_set.iter().copied().collect();
        let mut by_node: BTreeMap<NodeId, &SingleSlotSigShare> = BTreeMap::new();
        for sh in shares {
            if sh.bundle_id != pub_bundle.bundle_id || sh.slot_idx != slot_idx {
                return Err(ThresholdSignError::InvalidInput(
                    "share (bundle_id, slot_idx) mismatch".into(),
                ));
            }
            if !expected_set.contains(&sh.node_id) || by_node.insert(sh.node_id, sh).is_some() {
                return Err(ThresholdSignError::InvalidInput(format!(
                    "unexpected or duplicate node_id {}",
                    sh.node_id
                )));
            }
        }
        let mu = compute_mu(&transcript.tr, msg, ctx);
        let per_z: Vec<&[Poly; L]> = signer_set.iter().map(|id| &by_node[id].masked_z).collect();
        let mut rng = os_seeded_rng();
        let mut report = MpcPrivateRejectionReport::default();
        match evaluate_single_slot_private_mpc(
            transcript,
            pub_bundle,
            signer_set,
            &mu,
            slot_idx,
            &per_z,
            msg,
            ctx,
            &mut report,
            &mut rng,
        ) {
            Ok(res) => Ok(res),
            Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
                let c_poly = sample_in_ball(&c_tilde);
                let culprits = identify_single_slot_culprits(
                    transcript,
                    pub_bundle,
                    signer_set,
                    disputed_slot,
                    shares,
                    &c_poly,
                    slot_openings_for_audit,
                    replicas_for_audit,
                    nonce_shares_for_audit,
                );
                Err(ThresholdSignError::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                })
            }
            Err(e) => Err(e),
        }
    }
}

/// True zero-gateway-exposure Profile P2 single-process simulation signing ceremony.
#[allow(clippy::too_many_arguments)]
pub fn mpc_sign_bundle_private<R: Rng>(
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<(CombinedThresholdSignature, MpcPrivateRejectionReport), ThresholdSignError> {
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    for &id in signer_set {
        if !replicas.contains_key(&id) || !nonce_shares.contains_key(&id) {
            return Err(ThresholdSignError::InvalidInput(format!(
                "missing replica or nonce share for signer {}",
                id
            )));
        }
    }

    let mu = compute_mu(&transcript.tr, msg, ctx);
    let mut report = MpcPrivateRejectionReport::default();

    for slot in 0..pub_bundle.bundle_width {
        let mut slot_shares = Vec::with_capacity(signer_set.len());
        for &id in signer_set {
            let single = replica_create_single_slot_share(
                transcript,
                &replicas[&id],
                pub_bundle,
                &nonce_shares[&id],
                signer_set,
                slot,
                msg,
                ctx,
            )?;
            slot_shares.push(single);
        }
        let per_z: Vec<&[Poly; L]> = slot_shares.iter().map(|s| &s.masked_z).collect();
        let res = evaluate_single_slot_private_mpc(
            transcript,
            pub_bundle,
            signer_set,
            &mu,
            slot,
            &per_z,
            msg,
            ctx,
            &mut report,
            rng,
        );
        match res {
            Ok(Some(sig)) => return Ok((sig, report)),
            Ok(None) => continue,
            Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
                let c_poly = sample_in_ball(&c_tilde);
                let culprits = identify_single_slot_culprits(
                    transcript,
                    pub_bundle,
                    signer_set,
                    disputed_slot,
                    &slot_shares,
                    &c_poly,
                    None,
                    Some(replicas),
                    Some(nonce_shares),
                );
                return Err(ThresholdSignError::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                });
            }
            Err(e) => return Err(e),
        }
    }
    Err(ThresholdSignError::AllSlotsRejected {
        bundle_width: pub_bundle.bundle_width,
    })
}
