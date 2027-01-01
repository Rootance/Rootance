//! Batched offline consistency check for the private openings behind the anchor.
//!
//! For each batch of up to [`MAX_ANCHOR_BATCH_SLOTS`] (`22`) perturbation slots:
//! - `C_mask` binds `35` independent degree-`(threshold - 1)` Shamir mask polynomials
//!   (`M_0[0..5]` and `M_{1, 0..4}[0..6]`) before the joint public coin toss.
//! - After the joint coin toss samples `\tau ∈ F_{Q^5}^*` and `5` independent right challenges
//!   `z^{(0..4)} ∈ R_Q^{30}` (`Q^{-5} ≈ 2^{-150}` soundness across all 256 NTT roots), each holder
//!   proves in **one single 30-query `TkdAnchorBatchAir` STARK proof** that:
//!   1. `T_0(X) = M_0(X) + \sum_{s=0}^{B-1} \sum_{c=0}^{41} \tau^{42 s + c + 1} p^{(s)}[c](X)`
//!      against **every** slot's anchored `Poseidon2` perturbation commitment `P_s`, and
//!   2. `T_{1, k} + Z_R z^{(k)} ≡ M_{1, k} + (S_pad A_pad + E_pad) z^{(k)} (mod X^256 + 1, Q)`
//!      for all `k ∈ 0..5` against the very same `C_pad` used in disputes.
//! - All `35` masked response polynomials are degree-checked across the active roster (`<= t - 1`).
//!   Only masked responses leave each worker; no master secret or perturbation is reconstructed.

use super::*;
use rta_zk::tkd_anchor_air::prove_tkd_anchor_batch_with_rng;
use rta_zk::{
    compute_mp12_anchor_mask_commitment, verify_tkd_anchor_batch, Fq5Mp12, TkdAnchorBatchStatement,
    TkdAnchorBatchWitness, ANCHOR_MASK_POLYS, ANCHOR_T0_POLYS, ANCHOR_T1_POLYS,
    ANCHOR_Z_CHALLENGES, MAX_ANCHOR_BATCH_SLOTS,
};

type Poly = [u32; MP12_N];
const RESPONSE_POLYS: usize = ANCHOR_MASK_POLYS; // 35
const RESPONSE_BYTES: usize = RESPONSE_POLYS * rta_core::pq_tkd::POLY_MP12_PACKED_BYTES;
const CHUNK: usize = 96 * 1024;
const Z_BYTES: usize =
    TKD_BIND_ROWS_MP12 * TKD_M1_MP12 * rta_core::pq_tkd::POLY_MP12_PACKED_BYTES;

// One prover per process, serializing LDE allocations on 16 GB hosts during multi-party simulations.
static PROVER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Local, non-serializable verification result. Finalization can trim spent
/// historical slots, but cannot change any of the checked private commitments.
pub struct VerifiedAnchorOpenings {
    epoch: u64,
    threshold: usize,
    range: std::ops::Range<u64>,
    digests: BTreeMap<NodeId, [u8; 32]>,
}

impl VerifiedAnchorOpenings {
    pub(super) fn matches(
        &self,
        epoch: u64,
        threshold: usize,
        range: &std::ops::Range<u64>,
        id: NodeId,
        anchor: &TkdMemberPublicAnchorV3,
    ) -> Result<(), String> {
        let raw = header_bytes(anchor, range.clone())?;
        if self.epoch != epoch
            || self.threshold != threshold
            || &self.range != range
            || self.digests.get(&id).map(|h| h.as_slice()) != Some(Sha3_256::digest(&raw).as_slice())
        {
            return Err(format!("MP12_ANCHOR_OPENING_CHANGED: {id}"));
        }
        Ok(())
    }
}

fn header_bytes(
    anchor: &TkdMemberPublicAnchorV3,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, String> {
    if anchor.zr_packed.len() != Z_BYTES {
        return Err("invalid Z_R length".into());
    }
    let mut bytes = anchor.zr_packed.to_vec();
    bytes.extend_from_slice(&anchor.epoch_pad_commitment[..]);
    for slot in range {
        let p = anchor
            .perturb_commitments
            .get(&slot)
            .ok_or("missing perturbation commitment")?;
        bytes.extend_from_slice(&p[..]);
    }
    Ok(bytes)
}

async fn exchange_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    local: &[u8],
    max: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let n = ch.member_ids().len();
    let sizes = ch
        .broadcast_public(phase, &(local.len() as u64).to_be_bytes())
        .await?;
    if sizes.len() != n {
        return Err("incomplete anchor proof roster".into());
    }
    let sizes = sizes
        .into_iter()
        .map(|s| {
            let len = u64::from_be_bytes(s.try_into().map_err(|_| "invalid anchor proof size")?);
            if len == 0 || len > max as u64 {
                return Err("oversized anchor proof");
            }
            Ok(len as usize)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut all = vec![Vec::new(); n];
    for off in (0..sizes.iter().copied().max().unwrap_or(0)).step_by(CHUNK) {
        let part = local.get(off..).unwrap_or_default();
        let parts = ch
            .broadcast_public(phase, &part[..part.len().min(CHUNK)])
            .await?;
        if parts.len() != n {
            return Err("incomplete anchor proof messages".into());
        }
        for ((dst, src), size) in all.iter_mut().zip(parts).zip(&sizes) {
            if src.len() != size.saturating_sub(off).min(CHUNK) {
                return Err("short anchor proof".into());
            }
            dst.extend(src);
        }
    }
    Ok(all)
}

struct Header {
    z: Vec<NttPolyMp12>,
    pad: [u8; 32],
    perturbations: Vec<[u8; 32]>,
}

impl Header {
    fn parse(raw: &[u8], slots: usize) -> Result<Self, String> {
        if raw.len() != Z_BYTES + (slots + 1) * 32 {
            return Err("invalid anchor check header".into());
        }
        let z = unpack_poly_vec_mp12_30(&raw[..Z_BYTES], TKD_BIND_ROWS_MP12 * TKD_M1_MP12)?
            .iter()
            .map(PolyMp12::ntt)
            .collect();
        let pad = raw[Z_BYTES..Z_BYTES + 32].try_into().unwrap();
        let perturbations = raw[Z_BYTES + 32..]
            .chunks_exact(32)
            .map(|b| b.try_into().unwrap())
            .collect();
        Ok(Self {
            z,
            pad,
            perturbations,
        })
    }

    fn pad_targets(
        &self,
        z_ntt_all: &[[NttPolyMp12; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES],
        masked: &[PolyMp12],
    ) -> Box<[[u32; MP12_N]; ANCHOR_T1_POLYS]> {
        let mut out = Box::new([[0u32; MP12_N]; ANCHOR_T1_POLYS]);
        for k in 0..ANCHOR_Z_CHALLENGES {
            for r in 0..TKD_BIND_ROWS_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for (c, zc) in z_ntt_all[k].iter().enumerate() {
                    acc.add_assign(&self.z[r * TKD_M1_MP12 + c].pointwise_mul(zc));
                }
                out[6 * k + r] = masked[ANCHOR_T0_POLYS + 6 * k + r].add(&acc.inv_ntt()).0;
            }
        }
        out
    }
}

struct BatchProjection {
    tau: Fq5Mp12,
    z_challenges: Box<[[Poly; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]>,
    z_ntt_all: Box<[[NttPolyMp12; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]>,
}

impl BatchProjection {
    fn sample(seed: [u8; 32]) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let tau = loop {
            let limbs: [u32; 5] = core::array::from_fn(|_| rng.random_range(0..Q_MP12));
            let el = Fq5Mp12(limbs);
            if !el.is_zero() {
                break el;
            }
        };
        let z_challenges: Box<[[Poly; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]> =
            Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| {
                    loop {
                        let poly: Poly = core::array::from_fn(|_| rng.random_range(0..Q_MP12));
                        if poly.iter().any(|&c| c != 0) {
                            break poly;
                        }
                    }
                })
            }));
        let z_ntt_all: Box<[[NttPolyMp12; TKD_M1_MP12]; ANCHOR_Z_CHALLENGES]> =
            Box::new(core::array::from_fn(|k| {
                core::array::from_fn(|n| PolyMp12(z_challenges[k][n]).ntt())
            }));
        Self {
            tau,
            z_challenges,
            z_ntt_all,
        }
    }

    fn response(
        &self,
        share: &ReplicaTkdShare,
        slot_ids: &[u64],
        masks: &[Poly; ANCHOR_MASK_POLYS],
    ) -> Result<Vec<PolyMp12>, String> {
        let matrices = expand_mp12_public_matrices(&share.mpk.rho_a);
        let mut out = Vec::with_capacity(RESPONSE_POLYS);

        // 1. `T_0(X) = M_0(X) + \sum_{s, c} \tau^{42*s + c + 1} p^{(s)}[c](X) ∈ F_{Q^5}[X]_{<256}`
        let mut t0: [Poly; ANCHOR_T0_POLYS] = core::array::from_fn(|d| masks[d]);
        let mut tau_pow = self.tau;
        for &sid in slot_ids {
            let slot = share
                .perturbation_pool
                .get(&sid)
                .ok_or("missing fresh slot")?;
            for c in 0..TKD_MP12_PERTURB_POLYS {
                for m in 0..MP12_N {
                    let scaled = tau_pow.scale(slot.perturb_polys[c][m]);
                    for d in 0..ANCHOR_T0_POLYS {
                        t0[d][m] = add_mp12_fast(t0[d][m], scaled.0[d]);
                    }
                }
                tau_pow = tau_pow.mul(self.tau);
            }
        }
        for d in 0..ANCHOR_T0_POLYS {
            out.push(PolyMp12(t0[d]));
        }

        // 2. `T_{1, k}[r] = M_{1, k}[r] - (A_bind R z^{(k)})[r] mod (X^256+1, Q)` for `k = 0..5, r = 0..6`
        let mut r_ntt: Box<[[NttPolyMp12; TKD_M1_MP12]; TKD_M0_MP12]> =
            Box::new(core::array::from_fn(|l| {
                core::array::from_fn(|n| PolyMp12(share.r_trap_share[l][n]).ntt())
            }));
        let a_bind_ntt: Box<[[NttPolyMp12; TKD_M0_MP12]; TKD_BIND_ROWS_MP12]> =
            Box::new(core::array::from_fn(|r| {
                core::array::from_fn(|l| PolyMp12(matrices.a_bind[r][l]).ntt())
            }));

        for k in 0..ANCHOR_Z_CHALLENGES {
            let mut rz = Zeroizing::new([NttPolyMp12::ZERO; TKD_M0_MP12]);
            for l in 0..TKD_M0_MP12 {
                for n in 0..TKD_M1_MP12 {
                    rz[l].add_assign(&r_ntt[l][n].pointwise_mul(&self.z_ntt_all[k][n]));
                }
            }
            for r in 0..TKD_BIND_ROWS_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..TKD_M0_MP12 {
                    acc.add_assign(&a_bind_ntt[r][l].pointwise_mul(&rz[l]));
                }
                out.push(PolyMp12(masks[ANCHOR_T0_POLYS + 6 * k + r]).sub(&acc.inv_ntt()));
                acc.zeroize();
            }
        }
        r_ntt.zeroize();
        Ok(out)
    }
}

struct BatchRound<'a> {
    session: u64,
    epoch: u64,
    slot_ids: Vec<u64>,
    offset_start: usize,
    seed: [u8; 32],
    projection: BatchProjection,
    matrices: &'a rta_core::pq_tkd::Mp12PublicMatrices,
}

impl BatchRound<'_> {
    #[allow(clippy::too_many_arguments)]
    fn statement<'a>(
        &'a self,
        id: NodeId,
        header: &'a Header,
        mask_com: [u8; 32],
        response: &[PolyMp12],
        t0_response: &'a [[u32; MP12_N]; ANCHOR_T0_POLYS],
        pad_targets: &'a [[u32; MP12_N]; ANCHOR_T1_POLYS],
    ) -> TkdAnchorBatchStatement<'a> {
        let mut transcript = Sha3_256::new();
        transcript.update(b"RTA-MP12-ANCHOR-BATCH-PROOF-V1|");
        transcript.update(self.seed);
        transcript.update(pack_poly_slice_mp12_30(response));
        let b_len = self.slot_ids.len();
        TkdAnchorBatchStatement {
            context_digest: transcript.finalize().into(),
            epoch: self.epoch,
            session_id: self.session,
            node_id: id,
            slot_ids: &self.slot_ids,
            a_pad_polys: &self.matrices.a_pad,
            tau: self.projection.tau,
            z_challenges: &self.projection.z_challenges,
            t0_response,
            pad_targets,
            epoch_pad_commitment: header.pad,
            mask_commitment: mask_com,
            perturbation_commitments: &header.perturbations
                [self.offset_start..self.offset_start + b_len],
            quotient_commitment: [0; 32],
        }
    }

    fn prove(
        &self,
        rep: &ReplicaTkdShare,
        header: &Header,
        mask_com: [u8; 32],
        masks: &[Poly; ANCHOR_MASK_POLYS],
        salt_mask: &[u8; 32],
        quot_salt: &[u8; 32],
        rng: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, String> {
        let response = self.projection.response(rep, &self.slot_ids, masks)?;
        let t0_response: [[u32; MP12_N]; ANCHOR_T0_POLYS] =
            core::array::from_fn(|d| response[d].0);
        let pad_targets = header.pad_targets(&self.projection.z_ntt_all, &response);
        let stmt = self.statement(
            rep.node_id,
            header,
            mask_com,
            &response,
            &t0_response,
            &pad_targets,
        );

        let mut slot_refs = Vec::with_capacity(self.slot_ids.len());
        let mut slot_salts = Zeroizing::new(Vec::with_capacity(self.slot_ids.len()));
        for &sid in &self.slot_ids {
            let slot = rep
                .perturbation_pool
                .get(&sid)
                .ok_or("missing fresh slot")?;
            slot_refs.push(&*slot.perturb_polys);
            slot_salts.push(slot.salt_perturb);
        }
        let trits =
            rta_core::pq_tkd::SecretMatrix(pack_pad_trit_polys_canonical(&rep.s_pad, &rep.e_pad));
        let wit = TkdAnchorBatchWitness {
            pad_trit_polys: &trits,
            salt_pad: &rep.salt_pad,
            mask_polys: masks,
            salt_mask,
            slot_perturb_polys: &slot_refs,
            slot_salts: &slot_salts,
            salt_quot: quot_salt,
        };
        let _guard = PROVER.lock().map_err(|_| "offline prover unavailable")?;
        let (quot, proof) = prove_tkd_anchor_batch_with_rng(&stmt, &wit, rng)?;
        let mut raw = pack_poly_slice_mp12_30(&response);
        raw.extend(quot);
        raw.extend(proof);
        Ok(raw)
    }

    fn verify(
        &self,
        id: NodeId,
        header: &Header,
        mask_com: [u8; 32],
        raw: &[u8],
    ) -> Result<Vec<PolyMp12>, String> {
        if raw.len() <= RESPONSE_BYTES + 32 {
            return Err("short masked response".into());
        }
        let response = unpack_poly_vec_mp12_30(&raw[..RESPONSE_BYTES], RESPONSE_POLYS)?;
        let t0_response: [[u32; MP12_N]; ANCHOR_T0_POLYS] =
            core::array::from_fn(|d| response[d].0);
        let pad_targets = header.pad_targets(&self.projection.z_ntt_all, &response);
        let mut stmt = self.statement(id, header, mask_com, &response, &t0_response, &pad_targets);
        stmt.quotient_commitment
            .copy_from_slice(&raw[RESPONSE_BYTES..RESPONSE_BYTES + 32]);
        verify_tkd_anchor_batch(&stmt, &raw[RESPONSE_BYTES + 32..])?;
        Ok(response)
    }
}

fn check_degree(ids: &[NodeId], threshold: usize, rows: &[Vec<PolyMp12>]) -> Result<(), String> {
    for (&id, expected) in ids[threshold..].iter().zip(&rows[threshold..]) {
        let weights = lagrange_weights_at_mp12(&ids[..threshold], eval_point_mp12(id)?)?;
        for i in 0..RESPONSE_POLYS {
            let value = weights
                .iter()
                .zip(rows)
                .fold(PolyMp12::ZERO, |acc, (&w, row)| acc.add(&row[i].scale(w)));
            if value != expected[i] {
                return Err("INCONSISTENT_MP12_MASKED_OPENINGS".into());
            }
        }
    }
    Ok(())
}

/// Run before final anchor publication. Proves up to `22` new slots + all `5` independent
/// zero-kernel `Z_R` challenges in a single 30-query `TkdAnchorBatchAir` STARK proof per batch.
pub async fn verify_mp12_private_openings_async<C: AsyncTrapdoorMpcChannel>(
    ch: &mut C,
    rep: &ReplicaTkdShare,
    range: std::ops::Range<u64>,
) -> Result<VerifiedAnchorOpenings, String> {
    let ids = ch.member_ids().to_vec();
    let me = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("unknown holder")?;
    let threshold = rep.mpk.threshold;
    let f = mp12_offline_privacy(rep.mpk.num_parties, threshold)?;
    if range.is_empty()
        || range.end - range.start > 4096
        || ids[me] != rep.node_id
        || ids.len() < threshold
        || ids.len() > rep.mpk.num_parties
        || ids.windows(2).any(|p| p[0] >= p[1])
    {
        return Err("invalid anchor proof participants or range".into());
    }
    let count = (range.end - range.start) as usize;
    let local = header_bytes(&rep.public_anchor, range.clone())?;
    let all = exchange_async(ch, 57, &local, local.len()).await?;
    let mut transcript = Sha3_256::new();
    transcript.update(b"RTA-MP12-ANCHOR-ROSTER-V2|");
    transcript.update(rep.mpk.master_key_id()?);
    transcript.update(rep.epoch.to_be_bytes());
    transcript.update((threshold as u64).to_be_bytes());
    transcript.update(range.start.to_be_bytes());
    transcript.update(range.end.to_be_bytes());
    let mut digests = BTreeMap::new();
    let mut headers = Vec::with_capacity(ids.len());
    for (&id, bytes) in ids.iter().zip(&all) {
        let digest: [u8; 32] = Sha3_256::digest(bytes).into();
        transcript.update(id.to_be_bytes());
        transcript.update(digest);
        digests.insert(id, digest);
        headers.push(Header::parse(bytes, count)?);
    }
    drop(all);

    let matrices = expand_mp12_public_matrices(&rep.mpk.rho_a);
    for (chunk_idx, offset_start) in (0..count).step_by(MAX_ANCHOR_BATCH_SLOTS).enumerate() {
        let batch_len = (count - offset_start).min(MAX_ANCHOR_BATCH_SLOTS);
        let slot_ids: Vec<u64> = (0..batch_len)
            .map(|k| range.start + (offset_start + k) as u64)
            .collect();
        let session = chunk_idx as u64 + 1;

        let mask_scalars =
            channel_random_shares_async(ch, 58, threshold - 1, f, ANCHOR_MASK_POLYS * MP12_N)
                .await?;
        let mut masks_box = Box::new([[0u32; MP12_N]; ANCHOR_MASK_POLYS]);
        for (out, values) in masks_box.iter_mut().zip(mask_scalars.chunks_exact(MP12_N)) {
            out.copy_from_slice(values);
        }
        let masks = rta_core::pq_tkd::SecretMatrix(masks_box);
        let mut salt_mask = Zeroizing::new([0u8; 32]);
        let mut quot_salt = Zeroizing::new([0u8; 32]);
        ch.rng_mut().fill(&mut *salt_mask);
        ch.rng_mut().fill(&mut *quot_salt);

        let mask_com = compute_mp12_anchor_mask_commitment(
            rep.epoch,
            session,
            rep.node_id,
            &masks,
            &salt_mask,
        )?;
        let commitments = ch.broadcast_public(59, &mask_com).await?;
        if commitments.len() != ids.len() || commitments[me] != mask_com {
            return Err("incomplete anchor mask commitments".into());
        }
        let mut context = transcript.clone();
        context.update(session.to_be_bytes());
        context.update((offset_start as u64).to_be_bytes());
        context.update((batch_len as u64).to_be_bytes());
        let mut fixed = Vec::<[u8; 32]>::with_capacity(ids.len());
        for bytes in commitments {
            context.update(&bytes);
            fixed.push(bytes.try_into().map_err(|_| "bad anchor mask commitment")?);
        }
        let seed = channel_coin_toss_async(ch, &context.finalize()).await?;
        let round = BatchRound {
            session,
            epoch: rep.epoch,
            slot_ids,
            offset_start,
            seed,
            projection: BatchProjection::sample(seed),
            matrices: &matrices,
        };
        let proof = round.prove(
            rep,
            &headers[me],
            mask_com,
            &masks,
            &salt_mask,
            &quot_salt,
            ch.rng_mut(),
        )?;
        let proofs = exchange_async(
            ch,
            60,
            &proof,
            RESPONSE_BYTES + 32 + rta_zk::threshold::MAX_PROOF,
        )
        .await?;
        let mut rows = Vec::with_capacity(ids.len());
        for (j, raw) in proofs.iter().enumerate() {
            let response = round.verify(ids[j], &headers[j], fixed[j], raw).map_err(|e| {
                format!(
                    "invalid MP12 batched opening by {} at offset {offset_start}: {e}",
                    ids[j]
                )
            })?;
            rows.push(response);
        }
        check_degree(&ids, threshold, &rows)?;
    }
    Ok(VerifiedAnchorOpenings {
        epoch: rep.epoch,
        threshold,
        range,
        digests,
    })
}

/// Synchronous wrapper over [`verify_mp12_private_openings_async`].
pub fn verify_mp12_private_openings<C: TrapdoorMpcChannel>(
    ch: &mut C,
    rep: &ReplicaTkdShare,
    range: std::ops::Range<u64>,
) -> Result<VerifiedAnchorOpenings, String> {
    rta_core::bitsliced_mpc::poll_ready_mpc_future(verify_mp12_private_openings_async(
        ch, rep, range,
    ))
}

#[test]
fn offline_opening_stark_binds_both_masked_targets_and_commitments() {
    use rta_core::pq_tkd::run_pq_tkd_dkg_with_ids;
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    let mut rng = ChaCha20Rng::seed_from_u64(0x9aac7);
    let ids = [1, 3, 4, 7];
    let books = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    // Test multi-slot batch (`3` slots in 1 single STARK proof!)
    let (_, reps) = run_pq_tkd_dkg_with_ids(1, 3, &ids, 3, &books, &mut rng).unwrap();
    let rep = &reps[&1];
    let mut hdr = Header::parse(&header_bytes(&rep.public_anchor, 0..3).unwrap(), 3).unwrap();
    let matrices = expand_mp12_public_matrices(&rep.mpk.rho_a);
    let mut masks_box = Box::new([[0u32; MP12_N]; ANCHOR_MASK_POLYS]);
    for c in masks_box.iter_mut().flatten() {
        *c = rng.random_range(0..Q_MP12);
    }
    let masks = rta_core::pq_tkd::SecretMatrix(masks_box);
    let salt_mask = [45; 32];
    let mask_com =
        compute_mp12_anchor_mask_commitment(1, 1, 1, &masks, &salt_mask).unwrap();
    let seed = rng.random();
    let round = BatchRound {
        session: 1,
        epoch: 1,
        slot_ids: vec![0, 1, 2],
        offset_start: 0,
        seed,
        projection: BatchProjection::sample(seed),
        matrices: &matrices,
    };
    let before_proof = rng.get_word_pos();
    let mut proof = round
        .prove(rep, &hdr, mask_com, &masks, &salt_mask, &[37; 32], &mut rng)
        .unwrap();
    assert!(
        rng.get_word_pos() > before_proof,
        "the prover must use the supplied RNG"
    );
    round.verify(1, &hdr, mask_com, &proof).unwrap();
    for index in [0, RESPONSE_BYTES / 2, RESPONSE_BYTES] {
        proof[index] ^= 1;
        assert!(round.verify(1, &hdr, mask_com, &proof).is_err());
        proof[index] ^= 1;
    }
    for slot_idx in 0..3 {
        hdr.perturbations[slot_idx][0] ^= 1;
        assert!(round.verify(1, &hdr, mask_com, &proof).is_err());
        hdr.perturbations[slot_idx][0] ^= 1;
    }
    hdr.pad[0] ^= 1;
    assert!(round.verify(1, &hdr, mask_com, &proof).is_err());
    hdr.pad[0] ^= 1;
    hdr.z[0].0[0] = add_mp12_fast(hdr.z[0].0[0], 1);
    assert!(round.verify(1, &hdr, mask_com, &proof).is_err());
    let mut rows = vec![vec![PolyMp12::ZERO; RESPONSE_POLYS]; ids.len()];
    check_degree(&ids, 3, &rows).unwrap();
    for col in [0, RESPONSE_POLYS - 1] {
        rows[3][col].0[13] = 1;
        assert!(check_degree(&ids, 3, &rows).is_err());
        rows[3][col].0[13] = 0;
    }
}
