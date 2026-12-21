//! Offline consistency check for the private openings behind the anchor.
//!
//! C_aux0 binds two independent six-polynomial Shamir masks before the joint coin.
//! Each dealer proves T0 = M0 + H p and T1 + Z z = M1 + (S A_pad + E) z
//! against the very same P and C_pad used in disputes. Check T0 and T1 across
//! the complete roster. The second check complements the existing Y check.
//! Only masked responses leave this worker. No master secret is reconstructed.
use super::*;
use rta_zk::vetkd_air::share::{
    prove_vetkd_anchor_check, verify_vetkd_anchor_check, VetKdExtractStatementV3,
    VetKdExtractWitnessV3, VETKD_TPK_COLS,
};

type Poly = [u32; MP12_N];
type Target = [Poly; VETKD_K_MP12];
type Matrix<const N: usize> = [[Poly; N]; VETKD_K_MP12];
const ROWS: usize = VETKD_M0_MP12;
const RESPONSE: usize = ROWS * rta_core::pq_vetkd::POLY_MP12_PACKED_BYTES;
const CHUNK: usize = 96 * 1024;
const Z_BYTES: usize =
    VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12 * rta_core::pq_vetkd::POLY_MP12_PACKED_BYTES;

// One prover per process, including multi-participant in-memory simulations.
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
        anchor: &VetKdMemberPublicAnchorV3,
    ) -> Result<(), String> {
        let raw = header_bytes(anchor, range.clone())?;
        if self.epoch != epoch
            || self.threshold != threshold
            || &self.range != range
            || self.digests.get(&id).map(|h| h.as_slice())
                != Some(Sha3_256::digest(&raw).as_slice())
        {
            return Err(format!("MP12_ANCHOR_OPENING_CHANGED: {id}"));
        }
        Ok(())
    }
}

fn header_bytes(
    anchor: &VetKdMemberPublicAnchorV3,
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

fn exchange<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    local: &[u8],
    max: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let n = ch.member_ids().len();
    let sizes = ch.broadcast_public(phase, &(local.len() as u64).to_be_bytes())?;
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
        let parts = ch.broadcast_public(phase, &part[..part.len().min(CHUNK)])?;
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
        let z = unpack_poly_vec_mp12_30(&raw[..Z_BYTES], VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12)?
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

    fn target(&self, z: &[NttPolyMp12], masked: &[PolyMp12]) -> Target {
        core::array::from_fn(|r| {
            let mut acc = NttPolyMp12::ZERO;
            for (c, zc) in z.iter().enumerate() {
                acc.add_assign(&self.z[r * VETKD_M1_MP12 + c].pointwise_mul(zc));
            }
            masked[r + VETKD_K_MP12].add(&acc.inv_ntt()).0
        })
    }
}

fn matrix<const N: usize>(rng: &mut ChaCha20Rng) -> Box<Matrix<N>> {
    let mut rows = vec![[[0; MP12_N]; N]; VETKD_K_MP12];
    for c in rows.iter_mut().flatten().flatten() {
        *c = rng.random_range(0..Q_MP12);
    }
    rows.into_boxed_slice().try_into().unwrap()
}

struct Projection {
    left: Box<Matrix<VETKD_M0_MP12>>,
    right: Box<Matrix<VETKD_M1_MP12>>,
    z: [Poly; VETKD_M1_MP12],
    z_ntt: Vec<NttPolyMp12>,
}

impl Projection {
    fn sample(seed: [u8; 32]) -> Self {
        let mut rng = ChaCha20Rng::from_seed(seed);
        let left = matrix(&mut rng);
        let right = matrix(&mut rng);
        let z: [Poly; VETKD_M1_MP12] =
            core::array::from_fn(|_| core::array::from_fn(|_| rng.random_range(0..Q_MP12)));
        let z_ntt = z.iter().map(|p| PolyMp12(*p).ntt()).collect();
        Self {
            left,
            right,
            z,
            z_ntt,
        }
    }

    fn response(
        &self,
        share: &ReplicaVetKdShare,
        slot: &Mp12ReplicaPerturbationSlot,
        masks: &[Poly],
    ) -> Vec<PolyMp12> {
        let matrices = expand_mp12_public_matrices(&share.mpk.rho_a);
        let mut rz = Zeroizing::new(vec![NttPolyMp12::ZERO; ROWS]);
        for (row, acc) in share.r_trap_share.iter().zip(rz.iter_mut()) {
            for (poly, z) in row.iter().zip(&self.z_ntt) {
                acc.add_assign(&PolyMp12(*poly).ntt().pointwise_mul(z));
            }
        }
        let p = Zeroizing::new(
            slot.perturb_polys
                .iter()
                .map(|v| PolyMp12(*v).ntt())
                .collect::<Vec<_>>(),
        );
        let mut out = Vec::with_capacity(ROWS);
        for r in 0..VETKD_K_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for (a, b) in self.left[r]
                .iter()
                .chain(self.right[r].iter())
                .zip(p.iter())
            {
                acc.add_assign(&PolyMp12(*a).ntt().pointwise_mul(b));
            }
            out.push(PolyMp12(masks[r]).add(&acc.inv_ntt()));
            acc.zeroize();
        }
        for r in 0..VETKD_BIND_ROWS_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for (a, b) in matrices.a_bind[r].iter().zip(rz.iter()) {
                acc.add_assign(&PolyMp12(*a).ntt().pointwise_mul(b));
            }
            out.push(PolyMp12(masks[VETKD_K_MP12 + r]).sub(&acc.inv_ntt()));
            acc.zeroize();
        }
        out
    }
}

// No real transport or ciphertext is used by the offline relation.
static TPK: [[Poly; VETKD_K_TPK]; VETKD_K_TPK] = {
    let mut a = [[[0; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK];
    let mut i = 0;
    while i < VETKD_K_TPK {
        a[i][i][0] = 1;
        i += 1;
    }
    a
};
static ZERO_TPK: [[Poly; VETKD_TPK_COLS]; VETKD_K_TPK] =
    [[[0; MP12_N]; VETKD_TPK_COLS]; VETKD_K_TPK];
static ZERO_R: Matrix<VETKD_M1_MP12> = [[[0; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12];

struct Round<'a> {
    session: u64,
    epoch: u64,
    slot: u64,
    offset: usize,
    seed: [u8; 32],
    projection: Projection,
    matrices: &'a rta_core::pq_vetkd::Mp12PublicMatrices,
}

impl Round<'_> {
    fn statement<'a>(
        &'a self,
        id: NodeId,
        header: &Header,
        aux: [u8; 32],
        response: &[PolyMp12],
        image: &'a Target,
    ) -> VetKdExtractStatementV3<'a> {
        let mut transcript = Sha3_256::new();
        transcript.update(b"QTN-MP12-ANCHOR-PROOF-V1|");
        transcript.update(self.seed);
        transcript.update(pack_poly_slice_mp12_30(response));
        VetKdExtractStatementV3 {
            context_digest: transcript.finalize().into(),
            epoch: self.epoch,
            session_id: self.session,
            perturb_slot_id: self.slot,
            node_id: id,
            mu_lagrange: 0,
            lambda_lagrange: 1,
            b_mpk_polys: &self.projection.right,
            perturb_image: image,
            a0_polys: &self.projection.left,
            a_bind_polys: &self.matrices.a_bind,
            a_pad_polys: &self.matrices.a_pad,
            yr_polys: &ZERO_R,
            zr_polys: &ZERO_R,
            z_polys: &self.projection.z,
            a_tpk_polys: &TPK,
            b_tpk_polys: &ZERO_TPK,
            u_ct_polys: &[[0; MP12_N]; VETKD_K_TPK],
            v_ct_polys: &[[0; MP12_N]; VETKD_TPK_COLS],
            epoch_pad_commitment: header.pad,
            perturbation_commitment: header.perturbations[self.offset],
            session_aux_commitment: aux,
            quotient_commitment: [0; 32],
        }
    }

    fn prove(
        &self,
        rep: &ReplicaVetKdShare,
        header: &Header,
        aux: [u8; 32],
        y: &[Poly; 42],
        salt: &[u8; 32],
        quot_salt: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let slot = rep
            .perturbation_pool
            .get(&self.slot)
            .ok_or("missing fresh slot")?;
        let response = self.projection.response(rep, slot, y);
        let image = core::array::from_fn(|i| response[i].0);
        let target = header.target(&self.projection.z_ntt, &response);
        let stmt = self.statement(rep.node_id, header, aux, &response, &image);
        let trits =
            rta_core::pq_vetkd::SecretMatrix(pack_pad_trit_polys_canonical(&rep.s_pad, &rep.e_pad));
        let wit = VetKdExtractWitnessV3 {
            pad_trit_polys: &trits,
            salt_pad: &rep.salt_pad,
            r_tpk_polys: &[[0; 256]; 8],
            e_u_polys: &[[0; 256]; 8],
            e_v_polys: &[[0; 256]; 84],
            y_share_polys: y,
            salt_aux0: salt,
            perturb_polys: &slot.perturb_polys,
            salt_perturb: &slot.salt_perturb,
            salt_quot: quot_salt,
        };
        let _guard = PROVER.lock().map_err(|_| "offline prover unavailable")?;
        let (quot, proof) = prove_vetkd_anchor_check(&stmt, &wit, &target)?;
        let mut raw = pack_poly_slice_mp12_30(&response);
        raw.extend(quot);
        raw.extend(proof);
        Ok(raw)
    }

    fn verify(
        &self,
        id: NodeId,
        header: &Header,
        aux: [u8; 32],
        raw: &[u8],
    ) -> Result<Vec<PolyMp12>, String> {
        if raw.len() <= RESPONSE + 32 {
            return Err("short masked response".into());
        }
        let response = unpack_poly_vec_mp12_30(&raw[..RESPONSE], ROWS)?;
        let image = core::array::from_fn(|i| response[i].0);
        let target = header.target(&self.projection.z_ntt, &response);
        let mut stmt = self.statement(id, header, aux, &response, &image);
        stmt.quotient_commitment
            .copy_from_slice(&raw[RESPONSE..RESPONSE + 32]);
        verify_vetkd_anchor_check(&stmt, &raw[RESPONSE + 32..], &target)?;
        Ok(response)
    }
}

fn check_degree(ids: &[NodeId], threshold: usize, rows: &[Vec<PolyMp12>]) -> Result<(), String> {
    for (&id, expected) in ids[threshold..].iter().zip(&rows[threshold..]) {
        let weights = lagrange_weights_at_mp12(&ids[..threshold], eval_point_mp12(id)?)?;
        for i in 0..ROWS {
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

/// Run before final anchor publication. New slots each use six independently
/// sampled rows. At least six independent right challenges cover the epoch
/// binding, including on small batches. Keep one round of proofs in memory.
pub fn verify_mp12_private_openings<C: TrapdoorMpcChannel>(
    ch: &mut C,
    rep: &ReplicaVetKdShare,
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
    let all = exchange(ch, 57, &local, local.len())?;
    let mut transcript = Sha3_256::new();
    transcript.update(b"QTN-MP12-ANCHOR-ROSTER-V1|");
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
    for i in 0..count.max(6) {
        let offset = i % count;
        let slot = range.start + offset as u64;
        let session = i as u64 + 1;
        let bits = channel_random_shares(ch, 58, threshold - 1, f, ROWS * MP12_N)?;
        let mut y = Zeroizing::new(vec![[0u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]);
        for (out, values) in y.iter_mut().zip(bits.chunks_exact(MP12_N)) {
            out.copy_from_slice(values);
        }
        let mut salt = Zeroizing::new([0u8; 32]);
        let mut quot_salt = Zeroizing::new([0u8; 32]);
        ch.rng_mut().fill(&mut *salt);
        ch.rng_mut().fill(&mut *quot_salt);
        let limbs = Zeroizing::new(rta_zk::split_y0_limb_polys(
            y.as_slice().try_into().unwrap(),
        ));
        let aux = rta_zk::compute_mp12_extract_aux0_commitment(
            rep.epoch,
            session,
            rep.node_id,
            &[[0; MP12_N]; rta_zk::VETKD_MP12_LWE_TRIT_POLYS],
            &limbs,
            &salt,
        )?;
        let commitments = ch.broadcast_public(59, &aux)?;
        if commitments.len() != ids.len() || commitments[me] != aux {
            return Err("incomplete anchor mask commitments".into());
        }
        let mut context = transcript.clone();
        context.update(session.to_be_bytes());
        let mut fixed = Vec::<[u8; 32]>::with_capacity(ids.len());
        for bytes in commitments {
            context.update(&bytes);
            fixed.push(bytes.try_into().map_err(|_| "bad anchor mask commitment")?);
        }
        let seed = channel_coin_toss(ch, &context.finalize())?;
        let round = Round {
            session,
            epoch: rep.epoch,
            slot,
            offset,
            seed,
            projection: Projection::sample(seed),
            matrices: &matrices,
        };
        y[ROWS..].copy_from_slice(&round.projection.z);
        let proof = round.prove(
            rep,
            &headers[me],
            aux,
            y.as_slice().try_into().unwrap(),
            &salt,
            &quot_salt,
        )?;
        let proofs = exchange(ch, 60, &proof, RESPONSE + 32 + rta_zk::threshold::MAX_PROOF)?;
        let mut rows = Vec::with_capacity(ids.len());
        for (j, raw) in proofs.iter().enumerate() {
            let response = round
                .verify(ids[j], &headers[j], fixed[j], raw)
                .map_err(|e| format!("invalid MP12 opening by {} at slot {slot}: {e}", ids[j]))?;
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

#[test]
fn offline_opening_stark_binds_both_masked_targets_and_commitments() {
    use rta_core::pq_vetkd::run_pq_vetkd_dkg_with_ids;
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    let mut rng = ChaCha20Rng::seed_from_u64(0x9aac7);
    let ids = [1, 3, 4, 7];
    let books = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (_, reps) = run_pq_vetkd_dkg_with_ids(1, 3, &ids, 1, &books, &mut rng).unwrap();
    let rep = &reps[&1];
    let mut hdr = Header::parse(&header_bytes(&rep.public_anchor, 0..1).unwrap(), 1).unwrap();
    let matrices = expand_mp12_public_matrices(&rep.mpk.rho_a);
    let mut y = Zeroizing::new(vec![[0; MP12_N]; 42]);
    for c in y[..ROWS].iter_mut().flatten() {
        *c = rng.random_range(0..Q_MP12);
    }
    let salt = [45; 32];
    let limbs = Zeroizing::new(rta_zk::split_y0_limb_polys(
        y.as_slice().try_into().unwrap(),
    ));
    let aux = rta_zk::compute_mp12_extract_aux0_commitment(
        1,
        1,
        1,
        &[[0; MP12_N]; rta_zk::VETKD_MP12_LWE_TRIT_POLYS],
        &limbs,
        &salt,
    )
    .unwrap();
    let seed = rng.random();
    let round = Round {
        session: 1,
        epoch: 1,
        slot: 0,
        offset: 0,
        seed,
        projection: Projection::sample(seed),
        matrices: &matrices,
    };
    y[ROWS..].copy_from_slice(&round.projection.z);
    let mut proof = round
        .prove(
            rep,
            &hdr,
            aux,
            y.as_slice().try_into().unwrap(),
            &salt,
            &[37; 32],
        )
        .unwrap();
    round.verify(1, &hdr, aux, &proof).unwrap();
    for index in [0, RESPONSE / 2, RESPONSE] {
        proof[index] ^= 1;
        assert!(round.verify(1, &hdr, aux, &proof).is_err());
        proof[index] ^= 1;
    }
    hdr.perturbations[0][0] ^= 1;
    assert!(round.verify(1, &hdr, aux, &proof).is_err());
    hdr.perturbations[0][0] ^= 1;
    hdr.pad[0] ^= 1;
    assert!(round.verify(1, &hdr, aux, &proof).is_err());
    hdr.pad[0] ^= 1;
    hdr.z[0].0[0] = add_mp12_fast(hdr.z[0].0[0], 1);
    assert!(round.verify(1, &hdr, aux, &proof).is_err());
    let mut rows = vec![vec![PolyMp12::ZERO; ROWS]; ids.len()];
    check_degree(&ids, 3, &rows).unwrap();
    for col in [0, ROWS - 1] {
        rows[3][col].0[13] = 1;
        assert!(check_degree(&ids, 3, &rows).is_err());
        rows[3][col].0[13] = 0;
    }
}
