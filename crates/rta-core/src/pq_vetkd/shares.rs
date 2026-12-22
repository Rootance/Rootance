use super::*;

/// Canonical SHA3-256 digest of a `28,800`-byte one-time-pad-masked `\Delta = z - b_{slot} mod Q_MP12` (`VK-01`).
pub fn compute_vetkd_delta_z_digest(delta_z_packed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-DELTA-Z-V4|");
    h.update((delta_z_packed.len() as u64).to_be_bytes());
    h.update(delta_z_packed);
    h.finalize()
}

pub(crate) fn canonicalize_sample_g_signers(signer_set: &[NodeId]) -> Result<Vec<NodeId>, String> {
    if signer_set.len() < 2 || signer_set.len() > MAX_VETKD_THRESHOLD {
        return Err(format!(
            "INVALID_VETKD_SIGNER_SET_LEN: {}",
            signer_set.len()
        ));
    }
    let mut sorted = signer_set.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) || sorted[0] == 0 {
        return Err("DUPLICATE_OR_ZERO_VETKD_SIGNER_ID".into());
    }
    Ok(sorted)
}

/// Executes the active-secure Oblivious `SampleG` MPC protocol across `signer_set` (`R2-VK-01`, `R2-VK-04`).
///
/// Guarantees honest-majority (`<= f = (t - 1) / 2` active malicious signers) privacy with
/// zero coalition knowledge of `z`, exact `|S| == mpk.threshold` enforcement, and seven-lane active
/// polynomial inner-product verification before opening `\Delta = (z - b_{slot}) mod Q_MP12`.
pub fn run_quorum_distributed_sample_g<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    crate::mp12_mpc::run_quorum_oblivious_sample_g(
        reps,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        rng,
    )
}

struct ComputedShareWitness {
    slot_id: u64,
    lam: u32,
    delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]>,
    y_share_polys: Box<[[u32; MP12_N]; VETKD_SK_POLYS_MP12]>,
    r_tpk_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]>,
    e_u_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]>,
    e_v_polys: Box<[[i8; MP12_N]; VETKD_TPK_COLS]>,
    u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]>,
    v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]>,
    enc_share: ReplicaEncryptedVetKdShare,
}

impl Drop for ComputedShareWitness {
    fn drop(&mut self) {
        for p in self.y_share_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.r_tpk_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.e_u_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.e_v_polys.iter_mut() {
            p.zeroize();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_replica_encrypted_share_with_delta(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    is_dispute_proof: bool,
) -> Result<ComputedShareWitness, String> {
    if enforced_scope.is_empty() || enforced_identity.is_empty() {
        return Err("EMPTY_VETKD_SCOPE_OR_IDENTITY".into());
    }
    if delta_z_packed.len() != VETKD_DELTA_Z_PACKED_BYTES {
        return Err("INVALID_VETKD_DELTA_Z_PACKED_LEN".into());
    }
    if let Some(ct) = ciphertext {
        ct.validate_structure(enforced_scope, enforced_identity)?;
    }
    // `R2-VK-04`: Enforce exact `|S| == mpk.threshold` on all live derivations (only the single-node
    // reshare self-test slot uses a 1-member signer set).
    if slot_id != VETKD_RESHARE_SELFTEST_SLOT_ID && signer_set.len() != rep.mpk.threshold {
        return Err(format!(
            "VETKD_SIGNER_SET_THRESHOLD_MISMATCH: got {}, expected threshold {}",
            signer_set.len(),
            rep.mpk.threshold
        ));
    }
    let lams = lagrange_mp12_at_zero(signer_set)?;
    let Some(&lam) = lams.get(&rep.node_id) else {
        return Err(format!("REPLICA_NOT_IN_SIGNER_SET: node_id={}", rep.node_id));
    };

    let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    if slot_id != VETKD_RESHARE_SELFTEST_SLOT_ID {
        let mut rt = rep.runtime_slots.lock().unwrap();
        if rt
            .reserved_slots
            .get(&slot_id)
            .is_some_and(|&s| s != session_id)
        {
            return Err("VETKD_SLOT_RESERVED".into());
        }
        if let Some(&(bound_sid, bound_digest)) = rt.consumed_slots.get(&slot_id) {
            if bound_sid != session_id || !ct_eq_bytes(&bound_digest, &delta_z_digest) {
                return Err(format!("VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id={slot_id}"));
            }
            if !is_dispute_proof {
                // Idempotent replay of the exact same `(session_id, delta_z_digest)` is permitted,
                // whereas any distinct session or delta_z was rejected above.
            }
        } else {
            rt.consumed_slots
                .insert(slot_id, (session_id, delta_z_digest));
        }
    }

    let slot = rep.load_slot_clone(slot_id)?;
    let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
    let mut delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|n| delta_vec[n].0);

    // Public algebraic syndrome consistency check: `G * \Delta + \tilde{v}_{off} == u_{id} mod Q_MP12`!
    let u_id =
        hash_identity_to_syndrome_mp12(&rep.mpk.mpk_digest, enforced_scope, enforced_identity);
    let v_tilde_vec = unpack_poly_vec_mp12_30(&slot.v_off_packed, 2 * VETKD_K_MP12)?;
    let g_delta = gadget_mul_modq(&delta_z_modq);
    for row in 0..VETKD_K_MP12 {
        if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
            delta_z_modq.zeroize();
            return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
        }
    }

    // Compute `y_0^{(i)} = lam * \tilde{p}_0^{(i)} + lam * (R^{(i)} * \Delta)` and
    // `y_1^{(i)} = lam * \tilde{p}_1^{(i)} + lam * \Delta`:
    let delta_ntt: [NttPolyMp12; VETKD_M1_MP12] =
        core::array::from_fn(|n| PolyMp12(delta_z_modq[n]).ntt());
    let trap_ntt = rep.r_trap_ntt.get_or_init(|| {
        SecretMatrix(box_array_from_fn(|l| {
            core::array::from_fn(|n| PolyMp12(rep.r_trap_share[l][n]).ntt())
        }))
    });
    let mut y_share_polys: Box<[[u32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0u32; MP12_N]);
    for l in 0..VETKD_M0_MP12 {
        let mut rz_ntt = NttPolyMp12::ZERO;
        for n in 0..VETKD_M1_MP12 {
            rz_ntt.add_assign(&trap_ntt[l][n].pointwise_mul(&delta_ntt[n]));
        }
        let rz = rz_ntt.inv_ntt();
        for m in 0..MP12_N {
            y_share_polys[l][m] = add_mp12(
                mul_fast_mp12(lam, slot.perturb_polys[l][m]),
                mul_fast_mp12(lam, rz.0[m]),
            );
        }
    }
    for n in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            y_share_polys[VETKD_M0_MP12 + n][m] = add_mp12(
                mul_fast_mp12(lam, slot.perturb_polys[VETKD_M0_MP12 + n][m]),
                mul_fast_mp12(lam, delta_z_modq[n][m]),
            );
        }
    }

    // Derive deterministic secret-salted dense ternary transport coins (`VK-02`, `VK-06`) so dispute
    // proving reproduces the exact optimistic `(U_i, V_i)` ciphertext without storing extra RAM state:
    let mut h_coin = Sha3_256::new();
    h_coin.update(b"QTN-VETKD-TPK-COINS-V4|");
    h_coin.update(&slot.salt_perturb);
    h_coin.update(rep.node_id.to_be_bytes());
    h_coin.update(rep.epoch.to_be_bytes());
    h_coin.update(session_id.to_be_bytes());
    h_coin.update(slot_id.to_be_bytes());
    h_coin.update(&delta_z_digest);
    h_coin.update(&*tpk.rho_tpk);
    h_coin.update((tpk.b_tpk_packed.len() as u64).to_be_bytes());
    h_coin.update(&*tpk.b_tpk_packed);
    let mut coin_seed: [u8; 32] = h_coin.finalize();
    use rand::SeedableRng;
    let mut coin_rng = rand_chacha::ChaCha20Rng::from_seed(coin_seed);
    coin_seed.zeroize();

    let r_tpk_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));
    let e_u_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));
    let e_v_polys: Box<[[i8; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));

    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] =
        core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    let ar = rlwe2048_mul(&a_base, &r_tpk_polys);
    let mut u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]> = box_array([0u32; MP12_N]);
    let mut u_vec = Vec::with_capacity(VETKD_K_TPK);
    for k in 0..VETKD_K_TPK {
        let eu = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_u_polys[k][m] as i64)));
        let uk = ar[k].add(&eu);
        u_ct_polys[k] = uk.0;
        u_vec.push(uk);
    }

    let delta_u32 = VETKD_TPK_DELTA as u32;
    let shift_const = mul_fast_mp12(16384, delta_u32);
    let mut v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> = box_array([0u32; MP12_N]);
    let mut v_vec = Vec::with_capacity(VETKD_TPK_COLS);
    for blk in 0..VETKD_TPK_BLOCKS {
        let b_blk: [PolyMp12; VETKD_K_TPK] =
            core::array::from_fn(|u| b_polys[blk * VETKD_K_TPK + u]);
        let br = rlwe2048_mul(&b_blk, &r_tpk_polys);
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for c in 0..col_count {
            let j = col_start + c;
            let ev = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_v_polys[j][m] as i64)));
            let mut vj = br[c].add(&ev);
            let sk_idx = j / 2;
            let is_hi = j % 2 == 1;
            for m in 0..MP12_N {
                let limb15 = if is_hi {
                    y_share_polys[sk_idx][m] >> 15
                } else {
                    y_share_polys[sk_idx][m] & 0x7FFF
                };
                let scaled = sub_mp12(mul_fast_mp12(delta_u32, limb15), shift_const);
                vj.0[m] = add_mp12(vj.0[m], scaled);
            }
            v_ct_polys[j] = vj.0;
            v_vec.push(vj);
        }
    }

    let enc_share = ReplicaEncryptedVetKdShare {
        node_id: rep.node_id,
        session_id,
        u_packed: ByteBuf::from(pack_poly_slice_mp12_30(&u_vec)),
        v_packed: ByteBuf::from(pack_poly_slice_mp12_30(&v_vec)),
        replica_sig: ByteBuf::new(),
        slot_id,
        anchor_opening: None,
        session_aux_commitment: ByteArray::new([0u8; 32]),
        quotient_commitment: ByteArray::new([0u8; 32]),
        stark_proof: ByteBuf::new(),
    };
    Ok(ComputedShareWitness {
        slot_id,
        lam,
        delta_z_modq,
        y_share_polys,
        r_tpk_polys,
        e_u_polys,
        e_v_polys,
        u_ct_polys,
        v_ct_polys,
        enc_share,
    })
}

/// Fast optimistic (`0`-STARK, `< 1.5 ms`) encrypted share derivation given one-time-pad-masked `\Delta` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_derive_encrypted_vetkd_share_with_delta(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
) -> Result<ReplicaEncryptedVetKdShare, String> {
    let computed = compute_replica_encrypted_share_with_delta(
        rep,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        false,
    )?;
    Ok(computed.enc_share.clone())
}

/// Runs oblivious `SampleG` + optimistic encrypted share derivation across `signer_set` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn derive_quorum_encrypted_vetkd_shares<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    rng: &mut R,
) -> Result<(Vec<ReplicaEncryptedVetKdShare>, Vec<u8>), String> {
    if let Some(ct) = ciphertext {
        ct.validate_structure(enforced_scope, enforced_identity)?;
    }
    let (delta_z_packed, _) = run_quorum_distributed_sample_g(
        reps,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        rng,
    )?;
    let mut shares = Vec::with_capacity(signer_set.len());
    for &id in signer_set {
        let rep = reps
            .get(&id)
            .ok_or_else(|| format!("UNKNOWN_VETKD_REPLICA: {id}"))?;
        shares.push(replica_derive_encrypted_vetkd_share_with_delta(
            rep,
            signer_set,
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            ciphertext,
            tpk,
            &delta_z_packed,
        )?);
    }
    Ok((shares, delta_z_packed))
}

/// Deterministic context digest binding standalone/gateway `ReplicaEncryptedVetKdShare` STARK dispute proofs (`VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn derive_standalone_vetkd_context_digest(
    mpk_digest: &[u8; 32],
    epoch: u64,
    anchor_commitment: &[u8; 32],
    session_id: u64,
    slot_id: u64,
    signer_set: &[NodeId],
    enforced_scope: &str,
    enforced_identity: &str,
    tpk: &PqTransportPublicKey,
    delta_z_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3Hasher::new();
    h.update(b"QTN-VETKD-STANDALONE-SHARE-PROOF-V5|");
    h.update(mpk_digest);
    h.update(epoch.to_be_bytes());
    h.update(anchor_commitment);
    h.update(session_id.to_be_bytes());
    h.update(slot_id.to_be_bytes());
    h.update((signer_set.len() as u32).to_be_bytes());
    for &id in signer_set {
        h.update(id.to_be_bytes());
    }
    h.update((enforced_scope.len() as u32).to_be_bytes());
    h.update(enforced_scope.as_bytes());
    h.update((enforced_identity.len() as u32).to_be_bytes());
    h.update(enforced_identity.as_bytes());
    h.update(&*tpk.rho_tpk);
    h.update((tpk.b_tpk_packed.len() as u64).to_be_bytes());
    h.update(&*tpk.b_tpk_packed);
    h.update(delta_z_digest);
    h.finalize()
}

/// Dispute-only standalone `112 x 4,096` Plonky3 `VetKdExtractShareAir` prover given `\Delta` (`VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_prove_standalone_vetkd_share_with_delta<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    rng: &mut R,
) -> Result<ReplicaEncryptedVetKdShare, String> {
    let anchor_commitment = rep.public_anchor.anchor_commitment(rep.epoch, rep.node_id)?;
    let delta_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let context_digest = derive_standalone_vetkd_context_digest(
        &rep.mpk.mpk_digest,
        rep.epoch,
        &anchor_commitment,
        session_id,
        slot_id,
        signer_set,
        enforced_scope,
        enforced_identity,
        tpk,
        &delta_digest,
    );
    let (enc_share, _, _, _, _) = replica_prove_dispute_vetkd_share_with_delta(
        rep,
        context_digest,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        rng,
    )?;
    Ok(enc_share)
}

/// Verifies a replica's dispute `VetKdExtractShareAir` STARK proof, anchor slot opening, and
/// `G * \Delta + \tilde{v}_{off} == u_{id}` against `expected_anchor_commitment` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn verify_replica_vetkd_share_proof_with_delta(
    mpk: &VetKdIbeMasterPublicKeyV3,
    epoch: u64,
    expected_anchor_commitment: &[u8; 32],
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    share: &ReplicaEncryptedVetKdShare,
) -> Result<(), String> {
    if delta_z_packed.len() != VETKD_DELTA_Z_PACKED_BYTES {
        return Err("INVALID_VETKD_DELTA_Z_PACKED_LEN".into());
    }
    if share.slot_id != slot_id || share.stark_proof.is_empty() {
        return Err("MISSING_OR_MISMATCHED_VETKD_STARK_PROOF".into());
    }
    if share.stark_proof.len() > MAX_VETKD_STARK_PROOF_BYTES {
        return Err("OVERSIZED_VETKD_STARK_PROOF".into());
    }
    let Some(ref opening) = share.anchor_opening else {
        return Err("MISSING_VETKD_ANCHOR_SLOT_OPENING".into());
    };
    opening.verify_against_commitment(epoch, share.node_id, expected_anchor_commitment, slot_id)?;

    let lams = lagrange_mp12_at_zero(signer_set)?;
    let Some(&lam) = lams.get(&share.node_id) else {
        return Err("VETKD_CONTRIBUTOR_NOT_IN_SIGNER_SET".into());
    };
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let (a_tpk_polys, b_tpk_polys) = expand_transport_public_key_matrices(tpk)?;
    let yr_vec = unpack_poly_vec_mp12_30(&opening.yr_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let zr_vec =
        unpack_poly_vec_mp12_30(&opening.zr_packed, VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12)?;
    let v_tilde_vec = unpack_poly_vec_mp12_30(&opening.v_off_packed, 2 * VETKD_K_MP12)?;
    let u_ct_vec = unpack_poly_vec_mp12_30(&share.u_packed, VETKD_K_TPK)?;
    let v_ct_vec = unpack_poly_vec_mp12_30(&share.v_packed, VETKD_TPK_COLS)?;
    let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
    let delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|n| delta_vec[n].0);

    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, enforced_scope, enforced_identity);
    let g_delta = gadget_mul_modq(&delta_z_modq);
    for row in 0..VETKD_K_MP12 {
        if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
            return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
        }
    }

    let mut yr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            yr_polys[r][c] = yr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let mut zr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for c in 0..VETKD_M1_MP12 {
            zr_polys[r][c] = zr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|k| u_ct_vec[k].0);
    let v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|j| v_ct_vec[j].0);

    let delta_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let context_digest = derive_standalone_vetkd_context_digest(
        &mpk.mpk_digest,
        epoch,
        expected_anchor_commitment,
        session_id,
        slot_id,
        signer_set,
        enforced_scope,
        enforced_identity,
        tpk,
        &delta_digest,
    );
    let (b_mpk, image) = perturbation_statement(mpk, &opening.v_off_packed)?;
    let stmt = VetKdExtractStatementV3 {
        b_mpk_polys: &b_mpk,
        perturb_image: &image,
        context_digest,
        epoch,
        session_id,
        perturb_slot_id: slot_id,
        node_id: share.node_id,
        mu_lagrange: lam,
        lambda_lagrange: lam,
        a0_polys: &pub_mats.a0,
        a_bind_polys: &pub_mats.a_bind,
        a_pad_polys: &pub_mats.a_pad,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &delta_z_modq,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &u_ct_polys,
        v_ct_polys: &v_ct_polys,
        epoch_pad_commitment: *opening.epoch_pad_commitment,
        perturbation_commitment: *opening.perturb_commitment,
        session_aux_commitment: *share.session_aux_commitment,
        quotient_commitment: *share.quotient_commitment,
    };
    rta_zk::verify_vetkd_extract_share(&stmt, &share.stark_proof)
}

/// Dispute-only Plonky3 `112 x 4,096` `VetKdExtractShareAir` prover given `\Delta = z - b_{slot} mod Q` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_prove_dispute_vetkd_share_with_delta<R: Rng>(
    rep: &ReplicaVetKdShare,
    context_digest: [u8; 32],
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    rng: &mut R,
) -> Result<
    (
        ReplicaEncryptedVetKdShare,
        VetKdAnchorSlotOpeningV3,
        [u8; 32],
        [u8; 32],
        Vec<u8>,
    ),
    String,
> {
    let computed = compute_replica_encrypted_share_with_delta(
        rep,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        true,
    )?;
    let pub_mats = expand_mp12_public_matrices(&rep.mpk.rho_a);
    let (a_tpk_polys, b_tpk_polys) = expand_transport_public_key_matrices(tpk)?;
    let yr_vec = unpack_poly_vec_mp12_30(&rep.public_anchor.yr_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let zr_vec =
        unpack_poly_vec_mp12_30(&rep.public_anchor.zr_packed, VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12)?;
    let mut yr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            yr_polys[r][c] = yr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let mut zr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for c in 0..VETKD_M1_MP12 {
            zr_polys[r][c] = zr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }

    let slot = rep.load_slot_clone(computed.slot_id)?;
    let mut pad_trits = pack_pad_trit_polys_canonical(&rep.s_pad, &rep.e_pad);
    // `V01`: Derive dispute commitment salts deterministically from the replica's secret slot salt
    // and exact canonical statement/output bytes so honest dispute retries are bit-for-bit identical
    // and can never trigger false equivocation slashing.
    let _ = rng;
    let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let mut salt_xof = Shake256::default();
    salt_xof.update(b"QTN-VETKD-DISPUTE-SALTS-V5|");
    salt_xof.update(&slot.salt_perturb);
    salt_xof.update(&rep.epoch.to_be_bytes());
    salt_xof.update(&session_id.to_be_bytes());
    salt_xof.update(&computed.slot_id.to_be_bytes());
    salt_xof.update(&rep.node_id.to_be_bytes());
    salt_xof.update(&context_digest);
    salt_xof.update(&delta_z_digest);
    salt_xof.update(&computed.enc_share.u_packed);
    salt_xof.update(&computed.enc_share.v_packed);
    let mut salt_reader = salt_xof.finalize_xof();
    let mut salt_aux0 = [0u8; 32];
    let mut salt_quot = [0u8; 32];
    salt_reader.read(&mut salt_aux0);
    salt_reader.read(&mut salt_quot);

    let (b_mpk, image) = perturbation_statement(&rep.mpk, &slot.v_off_packed)?;
    let stmt = VetKdExtractStatementV3 {
        b_mpk_polys: &b_mpk,
        perturb_image: &image,
        context_digest,
        epoch: rep.epoch,
        session_id,
        perturb_slot_id: computed.slot_id,
        node_id: rep.node_id,
        mu_lagrange: computed.lam,
        lambda_lagrange: computed.lam,
        a0_polys: &pub_mats.a0,
        a_bind_polys: &pub_mats.a_bind,
        a_pad_polys: &pub_mats.a_pad,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &computed.delta_z_modq,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &computed.u_ct_polys,
        v_ct_polys: &computed.v_ct_polys,
        epoch_pad_commitment: *rep.public_anchor.epoch_pad_commitment,
        perturbation_commitment: slot.perturbation_commitment,
        session_aux_commitment: [0u8; 32],
        quotient_commitment: [0u8; 32],
    };
    let wit = VetKdExtractWitnessV3 {
        pad_trit_polys: &pad_trits,
        salt_pad: &rep.salt_pad,
        r_tpk_polys: &computed.r_tpk_polys,
        e_u_polys: &computed.e_u_polys,
        e_v_polys: &computed.e_v_polys,
        y_share_polys: &computed.y_share_polys,
        salt_aux0: &salt_aux0,
        perturb_polys: &slot.perturb_polys,
        salt_perturb: &slot.salt_perturb,
        salt_quot: &salt_quot,
    };
    let res = prove_vetkd_extract_share(&stmt, &wit);
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }
    salt_aux0.zeroize();
    salt_quot.zeroize();
    let (aux0_com, quot_com, proof) = res?;
    let opening = rep.open_anchor_slot(computed.slot_id)?;
    let mut enc = computed.enc_share.clone();
    enc.slot_id = computed.slot_id;
    enc.anchor_opening = Some(opening.clone());
    enc.session_aux_commitment = ByteArray::new(aux0_com);
    enc.quotient_commitment = ByteArray::new(quot_com);
    enc.stark_proof = ByteBuf::from(proof.clone());
    Ok((enc, opening, aux0_com, quot_com, proof))
}

/// Homomorphically sums `threshold` distinct replicas' encrypted key shares `(U_i, V_i)` mod `Q_MP12`.
pub fn aggregate_encrypted_vetkd_shares(
    shares: &[ReplicaEncryptedVetKdShare],
    threshold: usize,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    if shares.len() != threshold || !(2..=MAX_VETKD_THRESHOLD).contains(&threshold) {
        return Err(format!(
            "INVALID_VETKD_AGGREGATE_COUNT: got {}, expected threshold {threshold} (max {MAX_VETKD_THRESHOLD})",
            shares.len()
        ));
    }
    let mut seen_nodes = BTreeSet::new();
    let mut u_sum = vec![PolyMp12::ZERO; VETKD_K_TPK];
    let mut v_sum = vec![PolyMp12::ZERO; VETKD_TPK_COLS];
    for sh in shares {
        if !seen_nodes.insert(sh.node_id) {
            return Err(format!("DUPLICATE_VETKD_REPLICA_SHARE: {}", sh.node_id));
        }
        let u_i = unpack_poly_vec_mp12_30(&sh.u_packed, VETKD_K_TPK)?;
        let v_i = unpack_poly_vec_mp12_30(&sh.v_packed, VETKD_TPK_COLS)?;
        for k in 0..VETKD_K_TPK {
            u_sum[k] = u_sum[k].add(&u_i[k]);
        }
        for j in 0..VETKD_TPK_COLS {
            v_sum[j] = v_sum[j].add(&v_i[j]);
        }
    }
    Ok(AggregatedEncryptedVetKdShare {
        u_sum_packed: ByteBuf::from(pack_poly_slice_compressed_28(&u_sum)),
        v_sum_packed: ByteBuf::from(pack_poly_slice_compressed_23(&v_sum)),
        share_count: threshold as u32,
    })
}

/// Decrypts an [`AggregatedEncryptedVetKdShare`] using `tsk`, recovers `sk_id ∈ R^{42}`, and
/// executes the 0-STARK algebraic self-check `[A_0 | B] * sk_id ≡ H_id (mod Q_MP12)` +
/// `||sk_id||_∞ <= 480,000` before returning the reusable offline [`VetKdDerivedIdentityKeyV3`].
pub fn client_recover_and_verify_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    canister_scope: &str,
    identity: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    // `R2-VK-04`: Enforce exact `share_count == mpk.threshold` before transport uncentering!
    agg.validate_for_threshold(mpk.threshold)?;
    let u_vec = unpack_poly_vec_decompressed_28(&agg.u_sum_packed, VETKD_K_TPK)?;
    let v_vec = unpack_poly_vec_decompressed_23(&agg.v_sum_packed, VETKD_TPK_COLS)?;
    let u_arr: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|k| u_vec[k]);

    let mut limb15_sums: Box<[[i64; MP12_N]; VETKD_TPK_COLS]> = box_array([0i64; MP12_N]);
    let delta_i64 = VETKD_TPK_DELTA as i64;
    let uncenter_offset = (agg.share_count as i64) * 16384;

    let multiplier = TransportMultiplier::new(&u_arr);
    for blk in 0..VETKD_TPK_BLOCKS {
        let us = Zeroizing::new(multiplier.mul(&tsk.0.ntt[blk]));
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for c in 0..col_count {
            let j = col_start + c;
            let diff = v_vec[j].sub(&us[c]);
            for m in 0..MP12_N {
                let centered = center_mp12(diff.0[m]) as i64;
                // Nearest integer division `round(centered / 1536)`:
                let rounded = if centered >= 0 {
                    (centered + delta_i64 / 2) / delta_i64
                } else {
                    (centered - delta_i64 / 2) / delta_i64
                };
                limb15_sums[j][m] = rounded + uncenter_offset;
            }
        }
    }

    let mut sk_signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
    for k in 0..VETKD_SK_POLYS_MP12 {
        for m in 0..MP12_N {
            let s_lo = limb15_sums[2 * k][m];
            let s_hi = limb15_sums[2 * k + 1][m];
            let combined_mod_q = signed_to_mp12(s_lo + (s_hi << 15));
            sk_signed[k][m] = center_mp12(combined_mod_q);
        }
    }
    for p in limb15_sums.iter_mut() {
        p.zeroize();
    }

    build_derived_identity_key(mpk, canister_scope, identity, sk_signed)
}
