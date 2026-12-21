use super::*;

/// Canonical KoalaBear Poseidon2 hiding commitment to a `360`-polynomial Module-MP12 trapdoor
/// sub-share `F_i(x_j)` + 32-byte `salt_{i,j}`.
pub fn compute_mp12_subshare_trapdoor_commitment(
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    packed_r_subshare: &[u8],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MP12-SUBSHARE-TRAP-V3|");
    h.update(target_epoch.to_be_bytes());
    h.update(dealer_id.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    h.update((packed_r_subshare.len() as u64).to_be_bytes());
    h.update(packed_r_subshare);
    h.update(salt);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-MP12-SUBSHARE-TRAP-KB-", &raw)
}

/// Canonical KoalaBear Poseidon2 sub-share commitment `D_{i,j}` binding BOTH the algebraic
/// Module-SIS image `Y_{R, i, j} = A_0(rho_a) * F_i(x_j) mod Q_MP12` AND `trap_com_{i,j}`.
pub fn compute_mp12_subshare_binding_digest(
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    rho_a: &[u8; 32],
    yr_subshare_packed: &[u8],
    trap_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MP12-SUBSHARE-BIND-V3|");
    h.update(target_epoch.to_be_bytes());
    h.update(dealer_id.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    h.update(rho_a);
    h.update((yr_subshare_packed.len() as u64).to_be_bytes());
    h.update(yr_subshare_packed);
    h.update(trap_commitment);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-MP12-SUBSHARE-BIND-KB-", &raw)
}

/// V3 Module-MP12 Phase 1 dealing proof (`SubmitReshareDealing` for `ThresholdKeySlot::VetKd`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMp12ReshareDealProofV3 {
    #[cbor(key = 1)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 2)]
    pub old_public_anchor: VetKdMemberPublicAnchorV3,
    /// `target_threshold - 1` packed `6 x 30` matrices `Y_{K, d} = A_0(rho_a) * K_{i, d} mod Q_MP12`.
    #[cbor(key = 3)]
    pub higher_yr_packed: Vec<ByteBuf>,
    /// Per-receiver hiding commitments `trap_com_{i,j}` opening `D_{i,j}` together with `Y_{R,i}(x_j)`.
    #[cbor(key = 4)]
    pub subshare_trap_commitments: BTreeMap<NodeId, ByteArray<32>>,
}

/// Domain separation context for incoming target committee attestations over a receiver's
/// roster-verified Module-MP12 anchor commitment (`anchor_check::verify_mp12_private_openings`).
pub const MP12_RESHARE_ANCHOR_ATTEST_CTX: &[u8] = b"QTN-VETKD-MP12-ANCHOR-CHECK-V1";

/// Canonical digest signed by incoming target committee members after verifying the roster-wide
/// masked-opening STARK check (`anchor_check`) over `new_share_commitment` (`(Y_R, Z_R, C_pad, P_s)`).
pub fn mp12_reshare_anchor_attestation_digest(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    mpk_digest: &[u8; 32],
    receiver_id: NodeId,
    new_share_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3Hasher::new();
    h.update(b"QTN-VETKD-MP12-ANCHOR-ATTEST-V1|");
    h.update(rotation_id);
    h.update(target_epoch.to_be_bytes());
    h.update(mpk_digest);
    h.update(receiver_id.to_be_bytes());
    h.update(new_share_commitment);
    h.finalize()
}

/// Signs an incoming target committee member's attestation over a receiver's verified MP12 anchor.
pub fn sign_mp12_reshare_anchor_attestation(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    mpk_digest: &[u8; 32],
    receiver_id: NodeId,
    new_share_commitment: &[u8; 32],
    auth_sk_bytes: &[u8; 4032],
) -> Result<ByteArray<SIG_BYTES>, String> {
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Signer};
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(*auth_sk_bytes)
        .map_err(|_| "INVALID_AUTH_SK: malformed ML-DSA-65 private key")?;
    let digest = mp12_reshare_anchor_attestation_digest(
        rotation_id,
        target_epoch,
        mpk_digest,
        receiver_id,
        new_share_commitment,
    );
    let sig = sk
        .try_sign(&digest, MP12_RESHARE_ANCHOR_ATTEST_CTX)
        .map_err(|e| format!("MP12_ANCHOR_ATTEST_SIGN_FAILED: {e}"))?;
    Ok(ByteArray::new(sig))
}

/// V3 Module-MP12 Phase 3 accumulation proof (`SubmitReshareAccumulation` for `ThresholdKeySlot::VetKd`).
///
/// Proves:
/// 1. `new_public_anchor.anchor_commitment(target_epoch, receiver_id) == new_share_commitment`,
/// 2. `new_public_anchor.yr_packed == \sum_{i \in Q} \lambda_i^{(Q)} Y_{R, i, j} mod Q_MP12` where
///    every `(Y_{R, i, j}, trap_com_{i,j})` opens the on-chain qualified `D_{i,j}` commitment,
/// 3. `new_public_anchor`'s `epoch_pad_commitment`, `(Y_R^{(j)}, Z_R^{(j)})` ternary-padded short
///    binding, and self-test perturbation slot satisfy the `112 x 4,096` Plonky3 `VetKdExtractShareAir`
///    STARK relation, AND
/// 4. At least `target_threshold` incoming committee members attest (under registered `ML-DSA-65`
///    `auth_pk`s) that `new_share_commitment` passed the roster-wide masked-opening `A_bind`
///    consistency and trapdoor-norm verification (`anchor_check`), closing `ker(A_0)` injection!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMp12ReshareAccProofV3 {
    #[cbor(key = 1)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 2)]
    pub new_public_anchor: VetKdMemberPublicAnchorV3,
    #[cbor(key = 3)]
    pub qualified_yr_packed: BTreeMap<NodeId, ByteBuf>,
    #[cbor(key = 4)]
    pub qualified_trap_commitments: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 5)]
    pub selftest_share: ReplicaEncryptedVetKdShare,
    #[cbor(key = 6)]
    pub mpk_digest: ByteArray<32>,
    /// Quorum (`>= target_threshold`) incoming-committee `ML-DSA-65` attestations binding
    /// `(rotation_id, target_epoch, mpk_digest, receiver_id, new_share_commitment)` after
    /// roster-wide `anchor_check` verification of `A_bind * R` and trapdoor shortness.
    #[cbor(key = 7)]
    pub roster_anchor_attestations: BTreeMap<NodeId, ByteArray<SIG_BYTES>>,
}

/// Output produced by an outgoing Module-MP12 dealer for Phase 1 `SubmitReshareDealing`.
pub struct Mp12DealerReshareOutput {
    pub subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
    pub ciphertexts: BTreeMap<NodeId, Vec<u8>>,
    pub ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
    pub kem_seeds: BTreeMap<NodeId, [u8; 32]>,
    pub deal_proof_bytes: Vec<u8>,
}

impl Drop for Mp12DealerReshareOutput {
    fn drop(&mut self) {
        for seed in self.kem_seeds.values_mut() {
            seed.zeroize();
        }
    }
}

/// Computes a dealer's public linear image for a canonically sized MP12 share.
pub fn mp12_reshare_image(rho: &[u8; 32], polys: &[PolyMp12]) -> Result<Vec<u8>, String> {
    if polys.len() != VETKD_M0_MP12 * VETKD_M1_MP12 {
        return Err("invalid MP12 reshare polynomial count".into());
    }
    Ok(compute_yr_from_r_polys(
        &expand_mp12_public_matrices(rho).a0_ntt,
        polys,
    ))
}

fn compute_yr_from_r_polys(
    a0_ntt: &[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12],
    r_polys: &[PolyMp12],
) -> Vec<u8> {
    debug_assert_eq!(r_polys.len(), VETKD_M0_MP12 * VETKD_M1_MP12);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array_from_fn(|l| core::array::from_fn(|n| r_polys[l * VETKD_M1_MP12 + n].ntt()));
    let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }
    r_ntt.zeroize();
    pack_poly_slice_mp12_30(&yr_vec)
}

fn derive_reshare_selftest_tpk(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    receiver_id: NodeId,
) -> PqTransportPublicKey {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-RESHARE-SELFTEST-TPK-V3|");
    h.update(rotation_id);
    h.update(target_epoch.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    let seed: [u8; 32] = h.finalize();
    use rand::SeedableRng;
    let mut det_rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let (tpk, _tsk) = generate_transport_keypair(&mut det_rng);
    tpk
}

/// Single-process test helper finalizing reshared vaults from accumulated trapdoor shares (`VK-05`).
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub fn finalize_mp12_reshared_epoch_from_accumulated_trapdoors<R: Rng>(
    old_mpk: &VetKdIbeMasterPublicKeyV3,
    qualified_dealer_count: usize,
    target_epoch: u64,
    new_threshold: usize,
    new_r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>>,
    pool_slots: usize,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    let new_member_ids: Vec<NodeId> = new_r_shares.keys().copied().collect();
    if new_threshold < 2
        || new_threshold > MAX_VETKD_THRESHOLD
        || new_threshold > new_member_ids.len()
        || new_member_ids.len() > 31
    {
        return Err("INVALID_TARGET_VETKD_COMMITTEE".into());
    }
    let check_ids = &new_member_ids[..new_threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], new_r_shares[&cid][l][n][m]),
                    );
                }
                let centered = center_mp12(sum);
                if centered.abs() > VETKD_SHORT_ETA {
                    return Err("RESHARE_TRAPDOOR_NORM_CORRUPTED".into());
                }
                r_signed[l][n][m] = centered;
            }
        }
    }
    let mut mpk = old_mpk.clone();
    mpk.threshold = new_threshold;
    mpk.num_parties = new_member_ids.len();
    mpk.dealer_count = qualified_dealer_count;

    let replicas = build_epoch_anchors_and_pool(
        target_epoch,
        new_threshold,
        &new_member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        new_r_shares,
        new_prf_books,
        rng,
    )?;
    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    Ok((mpk, replicas))
}

/// Outgoing holder deals encrypted Module-MP12 trapdoor sub-shares `F_i(x_j)` (`F_i(0) = R^{(i)}`)
/// to all `target_kem_eks` using FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` (`V04`).
pub fn deal_mp12_reshare_subshares<R: Rng>(
    rotation_id: &[u8; 32],
    dealer_rep: &ReplicaVetKdShare,
    target_epoch: u64,
    target_threshold: usize,
    target_kem_eks: &BTreeMap<NodeId, Vec<u8>>,
    rng: &mut R,
) -> Result<Mp12DealerReshareOutput, String> {
    let target_ids: Vec<NodeId> = target_kem_eks.keys().copied().collect();
    if target_threshold < 2
        || target_threshold > MAX_VETKD_THRESHOLD
        || target_threshold > target_ids.len()
        || target_ids.len() > 31
    {
        return Err("INVALID_MP12_RESHARE_TARGET_THRESHOLD".into());
    }
    let _ = lagrange_mp12_at_zero(&target_ids)?;

    let pub_mats = expand_mp12_public_matrices(&dealer_rep.mpk.rho_a);
    let deg = target_threshold - 1;
    let total_r_polys = VETKD_M0_MP12 * VETKD_M1_MP12;

    // Sample `deg` random uniform mod-`Q_MP12` coefficient matrices `K_{i, 1..=deg}`:
    let mut higher_k: Vec<Vec<PolyMp12>> = (0..deg)
        .map(|_| {
            (0..total_r_polys)
                .map(|_| PolyMp12(core::array::from_fn(|_| rng.random_range(0..Q_MP12))))
                .collect()
        })
        .collect();

    let mut higher_yr_packed = Vec::with_capacity(deg);
    for k_mat in &higher_k {
        higher_yr_packed.push(ByteBuf::from(compute_yr_from_r_polys(
            &pub_mats.a0_ntt,
            k_mat,
        )));
    }

    let mut subshare_commitments = BTreeMap::new();
    let mut subshare_trap_commitments = BTreeMap::new();
    let mut ciphertexts = BTreeMap::new();
    let mut ciphertext_digests = BTreeMap::new();
    let mut kem_seeds = BTreeMap::new();

    for (&recv_id, recv_ek) in target_kem_eks {
        let x = ((recv_id as u64) % (Q_MP12 as u64)) as u32;
        let mut eval_polys = Vec::with_capacity(total_r_polys);
        let mut higher_scalars = vec![0u32; deg];
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                let idx = l * VETKD_M1_MP12 + n;
                let mut poly = [0u32; MP12_N];
                for m in 0..MP12_N {
                    for d in 0..deg {
                        higher_scalars[d] = higher_k[d][idx].0[m];
                    }
                    poly[m] =
                        eval_shamir_poly_mp12(dealer_rep.r_trap_share[l][n][m], &higher_scalars, x);
                }
                eval_polys.push(PolyMp12(poly));
            }
        }
        higher_scalars.zeroize();

        let yr_ij_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &eval_polys);
        let mut packed_r = Zeroizing::new(pack_poly_slice_mp12_30(&eval_polys));
        for p in &mut eval_polys {
            p.0.zeroize();
        }
        let mut salt = [0u8; 32];
        let mut kem_seed = [0u8; 32];
        rng.fill(&mut salt);
        rng.fill(&mut kem_seed);

        let trap_com = compute_mp12_subshare_trapdoor_commitment(
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &packed_r,
            &salt,
        );
        let d_ij = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &dealer_rep.mpk.rho_a,
            &yr_ij_packed,
            &trap_com,
        );

        let mut plaintext = Zeroizing::new(Vec::with_capacity(VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES));
        plaintext.extend_from_slice(&packed_r);
        plaintext.extend_from_slice(&*dealer_rep.mpk.rho_a);
        plaintext.extend_from_slice(&salt);
        packed_r.zeroize();
        salt.zeroize();

        let (ct_bytes, ct_digest) = rta_zk::encrypt_arbitrary_payload_deterministic(
            rotation_id,
            3,
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &d_ij,
            recv_ek,
            &kem_seed,
            &plaintext,
        )?;

        subshare_trap_commitments.insert(recv_id, ByteArray::new(trap_com));
        subshare_commitments.insert(recv_id, ByteArray::new(d_ij));
        ciphertexts.insert(recv_id, ct_bytes);
        ciphertext_digests.insert(recv_id, ByteArray::new(ct_digest));
        kem_seeds.insert(recv_id, kem_seed);
    }

    for k_mat in &mut higher_k {
        for p in k_mat {
            p.0.zeroize();
        }
    }

    let proof = VetKdMp12ReshareDealProofV3 {
        rho_a: dealer_rep.mpk.rho_a,
        old_public_anchor: dealer_rep.public_anchor.clone(),
        higher_yr_packed,
        subshare_trap_commitments,
    };
    let deal_proof_bytes =
        cbor2::to_canonical_vec(&proof).map_err(|e| format!("MP12_DEAL_ENCODE_FAILED: {e}"))?;
    Ok(Mp12DealerReshareOutput {
        subshare_commitments,
        ciphertexts,
        ciphertext_digests,
        kem_seeds,
        deal_proof_bytes,
    })
}

/// On-chain Phase 1 verifier for Module-MP12 `ThresholdKeySlot::VetKd` dealings (`V04`).
/// Binds `rho_a` to the active committee MPK and verifies Shamir `Y_R = A_0 * R` consistency;
/// `ker(A_0)` integrity of accumulated shares and `Z_R` anchors is enforced at Phase 3 via
/// roster-attested `anchor_check` (`verify_mp12_reshare_accumulate`).
#[allow(clippy::too_many_arguments)]
pub fn verify_mp12_reshare_deal(
    expected_rho_a: &[u8; 32],
    old_epoch: u64,
    target_epoch: u64,
    dealer_id: NodeId,
    old_commitment: &[u8; 32],
    target_threshold: usize,
    subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
    deal_proof_bytes: &[u8],
) -> Result<(), String> {
    if deal_proof_bytes.is_empty() || deal_proof_bytes.len() > MAX_VETKD_MP12_RESHARE_PROOF_BYTES {
        return Err("INVALID_MP12_DEAL_PROOF_LEN".into());
    }
    if target_threshold < 2
        || target_threshold > MAX_VETKD_THRESHOLD
        || target_threshold > subshare_commitments.len()
        || subshare_commitments.len() > 31
    {
        return Err("INVALID_MP12_DEAL_TARGET_PARAMS".into());
    }
    let target_ids: Vec<NodeId> = subshare_commitments.keys().copied().collect();
    let _ = lagrange_mp12_at_zero(&target_ids)?;

    let proof: VetKdMp12ReshareDealProofV3 = cbor2::from_slice(deal_proof_bytes)
        .map_err(|e| format!("MP12_DEAL_CBOR_DECODE_FAILED: {e}"))?;
    if !ct_eq_bytes(&*proof.rho_a, expected_rho_a) {
        return Err("MP12_DEAL_COMMITTEE_RHO_MISMATCH".into());
    }
    let actual_old_com = proof
        .old_public_anchor
        .anchor_commitment(old_epoch, dealer_id)?;
    if !ct_eq_bytes(&actual_old_com, old_commitment) {
        return Err("MP12_DEAL_OLD_ANCHOR_COMMITMENT_MISMATCH".into());
    }
    if proof.higher_yr_packed.len() != target_threshold - 1
        || proof.subshare_trap_commitments.len() != subshare_commitments.len()
    {
        return Err("MP12_DEAL_DEGREE_OR_MAP_MISMATCH".into());
    }

    let yr_polys_len = VETKD_K_MP12 * VETKD_M1_MP12;
    let yr0 = unpack_poly_vec_mp12_30(&proof.old_public_anchor.yr_packed, yr_polys_len)?;
    let mut higher_yr = Vec::with_capacity(proof.higher_yr_packed.len());
    for packed in &proof.higher_yr_packed {
        higher_yr.push(unpack_poly_vec_mp12_30(packed, yr_polys_len)?);
    }

    let deg = target_threshold - 1;
    let mut higher_scalars = vec![0u32; deg];
    for (&recv_id, expected_d) in subshare_commitments {
        let Some(trap_com) = proof.subshare_trap_commitments.get(&recv_id) else {
            return Err("MP12_DEAL_MISSING_TRAP_COMMITMENT".into());
        };
        let x = ((recv_id as u64) % (Q_MP12 as u64)) as u32;
        let mut eval_yr = Vec::with_capacity(yr_polys_len);
        for idx in 0..yr_polys_len {
            let mut poly = [0u32; MP12_N];
            for m in 0..MP12_N {
                for d in 0..deg {
                    higher_scalars[d] = higher_yr[d][idx].0[m];
                }
                poly[m] = eval_shamir_poly_mp12(yr0[idx].0[m], &higher_scalars, x);
            }
            eval_yr.push(PolyMp12(poly));
        }
        let eval_yr_packed = pack_poly_slice_mp12_30(&eval_yr);
        let actual_d = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_id,
            recv_id,
            &proof.rho_a,
            &eval_yr_packed,
            trap_com,
        );
        if !ct_eq_bytes(&actual_d, expected_d) {
            return Err(format!(
                "MP12_DEAL_SUBSHARE_BINDING_MISMATCH: dealer={dealer_id}, receiver={recv_id}"
            ));
        }
    }
    Ok(())
}

/// Receiver-side decryption and Module-SIS commitment verification of one dealer's Module-MP12
/// sub-share ciphertext (`V04`). Returns `(r_subshare_matrix, yr_subshare_packed, trap_commitment)`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_mp12_reshare_subshare(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    expected_rho_a: &[u8; 32],
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_dk: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
        Vec<u8>,
        [u8; 32],
    ),
    String,
> {
    let pt = rta_zk::decrypt_arbitrary_payload(
        rotation_id,
        3,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
        committed_ciphertext_digest,
        VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES,
        receiver_kem_dk,
        ciphertext_bytes,
    )?;
    let r_packed_len = VETKD_M0_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
    let packed_r = &pt[..r_packed_len];
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pt[r_packed_len..r_packed_len + 32]);
    if !ct_eq_bytes(&rho_a, expected_rho_a) {
        return Err("MP12_SUBSHARE_RHO_A_MISMATCH".into());
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&pt[r_packed_len + 32..]);

    let mut r_vec = unpack_poly_vec_mp12_30(packed_r, VETKD_M0_MP12 * VETKD_M1_MP12)?;
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let yr_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &r_vec);
    let trap_com = compute_mp12_subshare_trapdoor_commitment(
        target_epoch,
        dealer_id,
        receiver_id,
        packed_r,
        &salt,
    );
    salt.zeroize();
    let actual_d = compute_mp12_subshare_binding_digest(
        target_epoch,
        dealer_id,
        receiver_id,
        &rho_a,
        &yr_packed,
        &trap_com,
    );
    if !ct_eq_bytes(&actual_d, committed_subshare_commitment) {
        for p in &mut r_vec {
            p.0.zeroize();
        }
        return Err("MP12_SUBSHARE_COMMITMENT_MISMATCH".into());
    }
    let mut r_mat: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_mat[l][n] = r_vec[l * VETKD_M1_MP12 + n].0;
            r_vec[l * VETKD_M1_MP12 + n].0.zeroize();
        }
    }
    Ok((r_mat, yr_packed, trap_com))
}

/// Deterministic on-chain complaint replay for Module-MP12 `RespondReshareComplaint` (`V04`).
#[allow(clippy::too_many_arguments)]
pub fn replay_mp12_subshare_complaint(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    ciphertext_bytes: &[u8],
) -> Result<bool, String> {
    let Some(pt) = rta_zk::replay_arbitrary_payload_complaint(
        rotation_id,
        3,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
        committed_ciphertext_digest,
        VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES,
        receiver_kem_ek,
        kem_seed_m,
        ciphertext_bytes,
    )?
    else {
        return Ok(false);
    };
    let r_packed_len = VETKD_M0_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
    let packed_r = &pt[..r_packed_len];
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pt[r_packed_len..r_packed_len + 32]);
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&pt[r_packed_len + 32..]);

    let Ok(mut r_vec) = unpack_poly_vec_mp12_30(packed_r, VETKD_M0_MP12 * VETKD_M1_MP12) else {
        salt.zeroize();
        return Ok(false);
    };
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let yr_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &r_vec);
    for p in &mut r_vec {
        p.0.zeroize();
    }
    let trap_com = compute_mp12_subshare_trapdoor_commitment(
        target_epoch,
        dealer_id,
        receiver_id,
        packed_r,
        &salt,
    );
    salt.zeroize();
    let actual_d = compute_mp12_subshare_binding_digest(
        target_epoch,
        dealer_id,
        receiver_id,
        &rho_a,
        &yr_packed,
        &trap_com,
    );
    Ok(ct_eq_bytes(&actual_d, committed_subshare_commitment))
}

fn derive_reshare_selftest_delta_z(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    receiver_id: NodeId,
) -> (Box<[[u32; MP12_N]; VETKD_M1_MP12]>, Vec<u8>) {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-RESHARE-SELFTEST-DELTA-V4|");
    h.update(rotation_id);
    h.update(&target_epoch.to_be_bytes());
    h.update(&receiver_id.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut polys_vec = Vec::with_capacity(VETKD_M1_MP12);
    let mut arr: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
    for col in 0..VETKD_M1_MP12 {
        let mut p = sample_uniform_poly_xof(&mut xof);
        if p.0.iter().all(|&c| c == 0) {
            p.0[0] = 1;
        }
        arr[col] = p.0;
        polys_vec.push(p);
    }
    let packed = pack_poly_slice_mp12_30(&polys_vec);
    (arr, packed)
}

pub(super) fn gadget_mul_modq(z_polys: &[[u32; MP12_N]; VETKD_M1_MP12]) -> [PolyMp12; VETKD_K_MP12] {
    core::array::from_fn(|row| {
        let mut out = [0u32; MP12_N];
        for m in 0..MP12_N {
            let mut s = 0u32;
            for d in 0..VETKD_GADGET_DIGITS {
                let term = mul_fast_mp12(1u32 << (6 * d), z_polys[row * VETKD_GADGET_DIGITS + d][m]);
                s = add_mp12(s, term);
            }
            out[m] = s;
        }
        PolyMp12(out)
    })
}

/// Installs the reserved `VETKD_RESHARE_SELFTEST_SLOT_ID` slot on `new_rep` (idempotently) and
/// returns its finalized `new_share_commitment` so incoming committee peers can complete
/// roster-wide `anchor_check` verification and co-sign `roster_anchor_attestations` prior to
/// [`prove_mp12_reshare_accumulate`].
pub fn prepare_mp12_reshare_selftest_slot<R: Rng>(
    rotation_id: &[u8; 32],
    new_rep: &mut ReplicaVetKdShare,
    rng: &mut R,
) -> Result<[u8; 32], String> {
    let selftest_scope = "qtn:vetkd:reshare-selftest:v3";
    let selftest_identity = format!("epoch:{}:node:{}", new_rep.epoch, new_rep.node_id);
    let (selftest_delta_arr, _) =
        derive_reshare_selftest_delta_z(rotation_id, new_rep.epoch, new_rep.node_id);

    if !new_rep
        .perturbation_pool
        .contains_key(&VETKD_RESHARE_SELFTEST_SLOT_ID)
    {
        let mut salt_perturb = [0u8; 32];
        rng.fill(&mut salt_perturb);
        let perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
            box_array([0u32; MP12_N]);
        let b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
        let flat = vec![0u32; VETKD_MP12_PERTURB_POLYS * MP12_N];
        let p_com = compute_mp12_perturbation_commitment(
            new_rep.epoch,
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            new_rep.node_id,
            &flat,
            &salt_perturb,
        )?;
        let u_id = hash_identity_to_syndrome_mp12(
            &new_rep.mpk.mpk_digest,
            selftest_scope,
            &selftest_identity,
        );
        let gz = gadget_mul_modq(&selftest_delta_arr);
        let v_tilde: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| u_id[r].sub(&gz[r]));
        let mut selftest_v_off = pack_poly_slice_mp12_30(&v_tilde);
        selftest_v_off.resize(VETKD_SLOT_PUBLIC_BYTES, 0);
        let zero_v_share = pack_poly_slice_mp12_30(&vec![PolyMp12::ZERO; VETKD_K_MP12]);
        new_rep
            .public_anchor
            .perturb_commitments
            .insert(VETKD_RESHARE_SELFTEST_SLOT_ID, ByteArray::new(p_com));
        new_rep.public_anchor.pool_v_off_packed.insert(
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            ByteBuf::from(selftest_v_off.clone()),
        );
        new_rep.perturbation_pool.insert(
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            Mp12ReplicaPerturbationSlot {
                slot_id: VETKD_RESHARE_SELFTEST_SLOT_ID,
                perturb_polys,
                b_mask_polys,
                v_off_share_packed: zero_v_share,
                salt_perturb,
                perturbation_commitment: p_com,
                v_off_packed: selftest_v_off,
            },
        );
    }
    new_rep
        .public_anchor
        .anchor_commitment(new_rep.epoch, new_rep.node_id)
}

/// Generates a receiver's Phase 3 Module-MP12 accumulation proof (`SubmitReshareAccumulation`),
/// including a real `112 x 4,096` Plonky3 `VetKdExtractShareAir` STARK proof over its new vault
/// share and the incoming committee's `roster_anchor_attestations` (`V04`).
pub fn prove_mp12_reshare_accumulate<R: Rng>(
    rotation_id: &[u8; 32],
    new_rep: &mut ReplicaVetKdShare,
    qualified_yr_packed: BTreeMap<NodeId, Vec<u8>>,
    qualified_trap_commitments: BTreeMap<NodeId, [u8; 32]>,
    roster_anchor_attestations: BTreeMap<NodeId, ByteArray<SIG_BYTES>>,
    rng: &mut R,
) -> Result<([u8; 32], Vec<u8>), String> {
    if qualified_yr_packed.is_empty()
        || qualified_yr_packed.len() != qualified_trap_commitments.len()
    {
        return Err("INVALID_MP12_QUALIFIED_SUBSHARE_MAPS".into());
    }
    let selftest_scope = "qtn:vetkd:reshare-selftest:v3";
    let selftest_identity = format!("epoch:{}:node:{}", new_rep.epoch, new_rep.node_id);
    let (_, selftest_delta_packed) =
        derive_reshare_selftest_delta_z(rotation_id, new_rep.epoch, new_rep.node_id);

    let new_share_commitment = prepare_mp12_reshare_selftest_slot(rotation_id, new_rep, rng)?;
    let selftest_tpk = derive_reshare_selftest_tpk(rotation_id, new_rep.epoch, new_rep.node_id);
    let selftest_signers = [new_rep.node_id];
    let selftest_share = replica_prove_standalone_vetkd_share_with_delta(
        new_rep,
        &selftest_signers,
        1,
        VETKD_RESHARE_SELFTEST_SLOT_ID,
        selftest_scope,
        &selftest_identity,
        None,
        &selftest_tpk,
        &selftest_delta_packed,
        rng,
    )?;

    let proof = VetKdMp12ReshareAccProofV3 {
        rho_a: new_rep.mpk.rho_a,
        new_public_anchor: new_rep.public_anchor.clone(),
        qualified_yr_packed: qualified_yr_packed
            .into_iter()
            .map(|(k, v)| (k, ByteBuf::from(v)))
            .collect(),
        qualified_trap_commitments: qualified_trap_commitments
            .into_iter()
            .map(|(k, v)| (k, ByteArray::new(v)))
            .collect(),
        selftest_share,
        mpk_digest: new_rep.mpk.mpk_digest,
        roster_anchor_attestations,
    };
    let proof_bytes =
        cbor2::to_canonical_vec(&proof).map_err(|e| format!("MP12_ACC_ENCODE_FAILED: {e}"))?;
    Ok((new_share_commitment, proof_bytes))
}

/// On-chain Phase 3 verifier for Module-MP12 `ThresholdKeySlot::VetKd` accumulation (`V04`).
/// The target epoch preserves the registered public matrix. The proof carries
/// only its identifiers and cannot supply its own verification key, and must carry
/// `>= target_threshold` incoming-committee `roster_anchor_attestations` over
/// `new_share_commitment` to close `ker(A_0)` injection on `Z_R` / `R_new`.
#[allow(clippy::too_many_arguments)]
pub fn verify_mp12_reshare_accumulate(
    committee_mpk: &VetKdIbeMasterPublicKeyV3,
    rotation_id: &[u8; 32],
    target_epoch: u64,
    target_threshold: usize,
    target_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    receiver_id: NodeId,
    qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
    new_share_commitment: &[u8; 32],
    acc_proof_bytes: &[u8],
) -> Result<(), String> {
    if qualified_subshare_commitments.len() < 2
        || qualified_subshare_commitments.len() > 31
        || target_threshold < 2
        || target_threshold > target_auth_pks.len()
        || !target_auth_pks.contains_key(&receiver_id)
        || acc_proof_bytes.is_empty()
        || acc_proof_bytes.len() > MAX_VETKD_MP12_RESHARE_PROOF_BYTES
    {
        return Err("INVALID_MP12_ACC_PROOF_PARAMS".into());
    }
    let proof: VetKdMp12ReshareAccProofV3 = cbor2::from_slice(acc_proof_bytes)
        .map_err(|e| format!("MP12_ACC_CBOR_DECODE_FAILED: {e}"))?;

    if committee_mpk.rho_a != proof.rho_a || committee_mpk.mpk_digest != proof.mpk_digest {
        return Err("MP12_ACC_COMMITTEE_MPK_MISMATCH".into());
    }
    committee_mpk.validate()?;
    let actual_new_com = proof
        .new_public_anchor
        .anchor_commitment(target_epoch, receiver_id)?;
    if !ct_eq_bytes(&actual_new_com, new_share_commitment) {
        return Err("MP12_ACC_NEW_ANCHOR_COMMITMENT_MISMATCH".into());
    }
    if proof.roster_anchor_attestations.len() < target_threshold {
        return Err("MP12_ACC_INSUFFICIENT_ANCHOR_ATTESTATIONS".into());
    }
    {
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes, Verifier};
        let attest_digest = mp12_reshare_anchor_attestation_digest(
            rotation_id,
            target_epoch,
            &committee_mpk.mpk_digest,
            receiver_id,
            new_share_commitment,
        );
        for (&attester_id, sig_bytes) in &proof.roster_anchor_attestations {
            let Some(pk_bytes) = target_auth_pks.get(&attester_id) else {
                return Err("MP12_ACC_UNKNOWN_ANCHOR_ATTESTER".into());
            };
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
                .map_err(|_| "MP12_ACC_INVALID_ATTESTER_PK")?;
            if !pk.verify(&attest_digest, sig_bytes, MP12_RESHARE_ANCHOR_ATTEST_CTX) {
                return Err(format!("MP12_ACC_INVALID_ANCHOR_ATTESTATION: {attester_id}"));
            }
        }
    }
    if proof.qualified_yr_packed.len() != qualified_subshare_commitments.len()
        || proof.qualified_trap_commitments.len() != qualified_subshare_commitments.len()
    {
        return Err("MP12_ACC_QUALIFIED_MAP_MISMATCH".into());
    }

    let dealer_ids: Vec<NodeId> = qualified_subshare_commitments.keys().copied().collect();
    let lams = lagrange_mp12_at_zero(&dealer_ids)?;
    let yr_polys_len = VETKD_K_MP12 * VETKD_M1_MP12;
    let mut sum_yr = vec![PolyMp12::ZERO; yr_polys_len];

    for (&dealer_id, expected_d) in qualified_subshare_commitments {
        let Some(yr_ij_bytes) = proof.qualified_yr_packed.get(&dealer_id) else {
            return Err("MP12_ACC_MISSING_QUALIFIED_YR".into());
        };
        let Some(trap_com) = proof.qualified_trap_commitments.get(&dealer_id) else {
            return Err("MP12_ACC_MISSING_QUALIFIED_TRAP_COM".into());
        };
        let actual_d = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_id,
            receiver_id,
            &proof.rho_a,
            yr_ij_bytes,
            trap_com,
        );
        if !ct_eq_bytes(&actual_d, expected_d) {
            return Err(format!(
                "MP12_ACC_QUALIFIED_SUBSHARE_MISMATCH: dealer={dealer_id}, receiver={receiver_id}"
            ));
        }
        let yr_ij = unpack_poly_vec_mp12_30(yr_ij_bytes, yr_polys_len)?;
        let lam = lams[&dealer_id];
        for idx in 0..yr_polys_len {
            for m in 0..MP12_N {
                sum_yr[idx].0[m] =
                    add_mp12(sum_yr[idx].0[m], mul_fast_mp12(lam, yr_ij[idx].0[m]));
            }
        }
    }
    let expected_new_yr = pack_poly_slice_mp12_30(&sum_yr);
    if expected_new_yr.as_slice() != proof.new_public_anchor.yr_packed.as_slice() {
        return Err("MP12_ACC_LINEAR_YR_COMBINATION_MISMATCH".into());
    }

    let selftest_tpk = derive_reshare_selftest_tpk(rotation_id, target_epoch, receiver_id);
    let selftest_signers = [receiver_id];
    let selftest_scope = "qtn:vetkd:reshare-selftest:v3";
    let selftest_identity = format!("epoch:{target_epoch}:node:{receiver_id}");
    let (_, selftest_delta_packed) =
        derive_reshare_selftest_delta_z(rotation_id, target_epoch, receiver_id);
    verify_replica_vetkd_share_proof_with_delta(
        committee_mpk,
        target_epoch,
        new_share_commitment,
        &selftest_signers,
        1,
        VETKD_RESHARE_SELFTEST_SLOT_ID,
        selftest_scope,
        &selftest_identity,
        &selftest_tpk,
        &selftest_delta_packed,
        &proof.selftest_share,
    )
}

// ============================================================================
// Vault Codec (`SignerVaultData::vetkd_mp12_payload` <-> `ReplicaVetKdShare`)
// ============================================================================
