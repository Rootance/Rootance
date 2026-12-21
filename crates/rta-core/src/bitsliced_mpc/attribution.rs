use super::*;

/// Cryptographically identifies the culpable signer(s) on `disputed_slot` from zero-`z`-leakage
/// [`WireReplicaSlotDisputePacket`]s (`TS-02`, `TS-06`).
///
/// - Never receives or reconstructs `z`, `masked_z`, or `v_pub`.
/// - Resolves pairwise mask mismatches `e_{m, a, b} + e_{m, b, a} != 0` against committed pairwise
///   PRF seed commitments (`transcript.pairwise_seed_commitments`) so **only the lying party** is
///   added to `culprits` (`0` collateral blame on innocent peer `b`, `TS-06`).
/// Evaluates dispute packets and separates cryptographically confirmed culprits (eligible for
/// permanent quarantine/slashing) from unverified/missing participants (eligible ONLY for
/// temporary exclusion, `S04`, `R2-TS-03`).
#[allow(clippy::too_many_arguments)]
pub fn identify_dispute_attribution(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> DisputeAttribution {
    identify_dispute_attribution_with_pair_coms(
        transcript.key_slot_tag,
        transcript.generation.max(1),
        &transcript.tr,
        &transcript.s1_poseidon_commitments,
        &transcript.pairwise_seed_commitments,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn identify_culprits_from_dispute_packets(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> Vec<NodeId> {
    identify_dispute_attribution(
        transcript,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
    .confirmed_culprits
}

#[allow(clippy::too_many_arguments)]
pub fn identify_culprits_from_dispute_packets_with_pair_coms(
    key_slot_tag: u8,
    epoch: u64,
    tr_hash: &[u8; 64],
    share_commitments: &BTreeMap<NodeId, [u8; 32]>,
    pairwise_seed_commitments: &BTreeMap<(NodeId, NodeId), [u8; 32]>,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> Vec<NodeId> {
    identify_dispute_attribution_with_pair_coms(
        key_slot_tag,
        epoch,
        tr_hash,
        share_commitments,
        pairwise_seed_commitments,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
    .confirmed_culprits
}

#[allow(clippy::too_many_arguments)]
pub fn identify_dispute_attribution_with_pair_coms(
    key_slot_tag: u8,
    epoch: u64,
    tr_hash: &[u8; 64],
    share_commitments: &BTreeMap<NodeId, [u8; 32]>,
    pairwise_seed_commitments: &BTreeMap<(NodeId, NodeId), [u8; 32]>,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> DisputeAttribution {
    if disputed_slot >= pub_bundle.bundle_width
        || disputed_slot >= pub_bundle.slots_w1_encoded.len()
        || ctx.len() > 255
        || validate_signer_set(signer_set, signer_set.len()).is_err()
    {
        return DisputeAttribution::default();
    }
    let f = (signer_set.len().saturating_sub(1)) / 2;
    let quorum_majority = f + 1;

    let mu = compute_mu(tr_hash, tbs_der, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_prime_u64: [u64; 256] =
        core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);

    let expected_tbs_sha3: [u8; 32] = Sha3_256::digest(tbs_der).into();
    let expected_ctx_sha3: [u8; 32] = Sha3_256::digest(ctx).into();
    let expected_w1_digest: [u8; 32] =
        Sha3_256::digest(&pub_bundle.slots_w1_encoded[disputed_slot]).into();
    let Some(nonce_cmap) = pub_bundle.nonce_poseidon_commitments.get(disputed_slot) else {
        return DisputeAttribution::default();
    };
    let nonce_bmap: BTreeMap<NodeId, ByteArray<32>> = signer_set
        .iter()
        .filter_map(|&id| nonce_cmap.get(&id).map(|&c| (id, ByteArray::new(c))))
        .collect();
    if nonce_bmap.len() != signer_set.len() {
        return DisputeAttribution::default();
    }
    let expected_manifest = slot_nonce_manifest_digest(
        pub_bundle.bundle_id,
        disputed_slot as u32,
        &pub_bundle.slots_w1_encoded[disputed_slot],
        &nonce_bmap,
    );

    let mut valid_pkts: BTreeMap<NodeId, &WireReplicaSlotDisputePacket> = BTreeMap::new();
    let mut culprits = BTreeSet::new();
    let mut unverified = BTreeSet::new();

    for &id in signer_set {
        let (Some(pk_bytes), Some(pkt)) = (replica_pks.get(&id), packets.get(&id)) else {
            // `S04`: Missing packet / missing pk is NOT cryptographically attributable misbehavior;
            // classify as temporary exclusion (`unverified`), never permanent quarantine.
            unverified.insert(id);
            continue;
        };
        let att = &pkt.attestation;
        if !att.verify_signature(pk_bytes) {
            // Unauthenticated / unsigned packet could have been corrupted or forged in transit;
            // cannot attribute to signer without a valid signature under `pk_bytes`.
            unverified.insert(id);
            continue;
        }
        if pkt.node_id != id
            || att.signer_id != id
            || pkt.bundle_id != pub_bundle.bundle_id
            || att.bundle_id != pub_bundle.bundle_id
            || pkt.disputed_slot != disputed_slot as u32
            || att.slot_idx != disputed_slot as u32
            || att.key_slot_tag != key_slot_tag
            || att.epoch != epoch
            || att.signer_set.as_slice() != signer_set
            || *att.tbs_sha3 != expected_tbs_sha3
            || *att.ctx_sha3 != expected_ctx_sha3
            || *att.w1_digest != expected_w1_digest
            || *att.nonce_manifest_digest != expected_manifest
        {
            // Valid signature over malformed/mismatched dispute metadata -> attributable!
            culprits.insert(id);
            continue;
        }
        valid_pkts.insert(id, pkt);
    }

    // Determine honest-majority consensus on `(alpha_d, gamma_d, rho_d, blinded_evals)` (`>= f + 1` signers):
    type CoinKey = ([u64; 6], [u64; 6], [u64; 6], BTreeMap<NodeId, [u64; 6]>);
    let mut vote_counts: BTreeMap<CoinKey, usize> = BTreeMap::new();
    for pkt in valid_pkts.values() {
        let key = (
            pkt.attestation.alpha_d,
            pkt.attestation.gamma_d,
            pkt.attestation.rho_d,
            pkt.attestation.blinded_evals.clone(),
        );
        *vote_counts.entry(key).or_insert(0) += 1;
    }
    let Some(((alpha_arr, gamma_arr, rho_arr, agreed_blinded_evals), &best_votes)) =
        vote_counts.iter().max_by_key(|(_, &cnt)| cnt)
    else {
        return DisputeAttribution {
            confirmed_culprits: culprits.into_iter().collect(),
            unverified_participants: unverified.into_iter().collect(),
        };
    };
    if best_votes < quorum_majority {
        return DisputeAttribution {
            confirmed_culprits: culprits.into_iter().collect(),
            unverified_participants: unverified.into_iter().collect(),
        };
    }
    let alpha_d = Fq6(*alpha_arr);
    let gamma_d = Fq6(*gamma_arr);
    let rho_d = Fq6(*rho_arr);

    for (&id, pkt) in &valid_pkts {
        if pkt.attestation.alpha_d != *alpha_arr
            || pkt.attestation.gamma_d != *gamma_arr
            || pkt.attestation.rho_d != *rho_arr
            || &pkt.attestation.blinded_evals != agreed_blinded_evals
        {
            culprits.insert(id);
        }
    }

    // 1. Pairwise anti-symmetry check with single-culprit seed commitment resolution (`TS-06`):
    let mut undetermined_pairs: Vec<(NodeId, NodeId)> = Vec::new();
    for (idx_a, &a) in signer_set.iter().enumerate() {
        for &b in &signer_set[idx_a + 1..] {
            if culprits.contains(&a) || culprits.contains(&b) {
                continue;
            }
            let (Some(pa), Some(pb)) = (valid_pkts.get(&a), valid_pkts.get(&b)) else {
                continue;
            };
            let Some(&eab_arr) = pa.attestation.pairwise_mask_evals.get(&b) else {
                culprits.insert(a);
                continue;
            };
            let Some(&eba_arr) = pb.attestation.pairwise_mask_evals.get(&a) else {
                culprits.insert(b);
                continue;
            };
            if Fq6(eab_arr).add(Fq6(eba_arr)) == Fq6::ZERO {
                continue;
            }

            // Anti-symmetry broken on `(a, b)`: check revealed seed against `pairwise_seed_commitments`!
            let pair_key = if a < b { (a, b) } else { (b, a) };
            let mut resolved = false;
            if let Some(expected_com) = pairwise_seed_commitments.get(&pair_key) {
                for candidate_seed in [
                    pa.revealed_broken_pair_seeds.get(&b),
                    pb.revealed_broken_pair_seeds.get(&a),
                ]
                .into_iter()
                .flatten()
                {
                    let actual_com =
                        compute_pairwise_seed_commitment(key_slot_tag, epoch, a, b, candidate_seed);
                    if &actual_com == expected_com {
                        let expected_mab = derive_pair_slot_mask_from_seed::<L>(
                            candidate_seed,
                            a,
                            b,
                            signer_set,
                            b"online-z-resp",
                            pub_bundle.bundle_id,
                            disputed_slot as u32,
                        );
                        let mab_u64 = mldsa_share_to_u64(&expected_mab);
                        let expected_eab = Fq6::eval_mldsa_share(&mab_u64, alpha_d, gamma_d);
                        if Fq6(eab_arr) != expected_eab {
                            culprits.insert(a);
                        }
                        if Fq6(eba_arr) != expected_eab.neg() {
                            culprits.insert(b);
                        }
                        resolved = true;
                        break;
                    }
                }
            }
            if !resolved {
                // `TS-06`: When no seed commitment is anchored to distinguish `a` vs `b`, NEVER
                // collateral-slash both; leave `culprits` clean of unverified blame!
                undetermined_pairs.push((a, b));
            }
        }
    }
    let _ = undetermined_pairs;

    // 2. Zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` exoneration check (`TS-02`, `S04`):
    for &id in signer_set {
        if culprits.contains(&id) || unverified.contains(&id) {
            continue;
        }
        let Some(pkt) = valid_pkts.get(&id) else {
            unverified.insert(id);
            continue;
        };
        let (Some(share_com), Some(nonce_com), Some(&eval_arr)) = (
            share_commitments.get(&id),
            nonce_cmap.get(&id),
            agreed_blinded_evals.get(&id),
        ) else {
            unverified.insert(id);
            continue;
        };
        if pkt.zk_sign_dispute_proof.is_empty() {
            // `TS-06` & `S04`: Real local prover failures return `Err` without signing an
            // empty-proof packet (`run_zero_z_online_dispute_ceremony`), landing in `unverified`
            // via `!valid_pkts.contains_key(&id)`. A validly signed attestation matching the
            // quorum transcript with an empty proof proves `MLDSA_LINEAR_RELATION_UNSATISFIED`
            // (or deliberate proof stripping) on `id`'s own broadcast share.
            culprits.insert(id);
            continue;
        }
        let stmt = ZkSignDisputeStatementV4 {
            key_slot_tag,
            epoch,
            bundle_id: pub_bundle.bundle_id,
            node_id: id,
            slot_idx: disputed_slot as u32,
            c_prime: &c_prime_u64,
            share_commitment: share_com,
            nonce_commitment: nonce_com,
            v_commitment: &pkt.attestation.v_commitment,
            blind_commitment: &pkt.attestation.blind_commitment,
            alpha_d,
            gamma_d,
            rho_d,
            blinded_eval: Fq6(eval_arr),
        };
        if verify_zk_sign_dispute_v4(&stmt, &pkt.zk_sign_dispute_proof).is_err() {
            culprits.insert(id);
        }
    }

    let _ = (lagrange_weights_at, W1_BYTES);
    DisputeAttribution {
        confirmed_culprits: culprits.into_iter().collect(),
        unverified_participants: unverified.into_iter().collect(),
    }
}
