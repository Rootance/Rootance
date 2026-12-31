use super::*;

/// The manifest a member signs for `params`, once it has recomputed `batch_pk_root` itself.
pub fn beacon_batch_manifest(
    params: &BeaconBatchParams,
    batch_pk_root: [u8; 32],
    member_share_roots: BTreeMap<NodeId, ByteArray<32>>,
) -> Result<BeaconPkBatchManifest, String> {
    beacon_batch_manifest_with_transcript(params, batch_pk_root, member_share_roots, None)
}

/// Constructs a [`BeaconPkBatchManifest`] committing `dealer_transcript_root` (`P1-4`).
pub fn beacon_batch_manifest_with_transcript(
    params: &BeaconBatchParams,
    batch_pk_root: [u8; 32],
    member_share_roots: BTreeMap<NodeId, ByteArray<32>>,
    dealer_transcript_root: Option<[u8; 32]>,
) -> Result<BeaconPkBatchManifest, String> {
    let end_round = params.validate()?;
    if !member_share_roots.keys().eq(params.members.iter()) {
        return Err("BEACON_SHARE_ROOTS_INCOMPLETE".into());
    }
    Ok(BeaconPkBatchManifest {
        batch_id: params.batch_id,
        epoch: params.epoch,
        start_round: params.start_round,
        end_round,
        threshold: params.threshold,
        batch_pk_root: ByteArray::new(batch_pk_root),
        member_share_roots,
        dealer_transcript_root: dealer_transcript_root.map(ByteArray::new),
        member_image_digests: BTreeMap::new(),
        member_checks: BTreeMap::new(),
    })
}

/// Batch keygen with every dealer, share holder and the coordinator in one call.
///
/// Local simulation only: this single call plays every dealer from one `rng`, so whoever runs it
/// learns every round secret. Deployments run [`beacon_deal_batch`] inside each member with its own
/// private randomness, deliver the shares privately, and let each member
/// [`BeaconMemberBatchVault::aggregate`] its own share (see `rta-signer --driver`).
#[allow(clippy::type_complexity)]
pub fn run_beacon_batch_keygen<R: rand::Rng>(
    chain_id: &str,
    batch_id: u64,
    epoch: u64,
    start_round: u64,
    count: u64,
    threshold: usize,
    member_ids: &[NodeId],
    rng: &mut R,
) -> Result<
    (
        BeaconPkBatchManifest,
        BTreeMap<u64, (BeaconRoundPublicKey, BeaconMerkleProof)>,
        BTreeMap<NodeId, BeaconMemberBatchVault>,
    ),
    String,
> {
    let mut members = member_ids.to_vec();
    members.sort_unstable();
    let params = BeaconBatchParams {
        batch_id,
        epoch,
        start_round,
        count,
        threshold: u32::try_from(threshold).map_err(|_| "INVALID_BEACON_BATCH_THRESHOLD")?,
        members,
    };
    params.validate()?;
    let mut contributions = BTreeMap::new();
    let mut dealt: BTreeMap<NodeId, Vec<zeroize::Zeroizing<Vec<u8>>>> = BTreeMap::new();
    for &dealer in &params.members {
        let dealing = beacon_deal_batch_inner(chain_id, &params, rng, false)?;
        contributions.insert(dealer, (dealing.pk_contributions, dealing.dealer_proof));
        let pads = deal_beacon_binding_pads(&params, rng)?;
        for (id, mut share) in dealing.shares {
            share.extend_from_slice(&pads[&id]);
            dealt.entry(id).or_default().push(share);
        }
    }
    let transcript = compute_beacon_dealer_transcript_root(chain_id, &params, &contributions)?;
    let contributions = contributions
        .into_iter()
        .map(|(id, (pks, _))| (id, pks))
        .collect();
    let (pks, batch_pk_root, proofs) = assemble_beacon_round_pks(&params, &contributions)?;
    let mut vaults = BTreeMap::new();
    for &id in &params.members {
        let bufs: Vec<&[u8]> = dealt[&id].iter().map(|b| b.as_slice()).collect();
        vaults.insert(id, BeaconMemberBatchVault::aggregate(&params, id, &bufs)?);
    }
    let roots = vaults
        .iter()
        .map(|(&id, v)| (id, ByteArray::new(v.share_root())))
        .collect();
    let mut manifest =
        beacon_batch_manifest_with_transcript(&params, batch_pk_root, roots, Some(transcript))?;
    let a = expand_beacon_a_ntt(chain_id, params.batch_id);
    let images = vaults
        .iter()
        .map(|(&id, vault)| {
            let row = vault
                .remaining_rounds()
                .map(|round| {
                    ByteBuf::from(pack_vec_23(&mat_mul_a_plus_e(
                        &a,
                        &vault.s_shares[&round],
                        &vault.e_shares[&round],
                    )))
                })
                .collect();
            (id, row)
        })
        .collect();
    manifest.member_image_digests = verify_beacon_member_images(&params, &images, &batch_pk_root)?;
    bind_joint_vaults(chain_id, &mut manifest, &vaults)?;
    let pk_map = pks
        .into_iter()
        .zip(proofs)
        .map(|(pk, proof)| (pk.round, (pk, proof)))
        .collect();
    Ok((manifest, pk_map, vaults))
}

pub(super) fn bind_joint_vaults(
    chain: &str,
    manifest: &mut BeaconPkBatchManifest,
    vaults: &BTreeMap<NodeId, BeaconMemberBatchVault>,
) -> Result<(), String> {
    let challenge = beacon_binding_challenge(chain, manifest)?;
    for (&id, vault) in vaults {
        let mut row = Vec::new();
        for round in vault.remaining_rounds() {
            row.extend_from_slice(&project_member(
                &challenge,
                round,
                &vault.s_shares[&round],
                &vault.e_shares[&round],
                &vault.binding_pads[&round],
            )?);
        }
        manifest.member_checks.insert(id, row.into());
    }
    verify_beacon_member_checks(manifest)
}

/// Checks that `record.round_pks` holds exactly one well-formed packed key per round and that
/// they hash to `manifest.batch_pk_root`.
pub fn verify_beacon_batch_round_pks(record: &BeaconPkBatchRecord) -> Result<(), String> {
    let count = record.manifest.round_count()?;
    if record.round_pks.len() as u64 != count {
        return Err(format!(
            "BEACON_BATCH_ROUND_PKS_INCOMPLETE: got {}, need {count}",
            record.round_pks.len()
        ));
    }
    for raw in &record.round_pks {
        if raw.len() != BEACON_PKE_VEC_PACKED_BYTES {
            return Err("INVALID_BEACON_ROUND_PK_LEN".into());
        }
        unpack_vec_23(raw)?;
    }
    let (root, _) = build_merkle_tree(PK_TREE_DOMAIN, &record.round_pk_leaves());
    if !ct_eq_bytes(&root, record.manifest.batch_pk_root.as_ref()) {
        return Err("BEACON_BATCH_ROUND_PKS_ROOT_MISMATCH".into());
    }
    Ok(())
}

/// Signs a [`BeaconPkBatchManifest`] with an L2 committee member's `ML-DSA-65` auth key.
pub fn sign_beacon_batch_manifest(
    chain_id: &str,
    manifest: &BeaconPkBatchManifest,
    auth_sk_seed: &[u8; 32],
) -> Result<ByteBuf, String> {
    let digest = manifest.signing_digest(chain_id)?;
    let (_, sk) = ml_dsa_65::KG::keygen_from_seed(auth_sk_seed);
    let sig = sk
        .try_sign(&digest, b"RTA-BEACON-BATCH-SIG-V1")
        .map_err(|_| "BEACON_BATCH_SIGN_FAILED".to_string())?;
    Ok(ByteBuf::from(sig.to_vec()))
}

/// Verifies one L2 member's `ML-DSA-65` signature over a precomputed
/// [`BeaconPkBatchManifest::signing_digest`] (`P1-3`).
pub fn verify_beacon_batch_signature_with_digest(
    digest: &[u8; 32],
    manifest: &BeaconPkBatchManifest,
    node_id: NodeId,
    sig_bytes: &[u8],
    member_auth_pks: &BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]>,
) -> Result<(), String> {
    if !manifest.member_share_roots.contains_key(&node_id) {
        return Err(format!("BEACON_BATCH_UNKNOWN_SIGNER: {node_id}"));
    }
    let pk_bytes = member_auth_pks
        .get(&node_id)
        .ok_or_else(|| format!("BEACON_BATCH_SIGNER_NOT_IN_ROSTER: {node_id}"))?;
    let pk = crate::fast_mldsa::cached_ml_dsa_65_pk(pk_bytes)
        .map_err(|_| "INVALID_BEACON_SIGNER_PK".to_string())?;
    let sig: [u8; crate::ring::SIG_BYTES] = sig_bytes
        .try_into()
        .map_err(|_| "INVALID_BEACON_BATCH_SIG_LEN".to_string())?;
    if !pk.verify(digest, &sig, b"RTA-BEACON-BATCH-SIG-V1") {
        return Err(format!("INVALID_BEACON_BATCH_SIG: node_id={node_id}"));
    }
    Ok(())
}

/// Verifies a [`BeaconPkBatchRecord`] against the active L2 committee members' `ML-DSA-65` auth PKs.
pub fn verify_beacon_batch_record(
    chain_id: &str,
    record: &BeaconPkBatchRecord,
    member_auth_pks: &BTreeMap<NodeId, [u8; crate::ring::PK_BYTES]>,
) -> Result<(), String> {
    record.manifest.round_count()?;
    if !record.manifest.has_complete_images() {
        return Err("BEACON_BATCH_INCOMPLETE_MEMBER_IMAGES".into());
    }
    verify_beacon_member_checks(&record.manifest)?;
    if record.committee_signatures.len() < record.manifest.threshold as usize {
        return Err("BEACON_BATCH_INSUFFICIENT_SIGNATURES".into());
    }
    let digest = record.manifest.signing_digest(chain_id)?;
    let mut valid = 0usize;
    for (&node_id, sig_bytes) in &record.committee_signatures {
        verify_beacon_batch_signature_with_digest(
            &digest,
            &record.manifest,
            node_id,
            sig_bytes.as_slice(),
            member_auth_pks,
        )?;
        valid += 1;
    }
    if valid < record.manifest.threshold as usize {
        return Err("BEACON_BATCH_INSUFFICIENT_VALID_SIGNATURES".into());
    }
    verify_beacon_batch_round_pks(record)
}
