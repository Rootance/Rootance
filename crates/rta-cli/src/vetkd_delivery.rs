//! Carry the original receipt proof across handovers. Trust inputs always come from the caller.
use super::*;
use rta_core::chain_kernel::{ThresholdSyscallReceipt, VetKdDeliveryEpoch};
use rta_core::state_delta::DecodedStateEntry;

pub(super) fn has_pins(args: &[String]) -> Result<bool, String> {
    for flag in [
        "--validator-keys",
        "--trusted-pk",
        "--consensus-pk-digest",
        "--validator-set-digest",
        "--wots-root",
        "--landmarks",
    ] {
        if get_opt_checked(args, flag)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn build_delivery_trust(args: &[String]) -> Result<CliSimplexTrustOwned, String> {
    if has_flag(args, "--allow-unpinned") {
        return Err("threshold delivery verification requires pinned trust".into());
    }
    let trust = load_cli_simplex_trust_bundle(args)?;
    if trust.pinned_digest.is_none()
        && trust.wots_root.is_none()
        && trust.trusted_landmarks.is_empty()
    {
        return Err(
            "threshold verification requires pinned trust (--validator-keys, --trusted-pk, --consensus-pk-digest, --wots-root, or --landmarks)"
                .into(),
        );
    }
    if get_opt_checked(args, "--validator-keys")?.is_some() {
        if let Some(ref pks) = trust.validator_pks {
            let dev = has_flag(args, "--dev");
            if pks.len() != 64 && !(dev && (4..64).contains(&pks.len())) {
                return Err("invalid validator count".into());
            }
        }
    }
    Ok(trust)
}

pub(super) fn verify_status_in_process(
    args: &[String],
    status: &ThresholdStatusResponse,
    id: u64,
    chain: &str,
) -> Result<Value, String> {
    let owned = build_delivery_trust(args)?;
    let (height, decoded, digest, pinned) = status.verify(id, chain, &owned.verifier())?;
    if !pinned || owned.unpinned_landmarks {
        return Err("unpinned threshold status".into());
    }
    let encoded_value = match &decoded {
        DecodedStateEntry::PendingSyscall(c) => rta_core::state_delta::encode_syscall_value(c)?,
        DecodedStateEntry::CompletedReceipt(r) => rta_core::state_delta::encode_receipt_value(r)?,
        _ => return Err("unexpected threshold state entry".into()),
    };
    Ok(json!({
        "verified": true,
        "chain_id": chain,
        "call_id": id,
        "anchor_height": height,
        "type": status.kind,
        "consensus_pk_digest": hex::encode(digest),
        "encoded_value_hex": hex::encode(encoded_value),
    }))
}

pub(super) fn extract_vetkd_receipt_entry(
    entry: DecodedStateEntry,
    chain: &str,
) -> Result<
    (
        VetKdDeliveryEpoch,
        String,
        String,
        AggregatedEncryptedVetKdShare,
    ),
    String,
> {
    let DecodedStateEntry::CompletedReceipt(ThresholdSyscallReceipt::VetKdDerived {
        delivery_epoch: Some(epoch),
        enforced_scope,
        identity,
        aggregated_share,
        ..
    }) = entry
    else {
        return Err("expected a vetKD receipt with execution epoch".into());
    };
    if !enforced_scope.starts_with(&format!("chain:{chain}|")) {
        return Err("receipt scope does not match chain".into());
    }
    epoch.validate()?;
    aggregated_share.validate_for_threshold(epoch.threshold.into())?;
    Ok((epoch, enforced_scope, identity, aggregated_share))
}

pub(super) fn verified_receipt(
    status: &ThresholdStatusResponse,
    args: &[String],
    id: u64,
    chain: &str,
) -> Result<
    (
        VetKdDeliveryEpoch,
        String,
        String,
        AggregatedEncryptedVetKdShare,
    ),
    String,
> {
    if status.kind != "receipt" {
        return Err("wrong chain, call or receipt type".into());
    }
    let owned = build_delivery_trust(args)?;
    let (_, decoded, _, pinned) = status.verify(id, chain, &owned.verifier())?;
    if !pinned || owned.unpinned_landmarks {
        return Err("unpinned threshold receipt".into());
    }
    extract_vetkd_receipt_entry(decoded, chain)
}

#[cfg(test)]
fn decode_verified_receipt_bytes(
    raw: &[u8],
    id: u64,
    chain: &str,
) -> Result<
    (
        VetKdDeliveryEpoch,
        String,
        String,
        AggregatedEncryptedVetKdShare,
    ),
    String,
> {
    use rta_core::state_delta::{decode_state_db_entry, receipt_state_key};
    let decoded = decode_state_db_entry(&receipt_state_key(id), raw)?;
    extract_vetkd_receipt_entry(decoded, chain)
}

pub(super) fn load(
    args: &[String],
    mpk: PqVetKdMasterPublicKey,
    scope: &str,
    identity: &str,
) -> Result<(PqVetKdMasterPublicKey, AggregatedEncryptedVetKdShare), String> {
    match (
        get_opt_checked(args, "--delivery")?,
        get_opt_checked(args, "--agg-share")?,
    ) {
        (Some(file), None) => {
            let chain = get_opt_checked(args, "--chain-id")?.ok_or("missing --chain-id")?;
            let id = get_opt_checked(args, "--call-id")?
                .ok_or("missing --call-id")?
                .parse::<u64>()
                .map_err(|_| "invalid call id")?;
            let mut bytes = Vec::new();
            let limit = 40 * 1024 * 1024;
            fs::File::open(&file)
                .map_err(|e| e.to_string())?
                .take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > limit {
                return Err("oversized delivery proof".into());
            }
            let fmt = detect_input_wire_format(&file, &bytes);
            let status: ThresholdStatusResponse = fmt.decode(&bytes)?;
            let (epoch, tag, suffix, agg) = verified_receipt(&status, args, id, &chain)?;
            if tag != scope || suffix != identity {
                return Err("delivery identity mismatch".into());
            }
            Ok((mpk.for_delivery(&epoch)?, agg))
        }
        (None, Some(path)) => {
            if has_pins(args)? || get_opt_checked(args, "--call-id")?.is_some() {
                return Err("receipt verification requires --delivery".into());
            }
            let (_, agg): (_, AggregatedEncryptedVetKdShare) = read_wire_file(&path)?;
            Ok((mpk, agg))
        }
        _ => Err("choose exactly one of --delivery or --agg-share".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, derive_quorum_encrypted_vetkd_shares,
        reshare_pq_vetkd_committee_with_ids, run_pq_vetkd_dkg_with_ids,
    };
    use rta_core::shamir::setup_pairwise_prf_network_for_ids;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn historical_delivery_uses_execution_epoch_across_two_handovers() {
        let mut rng = StdRng::seed_from_u64(2117);
        let a = [1, 2, 3, 4, 5];
        let b = [2, 3, 5, 6, 7, 8];
        let books = setup_pairwise_prf_network_for_ids(&a, &mut rng);
        let (first, mut shares) = run_pq_vetkd_dkg_with_ids(1, 3, &a, 1, &books, &mut rng).unwrap();
        for pin in [
            "--trusted-pk",
            "--validator-set-digest",
            "--wots-root",
            "--landmarks",
        ] {
            let args = ["--agg-share", "share.json", pin, "pin"].map(String::from);
            assert_eq!(
                load(&args, first.clone(), "scope", "identity")
                    .err()
                    .unwrap(),
                "receipt verification requires --delivery"
            );
        }
        let scope = VetKdIdentityScope::VerifiedDomain {
            identity_uri: "https://example.org".into(),
        };
        let (tag, sub) = scope.extraction_input("test", "notes").unwrap();
        let handle = ValidatedVetKdMpk::try_new(first.clone()).unwrap();
        let env = handle
            .seal("test", scope.clone(), sub, b"notes", &mut rng)
            .unwrap();
        let mut receipts = Vec::new();
        let mut current = first.clone();
        for (i, (members, t)) in [(&a[..], 3), (&b[..], 4), (&a[..], 3)]
            .into_iter()
            .enumerate()
        {
            let epoch = i as u64 + 1;
            if epoch != 1 {
                let books = setup_pairwise_prf_network_for_ids(members, &mut rng);
                let old = shares.into_iter().take(current.threshold).collect();
                (current, shares) = reshare_pq_vetkd_committee_with_ids(
                    &old, epoch, t, members, 1, &books, &mut rng,
                )
                .unwrap();
            }
            let (tpk, tsk) = generate_transport_keypair(&mut rng);
            let (parts, _) = derive_quorum_encrypted_vetkd_shares(
                &shares,
                &members[..t],
                epoch,
                0,
                &tag,
                sub,
                None,
                &tpk,
                &mut rng,
            )
            .unwrap();
            let agg = aggregate_encrypted_vetkd_shares(&parts, t).unwrap();
            let context = VetKdDeliveryEpoch {
                epoch,
                master_key_id: current.master_key_id().unwrap().into(),
                roster_root: [i as u8 + 1; 32].into(),
                threshold: t as u8,
                members: members.len() as u8,
            };
            if epoch == 2 {
                assert!(
                    client_recover_and_verify_identity_key(&first, &tsk, &tag, sub, &agg).is_err()
                );
            }
            let receipt = ThresholdSyscallReceipt::VetKdDerived {
                call_id: epoch,
                completed_height: 100 + epoch,
                enforced_scope: tag.clone(),
                identity: sub.into(),
                aggregated_share: agg,
                delivery_epoch: Some(context),
            };
            let bytes = rta_core::state_delta::encode_receipt_value(&receipt).unwrap();
            receipts.push((epoch, bytes, tsk));
        }
        for (id, raw_bytes, tsk) in receipts {
            assert!(decode_verified_receipt_bytes(&raw_bytes, id + 1, "test").is_err());
            assert!(decode_verified_receipt_bytes(&raw_bytes, id, "other").is_err());
            let (mut ctx, scope_str, identity, agg) =
                decode_verified_receipt_bytes(&raw_bytes, id, "test").unwrap();
            assert_eq!(ctx.epoch, id);
            let mpk = current.for_delivery(&ctx).unwrap();
            let sk =
                client_recover_and_verify_identity_key(&mpk, &tsk, &scope_str, &identity, &agg)
                    .unwrap();
            assert_eq!(handle.open("test", &sk, env.clone()).unwrap(), b"notes");
            ctx.master_key_id = [99; 32].into();
            assert!(current.for_delivery(&ctx).is_err());
        }
    }
}
