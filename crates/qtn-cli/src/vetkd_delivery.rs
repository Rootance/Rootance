//! Carry the original receipt proof across handovers. Trust inputs always come from the caller.
use super::*;
use qtn_core::chain_kernel::{ThresholdSyscallReceipt, VetKdDeliveryEpoch};
use qtn_core::state_delta::{decode_state_db_entry, receipt_state_key, DecodedStateEntry};
use std::process::{Command, Stdio};

pub(super) fn verify(
    proof: &Value,
    file: &str,
    dev: bool,
    quiet: bool,
) -> Result<Vec<u8>, String> {
    if fs::metadata(file).map_err(|e| e.to_string())?.len() > 512 * 1024 {
        return Err("oversized key list".into());
    }
    let keys: Vec<String> = serde_json::from_slice(&fs::read(file).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let mut input = proof.clone();
    if !input.is_object() || input.get("keys").is_some() || input.get("dev").is_some() {
        return Err("invalid portable proof".into());
    }
    input["keys"] = json!(keys);
    input["dev"] = json!(dev);
    let executable = env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name(format!("qtn-validator{}", env::consts::EXE_SUFFIX));
    let mut verifier = Command::new(executable)
        .arg("--verify-threshold-status")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(if quiet {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("local qtn-validator verifier unavailable: {e}"))?;
    let write = serde_json::to_writer(
        verifier.stdin.take().ok_or("missing verifier pipe")?,
        &input,
    );
    let output = verifier.wait_with_output().map_err(|e| e.to_string())?;
    write.map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("unverified threshold status".into());
    }
    Ok(output.stdout)
}

// Call only after verify. All routing and quorum fields come from the proven state value.
pub(super) fn receipt(
    proof: &Value,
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
    if proof["chain"] != chain || proof["id"].as_u64() != Some(id) || proof["kind"] != "receipt" {
        return Err("wrong chain, call or receipt type".into());
    }
    let raw = hex::decode(proof["value"].as_str().ok_or("missing receipt")?)
        .map_err(|e| e.to_string())?;
    let DecodedStateEntry::CompletedReceipt(ThresholdSyscallReceipt::VetKdDerived {
        delivery_epoch: Some(epoch),
        enforced_scope,
        identity,
        aggregated_share,
        ..
    }) = decode_state_db_entry(&receipt_state_key(id), &raw)?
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
            let pins =
                get_opt_checked(args, "--validator-keys")?.ok_or("missing --validator-keys")?;
            let chain = get_opt_checked(args, "--chain-id")?.ok_or("missing --chain-id")?;
            let id = get_opt_checked(args, "--call-id")?
                .ok_or("missing --call-id")?
                .parse::<u64>()
                .map_err(|_| "invalid call id")?;
            let mut bytes = Vec::new();
            let limit = 40 * 1024 * 1024;
            fs::File::open(file)
                .map_err(|e| e.to_string())?
                .take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > limit {
                return Err("oversized delivery proof".into());
            }
            let proof: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            verify(&proof, &pins, has_flag(args, "--dev"), true)?;
            let (epoch, tag, suffix, agg) = receipt(&proof, id, &chain)?;
            if tag != scope || suffix != identity {
                return Err("delivery identity mismatch".into());
            }
            Ok((mpk.for_delivery(&epoch)?, agg))
        }
        (None, Some(path)) => {
            if get_opt_checked(args, "--validator-keys")?.is_some()
                || get_opt_checked(args, "--call-id")?.is_some()
            {
                return Err("receipt verification requires --delivery".into());
            }
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            let agg = if path.ends_with(".cbor") {
                cbor2::from_slice(&bytes).map_err(|e| e.to_string())?
            } else {
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
            };
            Ok((mpk, agg))
        }
        _ => Err("choose exactly one of --delivery or --agg-share".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, derive_quorum_encrypted_vetkd_shares,
        reshare_pq_vetkd_committee_with_ids, run_pq_vetkd_dkg_with_ids,
    };
    use qtn_core::shamir::setup_pairwise_prf_network_for_ids;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn historical_delivery_uses_execution_epoch_across_two_handovers() {
        let mut rng = StdRng::seed_from_u64(2117);
        let a = [1, 2, 3, 4, 5];
        let b = [2, 3, 5, 6, 7, 8];
        let books = setup_pairwise_prf_network_for_ids(&a, &mut rng);
        let (first, mut shares) = run_pq_vetkd_dkg_with_ids(1, 3, &a, 1, &books, &mut rng).unwrap();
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
            let bytes = qtn_core::state_delta::encode_receipt_value(&receipt).unwrap();
            let packet =
                json!({"chain":"test","kind":"receipt","value":hex::encode(bytes),"id":epoch});
            receipts.push((epoch, packet, tsk));
        }
        for (id, packet, tsk) in receipts {
            assert!(receipt(&packet, id + 1, "test").is_err());
            assert!(receipt(&packet, id, "other").is_err());
            let (mut ctx, scope_str, identity, agg) = receipt(&packet, id, "test").unwrap();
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
