use super::*;
use crate::wire_codec::{
    AdmissionResponse, ApiError, ChainBlocksPage, StandaloneBlockBody, StandaloneBlockResponse,
    WireFormat,
};

pub(in crate::acme_server) fn status(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let st = shared_state.lock().unwrap();
    let c = &st.chain;
    let (eligible_vote_stake, participating_vote_stake, vote_median) =
        c.current_gas_price_vote_quorum_summary();
    let next_price = c.gas_rate.next_epoch_gas_price(vote_median);
    let active_slot = if c.genesis_unix_ms > 0 {
        crate::clock::wall_slot(
            c.genesis_unix_ms,
            unix_now_ms().max(c.last_block_timestamp_ms),
        )
    } else {
        c.height.saturating_add(1)
    };
    let next_window_slot = (c.gas_rate.window_index + 1).saturating_mul(GAS_RATE_WINDOW_BLOCKS);
    let next_price_epoch_slot = (c.gas_rate.price_epoch + 1).saturating_mul(GAS_PRICE_STEP_BLOCKS);
    let next_block_price = c.next_block_gas_price_urta();
    let gas_costs_json = json!({
        "lightState": GAS_COST_LIGHT_STATE,
        "submitBeaconSeed": crate::chain_kernel::GAS_COST_BEACON_SEED,
        "mtcShortlived": GAS_COST_MTC_SHORTLIVED,
        "mtcEntry": GAS_COST_MTC_ENTRY,
        "revocation": GAS_COST_REVOCATION,
        "pqTkd": GAS_COST_PQ_TKD,
        "thresholdX509Shortlived": GAS_COST_THRESHOLD_X509_SHORTLIVED,
        "thresholdX509": GAS_COST_THRESHOLD_X509,
        "nextBlockThresholdX509Shortlived": c
            .next_block_x509_gas(GAS_COST_THRESHOLD_X509_SHORTLIVED)
            .unwrap_or(GAS_COST_THRESHOLD_X509_SHORTLIVED),
        "nextBlockThresholdX509": c
            .next_block_x509_gas(GAS_COST_THRESHOLD_X509)
            .unwrap_or(GAS_COST_THRESHOLD_X509),
    });
    let mut gas_json = json!({
        "gasPriceUrta": c.gas_rate.gas_price_urta,
        "nextBlockGasPriceUrta": next_block_price,
        "mintRateUrta": c.gas_rate.gas_price_urta,
        "nextBlockMintRateUrta": next_block_price,
        "quotedAtSlot": active_slot,
        "currentVoteMedianUrta": vote_median,
        "projectedNextGasPriceUrta": next_price,
        "priceEpoch": c.gas_rate.price_epoch,
        "priceStepBlocks": GAS_PRICE_STEP_BLOCKS,
        "nextPriceEpochSlot": next_price_epoch_slot,
        "nextPriceEpochHeight": next_price_epoch_slot,
        "gasPriceVoteQuorumBps": GAS_PRICE_VOTE_QUORUM_BPS,
        "eligibleVoteStakeUrta": eligible_vote_stake.to_string(),
        "participatingVoteStakeUrta": participating_vote_stake.to_string(),
        "voteCount": c.reserve_rate_votes.len(),
        "minMintRateUrta": MIN_GAS_MINT_RATE_URTA,
        "maxMintRateUrta": MAX_GAS_MINT_RATE_URTA,
        "windowIndex": c.gas_rate.window_index,
        "windowBlocks": GAS_RATE_WINDOW_BLOCKS,
        "nextWindowSlot": next_window_slot,
        "nextWindowHeight": next_window_slot,
    });
    let mut gas_supply_json = json!({
        "x509TargetGasPerWindow": c.gas_rate.x509_target_gas_per_window,
        "targetGasPerWindow": c.gas_rate.x509_target_gas_per_window,
        "maxMintPerWindow": c.gas_rate.max_mint_per_window(),
        "remainingMintCapacity": c.gas_rate.remaining_mint_capacity(),
        "windowGasMinted": c.gas_rate.window_gas_minted,
        "windowX509GasConsumed": c.gas_rate.window_x509_gas_consumed,
        "totalGasSupply": c.total_gas_supply,
        "liquidGasSupply": c.liquid_gas_supply(),
        "lockedGovernanceGasSupply": c.records_economics().map_or(0, |q| q.locked_governance_gas_supply),
        "lockedStorageGasSupply": c.records_economics().map_or(0, |q| q.locked_storage_gas_supply),
        "cumulativeGasMinted": c.cumulative_gas_minted,
        "cumulativeGasConsumed": c.cumulative_gas_consumed,
        "maxBlockGas": MAX_BLOCK_GAS,
        "costs": gas_costs_json,
    });
    gas_json
        .as_object_mut()
        .unwrap()
        .append(gas_supply_json.as_object_mut().unwrap());
    let emission_json = json!({
        "baseBlockRewardUrta": block_base_emission_urta(active_slot),
        "baseEmissionPerSlotUrta": block_base_emission_urta(active_slot),
        "initialBlockRewardUrta": INITIAL_BLOCK_REWARD_URTA,
        "tailBlockRewardUrta": TAIL_BLOCK_REWARD_URTA,
        "decayStepBlocks": EMISSION_DECAY_STEP_BLOCKS,
        "activeL2WorkloadUnits": c.staking_rewards.header.active_l2_workload_units,
        "targetL2WorkloadUnits": c.effective_target_l2_workload_units(),
        "poolSharesBps": {
            "validator": POOL_SHARE_VALIDATOR_BPS,
            "signer": POOL_SHARE_SIGNER_BPS,
            "archive": POOL_SHARE_ARCHIVE_BPS,
            "treasury": c.effective_treasury_pool_bps(),
            "insurance": TREASURY_POOL_MAX_BPS.saturating_sub(c.effective_treasury_pool_bps()),
        },
        "treasuryMaxBps": TREASURY_POOL_MAX_BPS,
        "treasuryCapBps": TREASURY_POOL_CAP_BPS,
        "archiveCapBps": ARCHIVE_POOL_CAP_BPS,
        "insuranceCapBps": INSURANCE_POOL_CAP_BPS,
    });
    let (pending_v, pending_s) = c.staking_rewards.pending_totals();
    let pools_json = json!({
        "validatorPoolAccount": c.validator_pool_account,
        "validatorPoolUrta": c.accounts.get(&c.validator_pool_account).map(|a| a.liquid_urta).unwrap_or(0),
        "validatorRewardsPendingUrta": pending_v,
        "validatorRewardsCarryUrta": c.staking_rewards.validator_carry_urta,
        "signerRewardsPendingUrta": pending_s,
        "signerRewardsCarryUrta": c.staking_rewards.signer_carry_urta,
        "signerPoolAccount": c.signer_pool_account,
        "signerPoolUrta": c.accounts.get(&c.signer_pool_account).map(|a| a.liquid_urta).unwrap_or(0),
        "archivePoolAccount": c.archive_pool_account,
        "archivePoolUrta": c.accounts.get(&c.archive_pool_account).map(|a| a.liquid_urta).unwrap_or(0),
        "archivePoolCapUrta": c.archive_pool_cap_urta(),
        "insurancePoolAccount": c.insurance_pool_account,
        "insurancePoolUrta": c.accounts.get(&c.insurance_pool_account).map(|a| a.liquid_urta).unwrap_or(0),
        "insurancePoolCapUrta": c.insurance_pool_cap_urta(),
        "treasuryPoolAccount": c.treasury_pool_account,
        "treasuryPoolUrta": c.accounts.get(&c.treasury_pool_account).map(|a| a.liquid_urta).unwrap_or(0),
        "treasuryPoolCapUrta": c.treasury_pool_cap_urta(),
    });
    let beacon_json = json!({
        "fastBeaconHex": hex::encode(c.fast_beacon),
        "latestStrongBeaconHex": hex::encode(c.latest_strong_beacon),
        "latestStrongBeaconRound": c.latest_strong_beacon_round,
        "beaconWindowBlocks": c.beacon_window_blocks,
        "beaconWindowSlots": c.beacon_window_slots,
        "thresholdEntropy": c.latest_strong_beacon_round > 0 && c.latest_strong_beacon != [0u8; 32],
        "pendingBeaconSeedsInBuffer": c.beacon_buffer.len(),
        "archivedBeaconNamespaceEntries": c.beacon_entries.len(),
    });
    let (jumps, drift) = crate::clock::clock_health();
    let clock_json = json!({
        "clockJumpEventsTotal": jumps,
        "lastClockDriftMs": drift,
        "mode": if c.clock == ChainClock::Manual { "manual" } else { "wall-clock" },
        "genesisUnixMs": if c.genesis_unix_ms > 0 { c.genesis_unix_ms } else { c.clock.genesis_unix_ms() },
        "slotMs": SLOT_MS,
        "currentSlot": c.clock.slot_at(unix_now_ms()),
        "lastBlockTimestampMs": c.last_block_timestamp_ms,
    });
    let payload = json!({
        "version": "0.5.0-devnet-prototype",
        "chainId": c.chain_id,
        "height": c.height,
        "clock": clock_json,
        "beacon": beacon_json,
        "consensusPkDigestHex": hex::encode(c.fast_consensus.pk.digest()),
        "smtCtRootHex": hex::encode(c.cert_registry.root()),
        "ctMmbRootHex": hex::encode(c.cert_registry.root()),
        "lastBlockHeaderHashHex": hex::encode(c.last_block_header_hash),
        "mtcWindowId": st.mtc_window_id,
        "totalSupplyUrta": c.total_liquid_and_locked_supply_urta,
        "cumulativeBurnedUrta": c.cumulative_burned_urta,
        "cumulativeSlashedUrta": c.cumulative_slashed_urta,
        "totalActiveStakeUrta": c.total_active_stake_urta(),
        "gas": gas_json,
        "emission": emission_json,
        "accountCount": c.accounts.len(),
        "acmeAccountCount": st.accounts.len(),
        "availablePreSigBundles": c.public_bundle_queue.len(),
        "nextBundleId": c.next_bundle_id,
        "pendingSyscalls": c.pending_syscalls.len(),
        "completedReceipts": c.completed_receipts.len(),
        "pools": pools_json,
        "sponsorAccounts": st.sponsor_accounts,
        "config": {
            "persistentDataDir": st.config.data_dir.is_some(),
            "devnetFaucetEnabled": st.config.devnet_faucet_enabled,
            "autoFundDevnetAcme": st.config.auto_fund_devnet_acme,
            "allowLoopbackHttp01": st.config.allow_loopback_http01,
            "dns01Enabled": st.config.dns_resolver.is_some(),
        }
    });
    drop(st);
    write_wire_response(stream, fmt, 200, "OK", &[], &payload);
}

pub(in crate::acme_server) fn reserve_votes(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let st = shared_state.lock().unwrap();
    let c = &st.chain;
    let (eligible_vote_stake, participating_vote_stake, vote_median) =
        c.current_gas_price_vote_quorum_summary();
    let next_price = c.gas_rate.next_epoch_gas_price(vote_median);
    let votes: Vec<Value> = c
        .reserve_rate_votes
        .iter()
        .map(|(validator, &vote_urta)| {
            let active_roster_eligible =
                c.beacon_l1_validators.is_empty() || c.beacon_l1_validators.contains(validator);
            json!({
                "validator": validator,
                "voteUrta": vote_urta,
                "activeRosterEligible": active_roster_eligible,
                "effectiveStakeUrta": c.effective_validator_stake_urta(validator),
            })
        })
        .collect();
    let next_epoch_slot = (c.gas_rate.price_epoch + 1).saturating_mul(GAS_PRICE_STEP_BLOCKS);
    let payload = json!({
        "gasPriceUrta": c.gas_rate.gas_price_urta,
        "priceEpoch": c.gas_rate.price_epoch,
        "priceStepBlocks": GAS_PRICE_STEP_BLOCKS,
        "nextPriceEpochSlot": next_epoch_slot,
        "nextPriceEpochHeight": next_epoch_slot,
        "gasPriceVoteQuorumBps": GAS_PRICE_VOTE_QUORUM_BPS,
        "eligibleVoteStakeUrta": eligible_vote_stake.to_string(),
        "participatingVoteStakeUrta": participating_vote_stake.to_string(),
        "currentVoteMedianUrta": vote_median,
        "projectedNextGasPriceUrta": next_price,
        "minMintRateUrta": MIN_GAS_MINT_RATE_URTA,
        "maxMintRateUrta": MAX_GAS_MINT_RATE_URTA,
        "voteCount": votes.len(),
        "votes": votes,
    });
    drop(st);
    write_wire_response(stream, fmt, 200, "OK", &[], &payload);
}

pub(in crate::acme_server) fn app(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    use crate::records::{AppAnchor, AppProof, AppProofPath, AppQuery};
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let result = (|| -> Result<AppProof, (u16, String)> {
        let keys = AppQuery::proof_keys(&req.path["/chain/app/".len()..]).map_err(|e| (400, e))?;
        let idx = shared_state.lock().unwrap().get_or_build_v8_proof_index()?;
        let anchor = AppAnchor::Standalone {
            finality: Box::new(idx.finality.clone()),
        };
        let mut paths = Vec::with_capacity(keys.len());
        for key in keys {
            paths.push(AppProofPath::V8(idx.tree.prove(&key)));
        }
        Ok(AppProof { anchor, paths })
    })();
    match result {
        Ok(proof) => write_wire_response(stream, fmt, 200, "OK", &[], &proof),
        Err((code, e)) => write_wire_error(
            stream,
            fmt,
            code,
            match code {
                400 => "Bad Request",
                409 => "Conflict",
                _ => "Internal Server Error",
            },
            &[],
            &ApiError::new(e),
        ),
    }
}

pub(in crate::acme_server) fn state_proof(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let key_hex = req.path.strip_prefix("/chain/state/proof/").unwrap_or("");
    let Some(state_key) = hex::decode(key_hex)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("state_key must be 32 bytes (64 hex chars)"),
        );
        return;
    };
    let idx_res = shared_state.lock().unwrap().get_or_build_v8_proof_index();
    match idx_res {
        Ok(idx) => {
            let env = state_proof_envelope_from_index(&idx, &state_key);
            write_wire_response(stream, fmt, 200, "OK", &[], &env);
        }
        Err((code, e)) => write_wire_error(
            stream,
            fmt,
            code,
            if code == 409 {
                "Conflict"
            } else {
                "Internal Server Error"
            },
            &[],
            &ApiError::new(e),
        ),
    }
}

pub(in crate::acme_server) fn account_proof(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let raw_id = req
        .path
        .strip_prefix("/chain/account/")
        .and_then(|r| r.strip_suffix("/proof"))
        .unwrap_or("");
    let Ok(id) = parse_account_id_str(raw_id) else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("invalid AccountId"),
        );
        return;
    };
    let res = {
        let st = shared_state.lock().unwrap();
        if !st.chain.accounts.contains_key(&id) {
            Err((404, "account not found".to_string()))
        } else {
            account_proof_response(&st.chain, &id)
        }
    };
    match res {
        Ok(resp) => write_wire_response(stream, fmt, 200, "OK", &[], &resp),
        Err((code, e)) => write_wire_error(
            stream,
            fmt,
            code,
            match code {
                404 => "Not Found",
                409 => "Conflict",
                _ => "Internal Server Error",
            },
            &[],
            &ApiError::new(e),
        ),
    }
}

pub(in crate::acme_server) fn account(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let raw_id = req.path.strip_prefix("/chain/account/").unwrap_or("");
    let acct_id = match parse_account_id_str(raw_id) {
        Ok(id) => id,
        Err(e) => {
            write_wire_error(stream, fmt, 400, "Bad Request", &[], &ApiError::new(e));
            return;
        }
    };
    let view = {
        let st = shared_state.lock().unwrap();
        build_chain_account_view(&st.chain, &acct_id)
    };
    match view {
        Some(v) => write_wire_response(stream, fmt, 200, "OK", &[], &v),
        None => write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            &[],
            &ApiError::new("account not found"),
        ),
    }
}

pub(in crate::acme_server) fn blocks(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let from_h: u64 = req
        .query
        .get("from")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = req
        .query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(200);
    let page = {
        let st = shared_state.lock().unwrap();
        let slice: Vec<_> = st
            .chain
            .block_summaries
            .iter()
            .filter(|b| b.height >= from_h)
            .take(limit)
            .cloned()
            .collect();
        ChainBlocksPage {
            chain_id: st.chain.chain_id.clone(),
            current_height: st.chain.height,
            count: slice.len(),
            blocks: slice,
        }
    };
    write_wire_response(stream, fmt, 200, "OK", &[], &page);
}

pub(in crate::acme_server) fn block(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let h_str = req.path.strip_prefix("/chain/block/").unwrap_or("");
    let Ok(h) = h_str.parse::<u64>() else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("bad height"),
        );
        return;
    };
    let resp = {
        let st = shared_state.lock().unwrap();
        st.chain
            .block_summaries
            .iter()
            .find(|b| b.height == h)
            .cloned()
            .map(|summary| {
                let body = st
                    .chain
                    .finalized_chain
                    .iter()
                    .find(|b| b.height == h)
                    .map(|full| StandaloneBlockBody {
                        block_entropy: ByteArray::new(full.block_entropy),
                        system_ops: full.system_ops.clone(),
                        gateway_fees: full.gateway_fees.clone(),
                        txs: full.txs.clone(),
                    });
                StandaloneBlockResponse { summary, body }
            })
    };
    match resp {
        Some(r) => write_wire_response(stream, fmt, 200, "OK", &[], &r),
        None => write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            &[],
            &ApiError::new("block not found"),
        ),
    }
}

pub(in crate::acme_server) fn receipt(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let id_str = req.path.strip_prefix("/chain/receipt/").unwrap_or("");
    let Ok(cid) = id_str.parse::<u64>() else {
        write_wire_error(
            stream,
            fmt,
            400,
            "Bad Request",
            &[],
            &ApiError::new("bad call_id"),
        );
        return;
    };
    let rec = {
        let st = shared_state.lock().unwrap();
        st.chain.completed_receipts.get(&cid).cloned()
    };
    match rec {
        Some(r) => write_wire_response(stream, fmt, 200, "OK", &[], &r),
        None => write_wire_error(
            stream,
            fmt,
            404,
            "Not Found",
            &[],
            &ApiError::new("receipt not found"),
        ),
    }
}

pub(in crate::acme_server) fn audit_smt(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let payload = {
        let st = shared_state.lock().unwrap();
        let entries: Vec<Value> = st
            .chain
            .cert_registry
            .records
            .iter()
            .map(|(k, r)| {
                json!({
                    "smtKeyHex": hex::encode(k),
                    "serialHex": hex::encode(&r.serial_bytes),
                    "subjectDn": r.subject_dn,
                    "spkiSha256Hex": hex::encode(*r.spki_sha256),
                    "loggedAtHeight": r.logged_at_height,
                    "updatedAtHeight": r.updated_at_height,
                    "expiresAtHeight": r.expires_at_height,
                    "status": match r.status {
                        CertLifecycleStatus::PendingIssuance { call_id } => json!({"pending": call_id}),
                        CertLifecycleStatus::CanceledIssuance { call_id, reason_code } => json!({"canceled":call_id,"reason":reason_code}),
                        CertLifecycleStatus::Active => json!("active"),
                        CertLifecycleStatus::Revoked { reason_code } => json!({"revoked": reason_code}),
                    },
                    "revocationDateUtc": st.chain.cert_registry.revocation_dates.get(k),
                })
            })
            .collect();
        json!({
            "blockHeight": st.chain.height,
            "smtRootHex": hex::encode(st.chain.cert_registry.root()),
            "mtcWindowId": st.mtc_window_id,
            "recordCount": entries.len(),
            "records": entries,
        })
    };
    write_wire_response(stream, fmt, 200, "OK", &[], &payload);
}

pub(in crate::acme_server) fn faucet(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    if !shared_state.lock().unwrap().config.devnet_faucet_enabled {
        write_wire_error(
            stream,
            resp_fmt,
            403,
            "Forbidden",
            &[],
            &ApiError::new("devnet faucet is disabled on this node"),
        );
        return;
    }
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let freq: FaucetHttpRequest = match req_fmt.decode(&req.body) {
        Ok(f) => f,
        Err(e) => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                &[],
                &ApiError::new(format!("invalid faucet payload: {e}")),
            );
            return;
        }
    };
    let acct_id = match parse_account_id_str(&freq.account_id) {
        Ok(id) => id,
        Err(e) => {
            write_wire_error(stream, resp_fmt, 400, "Bad Request", &[], &ApiError::new(e));
            return;
        }
    };
    let derivation_nonce: u128 = match freq.derivation_nonce.as_deref() {
        Some(ns) => match parse_u128_nonce_str(ns) {
            Ok(n) => n,
            Err(e) => {
                write_wire_error(stream, resp_fmt, 400, "Bad Request", &[], &ApiError::new(e));
                return;
            }
        },
        None => 0,
    };
    let opening = match (
        &freq.cred_id,
        &freq.alg,
        &freq.public_key,
        &freq.pop,
    ) {
        (Some(cid), Some(alg_s), Some(pk_bytes), Some(pop_bytes)) => {
            let alg = match alg_s.as_str() {
                "ML-DSA-65" | "-49" | "mldsa65" => CosePasskeyAlg::MlDsa65PostQuantum,
                "ES256" | "-7" | "es256" => CosePasskeyAlg::Es256Classical,
                _ => {
                    write_wire_error(
                        stream,
                        resp_fmt,
                        400,
                        "Bad Request",
                        &[],
                        &ApiError::new("alg must be ML-DSA-65 or ES256"),
                    );
                    return;
                }
            };
            Some(FaucetAccountOpening {
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cid.clone(),
                    alg,
                    public_key_bytes: pk_bytes.clone(),
                },
                derivation_nonce,
                pq_lock: freq.pq_lock,
                pop_cose_sign1: pop_bytes.clone(),
            })
        }
        _ => None,
    };
    let mut st = shared_state.lock().unwrap();
    let res = st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: acct_id,
            note: "devnet-faucet".into(),
            ops: vec![SystemOp::FaucetCredit {
                account: acct_id,
                opening,
                add_bond_urta: freq.add_bond_urta,
                add_liquid_urta: freq.add_liquid_urta,
                add_gas: freq.add_gas,
            }],
            ..Default::default()
        },
    );
    match res {
        Ok(_) => {
            st.sync_block_header_snapshot();
            st.persist_snapshot();
            let resp = build_chain_account_view(&st.chain, &acct_id).unwrap();
            drop(st);
            write_wire_response(stream, resp_fmt, 200, "OK", &[], &resp);
        }
        Err(e) => {
            drop(st);
            write_wire_error(stream, resp_fmt, 400, "Bad Request", &[], &ApiError::new(e));
        }
    }
}

fn assemble_registered_mtc(st: &AcmeGatewayState, id: &str) -> Option<Vec<u8>> {
    let meta = st.issued_mtc_certs.get(id)?;
    let log = st
        .chain
        .cert_registry
        .mtc_logs
        .log(meta.track, meta.log_number)?;
    let MtcLogEntryPayload::TbsCertEntry(tbs) = log.get_entry(meta.index).ok()?.payload else {
        return None;
    };
    let cp = log.find_covering_checkpoint_for_index(meta.index)?;
    let (cov, sigs) = cp.covering_for_index(meta.index)?;
    let proof = log
        .build_inclusion_proof(cov.start, cov.end, meta.index)
        .ok()?;
    assemble_standalone_mtc_x509_der(
        &tbs,
        Vec::new(),
        meta.log_number,
        meta.index,
        &meta.spki_der,
        cov.start,
        cov.end,
        proof,
        sigs.to_vec(),
    )
    .ok()
}

pub(in crate::acme_server) fn submit(
    stream: &mut ResponseBuf,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let Some(resp_fmt) = negotiate_or_406(stream, req) else {
        return;
    };
    let Some(req_fmt) = request_wire_or_415(stream, req, resp_fmt) else {
        return;
    };
    let is_cbor = req_fmt == WireFormat::Cbor;
    let tx: SignedPasskeyTx = match req_fmt.decode(&req.body) {
        Ok(t) => t,
        Err(e) => {
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                &[],
                &ApiError::new(e),
            );
            return;
        }
    };
    let tx_sender = tx.sender;
    let tx_nonce = tx.nonce;
    let tx_id = tx.split_witness().0.tx_id();
    let mut st = shared_state.lock().unwrap();
    let mut revoked_serials: Vec<Vec<u8>> = match &tx.payload {
        SystemPrimitivePayload::RevokeCert { serial_be, .. } => vec![serial_be.to_vec()],
        SystemPrimitivePayload::RegisterMtcCert { identity_uri, .. } => st
            .chain
            .identity_registry
            .get(identity_uri)
            .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
            .map(|r| vec![r.serial_bytes.to_vec()])
            .unwrap_or_default(),
        SystemPrimitivePayload::RequestThresholdX509Cert { uri_sans, .. } => uri_sans
            .iter()
            .filter_map(|uri| {
                st.chain
                    .identity_registry
                    .get(uri)
                    .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                    .map(|r| r.serial_bytes.to_vec())
            })
            .collect(),
        _ => Vec::new(),
    };
    let is_explicit_revoke = matches!(&tx.payload, SystemPrimitivePayload::RevokeCert { .. });
    let onchain_mtc_registration = match &tx.payload {
        SystemPrimitivePayload::RegisterMtcCert {
            root_track,
            spki_der,
            ..
        } => {
            let mtc_track = match root_track {
                crate::pki_chain::RootTrack::PublicCqrpCompliant => MtcCaTrack::TrackAPublicWebPki,
                crate::pki_chain::RootTrack::SovereignNative => MtcCaTrack::TrackBSovereignAgent,
            };
            let cur_log = st.chain.cert_registry.mtc_logs.current_log(mtc_track);
            Some((
                tx.sender,
                mtc_track,
                cur_log.log_number,
                cur_log.tree_size(),
                spki_der.clone(),
            ))
        }
        _ => None,
    };
    match st
        .chain
        .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![tx])
    {
        Ok(blk) => {
            st.certify_smt_root(blk.height, blk.state_root);
            st.sync_block_header_snapshot();
            // The log only retains the SPKI hash. Include the full key in the same WAL
            // frame as the registration, before releasing the lock for mirror I/O.
            let mut registered_leaf = None;
            if let Some((owner, track, log_number, index, spki)) = onchain_mtc_registration {
                st.sync_mtc_http_view();
                let cert_id = spki.map(|raw_spki| {
                    let serial_u64 = encode_mtc_serial(log_number, index)
                        .expect("the finalized registration assigned this serial");
                    let cert_id = format!("onchain-{serial_u64:016x}");
                    let key = leaf_or_mtc_cert_smt_key(
                        &st.chain.ica_ski,
                        RTA_DEFAULT_PEN,
                        &serial_u64.to_be_bytes(),
                    );
                    let not_after_unix = st.chain.cert_registry.records[&key].expires_at_unix_secs;
                    st.issued_mtc_certs.insert(
                        cert_id.clone(),
                        IssuedMtcCertMeta {
                            cert_id: cert_id.clone(),
                            track,
                            log_number,
                            index,
                            serial_u64,
                            tbs_entry_der: ByteBuf::new(),
                            spki_der: raw_spki,
                            standalone_cert_der: ByteBuf::new(),
                            issued_unix: blk.timestamp_unix_ms / 1_000,
                            not_after_unix,
                            subject_pk: ByteBuf::new(),
                        },
                    );
                    st.cert_id_to_account.insert(cert_id.clone(), owner);
                    st.mark_wal_mtc_cert(&cert_id);
                    st.mark_wal_cert_owner(&cert_id);
                    cert_id
                });
                registered_leaf = Some((
                    CheckpointFor::LeafIndex {
                        track,
                        log_number,
                        index,
                    },
                    cert_id,
                ));
            }
            for serial_be in revoked_serials.drain(..) {
                st.note_revoked_cert_serial(&serial_be);
                if let Some(ari_id) = st.cert_ari_by_serial.get(&serial_be).cloned() {
                    if let Some(meta) = st.cert_ari_by_id.get_mut(&ari_id) {
                        meta.revoked = true;
                    }
                    st.mark_wal_ari(&ari_id);
                }
                if is_explicit_revoke {
                    let rev_utc = format_x509_time_from_unix(blk.timestamp_unix_ms / 1_000);
                    if let Err(e) = st.rebuild_and_sign_crl(&rev_utc) {
                        st.crl_this_update_unix = 0; // force retry on next GET /pki/crl.pem
                        eprintln!(
                            "[rta-core] WARNING: ICA CRL refresh after on-chain RevokeCert failed: {}",
                            e
                        );
                    }
                    st.metrics_certs_revoked += 1;
                }
            }
            if let Err(persist_err) = st.try_persist_snapshot() {
                drop(st);
                write_wire_error(
                    stream,
                    resp_fmt,
                    503,
                    "Service Unavailable",
                    &[],
                    &ApiError::new(format!("PERSISTENCE_FAILED: {persist_err}")),
                );
                return;
            }
            if let Some((target, registered_cert)) = registered_leaf {
                let (guard, ready) = ensure_checkpoint(shared_state, st, target, unix_now_secs());
                st = guard;
                if ready.is_ok() {
                    if let Some(id) = registered_cert {
                        if let Some(der) = assemble_registered_mtc(&st, &id) {
                            st.issued_mtc_certs
                                .get_mut(&id)
                                .unwrap()
                                .standalone_cert_der = der.into();
                            st.mark_wal_mtc_cert(&id);
                        }
                    }
                    st.persist_snapshot();
                }
            }
            let summary = blk.to_summary(if is_cbor {
                "rpc-tx-cbor"
            } else {
                "rpc-tx-json"
            });
            drop(st);
            let resp = AdmissionResponse {
                accepted: true,
                status: Some("finalized".to_string()),
                tx_id: Some(ByteArray::new(tx_id)),
                sender: Some(tx_sender),
                nonce: Some(tx_nonce),
                block: Some(summary),
                ..Default::default()
            };
            write_wire_response(stream, resp_fmt, 200, "OK", &[], &resp);
        }
        Err(e) => {
            drop(st);
            write_wire_error(
                stream,
                resp_fmt,
                400,
                "Bad Request",
                &[],
                &ApiError::with_status(e, "rejected"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split_http_response(raw: &[u8]) -> (String, &[u8]) {
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let head = String::from_utf8(raw[..sep].to_vec()).unwrap();
        (head, &raw[sep + 4..])
    }

    #[test]
    fn disabled_faucet_rejects_with_403_before_parsing_request_body() {
        let (_addr, shared) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
        shared.lock().unwrap().config.devnet_faucet_enabled = false;

        for (accept, content_type, expected_fmt) in [
            (None, None, WireFormat::Json),
            (Some("application/cbor"), Some("text/plain"), WireFormat::Cbor),
        ] {
            let mut headers = BTreeMap::new();
            if let Some(a) = accept {
                headers.insert("accept".into(), a.into());
            }
            if let Some(ct) = content_type {
                headers.insert("content-type".into(), ct.into());
            }
            let req = HttpRequest {
                method: "POST".into(),
                path: "/chain/faucet".into(),
                is_http11: true,
                query: BTreeMap::new(),
                headers,
                body: b"not-valid-json-or-cbor".to_vec(),
            };
            let mut resp = ResponseBuf::default();
            faucet(&mut resp, &req, &shared);
            let (head, body) = split_http_response(resp.as_bytes());
            assert!(head.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{head}");
            assert!(
                head.contains(&format!("Content-Type: {}\r\n", expected_fmt.content_type())),
                "{head}"
            );
            let err: ApiError = expected_fmt.decode(body).unwrap();
            assert_eq!(err.error, "devnet faucet is disabled on this node");
        }

        // Unacceptable Accept header still returns 406.
        let mut headers = BTreeMap::new();
        headers.insert("accept".into(), "text/plain".into());
        let req = HttpRequest {
            method: "POST".into(),
            path: "/chain/faucet".into(),
            is_http11: true,
            query: BTreeMap::new(),
            headers,
            body: Vec::new(),
        };
        let mut resp = ResponseBuf::default();
        faucet(&mut resp, &req, &shared);
        let (head, _) = split_http_response(resp.as_bytes());
        assert!(head.starts_with("HTTP/1.1 406 Not Acceptable\r\n"), "{head}");
    }
}
