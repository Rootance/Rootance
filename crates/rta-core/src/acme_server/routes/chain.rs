use super::*;

pub(in crate::acme_server) fn status(
    stream: &mut TcpStream,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let c = &st.chain;
    let vote_median = c.current_reserve_vote_median_uqtn();
    let next_reserve = c.gas_rate.next_epoch_reserve_rate(vote_median);
    let active_slot = if c.genesis_unix_ms > 0 {
        crate::clock::wall_slot(
            c.genesis_unix_ms,
            unix_now_ms().max(c.last_block_timestamp_ms),
        )
    } else {
        c.height.saturating_add(1)
    };
    let next_window_slot = (c.gas_rate.window_index + 1).saturating_mul(GAS_RATE_WINDOW_BLOCKS);
    let gas_json = json!({
        "mintRateUqtn": c.gas_rate.mint_rate_uqtn,
        "nextBlockMintRateUqtn": c.next_block_gas_mint_rate_uqtn(),
        "quotedAtSlot": active_slot,
        "projectedNextWindowRateUqtn": c.gas_rate.next_window_rate(c.liquid_gas_supply()),
        "reserveRateUqtn": c.gas_rate.reserve_rate_uqtn,
        "currentVoteMedianUqtn": vote_median,
        "projectedNextReserveRateUqtn": next_reserve,
        "reserveEpoch": c.gas_rate.reserve_epoch,
        "nextReserveEpochSlot": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
        "nextReserveEpochHeight": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
        "reserveVoteCount": c.reserve_rate_votes.len(),
        "minMintRateUqtn": MIN_GAS_MINT_RATE_UQTN,
        "maxMintRateUqtn": MAX_GAS_MINT_RATE_UQTN,
        "windowIndex": c.gas_rate.window_index,
        "windowBlocks": GAS_RATE_WINDOW_BLOCKS,
        "nextWindowSlot": next_window_slot,
        "nextWindowHeight": next_window_slot,
        "targetGasPerWindow": c.gas_rate.target_gas_per_window,
        "maxMintPerWindow": c.gas_rate.max_mint_per_window(),
        "remainingMintCapacity": c.gas_rate.remaining_mint_capacity(),
        "windowGasMinted": c.gas_rate.window_gas_minted,
        "windowGasConsumed": c.gas_rate.window_gas_consumed,
        "overhangBufferGas": c.gas_rate.overhang_buffer_gas(),
        "overhangPressureGas": c.gas_rate.overhang_pressure_gas(c.liquid_gas_supply()),
        "overhangBrakeActive": c.liquid_gas_supply() > c.gas_rate.overhang_buffer_gas(),
        "totalGasSupply": c.total_gas_supply,
        "liquidGasSupply": c.liquid_gas_supply(),
        "lockedGovernanceGasSupply": c.qvsp_economics().map_or(0, |q| q.locked_governance_gas_supply),
        "lockedStorageGasSupply": c.qvsp_economics().map_or(0, |q| q.locked_storage_gas_supply),
        "cumulativeGasMinted": c.cumulative_gas_minted,
        "cumulativeGasConsumed": c.cumulative_gas_consumed,
        "maxBlockGas": MAX_BLOCK_GAS,
        "costs": {
            "lightState": GAS_COST_LIGHT_STATE,
            "submitBeaconSeed": crate::chain_kernel::GAS_COST_BEACON_SEED,
            "mtcShortlived": GAS_COST_MTC_SHORTLIVED,
            "mtcEntry": GAS_COST_MTC_ENTRY,
            "revocation": GAS_COST_REVOCATION,
            "pqVetkd": GAS_COST_PQ_VETKD,
            "thresholdX509Shortlived": GAS_COST_THRESHOLD_X509_SHORTLIVED,
            "thresholdX509": GAS_COST_THRESHOLD_X509,
        },
    });
    let emission_json = json!({
        "baseBlockRewardUqtn": block_base_emission_uqtn(active_slot),
        "baseEmissionPerSlotUqtn": block_base_emission_uqtn(active_slot),
        "burnRecycledPerBlockUqtn": c.emission_ema.per_block_recycle_uqtn(),
        "initialBlockRewardUqtn": INITIAL_BLOCK_REWARD_UQTN,
        "tailBlockRewardUqtn": TAIL_BLOCK_REWARD_UQTN,
        "decayStepBlocks": EMISSION_DECAY_STEP_BLOCKS,
        "burnRecycleBps": BURN_RECYCLE_BPS,
        "emaDailyBurnedUqtn": c.emission_ema.ema_daily_burned_uqtn,
        "epochBurnedUqtn": c.emission_ema.epoch_burned_uqtn,
        "poolSharesBps": {
            "validator": POOL_SHARE_VALIDATOR_BPS,
            "signer": POOL_SHARE_SIGNER_BPS,
            "archive": POOL_SHARE_ARCHIVE_BPS,
            "treasury": POOL_SHARE_TREASURY_BPS,
            "insurance": POOL_SHARE_INSURANCE_BPS,
        },
        "treasuryMaxBps": TREASURY_POOL_MAX_BPS,
        "insuranceCapBps": INSURANCE_POOL_CAP_BPS,
    });
    let (pending_v, pending_s) = c.staking_rewards.pending_totals();
    let pools_json = json!({
        "validatorPoolAccount": c.validator_pool_account,
        "validatorPoolUqtn": c.accounts.get(&c.validator_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
        "validatorRewardsPendingUqtn": pending_v,
        "validatorRewardsCarryUqtn": c.staking_rewards.validator_carry_uqtn,
        "signerRewardsPendingUqtn": pending_s,
        "signerRewardsCarryUqtn": c.staking_rewards.signer_carry_uqtn,
        "signerPoolAccount": c.signer_pool_account,
        "signerPoolUqtn": c.accounts.get(&c.signer_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
        "archivePoolAccount": c.archive_pool_account,
        "archivePoolUqtn": c.accounts.get(&c.archive_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
        "insurancePoolAccount": c.insurance_pool_account,
        "insurancePoolUqtn": c.accounts.get(&c.insurance_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
        "insurancePoolCapUqtn": c.insurance_pool_cap_uqtn(),
        "treasuryPoolAccount": c.treasury_pool_account,
        "treasuryPoolUqtn": c.accounts.get(&c.treasury_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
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
    let body = serde_json::to_vec_pretty(&json!({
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
        "totalSupplyUqtn": c.total_liquid_and_locked_supply_uqtn,
        "cumulativeBurnedUqtn": c.cumulative_burned_uqtn,
        "cumulativeSlashedUqtn": c.cumulative_slashed_uqtn,
        "totalActiveStakeUqtn": c.total_active_stake_uqtn(),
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
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn reserve_votes(
    stream: &mut TcpStream,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let st = shared_state.lock().unwrap();
    let c = &st.chain;
    let vote_median = c.current_reserve_vote_median_uqtn();
    let next_reserve = c.gas_rate.next_epoch_reserve_rate(vote_median);
    let votes: Vec<Value> = c
        .reserve_rate_votes
        .iter()
        .map(|(validator, &vote_uqtn)| {
            json!({
                "validator": validator,
                "voteUqtn": vote_uqtn,
                "effectiveStakeUqtn": c.effective_validator_stake_uqtn(validator),
            })
        })
        .collect();
    let body = serde_json::to_vec_pretty(&json!({
        "reserveRateUqtn": c.gas_rate.reserve_rate_uqtn,
        "reserveEpoch": c.gas_rate.reserve_epoch,
        "nextReserveEpochHeight": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
        "currentVoteMedianUqtn": vote_median,
        "projectedNextReserveRateUqtn": next_reserve,
        "minMintRateUqtn": MIN_GAS_MINT_RATE_UQTN,
        "maxMintRateUqtn": MAX_GAS_MINT_RATE_UQTN,
        "voteCount": votes.len(),
        "votes": votes,
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn app(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    use crate::qvsp::{AppAnchor, AppProof, AppQuery};
    let cbor = wants_cbor(req);
    let result = (|| -> Result<Vec<u8>, (u16, String)> {
        let keys = AppQuery::proof_keys(&req.path["/chain/app/".len()..]).map_err(|e| (400, e))?;
        // Capture the same immutable finalized index for all three paths.
        let idx = shared_state.lock().unwrap().get_or_build_v8_proof_index()?;
        let anchor = AppAnchor::Standalone {
            block_json: serde_json::to_vec(&idx.block_json)
                .map_err(|e| (500, e.to_string()))?
                .into(),
            public_key: hex::decode(&idx.pk_cbor_hex)
                .map_err(|e| (500, e.to_string()))?
                .into(),
            signature: hex::decode(&idx.sig_cbor_hex)
                .map_err(|e| (500, e.to_string()))?
                .into(),
        };
        let mut paths = Vec::with_capacity(keys.len());
        for key in keys {
            let proof = crate::state_delta::prove_standalone_v8_state_key(&idx.kv_map, &key);
            paths.push(
                cbor2::to_canonical_vec(&proof)
                    .map_err(|e| (500, e.to_string()))?
                    .into(),
            );
        }
        AppProof { anchor, paths }
            .response(cbor)
            .map_err(|e| (500, e))
    })();
    match result {
        Ok(bytes) => write_http_response(
            stream,
            200,
            "OK",
            if cbor {
                "application/cbor"
            } else {
                "application/json"
            },
            &[],
            &bytes,
        ),
        Err((code, e)) => write_http_response(
            stream,
            code,
            match code {
                400 => "Bad Request",
                409 => "Conflict",
                _ => "Internal Server Error",
            },
            "application/json",
            &[],
            json!({"error":e}).to_string().as_bytes(),
        ),
    }
}

pub(in crate::acme_server) fn state_proof(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let key_hex = req.path.strip_prefix("/chain/state/proof/").unwrap_or("");
    let (code, body) = match hex::decode(key_hex)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    {
        None => (
            400,
            json!({ "error": "state_key must be 32 bytes (64 hex chars)" }),
        ),
        Some(state_key) => {
            let idx_res = shared_state.lock().unwrap().get_or_build_v8_proof_index();
            match idx_res.and_then(|idx| state_proof_json_from_index(&idx, &state_key)) {
                Ok(v) => (200, v),
                Err((c, e)) => (c, json!({ "error": e })),
            }
        }
    };
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    write_http_response(stream, code, reason, "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn account_proof(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let raw_id = req
        .path
        .strip_prefix("/chain/account/")
        .and_then(|r| r.strip_suffix("/proof"))
        .unwrap_or("");
    let st = shared_state.lock().unwrap();
    let (code, body) = match parse_account_id_str(raw_id) {
        Err(e) => (400, json!({ "error": e })),
        Ok(id) => match account_proof_json(&st.chain, &id) {
            Ok(v) => (200, v),
            Err((c, e)) => (c, json!({ "error": e })),
        },
    };
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Conflict",
    };
    let bytes = serde_json::to_vec_pretty(&body).unwrap();
    write_http_response(stream, code, reason, "application/json", &[], &bytes);
}

pub(in crate::acme_server) fn account(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let raw_id = req.path.strip_prefix("/chain/account/").unwrap_or("");
    let acct_id = match parse_account_id_str(raw_id) {
        Ok(id) => id,
        Err(e) => {
            let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
            write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        }
    };
    let st = shared_state.lock().unwrap();
    match format_chain_account_json(&st.chain, &acct_id) {
        Some(v) => {
            let body = serde_json::to_vec_pretty(&v).unwrap();
            write_http_response(stream, 200, "OK", "application/json", &[], &body);
        }
        None => {
            write_http_response(
                stream,
                404,
                "Not Found",
                "application/json",
                &[],
                br#"{"error":"account not found"}"#,
            );
        }
    }
}

pub(in crate::acme_server) fn blocks(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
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
    let st = shared_state.lock().unwrap();
    let slice: Vec<_> = st
        .chain
        .block_summaries
        .iter()
        .filter(|b| b.height >= from_h)
        .take(limit)
        .cloned()
        .collect();
    let body = serde_json::to_vec_pretty(&json!({
        "chainId": st.chain.chain_id,
        "currentHeight": st.chain.height,
        "count": slice.len(),
        "blocks": slice,
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn block(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let h_str = req.path.strip_prefix("/chain/block/").unwrap_or("");
    let Ok(h) = h_str.parse::<u64>() else {
        write_http_response(stream, 400, "Bad Request", "text/plain", &[], b"bad height");
        return;
    };
    let st = shared_state.lock().unwrap();
    if let Some(summary) = st.chain.block_summaries.iter().find(|b| b.height == h) {
        let mut v = serde_json::to_value(summary).unwrap();
        // Full body while the block is retained in memory: the audit trail of every gateway
        // system operation and user transaction behind the committed state root.
        if let Some(full) = st.chain.finalized_chain.iter().find(|b| b.height == h) {
            v["body"] = json!({
                "blockEntropyHex": hex::encode(full.block_entropy),
                "systemOps": full.system_ops,
                "gatewayFee": full.gateway_fee,
                "txs": full.txs,
            });
        }
        let body = serde_json::to_vec_pretty(&v).unwrap();
        write_http_response(stream, 200, "OK", "application/json", &[], &body);
    } else {
        write_http_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            &[],
            b"block not found",
        );
    }
}

pub(in crate::acme_server) fn receipt(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let id_str = req.path.strip_prefix("/chain/receipt/").unwrap_or("");
    let Ok(cid) = id_str.parse::<u64>() else {
        write_http_response(
            stream,
            400,
            "Bad Request",
            "text/plain",
            &[],
            b"bad call_id",
        );
        return;
    };
    let st = shared_state.lock().unwrap();
    if let Some(rec) = st.chain.completed_receipts.get(&cid) {
        let body = serde_json::to_vec_pretty(rec).unwrap();
        write_http_response(stream, 200, "OK", "application/json", &[], &body);
    } else {
        write_http_response(
            stream,
            404,
            "Not Found",
            "text/plain",
            &[],
            b"receipt not found",
        );
    }
}

pub(in crate::acme_server) fn audit_smt(
    stream: &mut TcpStream,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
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
    let body = serde_json::to_vec_pretty(&json!({
        "blockHeight": st.chain.height,
        "smtRootHex": hex::encode(st.chain.cert_registry.root()),
        "mtcWindowId": st.mtc_window_id,
        "recordCount": entries.len(),
        "records": entries,
    }))
    .unwrap();
    write_http_response(stream, 200, "OK", "application/json", &[], &body);
}

pub(in crate::acme_server) fn faucet(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let mut st = shared_state.lock().unwrap();
    if !st.config.devnet_faucet_enabled {
        write_http_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            &[],
            br#"{"error":"devnet faucet is disabled on this node"}"#,
        );
        return;
    }
    let Ok(freq) = serde_json::from_slice::<FaucetHttpRequest>(&req.body) else {
        write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            &[],
            br#"{"error":"invalid faucet JSON payload"}"#,
        );
        return;
    };
    let acct_id = match parse_account_id_str(&freq.account_id) {
        Ok(id) => id,
        Err(e) => {
            let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
            write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        }
    };
    let derivation_nonce: u128 = match freq.derivation_nonce.as_deref() {
        Some(ns) => match parse_u128_nonce_str(ns) {
            Ok(n) => n,
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
                return;
            }
        },
        None => 0,
    };
    let opening = match (
        &freq.cred_id,
        &freq.alg,
        &freq.public_key_hex,
        &freq.pop_hex,
    ) {
        (Some(cid), Some(alg_s), Some(pk_hex), Some(pop_hex)) => {
            let (Ok(pk_bytes), Ok(pop_bytes)) = (hex::decode(pk_hex), hex::decode(pop_hex)) else {
                write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    "application/json",
                    &[],
                    br#"{"error":"invalid public_key_hex or pop_hex"}"#,
                );
                return;
            };
            let alg = match alg_s.as_str() {
                "ML-DSA-65" | "-49" | "mldsa65" => CosePasskeyAlg::MlDsa65PostQuantum,
                "ES256" | "-7" | "es256" => CosePasskeyAlg::Es256Classical,
                _ => {
                    write_http_response(
                        stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[],
                        br#"{"error":"alg must be ML-DSA-65 or ES256"}"#,
                    );
                    return;
                }
            };
            Some(FaucetAccountOpening {
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: cid.clone(),
                    alg,
                    public_key_bytes: ByteBuf::from(pk_bytes),
                },
                derivation_nonce,
                pq_lock: freq.pq_lock,
                pop_cose_sign1: ByteBuf::from(pop_bytes),
            })
        }
        _ => None,
    };
    // Recorded as a `FaucetCredit` system operation and sealed in its own block.
    let res = st.chain.settle_gateway_operation(
        GATEWAY_PROPOSER_ACCOUNT,
        GatewayOperation {
            payer_account: acct_id,
            note: "devnet-faucet".into(),
            ops: vec![SystemOp::FaucetCredit {
                account: acct_id,
                opening,
                add_bond_uqtn: freq.add_bond_uqtn,
                add_liquid_uqtn: freq.add_liquid_uqtn,
                add_gas: freq.add_gas,
            }],
            ..Default::default()
        },
    );
    match res {
        Ok(_) => {
            st.sync_block_header_snapshot();
            st.persist_snapshot();
            let resp = format_chain_account_json(&st.chain, &acct_id).unwrap();
            let body = serde_json::to_vec_pretty(&resp).unwrap();
            write_http_response(stream, 200, "OK", "application/json", &[], &body);
        }
        Err(e) => {
            let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
            write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        }
    }
}

pub(in crate::acme_server) fn submit(
    stream: &mut TcpStream,
    req: &HttpRequest,
    shared_state: &Arc<Mutex<AcmeGatewayState>>,
) {
    let is_cbor = req
        .headers
        .get("content-type")
        .is_some_and(|ct| ct.contains("application/cbor"));
    let tx_res: Result<SignedPasskeyTx, String> = if is_cbor {
        cbor2::from_slice(&req.body).map_err(|e| format!("CBOR tx decode error: {}", e))
    } else {
        serde_json::from_slice(&req.body).map_err(|e| format!("JSON tx decode error: {}", e))
    };
    let tx = match tx_res {
        Ok(t) => t,
        Err(e) => {
            let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
            write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        }
    };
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
    let onchain_mtc_registration: Option<(AccountId, MtcCaTrack, u16, u64, Option<Vec<u8>>)> =
        match &tx.payload {
            SystemPrimitivePayload::RegisterMtcCert {
                root_track,
                spki_der,
                ..
            } => {
                let mtc_track = match root_track {
                    crate::pki_chain::RootTrack::PublicCqrpCompliant => {
                        MtcCaTrack::TrackAPublicWebPki
                    }
                    crate::pki_chain::RootTrack::SovereignNative => {
                        MtcCaTrack::TrackBSovereignAgent
                    }
                };
                let cur_log = st.chain.cert_registry.mtc_logs.current_log(mtc_track);
                Some((
                    tx.sender,
                    mtc_track,
                    cur_log.log_number,
                    cur_log.tree_size(),
                    spki_der.as_ref().map(|b| b.to_vec()),
                ))
            }
            _ => None,
        };
    let is_register_mtc = onchain_mtc_registration.is_some();
    match st
        .chain
        .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![tx])
    {
        Ok(blk) => {
            st.certify_smt_root(blk.height, blk.state_root);
            st.sync_block_header_snapshot();
            if is_register_mtc {
                st.sync_mtc_http_view();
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
                let body = serde_json::to_vec_pretty(&json!({
                    "error": format!("PERSISTENCE_FAILED: {persist_err}"),
                }))
                .unwrap();
                write_http_response(
                    stream,
                    503,
                    "Service Unavailable",
                    "application/json",
                    &[],
                    &body,
                );
                return;
            }
            if is_register_mtc {
                let now_unix = unix_now_secs();
                let mut dirty_meta = false;
                for track in [
                    MtcCaTrack::TrackAPublicWebPki,
                    MtcCaTrack::TrackBSovereignAgent,
                ] {
                    let needs = {
                        let log = st.chain.cert_registry.mtc_logs.current_log(track);
                        log.tree_size() > log.latest_checkpoint.as_ref().map_or(0, |c| c.tree_size)
                    };
                    if needs {
                        let (guard, res) = ensure_checkpoint(
                            shared_state,
                            st,
                            CheckpointFor::Landmark(track),
                            now_unix,
                        );
                        st = guard;
                        if res.is_ok() {
                            dirty_meta = true;
                        }
                    }
                }
                if let Some((owner, track, log_no, index, Some(raw_spki))) =
                    onchain_mtc_registration
                {
                    if let Ok(serial_u64) = encode_mtc_serial(log_no, index) {
                        let cert_id = format!("onchain-{:016x}", serial_u64);
                        if let Some(log) = st.chain.cert_registry.mtc_logs.log(track, log_no) {
                            if let Ok(entry) = log.get_entry(index) {
                                if let MtcLogEntryPayload::TbsCertEntry(tbs) = entry.payload {
                                    let na_unix = tbs.validity_unix().map_or(0, |(_, na)| na);
                                    let tbs_der = tbs.to_der_sequence();
                                    let standalone_der = log
                                        .find_covering_checkpoint_for_index(index)
                                        .and_then(|cp| {
                                            let (cov, sigs) = cp.covering_for_index(index)?;
                                            let pf = log
                                                .build_inclusion_proof(cov.start, cov.end, index)
                                                .ok()?;
                                            assemble_standalone_mtc_x509_der(
                                                &tbs,
                                                Vec::new(),
                                                log_no,
                                                index,
                                                &raw_spki,
                                                cov.start,
                                                cov.end,
                                                pf,
                                                sigs.to_vec(),
                                            )
                                            .ok()
                                        })
                                        .unwrap_or_default();
                                    st.issued_mtc_certs.insert(
                                        cert_id.clone(),
                                        IssuedMtcCertMeta {
                                            cert_id: cert_id.clone(),
                                            track,
                                            log_number: log_no,
                                            index,
                                            serial_u64,
                                            tbs_entry_der: ByteBuf::from(tbs_der),
                                            spki_der: ByteBuf::from(raw_spki),
                                            standalone_cert_der: ByteBuf::from(standalone_der),
                                            issued_unix: now_unix,
                                            not_after_unix: na_unix,
                                            subject_pk: ByteBuf::new(),
                                        },
                                    );
                                    st.cert_id_to_account.insert(cert_id.clone(), owner);
                                    st.mark_wal_mtc_cert(&cert_id);
                                    st.mark_wal_cert_owner(&cert_id);
                                    dirty_meta = true;
                                }
                            }
                        }
                    }
                }
                if dirty_meta {
                    let _ = st.try_persist_snapshot();
                }
            }
            let summary = blk.to_summary(if is_cbor {
                "rpc-tx-cbor"
            } else {
                "rpc-tx-json"
            });
            if wants_cbor(req) {
                let cbor = cbor2::to_canonical_vec(&summary).unwrap();
                write_http_response(stream, 200, "OK", "application/cbor", &[], &cbor);
            } else {
                let body = serde_json::to_vec_pretty(&json!({
                    "status": "finalized",
                    "encoding": if is_cbor { "cbor" } else { "json" },
                    "block": summary,
                }))
                .unwrap();
                write_http_response(stream, 200, "OK", "application/json", &[], &body);
            }
        }
        Err(e) => {
            let body = serde_json::to_vec_pretty(&json!({
                "status": "rejected",
                "error": e,
            }))
            .unwrap();
            write_http_response(stream, 400, "Bad Request", "application/json", &[], &body);
        }
    }
}
