use super::*;

pub(super) fn status(base_url: &str) -> Result<(), String> {
    let cs = http_request(
        "GET",
        &format!("{}/chain/status", base_url),
        None,
        None,
        &[],
    )?;
    let ps = http_request("GET", &format!("{}/pki/status", base_url), None, None, &[])?;
    let cv: Value = serde_json::from_slice(&cs.body).unwrap_or(json!({}));
    let pv: Value = serde_json::from_slice(&ps.body).unwrap_or(json!({}));
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "chain": cv,
            "p2pOnlineNodes": pv["onlineP2pNodes"],
            "activeCertificates": pv["activeCertificates"],
            "revokedCertificates": pv["revokedCertificates"],
            "autoReplenishEnabled": pv["autoReplenishEnabled"],
        }))
        .unwrap()
    );
    Ok(())
}

pub(super) fn faucet(args: &[String], base_url: &str) -> Result<(), String> {
    let key_path = get_opt(args, "--key").ok_or("faucet requires --key <key.json>")?;
    let kf = KeyFile::load(&key_path)?;
    let liquid = parse_qtn_to_uqtn(&get_opt(args, "--liquid").unwrap_or_else(|| "100".into()))?;
    let bond = parse_qtn_to_uqtn(&get_opt(args, "--bond").unwrap_or_else(|| "20".into()))?;
    let add_gas: u64 = get_opt(args, "--gas")
        .unwrap_or_else(|| "0".into())
        .parse()
        .map_err(|_| "invalid --gas integer")?;
    let pq_lock = has_flag(args, "--pq-lock");
    let st_r = http_request(
        "GET",
        &format!("{}/chain/status", base_url),
        None,
        None,
        &[],
    )?;
    let st_v: Value = serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
    let chain_id = st_v["chainId"]
        .as_str()
        .unwrap_or(DEFAULT_CHAIN_ID)
        .to_string();
    // Mandatory COSE_Sign1 Proof-of-Possession (only consulted when opening a NEW account;
    // existing accounts are topped up and their credentials are never modified).
    let pop = kf.sign_registration_pop(&chain_id, pq_lock)?;
    let body = serde_json::to_vec(&json!({
        "account_id": kf.account_id,
        "derivation_nonce": kf.derivation_nonce,
        "cred_id": kf.cred_id,
        "alg": kf.alg,
        "public_key_hex": kf.public_key_hex,
        "pop_hex": hex::encode(pop),
        "pq_lock": pq_lock,
        "add_bond_uqtn": bond,
        "add_liquid_uqtn": liquid,
        "add_gas": add_gas,
    }))
    .unwrap();
    let r = http_request(
        "POST",
        &format!("{}/chain/faucet", base_url),
        Some("application/json"),
        None,
        &body,
    )?;
    println!("{}", String::from_utf8_lossy(&r.body));
    if r.status != 200 {
        return Err(format!("faucet error HTTP {}", r.status));
    }
    Ok(())
}

pub(super) fn account(args: &[String], base_url: &str) -> Result<(), String> {
    let id_str = if let Some(kp) = get_opt(args, "--key") {
        KeyFile::load(&kp)?.account_id.clone()
    } else if let Some(id) = get_opt(args, "--id") {
        parse_account_id(&id)?.to_base64url()
    } else {
        return Err("account requires --key <key.json> or --id <22-b64url>".into());
    };
    let r = http_request(
        "GET",
        &format!("{}/chain/account/{}", base_url, id_str),
        None,
        None,
        &[],
    )?;
    println!("{}", String::from_utf8_lossy(&r.body));
    if r.status != 200 {
        return Err(format!("account lookup failed HTTP {}", r.status));
    }
    Ok(())
}

pub(super) fn blocks(args: &[String], base_url: &str) -> Result<(), String> {
    let from = get_opt(args, "--from").unwrap_or_else(|| "0".into());
    let limit = get_opt(args, "--limit").unwrap_or_else(|| "20".into());
    let r = http_request(
        "GET",
        &format!("{}/chain/blocks?from={}&limit={}", base_url, from, limit),
        None,
        None,
        &[],
    )?;
    println!("{}", String::from_utf8_lossy(&r.body));
    Ok(())
}

pub(super) fn audit_smt(base_url: &str) -> Result<(), String> {
    let r = http_request(
        "GET",
        &format!("{}/chain/audit/smt", base_url),
        None,
        None,
        &[],
    )?;
    println!("{}", String::from_utf8_lossy(&r.body));
    Ok(())
}

pub(super) fn reserve_votes(base_url: &str) -> Result<(), String> {
    let r = http_request(
        "GET",
        &format!("{}/chain/reserve-votes", base_url),
        None,
        None,
        &[],
    )?;
    println!("{}", String::from_utf8_lossy(&r.body));
    if r.status != 200 {
        return Err(format!("reserve-votes failed HTTP {}", r.status));
    }
    Ok(())
}

pub(super) fn tx(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args.get(1).ok_or("tx requires a subcommand (see --help)")?;
    let kp = get_opt(args, "--key").ok_or("tx requires --key <key.json>")?;
    let kf = KeyFile::load(&kp)?;
    let use_cbor = has_flag(args, "--cbor")
        || matches!(sub.as_str(), "replenish-vetkd" | "submit-vetkd-dispute");
    let (chain_id, nonce) = fetch_next_nonce(base_url, &kf.account_id)?;
    let payload = match sub.as_str() {
        "replenish-vetkd" => {
            let file = get_opt_checked(args, "--cbor-file")?.ok_or("expected --cbor-file")?;
            let raw = fs::read(file).map_err(|e| e.to_string())?;
            let payload: SystemPrimitivePayload =
                cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
            if !matches!(
                payload,
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
            ) || cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())? != raw
            {
                return Err("expected canonical ReplenishVetKdPerturbationPool".into());
            }
            payload
        }
        "submit-vetkd-dispute" => {
            let file = get_opt_checked(args, "--cbor-file")?.ok_or("expected --cbor-file")?;
            let raw = fs::read(file).map_err(|e| e.to_string())?;
            let payload: SystemPrimitivePayload =
                cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
            if !matches!(
                payload,
                SystemPrimitivePayload::SubmitVetKdDisputeProof { .. }
            ) || cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())? != raw
            {
                return Err("expected canonical SubmitVetKdDisputeProof".into());
            }
            payload
        }
        "burn-gas" => {
            let gas_amount: u64 = get_opt(args, "--gas")
                .ok_or("burn-gas requires --gas <UNITS>")?
                .parse()
                .map_err(|_| "invalid --gas integer")?;
            let recipient = match get_opt(args, "--to") {
                Some(r) => parse_account_id(&r)?,
                None => kf.account_id()?,
            };
            let max_burn_uqtn = if let Some(m) = get_opt(args, "--max-qtn") {
                parse_qtn_to_uqtn(&m)?
            } else {
                let slippage_bps: u64 = get_opt(args, "--slippage-bps")
                    .unwrap_or_else(|| "1250".into())
                    .parse()
                    .map_err(|_| "invalid --slippage-bps integer")?;
                let st_r = http_request(
                    "GET",
                    &format!("{}/chain/status", base_url),
                    None,
                    None,
                    &[],
                )?;
                let st_v: Value = serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
                let rate = st_v["gas"]["nextBlockMintRateUqtn"]
                    .as_u64()
                    .or_else(|| st_v["gas"]["mintRateUqtn"].as_u64())
                    .ok_or("missing gas.nextBlockMintRateUqtn in /chain/status")?;
                let ac_r = http_request(
                    "GET",
                    &format!("{}/chain/account/{}", base_url, kf.account_id),
                    None,
                    None,
                    &[],
                )?;
                let ac_v: Value = serde_json::from_slice(&ac_r.body).map_err(|e| e.to_string())?;
                let cur_gas = ac_v["totalGas"].as_u64().unwrap_or(0);
                let total_units = if cur_gas >= 1 {
                    gas_amount
                } else {
                    gas_amount.checked_add(1).ok_or("gas_amount overflow")?
                };
                let base = (total_units as u128)
                    .checked_mul(rate as u128)
                    .ok_or("gas quote overflow")?;
                let with_slip = base
                    .saturating_mul(10_000u128 + slippage_bps as u128)
                    .div_ceil(10_000u128);
                u64::try_from(with_slip).map_err(|_| "max_burn_uqtn overflow")?
            };
            SystemPrimitivePayload::BurnQtnForGas {
                recipient,
                gas_amount,
                max_burn_uqtn,
            }
        }
        "transfer-gas" => SystemPrimitivePayload::TransferGas {
            to: parse_account_id(&get_opt(args, "--to").ok_or("transfer-gas requires --to")?)?,
            amount: get_opt(args, "--gas")
                .ok_or("transfer-gas requires --gas <UNITS>")?
                .parse()
                .map_err(|_| "invalid --gas integer")?,
        },
        "set-reserve-rate" => SystemPrimitivePayload::SetReserveGasRateVote {
            reserve_rate_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--rate").ok_or("set-reserve-rate requires --rate <QTN>")?,
            )?,
        },
        "transfer" => SystemPrimitivePayload::TransferQtn {
            to: parse_account_id(&get_opt(args, "--to").ok_or("transfer requires --to")?)?,
            amount_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--amount").ok_or("transfer requires --amount")?,
            )?,
        },
        "bond-l2" | "unbond-l2" | "redelegate" => stake::action(sub, args)?,
        "bond" => SystemPrimitivePayload::BondStake {
            amount_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--amount").ok_or("bond requires --amount")?,
            )?,
        },
        "unbond" => SystemPrimitivePayload::InitiateUnbond {
            amount_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--amount").ok_or("unbond requires --amount")?,
            )?,
        },
        "claim" => SystemPrimitivePayload::ClaimUnbonded,
        "claim-rewards" => SystemPrimitivePayload::ClaimStakingRewards,
        "delegate" => SystemPrimitivePayload::DelegateStake {
            validator_account: parse_account_id(
                &get_opt(args, "--validator").ok_or("delegate requires --validator")?,
            )?,
            amount_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--amount").ok_or("delegate requires --amount")?,
            )?,
        },
        "undelegate" => SystemPrimitivePayload::UndelegateStake {
            validator_account: parse_account_id(
                &get_opt(args, "--validator").ok_or("undelegate requires --validator")?,
            )?,
            amount_uqtn: parse_qtn_to_uqtn(
                &get_opt(args, "--amount").ok_or("undelegate requires --amount")?,
            )?,
        },
        "add-key" => {
            let nk =
                KeyFile::load(&get_opt(args, "--new-key").ok_or("add-key requires --new-key")?)?;
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: nk.to_credential()?,
                enable_pq_lock: has_flag(args, "--enable-pq-lock"),
            }
        }
        "revoke-key" => SystemPrimitivePayload::RevokePasskey {
            cred_id: get_opt(args, "--cred-id").ok_or("revoke-key requires --cred-id")?,
        },
        "set-guardian" => {
            let g = get_opt(args, "--guardian").ok_or("set-guardian requires --guardian")?;
            let guardian_account = if g == "none" {
                None
            } else {
                Some(parse_account_id(&g)?)
            };
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account,
                guardian_policy_ref: None,
            }
        }
        "register-account" => {
            let nk = KeyFile::load(
                &get_opt(args, "--new-key").ok_or("register-account requires --new-key")?,
            )?;
            let bond = parse_qtn_to_uqtn(&get_opt(args, "--bond").unwrap_or_else(|| "0".into()))?;
            let liq = parse_qtn_to_uqtn(&get_opt(args, "--liquid").unwrap_or_else(|| "0".into()))?;
            let pq_lock = has_flag(args, "--pq-lock");
            let initial_pop = nk.sign_registration_pop(&chain_id, pq_lock)?;
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: nk.account_id()?,
                initial_cred: nk.to_credential()?,
                derivation_nonce: nk.derivation_nonce()?,
                initial_pop: initial_pop.into(),
                pq_lock,
                initial_bond_uqtn: bond,
                initial_liquid_uqtn: liq,
            }
        }
        other => return Err(format!("unknown tx subcommand '{}'", other)),
    };
    submit_signed_tx(base_url, &chain_id, nonce, &kf, payload, use_cbor)?;
    Ok(())
}
