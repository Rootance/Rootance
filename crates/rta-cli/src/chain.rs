use super::*;

fn get_view(base_url: &str, path: &str, fmt: WireFormat) -> Result<Vec<u8>, String> {
    let r = http_request(
        "GET",
        &format!("{base_url}{path}"),
        None,
        Some(fmt.content_type()),
        &[],
    )?;
    if r.status != 200 {
        return Err(format!(
            "GET {path} failed HTTP {}: {}",
            r.status,
            format_http_error_body(fmt, &r.body)
        ));
    }
    Ok(r.body)
}

fn status_value(fmt: WireFormat, raw: &[u8]) -> Result<Value, String> {
    // Validator CBOR has integer keys. Standalone status uses the same text keys in both formats.
    if fmt == WireFormat::Cbor {
        if let Ok(view) = fmt.decode::<wire_codec::ValidatorStatusResponse>(raw) {
            return wire_codec::to_json_value(&view);
        }
    }
    fmt.decode(raw)
}

pub(super) fn chain_id(base_url: &str, fmt: WireFormat) -> Result<String, String> {
    let raw = get_view(base_url, "/chain/status", fmt)?;
    let status = status_value(fmt, &raw)?;
    status["chain_id"]
        .as_str()
        .or_else(|| status["chainId"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| "missing chain ID in /chain/status".into())
}

pub(super) fn status(args: &[String], base_url: &str) -> Result<(), String> {
    let out = get_opt_checked(args, "--out")?;
    let fmt = match &out {
        Some(path) => resolve_output_wire_format(args, path)?,
        None => cli_wire_format(args)?,
    };
    let raw = get_view(base_url, "/chain/status", fmt)?;
    let cv = status_value(fmt, &raw)?;
    if let Some(out) = out {
        fs::write(&out, &raw).map_err(|e| format!("write {out}: {e}"))?;
        if fmt == WireFormat::Cbor {
            println!(
                "{}",
                json!({"format": "application/cbor", "bytes": raw.len(), "out": out})
            );
            return Ok(());
        }
    }
    // The stateless gateway may have no PKI upstream.
    let ps = http_request(
        "GET",
        &format!("{base_url}/pki/status"),
        None,
        Some(fmt.content_type()),
        &[],
    )?;
    let pv: Value = if ps.status == 200 {
        fmt.decode(&ps.body)?
    } else {
        Value::Null
    };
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
    let key_path = get_opt(args, "--key").ok_or("faucet requires --key <key.json|cbor>")?;
    let kf = KeyFile::load(&key_path)?;
    let fmt = cli_wire_format(args)?;
    let liquid = parse_rta_to_urta(&get_opt(args, "--liquid").unwrap_or_else(|| "100".into()))?;
    let bond = parse_rta_to_urta(&get_opt(args, "--bond").unwrap_or_else(|| "20".into()))?;
    let add_gas: u64 = get_opt(args, "--gas")
        .unwrap_or_else(|| "0".into())
        .parse()
        .map_err(|_| "invalid --gas integer")?;
    let pq_lock = has_flag(args, "--pq-lock");
    let chain_id = chain_id(base_url, fmt)?;
    // Mandatory COSE_Sign1 Proof-of-Possession (only consulted when opening a NEW account;
    // existing accounts are topped up and their credentials are never modified).
    let pop = kf.sign_registration_pop(&chain_id, pq_lock)?;
    let req_obj = FaucetHttpRequest {
        account_id: kf.account_id.clone(),
        derivation_nonce: Some(kf.derivation_nonce.clone()),
        cred_id: Some(kf.cred_id.clone()),
        alg: Some(kf.alg.clone()),
        public_key: Some(kf.public_key.clone()),
        pq_lock,
        pop: Some(ByteBuf::from(pop)),
        add_bond_urta: bond,
        add_liquid_urta: liquid,
        add_gas,
    };
    let body = fmt.encode(&req_obj)?;
    let ct = fmt.content_type();
    let r = http_request(
        "POST",
        &format!("{}/chain/faucet", base_url),
        Some(ct),
        Some(ct),
        &body,
    )?;
    if r.status != 200 {
        return Err(format!(
            "faucet error HTTP {}: {}",
            r.status,
            format_http_error_body(fmt, &r.body)
        ));
    }
    let view: ChainAccountView = fmt.decode(&r.body)?;
    print_json_pretty(&view)
}

pub(super) fn account(args: &[String], base_url: &str) -> Result<(), String> {
    let id_str = if let Some(kp) = get_opt(args, "--key") {
        KeyFile::load(&kp)?.account_id.clone()
    } else if let Some(id) = get_opt(args, "--id") {
        parse_account_id(&id)?.to_base64url()
    } else {
        return Err("account requires --key <key.json|cbor> or --id <22-b64url>".into());
    };
    let out = get_opt_checked(args, "--out")?;
    let fmt = if let Some(ref p) = out {
        resolve_output_wire_format(args, p)?
    } else {
        cli_wire_format(args)?
    };
    let r = http_request(
        "GET",
        &format!("{}/chain/account/{}", base_url, id_str),
        None,
        Some(fmt.content_type()),
        &[],
    )?;
    if r.status != 200 {
        return Err(format!(
            "account lookup failed HTTP {}: {}",
            r.status,
            format_http_error_body(fmt, &r.body)
        ));
    }
    let view: ChainAccountView = fmt.decode(&r.body)?;
    if let Some(ref p) = out {
        fs::write(p, &r.body).map_err(|e| format!("write {p}: {e}"))?;
    }
    print_json_pretty(&view)
}

pub(super) fn blocks(args: &[String], base_url: &str) -> Result<(), String> {
    let from = get_opt(args, "--from").unwrap_or_else(|| "0".into());
    let limit = get_opt(args, "--limit").unwrap_or_else(|| "20".into());
    let fmt = cli_wire_format(args)?;
    let r = http_request(
        "GET",
        &format!("{}/chain/blocks?from={}&limit={}", base_url, from, limit),
        None,
        Some(fmt.content_type()),
        &[],
    )?;
    if r.status != 200 {
        return Err(format!(
            "blocks lookup failed HTTP {}: {}",
            r.status,
            format_http_error_body(fmt, &r.body)
        ));
    }
    let page: ChainBlocksPage = fmt.decode(&r.body)?;
    print_json_pretty(&page)
}

pub(super) fn audit_smt(args: &[String], base_url: &str) -> Result<(), String> {
    let fmt = cli_wire_format(args)?;
    let raw = get_view(base_url, "/chain/audit/smt", fmt)?;
    print_json_pretty(&fmt.decode::<Value>(&raw)?)
}

pub(super) fn reserve_votes(args: &[String], base_url: &str) -> Result<(), String> {
    let fmt = cli_wire_format(args)?;
    let raw = get_view(base_url, "/chain/reserve-votes", fmt)?;
    print_json_pretty(&fmt.decode::<Value>(&raw)?)
}

pub(super) fn tx(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args.get(1).ok_or("tx requires a subcommand (see --help)")?;
    let kp = get_opt_checked(args, "--key")?.ok_or("tx requires --key <key.json|cbor>")?;
    let kf = KeyFile::load(&kp)?;
    let (fmt, staged_payload) = match sub.as_str() {
        "replenish-tkd" | "submit-tkd-dispute" | "register-l2-signer" => {
            let file = get_opt_checked(args, "--file")?
                .or(get_opt_checked(args, "--cbor-file")?)
                .ok_or("expected --file <payload.json|cbor> (or --cbor-file)")?;
            check_input_extension_conflict(args, &file)?;
            let (file_fmt, payload): (_, SystemPrimitivePayload) = read_canonical_wire_file(&file)?;
            let fmt = resolve_input_wire_format(args, &file, file_fmt)?;
            let expected = match sub.as_str() {
                "replenish-tkd" => {
                    matches!(payload, SystemPrimitivePayload::ReplenishTkdPerturbationPool { .. })
                }
                "submit-tkd-dispute" => {
                    matches!(payload, SystemPrimitivePayload::SubmitTkdDisputeProof { .. })
                }
                _ => matches!(payload, SystemPrimitivePayload::RegisterL2Signer { .. }),
            };
            if !expected {
                return Err(format!("{file} is not a canonical {sub} payload"));
            }
            (fmt, Some(payload))
        }
        _ => (cli_wire_format(args)?, None),
    };
    let (chain_id, nonce) = fetch_next_nonce_with_format(base_url, &kf.account_id, fmt)?;
    let payload = match sub.as_str() {
        "replenish-tkd" | "submit-tkd-dispute" | "register-l2-signer" => {
            staged_payload.expect("loaded before nonce fetch")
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
            let max_burn_urta = if let Some(m) = get_opt(args, "--max-rta") {
                parse_rta_to_urta(&m)?
            } else {
                let slippage_bps: u64 = get_opt(args, "--slippage-bps")
                    .unwrap_or_else(|| "1250".into())
                    .parse()
                    .map_err(|_| "invalid --slippage-bps integer")?;
                let st_raw = get_view(base_url, "/chain/status", fmt)?;
                let st_v = status_value(fmt, &st_raw)?;
                let rate = st_v["gas_quote"]["next_block_gas_price_urta"]
                    .as_u64()
                    .or_else(|| st_v["gas"]["nextBlockGasPriceUrta"].as_u64())
                    .or_else(|| st_v["gas"]["gasPriceUrta"].as_u64())
                    .or_else(|| st_v["gas"]["nextBlockMintRateUrta"].as_u64())
                    .or_else(|| st_v["gas"]["mintRateUrta"].as_u64())
                    .ok_or("missing next-block Gas price in /chain/status")?;
                let ac_raw = get_view(base_url, &format!("/chain/account/{}", kf.account_id), fmt)?;
                let ac_v: ChainAccountView = fmt.decode(&ac_raw)?;
                let cur_gas = ac_v.total_gas;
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
                u64::try_from(with_slip).map_err(|_| "max_burn_urta overflow")?
            };
            SystemPrimitivePayload::BurnRtaForGas {
                recipient,
                gas_amount,
                max_burn_urta,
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
            reserve_rate_urta: parse_rta_to_urta(
                &get_opt(args, "--rate").ok_or("set-reserve-rate requires --rate <RTA>")?,
            )?,
        },
        "transfer" => SystemPrimitivePayload::TransferRta {
            to: parse_account_id(&get_opt(args, "--to").ok_or("transfer requires --to")?)?,
            amount_urta: parse_rta_to_urta(
                &get_opt(args, "--amount").ok_or("transfer requires --amount")?,
            )?,
        },
        "bond-l2" | "unbond-l2" | "redelegate" => {
            parse_l2_or_redelegate_action(sub, args, |id| validator_commission(base_url, fmt, id))?
        }
        "bond" => SystemPrimitivePayload::BondStake {
            amount_urta: parse_rta_to_urta(
                &get_opt(args, "--amount").ok_or("bond requires --amount")?,
            )?,
        },
        "unbond" => SystemPrimitivePayload::InitiateUnbond {
            amount_urta: parse_rta_to_urta(
                &get_opt(args, "--amount").ok_or("unbond requires --amount")?,
            )?,
        },
        "claim" => SystemPrimitivePayload::ClaimUnbonded,
        "claim-rewards" => SystemPrimitivePayload::ClaimStakingRewards,
        "delegate" => {
            let validator_account = parse_account_id(
                &get_opt(args, "--validator").ok_or("delegate requires --validator")?,
            )?;
            SystemPrimitivePayload::DelegateStake {
                validator_account,
                amount_urta: parse_rta_to_urta(
                    &get_opt(args, "--amount").ok_or("delegate requires --amount")?,
                )?,
                max_commission_bps: max_commission_bps(args, || {
                    validator_commission(base_url, fmt, validator_account)
                })?,
            }
        }
        "undelegate" => SystemPrimitivePayload::UndelegateStake {
            validator_account: parse_account_id(
                &get_opt(args, "--validator").ok_or("undelegate requires --validator")?,
            )?,
            amount_urta: parse_rta_to_urta(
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
            let bond = parse_rta_to_urta(&get_opt(args, "--bond").unwrap_or_else(|| "0".into()))?;
            let liq = parse_rta_to_urta(&get_opt(args, "--liquid").unwrap_or_else(|| "0".into()))?;
            let pq_lock = has_flag(args, "--pq-lock");
            let initial_pop = nk.sign_registration_pop(&chain_id, pq_lock)?;
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: nk.account_id()?,
                initial_cred: nk.to_credential()?,
                derivation_nonce: nk.derivation_nonce()?,
                initial_pop: initial_pop.into(),
                pq_lock,
                initial_bond_urta: bond,
                initial_liquid_urta: liq,
            }
        }
        other => return Err(format!("unknown tx subcommand '{}'", other)),
    };
    submit_signed_tx_with_format(base_url, &chain_id, nonce, &kf, payload, fmt)?;
    Ok(())
}

/// `Gas` that the next block charges for a threshold X.509 certificate, congestion included.
pub(super) fn x509_quote(base_url: &str, fmt: WireFormat, shortlived: bool) -> Result<u64, String> {
    let st = status_value(fmt, &get_view(base_url, "/chain/status", fmt)?)?;
    let (validator, standalone) = if shortlived {
        ("next_block_threshold_x509_shortlived", "nextBlockThresholdX509Shortlived")
    } else {
        ("next_block_threshold_x509", "nextBlockThresholdX509")
    };
    st["gas_quote"][validator]
        .as_u64()
        .or_else(|| st["gas"]["costs"][standalone].as_u64())
        .ok_or_else(|| "node publishes no X.509 Gas quote, pass --max-gas <n>".into())
}

fn validator_commission(base_url: &str, fmt: WireFormat, id: AccountId) -> Result<u16, String> {
    let raw = get_view(base_url, &format!("/chain/account/{id}"), fmt)?;
    let view: ChainAccountView = fmt.decode(&raw)?;
    Ok(view.stake.map_or(0, |s| s.commission_bps))
}

/// Signed commission ceiling: the caller's flag, else the validator's current rate, so a raise
/// that lands before this transaction is refused instead of accepted.
fn max_commission_bps(
    args: &[String],
    current: impl FnOnce() -> Result<u16, String>,
) -> Result<u16, String> {
    match get_opt_checked(args, "--max-commission-bps")? {
        Some(s) => s
            .parse()
            .map_err(|_| "invalid --max-commission-bps integer".into()),
        None => {
            let bps = current()?;
            eprintln!("signing the validator's current commission as the ceiling: {bps} bps");
            Ok(bps)
        }
    }
}

fn parse_l2_or_redelegate_action(
    name: &str,
    args: &[String],
    commission_of: impl FnOnce(AccountId) -> Result<u16, String>,
) -> Result<SystemPrimitivePayload, String> {
    let req_opt = |flag: &str| -> Result<String, String> {
        get_opt_checked(args, flag)?.ok_or_else(|| format!("missing {flag}"))
    };
    let amount_urta = parse_rta_to_urta(&req_opt("--amount")?)?;
    if amount_urta == 0 {
        return Err("amount must be positive".into());
    }
    match name {
        "bond-l2" => Ok(SystemPrimitivePayload::BondL2SignerStake { amount_urta }),
        "unbond-l2" => Ok(SystemPrimitivePayload::InitiateL2Unbond { amount_urta }),
        "redelegate" => {
            let validator_account = parse_account_id(&req_opt("--validator")?)?;
            let new_validator_account = parse_account_id(&req_opt("--to-validator")?)?;
            if validator_account == new_validator_account
                || validator_account.is_system_reserved()
                || new_validator_account.is_system_reserved()
            {
                return Err("expected two distinct non-reserved validators".into());
            }
            let max_commission_bps =
                max_commission_bps(args, || commission_of(new_validator_account))?;
            Ok(SystemPrimitivePayload::RedelegateStake {
                validator_account,
                new_validator_account,
                amount_urta,
                max_commission_bps,
            })
        }
        _ => Err("unknown stake action".into()),
    }
}

#[test]
fn cli_stake_exact_amounts_and_explicit_targets() {
    let from = AccountId::from_u128(1 << 70);
    let to = AccountId::from_u128(2 << 70);
    let mut args = vec![
        "tx".into(),
        "redelegate".into(),
        "--amount".into(),
        "1.000001".into(),
        "--validator".into(),
        from.to_string(),
        "--to-validator".into(),
        to.to_string(),
    ];
    // The signed ceiling defaults to the destination validator's current commission.
    let live = |id: AccountId| {
        assert_eq!(id, to);
        Ok(350)
    };
    let redelegate = |max_commission_bps| SystemPrimitivePayload::RedelegateStake {
        validator_account: from,
        new_validator_account: to,
        amount_urta: MICRO_RTA + 1,
        max_commission_bps,
    };
    assert_eq!(
        parse_l2_or_redelegate_action("redelegate", &args, live).unwrap(),
        redelegate(350)
    );
    args.extend(["--max-commission-bps".into(), "500".into()]);
    let offline = |_| Err("offline".to_string());
    assert_eq!(
        parse_l2_or_redelegate_action("redelegate", &args, offline).unwrap(),
        redelegate(500)
    );
    args.truncate(8);
    assert!(parse_l2_or_redelegate_action("redelegate", &args, offline).is_err());
    args[7] = from.to_string();
    assert!(parse_l2_or_redelegate_action("redelegate", &args, live).is_err());
    args[3] = "0".into();
    assert!(parse_l2_or_redelegate_action("bond-l2", &args, offline).is_err());
    args[3] = "2".into();
    assert_eq!(
        parse_l2_or_redelegate_action("unbond-l2", &args, offline).unwrap(),
        SystemPrimitivePayload::InitiateL2Unbond {
            amount_urta: 2 * MICRO_RTA
        }
    );
}
