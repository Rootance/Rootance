use super::*;

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = match args[0].as_str() {
        "vetkd-keygen-tpk" => "keygen-tpk",
        "vetkd-encrypt" => "encrypt",
        "vetkd-recover-key" => "recover-key",
        "vetkd-decrypt" => "decrypt",
        _ => args
            .get(1)
            .map(String::as_str)
            .ok_or("vetkd requires keygen-tpk|register-tpk|reserve-use|verify-key|encrypt|request-key|extract-key|recover-key|decrypt|derive")?,
    };
    vetkd_inputs::validate_app_options(args, sub)?;
    match sub {
        "verify-key" => verify_key(args, base_url)?,
        "keygen-tpk" => keygen_tpk(args)?,
        "register-tpk" => register_tpk(args, base_url)?,
        "reserve-use" => reserve_use(args, base_url)?,
        "encrypt" => encrypt(args, base_url)?,
        "request-key" => request_key(args, base_url)?,
        "extract-key" => extract_key(args, base_url)?,
        "recover-key" => recover_key(args, base_url)?,
        "decrypt" => decrypt(args, base_url)?,
        "derive" => derive(args, base_url)?,
        "timelock-encrypt" => timelock_encrypt(args, base_url)?,
        "timelock-decrypt" => timelock_decrypt(args, base_url)?,
        other => return Err(format!("unknown vetkd subcommand '{}'", other)),
    }
    Ok(())
}

fn verify_key(args: &[String], base_url: &str) -> Result<(), String> {
    println!("{}", verify_cli_vetkd_key(args, base_url)?);
    Ok(())
}

fn keygen_tpk(args: &[String]) -> Result<(), String> {
    let out_tpk =
        get_opt(args, "--out-tpk").ok_or("keygen-tpk requires --out-tpk <tpk.json|cbor>")?;
    let out_tsk =
        get_opt(args, "--out-tsk").ok_or("keygen-tpk requires --out-tsk <tsk.json|cbor>")?;
    if Path::new(&out_tpk) == Path::new(&out_tsk) {
        return Err("--out-tpk and --out-tsk must be distinct".into());
    }
    // Validate both paths before replacing either half of an existing pair.
    let tsk_fmt = resolve_output_wire_format(args, &out_tsk)?;
    resolve_output_wire_format(args, &out_tpk)?;
    let mut rng = os_seeded_rng();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let tpk_id = rta_core::pq_vetkd::compute_transport_key_id(&tpk);
    let tsk_bytes = Zeroizing::new(tsk.to_wire_bytes(tsk_fmt)?);
    let (tpk_fmt, tpk_len) = write_wire_file(args, &out_tpk, &tpk, false)?;
    write_secret_0600(&out_tsk, &tsk_bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "generated",
            "format": tpk_fmt.as_str(),
            "tpkId": hex::encode(tpk_id),
            "tpkBytes": tpk_len,
            "tskBytes": tsk_bytes.len(),
            "tpkPath": out_tpk,
            "tskPath": out_tsk,
        }))
        .unwrap()
    );
    Ok(())
}

fn register_tpk(args: &[String], base_url: &str) -> Result<(), String> {
    let kf = KeyFile::load(
        &get_opt_checked(args, "--key")?.ok_or("register-tpk requires --key <key.json|cbor>")?,
    )?;
    let tpk_path =
        get_opt_checked(args, "--tpk")?.ok_or("register-tpk requires --tpk <tpk.json|cbor>")?;
    let periods: u8 = match get_opt_checked(args, "--periods")? {
        Some(raw) => raw.parse().map_err(|_| "invalid --periods (1..=12)")?,
        None => 1,
    };
    if !(1..=rta_core::pq_vetkd::lifecycle::MAX_TPK_PERIODS).contains(&periods) {
        return Err(format!(
            "--periods must be in 1..={}",
            rta_core::pq_vetkd::lifecycle::MAX_TPK_PERIODS
        ));
    }
    let (_, tpk): (_, PqTransportPublicKey) = read_wire_file(&tpk_path)?;
    tpk.validate()?;
    let tpk_id = rta_core::pq_vetkd::compute_transport_key_id(&tpk);
    let owner = kf.account_id()?;
    let fmt = cli_wire_format(args)?;
    let (chain, nonce) = fetch_next_nonce_with_format(base_url, &owner.to_string(), fmt)?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    submit_signed_tx_with_format(
        base_url,
        &chain,
        nonce,
        &kf,
        SystemPrimitivePayload::RegisterVetKdTransportKey { tpk, periods },
        fmt,
    )?;
    eprintln!("Submitted NS_TPK handle tpkId={}", hex::encode(tpk_id));
    Ok(())
}

fn reserve_use(args: &[String], base_url: &str) -> Result<(), String> {
    let kf = KeyFile::load(
        &get_opt_checked(args, "--key")?.ok_or("reserve-use requires --key <key.json|cbor>")?,
    )?;
    let master_hex = get_opt_checked(args, "--master-key-id")?
        .ok_or("reserve-use requires --master-key-id <64-hex>")?;
    let mut master_id = [0u8; 32];
    hex::decode_to_slice(master_hex.trim(), &mut master_id)
        .map_err(|_| "expected a 64-char hex --master-key-id")?;
    let periods: u8 = match get_opt_checked(args, "--periods")? {
        Some(raw) => raw.parse().map_err(|_| "invalid --periods (1..=36)")?,
        None => 1,
    };
    if !(1..=rta_core::pq_vetkd::lifecycle::MAX_RESERVATION_PERIODS).contains(&periods) {
        return Err(format!(
            "--periods must be in 1..={}",
            rta_core::pq_vetkd::lifecycle::MAX_RESERVATION_PERIODS
        ));
    }
    let owner = kf.account_id()?;
    let fmt = cli_wire_format(args)?;
    let (chain, nonce) = fetch_next_nonce_with_format(base_url, &owner.to_string(), fmt)?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    submit_signed_tx_with_format(
        base_url,
        &chain,
        nonce,
        &kf,
        SystemPrimitivePayload::ReserveVetKdUse {
            master_key_id: master_id.into(),
            from_recovery: has_flag(args, "--from-recovery"),
            periods,
        },
        fmt,
    )?;
    Ok(())
}

#[derive(Cbor)]
struct LegacyCiphertextJsonWrapper {
    #[cbor(key = 1)]
    #[serde(rename = "identitySuffix")]
    identity_suffix: String,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<VetKdIdentityScope>,
    #[cbor(key = 3)]
    #[serde(rename = "enforcedScope")]
    enforced_scope: String,
    #[cbor(key = 4)]
    #[serde(rename = "enforcedIdentity")]
    enforced_identity: String,
    #[cbor(key = 5)]
    #[serde(rename = "compactWireBytes")]
    compact_wire_bytes: usize,
    #[cbor(key = 6)]
    #[serde(
        rename = "unlockUnixSecs",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    unlock_unix_secs: Option<u64>,
    #[cbor(key = 7)]
    ciphertext: PqVetKdCiphertext,
}

fn encrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let mpk = load_vetkd_mpk(args, base_url)?;
    let suffix = get_opt(args, "--suffix")
        .or_else(|| get_opt(args, "--identity"))
        .ok_or("encrypt requires --suffix <id>")?;
    let msg = get_opt(args, "--message").ok_or("encrypt requires --message <text>")?;
    let out = get_opt(args, "--out").ok_or("encrypt requires --out <ct.json|cbor>")?;
    let out_fmt = resolve_output_wire_format(args, &out)?;
    let chain_id = vetkd_chain_id(args, base_url, true)?;
    let explicit_scope = resolve_cli_vetkd_scope(args)?;
    let (scope_str, identity_str, scope_opt) = if let Some(sc) = explicit_scope {
        let (s, id) = sc.extraction_input(&chain_id, &suffix)?;
        (s, id.to_owned(), Some(sc))
    } else if let Some(raw_sc) = get_opt(args, "--raw-scope") {
        (raw_sc, suffix.clone(), None)
    } else {
        rta_core::chain_kernel::validate_vetkd_identity_suffix(&suffix)?;
        let kp = get_opt(args, "--key").ok_or(
            "encrypt requires --key <key.json|cbor> or an offline scope (--scope-account / --scope-domain / --scope-timelock)",
        )?;
        let kf = KeyFile::load(&kp)?;
        (
            rta_core::pq_vetkd::vetkd_bind_chain_scope(&chain_id, "sys:vetkd::acme-gateway")?,
            format!("{}:{}", kf.account_id, suffix),
            None,
        )
    };
    if let Some(record) = vetkd_inputs::load_record(args, &mpk)? {
        if !has_flag(args, "--envelope") {
            return Err("--master-record requires --envelope for vetkd encrypt".into());
        }
        record
            .purpose
            .check_scope(scope_opt.as_ref().ok_or("missing typed scope")?)?;
    }
    let mut rng = os_seeded_rng();
    if has_flag(args, "--envelope") {
        let scope = scope_opt.ok_or("--envelope requires a typed --scope-*")?;
        let env = ValidatedVetKdMpk::try_new(mpk)?.seal(
            &chain_id,
            scope,
            &identity_str,
            msg.as_bytes(),
            &mut rng,
        )?;
        let (saved_fmt, written_len) = write_wire_file(args, &out, &env, false)?;
        println!(
            "{}",
            json!({
                "masterKeyId": hex::encode(&*env.master_key_id),
                "suite": env.suite,
                "chainId": chain_id,
                "format": saved_fmt.as_str(),
                "bytes": written_len,
                "out": out,
            })
        );
        return Ok(());
    }
    let ct = try_pq_vetkd_encrypt(&mpk, &scope_str, &identity_str, msg.as_bytes(), &mut rng)?;
    let wire_len = ct.compact_wire_bytes();
    if out_fmt == WireFormat::Cbor {
        let cbor = cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?;
        fs::write(&out, &cbor).map_err(|e| e.to_string())?;
    } else {
        let wrapper = LegacyCiphertextJsonWrapper {
            identity_suffix: suffix,
            scope: scope_opt,
            enforced_scope: scope_str.clone(),
            enforced_identity: identity_str.clone(),
            compact_wire_bytes: wire_len,
            unlock_unix_secs: None,
            ciphertext: ct,
        };
        let encoded = WireFormat::Json.encode_pretty(&wrapper)?;
        fs::write(&out, encoded).map_err(|e| e.to_string())?;
    }
    println!(
        "Encrypted {} bytes offline (Module-MP12 FO-IBE, 0 STARK, 0 Gas: {} / {}, packed {} B) -> {}",
        msg.len(),
        scope_str,
        identity_str,
        wire_len,
        out
    );
    Ok(())
}

fn request_key(args: &[String], base_url: &str) -> Result<(), String> {
    let kf = KeyFile::load(&get_opt_checked(args, "--key")?.ok_or("request-key requires --key")?)?;
    let (mpk, _) = timelock_mpk(args, base_url, true)?;
    let owner = kf.account_id()?;
    let fmt = cli_wire_format(args)?;
    let (chain, nonce) = fetch_next_nonce_with_format(base_url, &owner.to_string(), fmt)?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    let (scope, suffix) = if let Some(path) = get_opt_checked(args, "--app-envelope")? {
        let (_, raw_e): (_, VetKdEnvelope) = read_canonical_wire_file(&path)?;
        let canon = cbor2::to_canonical_vec(&raw_e).map_err(|e| e.to_string())?;
        let e = VetKdEnvelope::from_canonical_bytes(&canon)?;
        if e.chain_id != chain
            || *e.master_key_id != mpk.master_key_id()?
            || e.scope.app_reference()?.is_none()
        {
            return Err("wrong application envelope, chain or original master".into());
        }
        (e.scope, e.identity)
    } else {
        (
            resolve_cli_vetkd_scope(args)?.unwrap_or(VetKdIdentityScope::AccountPrivate { owner }),
            get_opt_checked(args, "--suffix")?.unwrap_or_default(),
        )
    };
    let app_read_deps = vetkd_inputs::app_read_deps(args)?
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>();
    scope.validate_app_deps(&app_read_deps)?;
    let (_, identity) = scope.extraction_input(&chain, &suffix)?;
    let tpk_opt = get_opt_checked(args, "--tpk")?;
    let tpk_id_opt = vetkd_inputs::registered_tpk_id(args)?;
    let transport = if has_flag(args, "--public-tpk") {
        if tpk_opt.is_some() {
            return Err("choose one transport key".into());
        }
        TransportKeyRef::PublicDeterministic
    } else if let Some(tpk_id) = tpk_id_opt {
        if matches!(scope, VetKdIdentityScope::BeaconRound { .. }) {
            return Err("KEY_SCOPE_MISMATCH".into());
        }
        TransportKeyRef::Registered {
            tpk_id: tpk_id.into(),
        }
    } else {
        let path = tpk_opt.ok_or("request-key requires --tpk, --tpk-id or --public-tpk")?;
        let (_, tpk): (_, PqTransportPublicKey) = read_wire_file(&path)?;
        let tr = TransportKeyRef::Inline { tpk };
        tr.resolve_legacy(&chain, &scope, identity)?;
        tr
    };
    if matches!(transport, TransportKeyRef::PublicDeterministic) {
        transport.resolve_legacy(&chain, &scope, identity)?;
    }
    submit_signed_tx_with_format(
        base_url,
        &chain,
        nonce,
        &kf,
        SystemPrimitivePayload::DeriveVetKdByKey {
            app_read_deps,
            master_key_id: mpk.master_key_id()?.into(),
            sub_identity: identity.to_owned(),
            scope,
            transport,
        },
        fmt,
    )?;
    Ok(())
}

fn load_tsk_file(path: &str) -> Result<PqTransportSecretKey, String> {
    let raw = Zeroizing::new(fs::read(path).map_err(|e| format!("read {path}: {e}"))?);
    let fmt = detect_input_wire_format(path, &raw);
    PqTransportSecretKey::from_wire_bytes(fmt, &raw)
}

fn extract_key(args: &[String], base_url: &str) -> Result<(), String> {
    let kp = get_opt(args, "--key").ok_or("extract-key requires --key <key.json|cbor>")?;
    let kf = KeyFile::load(&kp)?;
    let mpk = load_vetkd_mpk(args, base_url)?;
    let explicit_scope = resolve_cli_vetkd_scope(args)?;
    let is_utc_timelock = matches!(
        explicit_scope,
        Some(VetKdIdentityScope::TimeLockUnixSec { .. })
    );
    let suffix = match get_opt(args, "--suffix") {
        Some(s) => s,
        None if is_utc_timelock => DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string(),
        None => return Err("extract-key requires --suffix <id>".into()),
    };
    let out = get_opt(args, "--out").ok_or("extract-key requires --out <sk_id.json|cbor>")?;
    let out_fmt = resolve_output_wire_format(args, &out)?;
    let resp_fmt = cli_wire_format(args)?;
    let chain_id = vetkd_chain_id(args, base_url, false)?;
    let suffix = match &explicit_scope {
        Some(sc) => sc.extraction_input(&chain_id, &suffix)?.1.to_owned(),
        None => {
            rta_core::chain_kernel::validate_vetkd_identity_suffix(&suffix)?;
            suffix
        }
    };
    let (scope_str, id_str) = match &explicit_scope {
        Some(sc) => (sc.canonical_scope_for_chain(&chain_id), suffix.clone()),
        None => (
            rta_core::pq_vetkd::vetkd_bind_chain_scope(&chain_id, "sys:vetkd::acme-gateway")?,
            format!("{}:{}", kf.account_id, suffix),
        ),
    };
    let public_scope = matches!(
        explicit_scope,
        Some(VetKdIdentityScope::TimeLock { .. } | VetKdIdentityScope::TimeLockUnixSec { .. })
    ) && id_str == DEFAULT_PUBLIC_TIMELOCK_IDENTITY;
    let inline_tpk = get_opt_checked(args, "--tpk")?;
    let tsk_path = get_opt_checked(args, "--tsk")?;
    let registered_id = vetkd_inputs::registered_tpk_id(args)?;
    let inline = inline_tpk.is_some() || tsk_path.is_some() || registered_id.is_some();
    if has_flag(args, "--public-tpk") && (!public_scope || inline) {
        return Err("--public-tpk requires a public timelock and no inline keys".into());
    }
    let use_public_tpk =
        has_flag(args, "--public-tpk") || (is_utc_timelock && public_scope && !inline);
    let (tpk_opt, registered_tpk_id, tsk) = if use_public_tpk {
        let (tpk, tsk) = derive_public_transport_keypair(&chain_id, &scope_str, &id_str);
        (Some(tpk), None, tsk)
    } else if let Some(tpk_id) = registered_id {
        let tsk_p = tsk_path.ok_or("--tpk-id requires --tsk <tsk.json|cbor>")?;
        let tsk = load_tsk_file(&tsk_p)?;
        (None, Some(tpk_id), tsk)
    } else {
        match (inline_tpk, tsk_path) {
            (Some(tpk_p), Some(tsk_p)) => {
                let (_, tpk): (_, PqTransportPublicKey) = read_wire_file(&tpk_p)?;
                let tsk = load_tsk_file(&tsk_p)?;
                rta_core::pq_vetkd::verify_transport_keypair(&tpk, &tsk)?;
                (Some(tpk), None, tsk)
            }
            (None, None) => {
                let mut rng = os_seeded_rng();
                let (tpk, tsk) = generate_transport_keypair(&mut rng);
                (Some(tpk), None, tsk)
            }
            _ => return Err("pass both --tpk and --tsk, or --tpk-id and --tsk, or omit all".into()),
        }
    };
    let pay = vetkd_inputs::request(
        args,
        base_url,
        &mpk,
        explicit_scope,
        suffix.clone(),
        tpk_opt,
        registered_tpk_id,
        use_public_tpk,
    )?;
    ensure_acme_account(&kf, base_url)?;
    let url = format!("{}/pki/vetkd/derive", base_url);
    let resp_body = submit_idempotent_vetkd_derive_jws(
        &kf,
        base_url,
        &url,
        &pay,
        has_flag(args, "--async"),
        resp_fmt,
    )
    .map_err(|e| format!("vetkd extract-key failed {e}"))?;
    let agg: AggregatedEncryptedVetKdShare = resp_fmt.decode(&resp_body)?;
    let sk_id = client_recover_and_verify_identity_key(&mpk, &tsk, &scope_str, &id_str, &agg)?;
    let sk_bytes = Zeroizing::new(if use_public_tpk || has_flag(args, "--compact") {
        sk_id.to_compact_wire_bytes(out_fmt)?
    } else {
        sk_id.to_wire_bytes(out_fmt)?
    });
    let sk_cbor_len = if out_fmt == WireFormat::Cbor {
        sk_bytes.len()
    } else if use_public_tpk || has_flag(args, "--compact") {
        Zeroizing::new(sk_id.to_compact_cbor_bytes()?).len()
    } else {
        Zeroizing::new(sk_id.to_cbor_bytes()?).len()
    };
    write_secret_0600(&out, &sk_bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "extracted_and_verified",
            "format": out_fmt.as_str(),
            "scope": scope_str,
            "identity": id_str,
            "publicTransportKey": use_public_tpk,
            "skIdBytes": sk_bytes.len(),
            "skIdCborBytes": sk_cbor_len,
            "outPath": out,
        }))
        .unwrap()
    );
    Ok(())
}

fn recover_key(args: &[String], base_url: &str) -> Result<(), String> {
    if get_opt_checked(args, "--delivery")?.is_some() && get_opt_checked(args, "--mpk")?.is_none() {
        return Err("offline --delivery requires a pinned --mpk".into());
    }
    let mpk = load_vetkd_mpk(args, base_url)?;
    let tsk_p = get_opt(args, "--tsk").ok_or("recover-key requires --tsk <tsk.json|cbor>")?;

    let scope_str =
        get_opt(args, "--scope").ok_or("recover-key requires --scope <canonical_scope>")?;
    let id_str =
        get_opt(args, "--identity").ok_or("recover-key requires --identity <sub_identity>")?;
    let out = get_opt(args, "--out").ok_or("recover-key requires --out <sk_id.json|cbor>")?;
    let out_fmt = resolve_output_wire_format(args, &out)?;
    let tsk = load_tsk_file(&tsk_p)?;
    let (mpk, agg) = vetkd_delivery::load(args, mpk, &scope_str, &id_str)?;
    let sk_id = client_recover_and_verify_identity_key(&mpk, &tsk, &scope_str, &id_str, &agg)?;
    let sk_bytes = Zeroizing::new(sk_id.to_wire_bytes(out_fmt)?);
    let sk_cbor_len = if out_fmt == WireFormat::Cbor {
        sk_bytes.len()
    } else {
        Zeroizing::new(sk_id.to_cbor_bytes()?).len()
    };
    write_secret_0600(&out, &sk_bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "recovered_and_verified",
            "format": out_fmt.as_str(),
            "scope": scope_str,
            "identity": id_str,
            "skIdBytes": sk_bytes.len(),
            "skIdCborBytes": sk_cbor_len,
            "outPath": out,
        }))
        .unwrap()
    );
    Ok(())
}

fn decrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let mpk = load_vetkd_mpk(args, base_url)?;
    let sk_p = get_opt(args, "--sk-id").ok_or("decrypt requires --sk-id <sk_id.json|cbor>")?;
    let ct_p = get_opt(args, "--ct").ok_or("decrypt requires --ct <ct.json|cbor>")?;
    let sk_raw = Zeroizing::new(fs::read(&sk_p).map_err(|e| e.to_string())?);
    let sk_fmt = detect_input_wire_format(&sk_p, &sk_raw);
    let sk_id = VetKdDerivedIdentityKeyV3::from_wire_bytes(&mpk, sk_fmt, &sk_raw)?;
    let ct_raw = fs::read(&ct_p).map_err(|e| e.to_string())?;
    let ct_fmt = detect_input_wire_format(&ct_p, &ct_raw);
    let pt = Zeroizing::new(if has_flag(args, "--envelope") {
        let chain_id = vetkd_chain_id(args, base_url, true)?;
        let env: VetKdEnvelope = match ct_fmt {
            WireFormat::Cbor => VetKdEnvelope::from_canonical_bytes(&ct_raw)?,
            WireFormat::Json => {
                let raw_e: VetKdEnvelope = WireFormat::Json.decode(&ct_raw)?;
                let canon = cbor2::to_canonical_vec(&raw_e).map_err(|e| e.to_string())?;
                VetKdEnvelope::from_canonical_bytes(&canon)?
            }
        };
        ValidatedVetKdMpk::try_new(mpk)?.open(&chain_id, &sk_id, env)?
    } else {
        let ct: PqVetKdCiphertext = match ct_fmt {
            WireFormat::Cbor => WireFormat::Cbor.decode(&ct_raw)?,
            WireFormat::Json => {
                let mut env_v: Value = serde_json::from_slice(&ct_raw).map_err(|e| e.to_string())?;
                let inner = env_v
                    .get_mut("ciphertext")
                    .map(Value::take)
                    .unwrap_or(env_v);
                let inner_bytes = serde_json::to_vec(&inner).map_err(|e| e.to_string())?;
                WireFormat::Json.decode(&inner_bytes)?
            }
        };
        vetkd_ibe_decrypt(&mpk, &sk_id, &ct)?
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "decrypted_offline",
            "plaintextUtf8": String::from_utf8_lossy(&pt),
            "plaintextHex": hex::encode(&pt),
        }))
        .unwrap()
    );
    Ok(())
}

fn derive(args: &[String], base_url: &str) -> Result<(), String> {
    let kp = get_opt(args, "--key").ok_or("vetkd derive requires --key <key.json|cbor>")?;
    let kf = KeyFile::load(&kp)?;
    let mpk = load_vetkd_mpk(args, base_url)?;
    let ct_path = get_opt(args, "--ct").ok_or("derive requires --ct <ct.json|cbor>")?;
    let ct_raw = fs::read(&ct_path).map_err(|e| e.to_string())?;
    let ct_fmt = detect_input_wire_format(&ct_path, &ct_raw);
    let resp_fmt = cli_wire_format(args)?;
    let chain_id = vetkd_chain_id(args, base_url, false)?;
    let (suffix, scope_opt, ct) = match ct_fmt {
        WireFormat::Json => {
            let wrapper: LegacyCiphertextJsonWrapper = WireFormat::Json.decode(&ct_raw)?;
            (wrapper.identity_suffix, wrapper.scope, wrapper.ciphertext)
        }
        WireFormat::Cbor => {
            let ct: PqVetKdCiphertext = WireFormat::Cbor.decode(&ct_raw)?;
            let prefix = format!("{}:", kf.account_id);
            let suffix = ct
                .identity
                .strip_prefix(&prefix)
                .unwrap_or(&ct.identity)
                .to_string();
            (suffix, resolve_cli_vetkd_scope(args)?, ct)
        }
    };
    let (expected_scope, expected_id) = match &scope_opt {
        Some(sc) => {
            let (s, id) = sc.extraction_input(&chain_id, &suffix)?;
            (s, id.to_owned())
        }
        None => {
            rta_core::chain_kernel::validate_vetkd_identity_suffix(&suffix)?;
            (
                rta_core::pq_vetkd::vetkd_bind_chain_scope(&chain_id, "sys:vetkd::acme-gateway")?,
                format!("{}:{}", kf.account_id, suffix),
            )
        }
    };
    ct.validate_structure(&expected_scope, &expected_id)?;
    let registered_id = vetkd_inputs::registered_tpk_id(args)?;
    let tsk_path = get_opt_checked(args, "--tsk")?;
    let (tpk_opt, registered_tpk_id, tsk) = if let Some(tpk_id) = registered_id {
        let tsk_p = tsk_path.ok_or("--tpk-id requires --tsk <tsk.json|cbor>")?;
        let tsk = load_tsk_file(&tsk_p)?;
        (None, Some(tpk_id), tsk)
    } else {
        if tsk_path.is_some()
            || get_opt_checked(args, "--tpk")?.is_some()
            || has_flag(args, "--public-tpk")
        {
            return Err("derive requires --tpk-id with --tsk, or omit transport options".into());
        }
        let mut rng = os_seeded_rng();
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        (Some(tpk), None, tsk)
    };
    let pay = vetkd_inputs::request(
        args,
        base_url,
        &mpk,
        scope_opt,
        suffix,
        tpk_opt,
        registered_tpk_id,
        false,
    )?;
    ensure_acme_account(&kf, base_url)?;
    let url = format!("{}/pki/vetkd/derive", base_url);
    let resp_body = submit_idempotent_vetkd_derive_jws(
        &kf,
        base_url,
        &url,
        &pay,
        has_flag(args, "--async"),
        resp_fmt,
    )
    .map_err(|e| format!("vetkd derive failed {e}"))?;
    let agg: AggregatedEncryptedVetKdShare = resp_fmt.decode(&resp_body)?;
    let pt = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "decrypted",
            "plaintextUtf8": String::from_utf8_lossy(&pt),
            "plaintextHex": hex::encode(&pt),
            "aggSharePackedBytes": agg.compact_wire_bytes(),
        }))
        .unwrap()
    );
    Ok(())
}

fn timelock_encrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let (mpk, master) = timelock_mpk(args, base_url, false)?;
    let unlock_unix_secs: u64 = get_opt(args, "--unlock-utc")
        .ok_or("timelock-encrypt requires --unlock-utc <unix_secs>")?
        .parse()
        .map_err(|_| "invalid --unlock-utc UNIX timestamp")?;
    let chain_id = vetkd_chain_id(args, base_url, true)?;
    let identity_str =
        get_opt(args, "--identity").unwrap_or_else(|| DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string());
    let requested = unlock_unix_secs;
    let record = vetkd_inputs::load_record(args, &mpk)?;
    let pulse = has_flag(args, "--public-pulse");
    let unlock_unix_secs = vetkd_inputs::utc_second(
        requested,
        &identity_str,
        record.as_ref(),
        pulse,
        master.is_some() && !has_flag(args, "--legacy-k0"),
    )?;
    if pulse {
        eprintln!(
            "Requested UTC {requested}, effective UTC {unlock_unix_secs}, delay {} s",
            unlock_unix_secs - requested
        );
    }
    let plain = Zeroizing::new(if let Some(in_p) = get_opt(args, "--in") {
        fs::read(&in_p).map_err(|e| format!("read {}: {}", in_p, e))?
    } else if let Some(m) = get_opt(args, "--message").or_else(|| get_opt(args, "--msg")) {
        m.into_bytes()
    } else {
        return Err("timelock-encrypt requires --in <plain_file> or --message <text>".into());
    });
    let out = get_opt(args, "--out").ok_or("timelock-encrypt requires --out <ct.json|cbor>")?;
    let out_fmt = resolve_output_wire_format(args, &out)?;
    let scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
    let (scope_str, identity_str) = scope.extraction_input(&chain_id, &identity_str)?;
    let mut rng = os_seeded_rng();
    let mut result = json!({
        "status": "timelock_encrypted_offline",
        "format": out_fmt.as_str(),
        "requestedUnixSecs": requested,
        "alignmentDelaySecs": unlock_unix_secs - requested,
        "unlockUnixSecs": unlock_unix_secs,
        "chainId": chain_id,
        "enforcedScope": scope_str,
        "identity": identity_str,
        "plaintextBytes": plain.len(),
        "outPath": out,
    });
    let bytes = if let Some(id) = master {
        let env = ValidatedVetKdMpk::try_new(mpk)?.seal(
            &chain_id,
            scope,
            identity_str,
            &plain,
            &mut rng,
        )?;
        result["masterKeyId"] = json!(hex::encode(id));
        result["suite"] = json!(env.suite);
        result["compactWireBytes"] =
            json!(env.kem_packed.len() + env.encrypted_payload.len() + env.aead_tag.len());
        match out_fmt {
            WireFormat::Cbor => cbor2::to_canonical_vec(&env).map_err(|e| e.to_string())?,
            WireFormat::Json => WireFormat::Json.encode_pretty(&env)?,
        }
    } else {
        let ct = try_pq_vetkd_encrypt(&mpk, &scope_str, identity_str, &plain, &mut rng)?;
        let wire_len = ct.compact_wire_bytes();
        result["compactWireBytes"] = json!(wire_len);
        match out_fmt {
            WireFormat::Cbor => cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?,
            WireFormat::Json => {
                let wrapper = LegacyCiphertextJsonWrapper {
                    identity_suffix: identity_str.to_string(),
                    scope: Some(scope),
                    enforced_scope: scope_str,
                    enforced_identity: identity_str.to_string(),
                    compact_wire_bytes: wire_len,
                    unlock_unix_secs: Some(unlock_unix_secs),
                    ciphertext: ct,
                };
                WireFormat::Json.encode_pretty(&wrapper)?
            }
        }
    };
    fs::write(&out, &bytes).map_err(|e| e.to_string())?;
    result["bytes"] = json!(bytes.len());
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
    Ok(())
}

fn timelock_decrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let in_p = get_opt(args, "--in")
        .or_else(|| get_opt(args, "--ct"))
        .ok_or("timelock-decrypt requires --in <ct.json|cbor>")?;
    let ct_raw = fs::read(&in_p).map_err(|e| format!("read {}: {}", in_p, e))?;
    let ct = TimelockCiphertext::decode(&ct_raw)?;
    let (mpk, master) = timelock_mpk(
        args,
        base_url,
        matches!(ct, TimelockCiphertext::Envelope(_)),
    )?;
    let chain_id = vetkd_chain_id(args, base_url, true)?;
    let (unlock_secs, identity) = ct.route(&chain_id, master)?;
    if let Some(utc) = get_opt_checked(args, "--unlock-utc")? {
        if utc.parse::<u64>().ok() != Some(unlock_secs) {
            return Err("--unlock-utc does not match the ciphertext".into());
        }
    }
    let (key_fmt, key_raw): (WireFormat, Zeroizing<Vec<u8>>) =
        if let Some(key_p) = get_opt_checked(args, "--key")? {
            let raw = Zeroizing::new(fs::read(&key_p).map_err(|e| format!("read {}: {}", key_p, e))?);
            let fmt = detect_input_wire_format(&key_p, &raw);
            (fmt, raw)
        } else {
            if identity != DEFAULT_PUBLIC_TIMELOCK_IDENTITY {
                return Err("custom timelock identities require --key".into());
            }
            let fmt = cli_wire_format(args)?;
            let mut url = format!("{base_url}/chain/timelock/utc/{unlock_secs}");
            if let Some(id) = master {
                url.push_str(&format!("?key_id={}", hex::encode(id)));
            }
            let r = http_request("GET", &url, None, Some(fmt.content_type()), &[])?;
            if r.status != 200 {
                return Err(format!(
                    "GET /chain/timelock/utc/{} returned HTTP {}: {}",
                    unlock_secs,
                    r.status,
                    format_http_error_body(fmt, &r.body)
                ));
            }
            (fmt, Zeroizing::new(r.body))
        };
    let sk_id = if let Ok(pub_resp) = key_fmt.decode::<PublicTimelockKeyResponse>(&key_raw) {
        let packed_cbor = Zeroizing::new(
            cbor2::to_canonical_vec(&pub_resp.packed_sk).map_err(|e| e.to_string())?,
        );
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &packed_cbor)?
    } else {
        VetKdDerivedIdentityKeyV3::from_wire_bytes(&mpk, key_fmt, &key_raw)?
    };
    let pt = Zeroizing::new(match ct {
        TimelockCiphertext::Envelope(env) => {
            ValidatedVetKdMpk::try_new(mpk)?.open(&chain_id, &sk_id, env)?
        }
        TimelockCiphertext::Legacy(ct) => vetkd_ibe_decrypt(&mpk, &sk_id, &ct)?,
    });
    let out_opt = get_opt(args, "--out");
    if let Some(ref out_p) = out_opt {
        fs::write(out_p, &*pt).map_err(|e| format!("write {}: {}", out_p, e))?;
    }
    let mut resp = json!({
        "status": "timelock_decrypted_offline",
        "scope": sk_id.canister_scope,
        "plaintextBytes": pt.len(),
        "outPath": out_opt,
    });
    if let Some(id) = master {
        resp["masterKeyId"] = json!(hex::encode(id));
    }
    if out_opt.is_none() {
        resp["plaintextUtf8"] = json!(String::from_utf8_lossy(&pt));
    }
    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
    Ok(())
}
