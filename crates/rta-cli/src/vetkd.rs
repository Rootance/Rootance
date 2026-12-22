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
    let out_tpk = get_opt(args, "--out-tpk").ok_or("keygen-tpk requires --out-tpk <tpk.cbor>")?;
    let out_tsk = get_opt(args, "--out-tsk").ok_or("keygen-tpk requires --out-tsk <tsk.cbor>")?;
    let mut rng = os_seeded_rng();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let tpk_id = rta_core::pq_vetkd::compute_transport_key_id(&tpk);
    let tpk_bytes = cbor2::to_canonical_vec(&tpk).map_err(|e| e.to_string())?;
    let tsk_bytes = tsk.to_cbor_bytes()?;
    fs::write(&out_tpk, &tpk_bytes).map_err(|e| e.to_string())?;
    write_secret_0600(&out_tsk, &tsk_bytes)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "generated",
            "tpkId": hex::encode(tpk_id),
            "tpkBytes": tpk_bytes.len(),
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
        &get_opt_checked(args, "--key")?.ok_or("register-tpk requires --key <key.json>")?,
    )?;
    let tpk_path =
        get_opt_checked(args, "--tpk")?.ok_or("register-tpk requires --tpk <tpk.cbor>")?;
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
    let tpk: PqTransportPublicKey =
        cbor2::from_slice(&fs::read(&tpk_path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("decode tpk CBOR: {e}"))?;
    tpk.validate()?;
    let tpk_id = rta_core::pq_vetkd::compute_transport_key_id(&tpk);
    let owner = kf.account_id()?;
    let (chain, nonce) = fetch_next_nonce(base_url, &owner.to_string())?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    submit_signed_tx(
        base_url,
        &chain,
        nonce,
        &kf,
        SystemPrimitivePayload::RegisterVetKdTransportKey { tpk, periods },
        true,
    )?;
    eprintln!("Registered NS_TPK handle tpkId={}", hex::encode(tpk_id));
    Ok(())
}

fn reserve_use(args: &[String], base_url: &str) -> Result<(), String> {
    let kf = KeyFile::load(
        &get_opt_checked(args, "--key")?.ok_or("reserve-use requires --key <key.json>")?,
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
    let (chain, nonce) = fetch_next_nonce(base_url, &owner.to_string())?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    submit_signed_tx(
        base_url,
        &chain,
        nonce,
        &kf,
        SystemPrimitivePayload::ReserveVetKdUse {
            master_key_id: master_id.into(),
            from_recovery: has_flag(args, "--from-recovery"),
            periods,
        },
        true,
    )?;
    Ok(())
}

fn encrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let mpk = load_vetkd_mpk(args, base_url)?;
    let suffix = get_opt(args, "--suffix")
        .or_else(|| get_opt(args, "--identity"))
        .ok_or("encrypt requires --suffix <id>")?;
    let msg = get_opt(args, "--message").ok_or("encrypt requires --message <text>")?;
    let out = get_opt(args, "--out").ok_or("encrypt requires --out <ct.json|cbor>")?;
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
            "encrypt requires --key <key.json> or an offline scope (--scope-account / --scope-domain / --scope-timelock)",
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
        let bytes = cbor2::to_canonical_vec(&env).map_err(|e| e.to_string())?;
        fs::write(&out, &bytes).map_err(|e| e.to_string())?;
        println!(
            "{}",
            json!({"masterKeyId":hex::encode(&*env.master_key_id),
            "suite":env.suite,"chainId":chain_id,"bytes":bytes.len(),"out":out})
        );
        return Ok(());
    }
    let ct = try_pq_vetkd_encrypt(&mpk, &scope_str, &identity_str, msg.as_bytes(), &mut rng)?;
    let wire_len = ct.compact_wire_bytes();
    if out.ends_with(".cbor") {
        let cbor = cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?;
        fs::write(&out, &cbor).map_err(|e| e.to_string())?;
    } else {
        let envelope = json!({
            "identitySuffix": suffix,
            "scope": scope_opt,
            "enforcedScope": scope_str,
            "enforcedIdentity": identity_str,
            "compactWireBytes": wire_len,
            "ciphertext": ct,
        });
        fs::write(&out, serde_json::to_vec(&envelope).unwrap()).map_err(|e| e.to_string())?;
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
    let (chain, nonce) = fetch_next_nonce(base_url, &owner.to_string())?;
    if get_opt_checked(args, "--chain-id")?.is_some_and(|expected| expected != chain) {
        return Err("chain id mismatch".into());
    }
    let (scope, suffix) = if let Some(path) = get_opt_checked(args, "--app-envelope")? {
        let raw = fs::read(path).map_err(|e| e.to_string())?;
        let e = VetKdEnvelope::from_canonical_bytes(&raw)?;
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
    let tpk_id_opt = get_opt_checked(args, "--tpk-id")?;
    let transport = if has_flag(args, "--public-tpk") {
        if tpk_opt.is_some() || tpk_id_opt.is_some() {
            return Err("choose one transport key".into());
        }
        TransportKeyRef::PublicDeterministic
    } else if let Some(raw_id) = tpk_id_opt {
        if tpk_opt.is_some() {
            return Err("choose either --tpk or --tpk-id".into());
        }
        if matches!(scope, VetKdIdentityScope::BeaconRound { .. }) {
            return Err("KEY_SCOPE_MISMATCH".into());
        }
        TransportKeyRef::Registered {
            tpk_id: vetkd_inputs::parse_tpk_id_hex(&raw_id)?.into(),
        }
    } else {
        let path = tpk_opt.ok_or("request-key requires --tpk, --tpk-id or --public-tpk")?;
        let tpk = cbor2::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let tr = TransportKeyRef::Inline { tpk };
        tr.resolve_legacy(&chain, &scope, identity)?;
        tr
    };
    if matches!(transport, TransportKeyRef::PublicDeterministic) {
        transport.resolve_legacy(&chain, &scope, identity)?;
    }
    submit_signed_tx(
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
        true,
    )?;
    Ok(())
}

fn extract_key(args: &[String], base_url: &str) -> Result<(), String> {
    let kp = get_opt(args, "--key").ok_or("extract-key requires --key <key.json>")?;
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
    let out = get_opt(args, "--out").ok_or("extract-key requires --out <sk_id.cbor>")?;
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
    let inline = get_opt(args, "--tpk").is_some()
        || get_opt(args, "--tsk").is_some()
        || get_opt(args, "--tpk-id").is_some();
    if has_flag(args, "--public-tpk") && (!public_scope || inline) {
        return Err("--public-tpk requires a public timelock and no inline keys".into());
    }
    let use_public_tpk =
        has_flag(args, "--public-tpk") || (is_utc_timelock && public_scope && !inline);
    let (tpk_opt, registered_tpk_id, tsk) = if use_public_tpk {
        let (tpk, tsk) = derive_public_transport_keypair(&chain_id, &scope_str, &id_str);
        (Some(tpk), None, tsk)
    } else if let Some(raw_id) = get_opt(args, "--tpk-id") {
        if get_opt(args, "--tpk").is_some() {
            return Err("choose either --tpk or --tpk-id".into());
        }
        let tsk_p = get_opt(args, "--tsk").ok_or("--tpk-id requires --tsk <tsk.cbor>")?;
        let tpk_id = vetkd_inputs::parse_tpk_id_hex(&raw_id)?;
        let tsk_raw = Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
        let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
        (None, Some(tpk_id), tsk)
    } else {
        match (get_opt(args, "--tpk"), get_opt(args, "--tsk")) {
            (Some(tpk_p), Some(tsk_p)) => {
                let tpk: PqTransportPublicKey =
                    cbor2::from_slice(&fs::read(&tpk_p).map_err(|e| e.to_string())?)
                        .map_err(|e| format!("decode tpk CBOR: {}", e))?;
                let tsk_raw = Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
                let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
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
    )
    .map_err(|e| format!("vetkd extract-key failed {e}"))?;
    let agg: AggregatedEncryptedVetKdShare =
        serde_json::from_slice(&resp_body).map_err(|e| e.to_string())?;
    let sk_id = client_recover_and_verify_identity_key(&mpk, &tsk, &scope_str, &id_str, &agg)?;
    let sk_cbor = Zeroizing::new(if use_public_tpk || has_flag(args, "--compact") {
        sk_id.to_compact_cbor_bytes()?
    } else {
        sk_id.to_cbor_bytes()?
    });
    write_secret_0600(&out, &sk_cbor)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "extracted_and_verified",
            "scope": scope_str,
            "identity": id_str,
            "publicTransportKey": use_public_tpk,
            "skIdCborBytes": sk_cbor.len(),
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
    let tsk_p = get_opt(args, "--tsk").ok_or("recover-key requires --tsk <tsk.cbor>")?;

    let scope_str =
        get_opt(args, "--scope").ok_or("recover-key requires --scope <canonical_scope>")?;
    let id_str =
        get_opt(args, "--identity").ok_or("recover-key requires --identity <sub_identity>")?;
    let out = get_opt(args, "--out").ok_or("recover-key requires --out <sk_id.cbor>")?;
    let tsk_raw = Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
    let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
    let (mpk, agg) = vetkd_delivery::load(args, mpk, &scope_str, &id_str)?;
    let sk_id = client_recover_and_verify_identity_key(&mpk, &tsk, &scope_str, &id_str, &agg)?;
    let sk_cbor = Zeroizing::new(sk_id.to_cbor_bytes()?);
    write_secret_0600(&out, &sk_cbor)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "recovered_and_verified",
            "scope": scope_str,
            "identity": id_str,
            "skIdCborBytes": sk_cbor.len(),
            "outPath": out,
        }))
        .unwrap()
    );
    Ok(())
}

fn decrypt(args: &[String], base_url: &str) -> Result<(), String> {
    let mpk = load_vetkd_mpk(args, base_url)?;
    let sk_p = get_opt(args, "--sk-id").ok_or("decrypt requires --sk-id <sk_id.cbor>")?;
    let ct_p = get_opt(args, "--ct").ok_or("decrypt requires --ct <ct.cbor|json>")?;
    let sk_raw = Zeroizing::new(fs::read(&sk_p).map_err(|e| e.to_string())?);
    let sk_id = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &sk_raw)?;
    let ct_raw = fs::read(&ct_p).map_err(|e| e.to_string())?;
    let pt = Zeroizing::new(if has_flag(args, "--envelope") {
        let chain_id = vetkd_chain_id(args, base_url, true)?;
        let env = VetKdEnvelope::from_canonical_bytes(&ct_raw)?;
        ValidatedVetKdMpk::try_new(mpk)?.open(&chain_id, &sk_id, env)?
    } else {
        let ct: PqVetKdCiphertext = if ct_p.ends_with(".cbor") {
            cbor2::from_slice(&ct_raw).map_err(|e| e.to_string())?
        } else {
            let env_v: Value = serde_json::from_slice(&ct_raw).map_err(|e| e.to_string())?;
            if env_v.get("ciphertext").is_some() {
                serde_json::from_value(env_v["ciphertext"].clone()).map_err(|e| e.to_string())?
            } else {
                serde_json::from_value(env_v).map_err(|e| e.to_string())?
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
    let kp = get_opt(args, "--key").ok_or("vetkd derive requires --key <key.json>")?;
    let kf = KeyFile::load(&kp)?;
    let mpk = load_vetkd_mpk(args, base_url)?;
    let ct_path = get_opt(args, "--ct").ok_or("derive requires --ct <ct.json>")?;
    let env_v: Value = serde_json::from_slice(&fs::read(&ct_path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let suffix = env_v["identitySuffix"]
        .as_str()
        .ok_or("missing identitySuffix")?
        .to_string();
    let scope_opt: Option<VetKdIdentityScope> = env_v
        .get("scope")
        .filter(|v| !v.is_null())
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| e.to_string())?;
    let ct: PqVetKdCiphertext =
        serde_json::from_value(env_v["ciphertext"].clone()).map_err(|e| e.to_string())?;
    let chain_id = vetkd_chain_id(args, base_url, false)?;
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
    let (tpk_opt, registered_tpk_id, tsk) = if let Some(raw_id) = get_opt(args, "--tpk-id") {
        let tsk_p = get_opt(args, "--tsk").ok_or("--tpk-id requires --tsk <tsk.cbor>")?;
        let tpk_id = vetkd_inputs::parse_tpk_id_hex(&raw_id)?;
        let tsk_raw = Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
        let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
        (None, Some(tpk_id), tsk)
    } else {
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
    )
    .map_err(|e| format!("vetkd derive failed {e}"))?;
    let agg: AggregatedEncryptedVetKdShare =
        serde_json::from_slice(&resp_body).map_err(|e| e.to_string())?;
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
    let out = get_opt(args, "--out").ok_or("timelock-encrypt requires --out <ct.cbor|json>")?;
    let scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
    let (scope_str, identity_str) = scope.extraction_input(&chain_id, &identity_str)?;
    let mut rng = os_seeded_rng();
    let mut result = json!({
        "status": "timelock_encrypted_offline",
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
        if out.ends_with(".json") {
            return Err("timelock envelopes require CBOR output".into());
        }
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
        cbor2::to_canonical_vec(&env).map_err(|e| e.to_string())?
    } else {
        let ct = try_pq_vetkd_encrypt(&mpk, &scope_str, identity_str, &plain, &mut rng)?;
        let wire_len = ct.compact_wire_bytes();
        result["compactWireBytes"] = json!(wire_len);
        if out.ends_with(".cbor") || out.ends_with(".ct") {
            cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec_pretty(&json!({
                "identitySuffix": identity_str,
                "unlockUnixSecs": unlock_unix_secs,
                "scope": scope,
                "enforcedScope": scope_str,
                "enforcedIdentity": identity_str,
                "compactWireBytes": wire_len,
                "ciphertext": ct,
            }))
            .map_err(|e| e.to_string())?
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
        .ok_or("timelock-decrypt requires --in <ct.cbor|json>")?;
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
    let key_raw: Zeroizing<Vec<u8>> = if let Some(key_p) = get_opt_checked(args, "--key")? {
        Zeroizing::new(fs::read(&key_p).map_err(|e| format!("read {}: {}", key_p, e))?)
    } else {
        if identity != DEFAULT_PUBLIC_TIMELOCK_IDENTITY {
            return Err("custom timelock identities require --key".into());
        }
        let mut url = format!("{base_url}/chain/timelock/utc/{unlock_secs}");
        if let Some(id) = master {
            url.push_str(&format!("?key_id={}", hex::encode(id)));
        }
        let r = http_request("GET", &url, None, Some("application/json"), &[])?;
        if r.status != 200 {
            return Err(format!(
                "GET /chain/timelock/utc/{} returned HTTP {}: {}",
                unlock_secs,
                r.status,
                String::from_utf8_lossy(&r.body)
            ));
        }
        Zeroizing::new(r.body)
    };
    let sk_cbor: Zeroizing<Vec<u8>> = if let Ok(v) = serde_json::from_slice::<Value>(&key_raw) {
        let hex_s = v
            .get("packedSkCborHex")
            .or_else(|| v.get("packed_sk_cbor_hex"))
            .and_then(Value::as_str)
            .ok_or("timelock key JSON missing packedSkCborHex")?;
        Zeroizing::new(hex::decode(hex_s.trim()).map_err(|e| e.to_string())?)
    } else {
        key_raw
    };
    let sk_id = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &sk_cbor)?;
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
