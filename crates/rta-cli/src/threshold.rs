use super::*;

fn vetkd_receipt_aggregate(
    status: &Value,
    call_id: u64,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    let key = rta_core::state_delta::receipt_state_key(call_id);
    let encoded = status["encoded_value_hex"]
        .as_str()
        .ok_or("missing receipt value")?;
    let bytes = hex::decode(encoded).map_err(|e| e.to_string())?;
    let rta_core::state_delta::DecodedStateEntry::CompletedReceipt(
        rta_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share, ..
        },
    ) = rta_core::state_delta::decode_state_db_entry(&key, &bytes)?
    else {
        return Err("expected a delivered vetKD receipt".into());
    };
    aggregated_share.validate()?;
    Ok(aggregated_share)
}

// QMDB and Simplex stay in the optional local validator binary. Only
// explicitly pinned local keys are passed into its offline verifier.
fn verify_threshold_status(
    base: &str,
    id: u64,
    chain: &str,
    file: &str,
    dev: bool,
    status: &Value,
    deadline: Instant,
) -> Result<(Value, Vec<u8>), String> {
    let get = |path: &str| -> Result<Vec<u8>, String> {
        let r = http_until(
            "GET",
            &format!("{base}/chain/{path}"),
            None,
            None,
            &[],
            deadline,
        )?;
        if r.status != 200 {
            return Err("finality proof unavailable".into());
        }
        Ok(r.body)
    };
    let height = status["anchor_height"]
        .as_u64()
        .ok_or("missing proof height")?;
    let packet = get(&format!("threshold/finality/{height}"))?;
    let mut suffix = Vec::new();
    let mut digest = status["simplex_digest_hex"]
        .as_str()
        .ok_or("missing digest")?
        .to_owned();
    let target = status["certified_digest_hex"]
        .as_str()
        .ok_or("missing certified digest")?;
    let mut bytes = 0usize;
    while digest != target {
        if suffix.len() >= 32 {
            return Err("finality suffix too long".into());
        }
        let h = height
            .checked_add(suffix.len() as u64 + 1)
            .ok_or("height overflow")?;
        let block: Value =
            serde_json::from_slice(&get(&format!("block/{h}"))?).map_err(|e| e.to_string())?;
        digest = block["digest_hex"]
            .as_str()
            .ok_or("missing chain link")?
            .to_owned();
        let encoded = block["simplex_block_cbor_hex"]
            .as_str()
            .ok_or("missing block")?;
        bytes += encoded.len();
        if bytes > 8 * 1024 * 1024 {
            return Err("oversized finality path".into());
        }
        suffix.push(encoded.to_owned());
    }
    let bundle = json!({"id":id, "chain":chain, "height":height,
        "packet":hex::encode(packet),"suffix":suffix,"kind":status["type"],
        "proof":status["verifiable_proof_cbor_hex"],"value":status["encoded_value_hex"]});
    let stdout = vetkd_delivery::verify(&bundle, file, dev, false)?;
    Ok((bundle, stdout))
}

fn submit_threshold_order(args: &[String]) -> Result<(), String> {
    let mut file = None;
    let mut url = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let slot = match flag {
            "--cbor-file" => &mut file,
            "--url" => &mut url,
            _ => return Err(format!("unexpected threshold order argument: {arg}")),
        };
        if slot.is_some() {
            return Err(format!("duplicate threshold order option: {flag}"));
        }
        let value = inline
            .or_else(|| args.next().filter(|v| !v.starts_with("--")))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} requires a value"))?;
        *slot = Some(value);
    }
    let bytes = fs::read(file.ok_or("expected --cbor-file")?).map_err(|e| e.to_string())?;
    if bytes.len() > 1024 * 1024 {
        return Err("order exceeds 1 MiB".into());
    }
    let order: rta_core::threshold::GatewayOrder =
        cbor2::from_slice(&bytes).map_err(|e| e.to_string())?;
    if bytes != cbor2::to_canonical_vec(&order).map_err(|e| e.to_string())? {
        return Err("noncanonical GatewayOrder".into());
    }
    let base_url = url.unwrap_or(DEFAULT_URL).trim_end_matches('/');
    let response = http_request(
        "POST",
        &format!("{base_url}/chain/threshold/order"),
        Some("application/cbor"),
        Some("application/json"),
        &bytes,
    )?;
    if !matches!(response.status, 200 | 202) {
        return Err(format!("threshold HTTP {}", response.status));
    }
    let data: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    println!("{}", json!({"verified": false, "response": data}));
    Ok(())
}

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    match args.get(1).map(String::as_str) {
        Some("order") => return submit_threshold_order(&args[2..]),
        Some("status") => {}
        _ => return Err("expected threshold status or threshold order".into()),
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let id = get_opt_checked(args, "--call-id")?
        .ok_or("expected --call-id")?
        .parse::<u64>()
        .map_err(|_| "invalid call id")?;
    if !(1..1 << 56).contains(&id) {
        return Err("invalid call id".into());
    }
    let response = http_until(
        "GET",
        &format!("{base_url}/chain/threshold/{id}"),
        None,
        Some("application/json"),
        &[],
        deadline,
    )?;
    if !matches!(response.status, 200 | 202) {
        return Err(format!("threshold HTTP {}", response.status));
    }
    let data: serde_json::Value =
        serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    let delivery = get_opt_checked(args, "--delivery-out")?;
    let aggregate_out = get_opt_checked(args, "--aggregate-out")?;
    if delivery.is_some() && delivery == aggregate_out {
        return Err("--delivery-out and --aggregate-out must be distinct".into());
    }
    let verified_output = if let Some(file) = get_opt_checked(args, "--validator-keys")? {
        let chain = get_opt_checked(args, "--chain-id")?.ok_or("expected --chain-id")?;
        if delivery.is_some() && data["type"] != "receipt" {
            return Err("wrong chain, call or receipt type".into());
        }
        let (proof, stdout_bytes) = verify_threshold_status(
            base_url,
            id,
            &chain,
            &file,
            has_flag(args, "--dev"),
            &data,
            deadline,
        )?;
        if let Some(path) = delivery {
            vetkd_delivery::receipt(&proof, id, &chain)?;
            fs::write(path, serde_json::to_vec(&proof).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        }
        Some(stdout_bytes)
    } else if delivery.is_some() {
        return Err("--delivery-out requires --validator-keys".into());
    } else {
        None
    };
    if let Some(out) = aggregate_out {
        let aggregated_share = vetkd_receipt_aggregate(&data, id)?;
        let bytes = cbor2::to_canonical_vec(&aggregated_share).map_err(|e| e.to_string())?;
        fs::write(out, bytes).map_err(|e| e.to_string())?;
    }
    if let Some(stdout_bytes) = verified_output {
        std::io::stdout()
            .write_all(&stdout_bytes)
            .map_err(|e| e.to_string())?;
    } else {
        println!("{}", serde_json::json!({"verified":false,"response":&data}));
    }
    Ok(())
}

#[test]
fn vetkd_receipt_export_is_bound_to_call_and_aggregate_shape() {
    use rta_core::pq_vetkd::{VETKD_SHARE_U_PACKED_BYTES, VETKD_SHARE_V_PACKED_BYTES};
    let aggregate = AggregatedEncryptedVetKdShare {
        u_sum_packed: vec![0; VETKD_SHARE_U_PACKED_BYTES].into(),
        v_sum_packed: vec![0; VETKD_SHARE_V_PACKED_BYTES].into(),
        share_count: 2,
    };
    use rta_core::stable_codec::StableCodec;
    let receipt = rta_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
        call_id: 7,
        completed_height: 9,
        enforced_scope: "x".into(),
        identity: "public".into(),
        aggregated_share: aggregate.clone(),
        delivery_epoch: None,
    };
    let raw = rta_core::state_delta::encode_receipt_value(&receipt).unwrap();
    let status = |bytes: &[u8]| json!({"encoded_value_hex": hex::encode(bytes)});
    let valid = status(&raw);
    assert_eq!(vetkd_receipt_aggregate(&valid, 7).unwrap(), aggregate);
    assert!(vetkd_receipt_aggregate(&valid, 8).is_err());

    // Simulate a well-formed CBOR receipt with an incomplete packed share.
    let mut repr = receipt.to_repr().unwrap();
    repr.aggregated_share.as_mut().unwrap().u_sum_packed = Vec::new().into();
    let mut malformed = vec![raw[0]];
    cbor2::to_canonical_vec_into(&repr, &mut malformed).unwrap();
    assert!(vetkd_receipt_aggregate(&status(&malformed), 7).is_err());
}
