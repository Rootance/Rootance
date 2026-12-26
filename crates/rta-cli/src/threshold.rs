use super::*;

fn extract_unverified_vetkd_receipt_aggregate(
    status: &ThresholdStatusResponse,
    call_id: u64,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    if status.call_id != call_id || status.kind != "receipt" {
        return Err("expected a delivered vetKD receipt".into());
    }
    let key = rta_core::state_delta::receipt_state_key(call_id);
    if status.proof.state_key() != key {
        return Err("receipt state key mismatch".into());
    }
    let raw_bytes: &[u8] = match &status.proof {
        StateProofEnvelope::Simplex(s) => match &s.proof {
            rta_core::light_client::QmdbStateProof::Inclusion { encoded_value, .. } => {
                encoded_value.as_slice()
            }
            rta_core::light_client::QmdbStateProof::Exclusion { .. } => {
                return Err("missing receipt value".into())
            }
        },
        StateProofEnvelope::Standalone(s) => match &s.proof {
            rta_core::state_delta::V8StateProof::Inclusion(leaf) => leaf.value.as_slice(),
            rta_core::state_delta::V8StateProof::Exclusion { .. } => {
                return Err("missing receipt value".into())
            }
        },
    };
    let rta_core::state_delta::DecodedStateEntry::CompletedReceipt(
        rta_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
            call_id: rec_id,
            aggregated_share,
            ..
        },
    ) = rta_core::state_delta::decode_state_db_entry(&key, raw_bytes)?
    else {
        return Err("expected a delivered vetKD receipt".into());
    };
    if rec_id != call_id {
        return Err("receipt call_id mismatch".into());
    }
    aggregated_share.validate()?;
    Ok(aggregated_share)
}

fn submit_threshold_order(full_args: &[String], order_args: &[String]) -> Result<(), String> {
    let mut file = None;
    let mut url = None;
    let mut iter = order_args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if matches!(arg, "--cbor" | "--json") {
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        if flag == "--format" {
            let _ = inline
                .or_else(|| iter.next().filter(|v| !v.starts_with("--")))
                .filter(|v| !v.is_empty())
                .ok_or("--format requires json or cbor")?;
            continue;
        }
        let slot = match flag {
            "--file" | "--cbor-file" => &mut file,
            "--url" => &mut url,
            _ => return Err(format!("unexpected threshold order argument: {arg}")),
        };
        if slot.is_some() {
            return Err(format!("duplicate threshold order option: {flag}"));
        }
        let value = inline
            .or_else(|| iter.next().filter(|v| !v.starts_with("--")))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} requires a value"))?;
        *slot = Some(value);
    }
    let file_path = file.ok_or("expected --file <order.json|cbor> (or --cbor-file)")?;
    if fs::metadata(file_path).map_err(|e| e.to_string())?.len() > 1024 * 1024 {
        return Err("order exceeds 1 MiB".into());
    }
    let (file_fmt, order): (WireFormat, rta_core::threshold::GatewayOrder) =
        read_canonical_wire_file(file_path)?;
    let fmt = cli_explicit_wire_format(full_args)?.unwrap_or(file_fmt);
    let body = fmt.encode(&order)?;
    if body.len() > 1024 * 1024 {
        return Err("order exceeds 1 MiB".into());
    }
    let base_url = url.unwrap_or(DEFAULT_URL).trim_end_matches('/');
    let ct = fmt.content_type();
    let response = http_request(
        "POST",
        &format!("{base_url}/chain/threshold/order"),
        Some(ct),
        Some(ct),
        &body,
    )?;
    if !matches!(response.status, 200 | 202) {
        return Err(format!(
            "threshold HTTP {}: {}",
            response.status,
            format_http_error_body(fmt, &response.body)
        ));
    }
    let adm: AdmissionResponse = fmt.decode(&response.body)?;
    println!(
        "{}",
        json!({
            "verified": false,
            "format": fmt.as_str(),
            "response": wire_codec::to_json_value(&adm)?,
        })
    );
    Ok(())
}

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    match args.get(1).map(String::as_str) {
        Some("order") => return submit_threshold_order(args, &args[2..]),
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
    let fmt = cli_wire_format(args)?;
    let (url, accept) = proof_request(format!("{base_url}/chain/threshold/{id}"), args)?;
    let response = http_until("GET", &url, None, Some(accept), &[], deadline)?;
    if !matches!(response.status, 200 | 202) {
        return Err(format!(
            "threshold HTTP {}: {}",
            response.status,
            format_http_error_body(fmt, &response.body)
        ));
    }
    let status: ThresholdStatusResponse = fmt.decode(&response.body)?;
    let delivery = get_opt_checked(args, "--delivery-out")?;
    let aggregate_out = get_opt_checked(args, "--aggregate-out")?;
    if delivery.is_some() && delivery == aggregate_out {
        return Err("--delivery-out and --aggregate-out must be distinct".into());
    }
    let has_pins = get_opt_checked(args, "--validator-keys")?.is_some()
        || get_opt_checked(args, "--trusted-pk")?.is_some()
        || get_opt_checked(args, "--consensus-pk-digest")?.is_some()
        || get_opt_checked(args, "--validator-set-digest")?.is_some()
        || get_opt_checked(args, "--wots-root")?.is_some()
        || get_opt_checked(args, "--landmarks")?.is_some();
    if has_pins {
        let chain = get_opt_checked(args, "--chain-id")?.ok_or("expected --chain-id")?;
        if delivery.is_some() && status.kind != "receipt" {
            return Err("wrong chain, call or receipt type".into());
        }
        let report = vetkd_delivery::verify_status_in_process(args, &status, id, &chain)?;
        if let Some(ref path) = delivery {
            let _ = vetkd_delivery::verified_receipt(&status, args, id, &chain)?;
            write_wire_file(args, path, &status, false)?;
        }
        if let Some(ref out) = aggregate_out {
            let aggregated_share = extract_unverified_vetkd_receipt_aggregate(&status, id)?;
            write_wire_file(args, out, &aggregated_share, false)?;
        }
        println!("{}", report);
    } else if delivery.is_some() {
        return Err("--delivery-out requires --validator-keys (or --trusted-pk / --landmarks)".into());
    } else {
        if let Some(ref out) = aggregate_out {
            let aggregated_share = extract_unverified_vetkd_receipt_aggregate(&status, id)?;
            write_wire_file(args, out, &aggregated_share, false)?;
        }
        println!(
            "{}",
            json!({
                "verified": false,
                "response": wire_codec::to_json_value(&status)?,
            })
        );
    }
    Ok(())
}

#[test]
fn vetkd_receipt_export_is_bound_to_call_and_aggregate_shape() {
    use rta_core::light_client::{QmdbStateProof, SimplexProofAuthCbor};
    use rta_core::pq_vetkd::{VETKD_SHARE_U_PACKED_BYTES, VETKD_SHARE_V_PACKED_BYTES};
    use rta_core::stable_codec::StableCodec;
    let aggregate = AggregatedEncryptedVetKdShare {
        u_sum_packed: vec![0; VETKD_SHARE_U_PACKED_BYTES].into(),
        v_sum_packed: vec![0; VETKD_SHARE_V_PACKED_BYTES].into(),
        share_count: 2,
    };
    let receipt = rta_core::chain_kernel::ThresholdSyscallReceipt::VetKdDerived {
        call_id: 7,
        completed_height: 9,
        enforced_scope: "x".into(),
        identity: "public".into(),
        aggregated_share: aggregate.clone(),
        delivery_epoch: None,
    };
    let raw = rta_core::state_delta::encode_receipt_value(&receipt).unwrap();
    let wrap = |bytes: &[u8]| ThresholdStatusResponse {
        call_id: 7,
        kind: "receipt".into(),
        proof: StateProofEnvelope::Simplex(SimplexStateProofCbor {
            state_key: rta_core::state_delta::receipt_state_key(7).into(),
            proof: QmdbStateProof::Inclusion {
                encoded_value: bytes.to_vec().into(),
                proof_bytes: Vec::new().into(),
            },
            target_header: tests::first_header(),
            auth: SimplexProofAuthCbor::Landmark {
                landmark_id: 1,
                landmark_tree_size: 1,
                inclusion_proof: Vec::new().into(),
            },
        }),
    };
    let valid = wrap(&raw);
    assert_eq!(
        extract_unverified_vetkd_receipt_aggregate(&valid, 7).unwrap(),
        aggregate
    );
    assert!(extract_unverified_vetkd_receipt_aggregate(&valid, 8).is_err());

    // Simulate a well-formed CBOR receipt with an incomplete packed share.
    let mut repr = receipt.to_repr().unwrap();
    repr.aggregated_share.as_mut().unwrap().u_sum_packed = Vec::new().into();
    let mut malformed = vec![raw[0]];
    cbor2::to_canonical_vec_into(&repr, &mut malformed).unwrap();
    assert!(extract_unverified_vetkd_receipt_aggregate(&wrap(&malformed), 7).is_err());
}
