use super::*;

fn mtc_log_number(track: MtcCaTrack, explicit: Option<String>) -> Result<u16, String> {
    let Some(s) = explicit else {
        return Ok(track.initial_log_number());
    };
    let n = s.parse().map_err(|_| format!("invalid --log {s}"))?;
    if !track.allows_log_number(n) {
        return Err(format!("log {n} does not belong to {}", track.slug()));
    }
    Ok(n)
}

#[test]
fn mtc_log_defaults_and_explicit_generations() {
    use MtcCaTrack::*;
    assert_eq!(mtc_log_number(TrackAPublicWebPki, None).unwrap(), 1);
    assert_eq!(mtc_log_number(TrackBSovereignAgent, None).unwrap(), 32769);
    assert_eq!(
        mtc_log_number(TrackBSovereignAgent, Some("32770".into())).unwrap(),
        32770
    );
    for bad in ["x", "0", "32768", "65536"] {
        assert!(mtc_log_number(TrackBSovereignAgent, Some(bad.into())).is_err());
    }
}

fn parse_cli_track(s: &str) -> Result<MtcCaTrack, String> {
    match s.trim() {
        "track-a" | "a" | "A" => Ok(MtcCaTrack::TrackAPublicWebPki),
        "track-b" | "b" | "B" => Ok(MtcCaTrack::TrackBSovereignAgent),
        other => Err(format!(
            "unknown MTC track '{}' (expected track-a or track-b)",
            other
        )),
    }
}

pub(super) fn preferred_mtc_log_prefix(urls: &[String]) -> Option<&str> {
    urls.iter()
        .find(|u| u.starts_with("https://"))
        .or_else(|| urls.iter().find(|u| u.starts_with("http://")))
        .map(String::as_str)
}

pub(super) fn verify(args: &[String], base_url: &str) -> Result<(), String> {
    let cert_p =
        get_opt_checked(args, "--cert")?.ok_or("mtc-verify requires --cert <mtc.pem|der>")?;
    let cert_der = load_cert_der(&cert_p)?;
    let now_unix: u64 = match get_opt_checked(args, "--now")? {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| format!("invalid --now UNIX timestamp '{}'", s))?,
        None => unix_now_secs(),
    };
    let explicit_track = get_opt_checked(args, "--track")?
        .map(|s| parse_cli_track(&s))
        .transpose()?;
    let ca_opt = get_opt_checked(args, "--ca")?;
    let cosigners_opt = get_opt_checked(args, "--cosigners")?;
    let allow_unpinned = has_flag(args, "--allow-unpinned");
    let allow_missing_revocation = has_flag(args, "--allow-missing-revocation");
    let trust_pinned = ca_opt.is_some() && cosigners_opt.is_some();
    if !trust_pinned && !allow_unpinned {
        return Err(
            "MTC_UNPINNED_TRUST_ANCHORS: pass locally pinned --ca <ca.pem> and --cosigners <cosigners.json> (or pass --allow-unpinned for structural-only inspection)"
                .into(),
        );
    }

    let (cert_serial_u64, _) = extract_mtc_x509_serial_and_spki(&cert_der)?;
    let cert_log_no = (cert_serial_u64 >> 48) as u16;
    let target =
        rta_core::mtc_plants::verify::mtc_landmark_target(&cert_der).map_err(|e| e.to_string())?;
    let evidence = get_opt_checked(args, "--evidence")?
        .map(|p| -> Result<Value, String> {
            if !trust_pinned {
                return Err("--evidence requires pinned --ca and --cosigners".into());
            }
            let doc: Value = serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            if doc["serialNumber"].as_u64() != Some(cert_serial_u64) {
                return Err("wrong MTC evidence serial".into());
            }
            Ok(doc)
        })
        .transpose()?;
    let mut exported_checkpoint = None;
    let mut exported_subtrees = Vec::new();
    let inferred_track = if MtcCaTrack::TrackAPublicWebPki.allows_log_number(cert_log_no) {
        MtcCaTrack::TrackAPublicWebPki
    } else {
        MtcCaTrack::TrackBSovereignAgent
    };
    let track_for_fetch = explicit_track.unwrap_or(inferred_track);

    let cosigners_json: Value = match &cosigners_opt {
        Some(cp) => {
            let raw = fs::read(cp).map_err(|e| format!("read {}: {}", cp, e))?;
            serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {}", cp, e))?
        }
        None => {
            let url = format!(
                "{}/pki/mtc/{}/cosigners.json",
                base_url,
                track_for_fetch.slug()
            );
            let r = http_request("GET", &url, None, None, &[])?;
            if r.status != 200 {
                return Err(format!("fetch {} failed HTTP {}", url, r.status));
            }
            serde_json::from_slice(&r.body).map_err(|e| e.to_string())?
        }
    };

    let track = match explicit_track {
        Some(t) => t,
        None => match cosigners_json["track"].as_str() {
            Some(s) => parse_cli_track(s)?,
            None => track_for_fetch,
        },
    };

    let ca_der = match &ca_opt {
        Some(ca_p) => load_cert_der(ca_p)?,
        None => {
            let url = format!("{}/pki/mtc/{}/ca.pem", base_url, track.slug());
            let r = http_request("GET", &url, None, None, &[])?;
            if r.status != 200 {
                return Err(format!("fetch {} failed HTTP {}", url, r.status));
            }
            let pem_s = String::from_utf8(r.body).map_err(|_| "invalid UTF-8 CA PEM")?;
            from_pem(&pem_s)?.1
        }
    };
    let parsed_ca = parse_unsigned_mtc_ca_certificate_der(&ca_der)?;

    let mirror_cosigners = TrustedCosignerKey::mirrors_from_json(&cosigners_json)?;

    // Discover C2SP log prefix URL from `--log-prefix`, explicit `--url`, or CA extension
    // `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`, `M04`, `M07`, `M15`):
    let explicit_url = get_opt_checked(args, "--url")?;
    let checkpoint_file_opt = get_opt_checked(args, "--checkpoint-file")?;
    let landmarks_file_opt = get_opt_checked(args, "--landmarks-file")?;
    let log_prefix_url = if let Some(lp) = get_opt_checked(args, "--log-prefix")? {
        lp.trim_end_matches('/').to_string()
    } else if let Some(ref u) = explicit_url {
        format!("{}/mtc/{}", u.trim_end_matches('/'), track.slug())
    } else if let Some(http_prefix) = preferred_mtc_log_prefix(&parsed_ca.log_prefix_urls) {
        http_prefix.trim_end_matches('/').to_string()
    } else if let Some(ref ext_prefix) = parsed_ca.log_prefix_url {
        if ext_prefix.starts_with("http://") || ext_prefix.starts_with("https://") {
            ext_prefix.trim_end_matches('/').to_string()
        } else {
            format!("{}/mtc/{}", base_url.trim_end_matches('/'), track.slug())
        }
    } else {
        format!("{}/mtc/{}", base_url.trim_end_matches('/'), track.slug())
    };
    let gateway_base_for_status = if let Some(ref u) = explicit_url {
        u.trim_end_matches('/').to_string()
    } else if let Some(stripped) = log_prefix_url.strip_suffix(&format!("/mtc/{}", track.slug())) {
        stripped.to_string()
    } else {
        base_url.trim_end_matches('/').to_string()
    };

    // Enforce CA-signed fresh revocation & retired-generation status (`M04`):
    let mut revoked_ranges = Vec::new();
    if let Some(rev_s) = get_opt_checked(args, "--revoked-serial")? {
        let serial = rev_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --revoked-serial '{}'", rev_s))?;
        revoked_ranges.push(RevokedSerialRange::single(serial));
    }
    let rev_status_doc: Option<Value> = if let Some(doc) = &evidence {
        Some(doc["revocationStatus"].clone())
    } else if let Some(rp) = get_opt_checked(args, "--revocation-status")? {
        let raw = fs::read(&rp).map_err(|e| format!("read {}: {}", rp, e))?;
        Some(serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {}", rp, e))?)
    } else {
        let status_url = format!(
            "{}/pki/mtc/{}/cosigners.json",
            gateway_base_for_status,
            track.slug()
        );
        match http_request("GET", &status_url, None, None, &[]) {
            Ok(r) if r.status == 200 => {
                Some(serde_json::from_slice(&r.body).map_err(|e| e.to_string())?)
            }
            Ok(r) if allow_missing_revocation => {
                let _ = r;
                None
            }
            Ok(r) => {
                return Err(format!(
                    "MTC_REVOCATION_STATUS_UNAVAILABLE: GET {} returned HTTP {}",
                    status_url, r.status
                ));
            }
            Err(_) if allow_missing_revocation => None,
            Err(e) => {
                return Err(format!(
                    "MTC_REVOCATION_STATUS_UNAVAILABLE: {} (pass --revocation-status <file> or --allow-missing-revocation)",
                    e
                ));
            }
        }
    };

    let mut revocation_verified = false;
    let mut verified_rev_window: Option<(u64, u64)> = None;
    let mut verified_status_landmarks: Vec<TrustedLandmarkSubtree> = Vec::new();
    if let Some(ref sdoc) = rev_status_doc {
        let sig_hex = sdoc["statusSignatureHex"].as_str().ok_or(
            "MTC_REVOCATION_STATUS_UNSIGNED: missing statusSignatureHex in revocation status response",
        )?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("bad statusSignatureHex: {e}"))?;
        let issued_at = sdoc["statusIssuedAtUnix"]
            .as_u64()
            .ok_or("missing statusIssuedAtUnix")?;
        let expires_at = sdoc["statusExpiresAtUnix"]
            .as_u64()
            .ok_or("missing statusExpiresAtUnix")?;
        let cur_log_u64 = sdoc["currentLogNumber"]
            .as_u64()
            .ok_or("missing currentLogNumber")?;
        let cur_log_no =
            u16::try_from(cur_log_u64).map_err(|_| "currentLogNumber out of u16 range")?;
        let mut rev_serials = Vec::new();
        if let Some(arr) = sdoc["revokedSerials"].as_array() {
            for v in arr {
                let s = v.as_u64().ok_or("invalid revokedSerials entry")?;
                rev_serials.push(s);
            }
        }
        let mut ret_ranges = Vec::new();
        if let Some(arr) = sdoc["retiredSerialRanges"].as_array() {
            for item in arr {
                let start_inc = item["startInclusive"]
                    .as_u64()
                    .ok_or("missing retiredSerialRanges.startInclusive")?;
                let end_inc = item["endInclusive"]
                    .as_u64()
                    .ok_or("missing retiredSerialRanges.endInclusive")?;
                if start_inc > end_inc {
                    return Err("INVALID_RETIRED_SERIAL_RANGE_ORDER".into());
                }
                ret_ranges.push(RevokedSerialRange::inclusive(start_inc, end_inc));
            }
        }
        let status_landmarks = TrustedLandmarkSubtree::vec_from_json(sdoc)?;
        verify_mtc_revocation_status_signature(
            &parsed_ca.ca_id,
            parsed_ca.cosigner_alg,
            &parsed_ca.cosigner_public_key,
            issued_at,
            expires_at,
            cur_log_no,
            &rev_serials,
            &ret_ranges,
            &status_landmarks,
            &sig_bytes,
            now_unix,
        )?;
        for s in rev_serials {
            revoked_ranges.push(RevokedSerialRange::single(s));
        }
        revoked_ranges.extend(ret_ranges);
        verified_rev_window = Some((issued_at, expires_at));
        verified_status_landmarks = status_landmarks;
        revocation_verified = true;
    }

    let policy = match track {
        MtcCaTrack::TrackAPublicWebPki => MtcCosignerPolicy::track_a_cqrp(),
        MtcCaTrack::TrackBSovereignAgent => MtcCosignerPolicy::track_b_default(),
    };
    // Initialize verifier context with ZERO pre-trusted landmarks (`M01`); landmarks are admitted
    // ONLY after verifying BOTH CA-signed status metadata (`S1`) AND a policy-cosigned
    // `c2sp.org/signed-note` checkpoint + RFC 9162 consistency proof (`PLANTS draft-09` §7.4)!
    let mut ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track,
        policy,
        track.default_max_lifetime_secs(),
        mirror_cosigners,
        Vec::new(),
        revoked_ranges,
    )?;
    ctx.set_require_fresh_revocation_status(!allow_missing_revocation);
    if let Some((issued_at, expires_at)) = verified_rev_window {
        ctx.set_revocation_status_validity(issued_at, expires_at)?;
    }

    // Load offline `--landmarks-file <path>` if provided (`M15`):
    let offline_landmarks_doc: Option<Value> = match &landmarks_file_opt {
        Some(lp) => {
            let raw = fs::read(lp).map_err(|e| format!("read --landmarks-file {lp}: {e}"))?;
            Some(
                serde_json::from_slice(&raw)
                    .map_err(|e| format!("parse --landmarks-file {lp}: {e}"))?,
            )
        }
        None => None,
    };

    // Load signed-note checkpoint from offline `--checkpoint-file <path>` (`M15`) or discover via HTTP:
    let mut landmark_discovery_error: Option<String> = None;
    let cp_text_opt: Option<String> = if target.is_none() {
        None
    } else if let Some(doc) = &evidence {
        Some(
            doc["checkpoint"]
                .as_str()
                .ok_or("missing signed checkpoint in evidence")?
                .to_owned(),
        )
    } else if let Some(ref cp_path) = checkpoint_file_opt {
        let raw = fs::read_to_string(cp_path)
            .map_err(|e| format!("read --checkpoint-file {cp_path}: {e}"))?;
        Some(raw)
    } else if log_prefix_url.starts_with("https://") {
        landmark_discovery_error = Some(format!(
            "BUILTIN_CLI_HTTP_NO_TLS: discovered HTTPS log prefix '{log_prefix_url}'. {HTTP_ROUTING_HINT}. Offline verification accepts --checkpoint-file <file> --landmarks-file <file>"
        ));
        None
    } else {
        let cp_url = format!("{}/{}/checkpoint", log_prefix_url, cert_log_no);
        match http_request("GET", &cp_url, None, Some("text/plain"), &[]) {
            Ok(cp_resp) if cp_resp.status == 200 => Some(
                String::from_utf8(cp_resp.body)
                    .map_err(|_| "checkpoint not valid UTF-8".to_string())?,
            ),
            Ok(cp_resp) => {
                landmark_discovery_error = Some(format!(
                    "checkpoint discovery GET {cp_url} returned HTTP {}",
                    cp_resp.status
                ));
                None
            }
            Err(e) => {
                landmark_discovery_error =
                    Some(format!("checkpoint discovery GET {cp_url} failed: {e}"));
                None
            }
        }
    };

    if let Some(cp_text) = cp_text_opt {
        let (cp_tree_size, cp_root_hash, _cp_timestamp) =
            MtcCheckpoint::parse_and_verify_c2sp_signed_note(&cp_text, &ctx, cert_log_no)?;
        exported_checkpoint = Some(cp_text);
        let lm_source = evidence
            .as_ref()
            .or(offline_landmarks_doc.as_ref())
            .or(rev_status_doc.as_ref())
            .unwrap_or(&cosigners_json);
        let lm_array = lm_source
            .as_array()
            .or_else(|| lm_source["activeLandmarkSubtrees"].as_array());
        if let Some(arr) = lm_array {
            for item in arr {
                if item["logNumber"].as_u64() != Some(cert_log_no as u64)
                    || item["start"].as_u64().zip(item["end"].as_u64()) != target
                {
                    continue;
                }
                let mut exported = item.clone();
                let raw_log_no = item["logNumber"].as_u64().ok_or("missing logNumber")?;
                let lm_log_no = u16::try_from(raw_log_no)
                    .map_err(|_| format!("landmark logNumber {} exceeds u16::MAX", raw_log_no))?;
                if lm_log_no != cert_log_no {
                    continue;
                }
                let lm_no = item["landmarkNumber"]
                    .as_u64()
                    .ok_or("missing landmarkNumber")?;
                let start = item["start"].as_u64().ok_or("missing start")?;
                let end = item["end"].as_u64().ok_or("missing end")?;
                let expiry_unix = item["expiryUnix"].as_u64().ok_or("missing expiryUnix")?;
                let h_hex = item["subtreeHashHex"]
                    .as_str()
                    .ok_or("activeLandmarkSubtrees entry missing subtreeHashHex")?;
                let subtree_hash: [u8; 32] = hex::decode(h_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "landmark subtreeHashHex must be 32 bytes")?;
                let candidate_lm = TrustedLandmarkSubtree {
                    log_number: lm_log_no,
                    landmark_number: lm_no,
                    start,
                    end,
                    subtree_hash,
                    expiry_unix,
                };
                if revocation_verified && !verified_status_landmarks.contains(&candidate_lm) {
                    return Err(
                        "MTC_LANDMARK_NOT_AUTHENTICATED_BY_CA_STATUS: landmark metadata/expiry does not match CA-signed activeLandmarkSubtrees"
                            .into(),
                    );
                }
                if end > cp_tree_size || !is_valid_subtree_in_tree(start, end, cp_tree_size) {
                    return Err("MTC_LANDMARK_OUTSIDE_VERIFIED_CHECKPOINT_TREE".into());
                }
                if start == 0 && end == cp_tree_size {
                    if subtree_hash != cp_root_hash {
                        return Err("MTC_LANDMARK_ROOT_MISMATCH_WITH_SIGNED_CHECKPOINT".into());
                    }
                } else {
                    // Offline consistency proof via `consistencyProofHex` when provided (`M15`),
                    // else online fetch from `{log_prefix_url}/{cert_log_no}/consistency`.
                    let proof_bytes = if let Some(pf_hex) = item["consistencyProofHex"].as_str() {
                        hex::decode(pf_hex)
                            .map_err(|e| format!("invalid landmark consistencyProofHex: {e}"))?
                    } else if checkpoint_file_opt.is_some() || evidence.is_some() {
                        return Err(format!(
                            "MTC_OFFLINE_LANDMARK_MISSING_CONSISTENCY_PROOF: landmark #{lm_no} [{start},{end}) requires consistencyProofHex when checkpoint tree_size={cp_tree_size}"
                        ));
                    } else {
                        let cons_url = format!(
                            "{}/{}/consistency?start={}&end={}&new={}",
                            log_prefix_url, cert_log_no, start, end, cp_tree_size
                        );
                        let cons_resp = http_request("GET", &cons_url, None, None, &[])?;
                        if cons_resp.status != 200 {
                            return Err(format!(
                                "MTC_LANDMARK_CONSISTENCY_FETCH_FAILED: HTTP {}",
                                cons_resp.status
                            ));
                        }
                        cons_resp.body
                    };
                    exported["consistencyProofHex"] = json!(hex::encode(&proof_bytes));
                    verify_subtree_consistency_proof(
                        cp_tree_size,
                        start,
                        end,
                        &subtree_hash,
                        &cp_root_hash,
                        &proof_bytes,
                    )
                    .map_err(|e| format!("MTC_LANDMARK_CONSISTENCY_PROOF_INVALID: {e}"))?;
                }
                ctx.upsert_trusted_landmark_subtree(candidate_lm)?;
                exported_subtrees.push(exported);
                break;
            }
        }
    }

    let verified = verify_mtc_certificate(&cert_der, &ctx, now_unix).map_err(|e| {
        if let Some(ref disc_err) = landmark_discovery_error {
            format!(
                "MTC_VERIFY_FAILED: {} (landmark discovery note: {})",
                e, disc_err
            )
        } else {
            format!("MTC_VERIFY_FAILED: {}", e)
        }
    })?;

    if let Some(path) = get_opt_checked(args, "--save-evidence")? {
        if !revocation_verified || !trust_pinned {
            return Err(
                "evidence export requires pinned trust and signed revocation status".into(),
            );
        }
        let doc = json!({
            "serialNumber": cert_serial_u64,
            "revocationStatus": rev_status_doc,
            "checkpoint": exported_checkpoint,
            "activeLandmarkSubtrees": exported_subtrees,
        });
        fs::write(path, serde_json::to_vec(&doc).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let auth_json = match verified.auth_mode {
        MtcAuthMode::LandmarkRelative { landmark_number } => json!({
            "mode": "LandmarkRelative",
            "asymmetricSignaturesVerified": 0,
            "landmarkNumber": landmark_number,
        }),
        MtcAuthMode::StandaloneCosigned {
            verified_cosigner_ids,
            verified_mirror_orgs,
        } => json!({
            "mode": "StandaloneCosigned",
            "verifiedCosignerCount": verified_cosigner_ids.len(),
            "verifiedMirrorOrgs": verified_mirror_orgs,
        }),
    };

    let status_str = if trust_pinned {
        "VALID"
    } else {
        "STRUCTURAL_VALID_UNPINNED"
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": status_str,
            "trustPinned": trust_pinned,
            "revocationStatusVerified": revocation_verified,
            "discoveredLogPrefixUrl": log_prefix_url,
            "standard": "draft-ietf-plants-merkle-tree-certs-09",
            "track": verified.track.slug(),
            "caIdRelOidHex": hex::encode(verified.ca_id.as_bytes()),
            "serialNumber": verified.serial_number,
            "serialHex": format!("{:016x}", verified.serial_number),
            "logNumber": verified.log_number,
            "entryIndex": verified.entry_index,
            "subtreeStart": verified.subtree_start,
            "subtreeEnd": verified.subtree_end,
            "entryHashHex": hex::encode(verified.entry_hash),
            "subtreeHashHex": hex::encode(verified.subtree_hash),
            "notBeforeUnix": verified.not_before_unix,
            "notAfterUnix": verified.not_after_unix,
            "verifiedAtUnix": now_unix,
            "authentication": auth_json,
        }))
        .unwrap()
    );
    Ok(())
}

pub(super) fn fetch(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args
        .get(1)
        .ok_or("mtc requires tree-head|ca|cosigners|checkpoint|landmarks")?;
    let track = get_opt(args, "--track")
        .map(|s| parse_cli_track(&s))
        .transpose()?
        .unwrap_or(MtcCaTrack::TrackAPublicWebPki);
    let log_no = mtc_log_number(track, get_opt_checked(args, "--log")?)?;
    if sub == "tree-head" {
        let out = get_opt_checked(args, "--out")?;
        let fmt = if let Some(ref p) = out {
            resolve_output_wire_format(args, p)?
        } else {
            cli_wire_format(args)?
        };
        let r = http_request(
            "GET",
            &format!("{}/pki/mtc/tree-head", base_url),
            None,
            Some(fmt.content_type()),
            &[],
        )?;
        if r.status != 200 {
            return Err(format!("mtc tree-head failed HTTP {}", r.status));
        }
        let head: MtcDualTrackTreeHead = fmt.decode(&r.body)?;
        if let Some(ref out_p) = out {
            fs::write(out_p, &r.body).map_err(|e| e.to_string())?;
            println!("Saved {} bytes to {}", r.body.len(), out_p);
        } else {
            print_json_pretty(&head)?;
        }
        return Ok(());
    }
    let url = match sub.as_str() {
        "ca" => format!("{}/pki/mtc/{}/ca.pem", base_url, track.slug()),
        "cosigners" => format!("{}/pki/mtc/{}/cosigners.json", base_url, track.slug()),
        "checkpoint" => format!("{}/mtc/{}/{}/checkpoint", base_url, track.slug(), log_no),
        "landmarks" => format!("{}/mtc/{}/{}/landmarks", base_url, track.slug(), log_no),
        other => return Err(format!("unknown mtc subcommand '{}'", other)),
    };
    let r = http_request("GET", &url, None, None, &[])?;
    if r.status != 200 {
        return Err(format!("mtc {} failed HTTP {}", sub, r.status));
    }
    if let Some(out) = get_opt(args, "--out") {
        fs::write(&out, &r.body).map_err(|e| e.to_string())?;
        println!("Saved {} bytes to {}", r.body.len(), out);
    } else {
        println!("{}", String::from_utf8_lossy(&r.body));
    }
    Ok(())
}
