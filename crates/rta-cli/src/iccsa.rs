use super::*;

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args
        .get(1)
        .ok_or("iccsa requires register|rotate|get|revoke")?;
    let fmt = cli_wire_format(args)?;
    match sub.as_str() {
        "register" | "rotate" => {
            let kp = get_opt(args, "--key").ok_or("requires --key")?;
            let kf = KeyFile::load(&kp)?;
            ensure_acme_account(&kf, base_url)?;
            let uri = get_opt(args, "--uri").ok_or("requires --uri")?;
            let spki_hash = get_opt(args, "--spki-hash").ok_or("requires --spki-hash")?;
            let url = format!("{}/pki/iccsa/{}", base_url, sub);
            let nonce = fetch_acme_nonce(base_url)?;
            let pay = serde_json::to_vec(&IccsaRegisterRequest {
                identity_uri: uri,
                spki_sha256_hex: spki_hash,
            })
            .unwrap();
            let jws = make_jws_with_base(&kf, base_url, &url, &nonce, false, &pay)?;
            let r = http_request(
                "POST",
                &url,
                Some("application/jose+json"),
                Some(fmt.content_type()),
                &jws,
            )?;
            if r.status != 200 {
                return Err(format!(
                    "iccsa {} failed HTTP {}: {}",
                    sub,
                    r.status,
                    format_http_error_body(fmt, &r.body)
                ));
            }
            let cred: rta_core::fast_plane::PqIccsaCredential = fmt.decode(&r.body)?;
            print_json_pretty(&cred)?;
        }
        "get" => {
            let uri = get_opt(args, "--uri").ok_or("requires --uri")?;
            let url = format!(
                "{}/pki/iccsa/credential/{}",
                base_url,
                hex::encode(uri.as_bytes())
            );
            let r = http_request("GET", &url, None, Some(fmt.content_type()), &[])?;
            if r.status != 200 {
                return Err(format!(
                    "iccsa get failed HTTP {}: {}",
                    r.status,
                    format_http_error_body(fmt, &r.body)
                ));
            }
            let cred: rta_core::fast_plane::PqIccsaCredential = fmt.decode(&r.body)?;
            print_json_pretty(&cred)?;
        }
        "revoke" => {
            let kp = get_opt(args, "--key").ok_or("requires --key")?;
            let kf = KeyFile::load(&kp)?;
            ensure_acme_account(&kf, base_url)?;
            let uri = get_opt(args, "--uri").ok_or("requires --uri")?;
            let reason: u8 = get_opt(args, "--reason")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let url = format!("{}/pki/iccsa/revoke", base_url);
            let nonce = fetch_acme_nonce(base_url)?;
            let pay = serde_json::to_vec(&IccsaRevokeRequest {
                identity_uri: uri,
                reason_code: reason,
            })
            .unwrap();
            let jws = make_jws_with_base(&kf, base_url, &url, &nonce, false, &pay)?;
            let r = http_request(
                "POST",
                &url,
                Some("application/jose+json"),
                Some(fmt.content_type()),
                &jws,
            )?;
            if r.status != 200 {
                return Err(format!(
                    "iccsa revoke failed HTTP {}: {}",
                    r.status,
                    format_http_error_body(fmt, &r.body)
                ));
            }
            let rev: IccsaRevokeResponse = fmt.decode(&r.body)?;
            print_json_pretty(&rev)?;
        }
        other => return Err(format!("unknown iccsa subcommand '{}'", other)),
    }
    Ok(())
}
