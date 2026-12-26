use super::*;

pub(super) fn run(args: &[String], base_url: &str) -> Result<(), String> {
    let sub = args
        .get(1)
        .ok_or("verify requires cert|mtc|account-proof")?;
    match sub.as_str() {
        "cert" => {
            let cert_p = get_opt(args, "--cert").ok_or("verify cert requires --cert")?;
            let issuer_p = get_opt(args, "--issuer").ok_or("verify cert requires --issuer")?;
            let cert_der = load_cert_der(&cert_p)?;
            let issuer_der = load_cert_der(&issuer_p)?;
            let (_, issuer_pk) = parse_x509_cert_serial_and_pk(&issuer_der)?;
            let (serial_be, subj_pk) =
                verify_and_extract_x509_cert_serial_and_pk(&cert_der, &issuer_pk)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "VALID",
                    "signatureAlgorithm": "ML-DSA-65 (RFC 9881, 2.16.840.1.101.3.4.3.18)",
                    "serialHex": hex::encode(&serial_be),
                    "serialBytes": serial_be.len(),
                    "subjectPublicKeyBytes": subj_pk.len(),
                }))
                .unwrap()
            );
        }
        "mtc" => {
            mtc::verify(args, base_url)?;
        }
        "account-proof" => {
            let report = verify_cli_account_proof(args, base_url)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["consensusKeyPinned"] != true && !has_flag(args, "--allow-unpinned") {
                let digest = report["consensusPkDigestHex"].as_str().unwrap_or_default();
                return Err(format!(
                    "ACCOUNT_PROOF_UNPINNED: consensus key / validator set {digest} is not pinned. Re-run with --consensus-pk-digest {digest} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                ));
            }
        }
        "timestamp-token" => {
            beacon::verify_tsa(args)?;
        }
        other => return Err(format!("unknown verify subcommand '{}'", other)),
    }
    Ok(())
}
