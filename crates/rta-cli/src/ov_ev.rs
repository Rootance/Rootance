//! Prepare, inspect and co-sign at separate machines. Only submit sends a
//! completed claim. Proof verification and CSR processing use rta-core.
use super::*;
use rta_core::{chain_kernel::SignedPasskeyTx, records::*};

fn required(args: &[String], flag: &str) -> Result<String, String> {
    get_opt_checked(args, flag)?.ok_or_else(|| format!("missing {flag}"))
}
fn number(args: &[String], flag: &str) -> Result<u64, String> {
    required(args, flag)?
        .parse()
        .map_err(|_| format!("invalid {flag}"))
}
fn required_any(args: &[String], primary: &str, alias: &str) -> Result<String, String> {
    get_opt_checked(args, primary)?
        .or(get_opt_checked(args, alias)?)
        .ok_or_else(|| format!("missing {primary}"))
}
fn read<T: serde::de::DeserializeOwned + serde::Serialize>(
    args: &[String],
    flag: &str,
) -> Result<T, String> {
    Ok(read_canonical_wire_file(&required(args, flag)?)?.1)
}
fn read_any<T: serde::de::DeserializeOwned + serde::Serialize>(
    args: &[String],
    primary: &str,
    alias: &str,
) -> Result<T, String> {
    Ok(read_canonical_wire_file(&required_any(args, primary, alias)?)?.1)
}
fn write(args: &[String], v: &impl serde::Serialize) -> Result<(), String> {
    use std::io::Write;
    let out_path = required(args, "--out")?;
    let fmt = resolve_output_wire_format(args, &out_path)?;
    let bytes = match fmt {
        WireFormat::Json => fmt.encode_pretty(v)?,
        WireFormat::Cbor => fmt.encode(v)?,
    };
    fs::File::create_new(out_path)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|e| e.to_string())
}

fn table(ra: AccountId, instance: u64) -> CollectionRef {
    CollectionRef {
        ns_owner: NamespaceOwner::Account { owner_account: ra },
        collection_slug: ORG_CLAIMS.into(),
        expected_instance_id: instance,
        expected_policy_seq: u64::from(instance != 0),
    }
}

fn inspect(tx: &SignedPasskeyTx) -> Result<(AccountCoSignerClaim, Value), String> {
    let SystemPrimitivePayload::Records { request: r } = &tx.payload else {
        return Err("expected a claim transaction".into());
    };
    r.access_set(tx.sender)?;
    let RecordAction::PutAppRecord { value: v } = &r.action else {
        return Err("expected a claim write".into());
    };
    let [signer] = r.projection.co_signers.as_slice() else {
        return Err("expected one subscriber".into());
    };
    let [ScalarAttr::Account { id }, ScalarAttr::Uint64 { val: tier }, _, ScalarAttr::Bytes32 { digest }] =
        v.attrs.as_slice()
    else {
        return Err("invalid claim attributes".into());
    };
    let dn: VerifiedOrgSubjectDn = cbor2::from_slice(&v.body).map_err(|e| e.to_string())?;
    if signer.account != *id
        || !r.projection.raw_signers.is_empty()
        || r.read_collections != [accreditation_ref()]
        || r.target != table(tx.sender, r.target.expected_instance_id)
        || r.target.expected_instance_id <= 2
        || dn.claim(
            v.record_key.clone(),
            v.expected_seq_no,
            *id,
            *tier,
            **digest,
            v.expires_at_unix_ms,
        )? != *v
    {
        return Err("inconsistent organization write".into());
    }
    Ok((
        signer.clone(),
        json!({
            "chainId":tx.chain_id,"transactionId":hex::encode(tx.signing_digest()),"ra":tx.sender.to_string(),
            "instance":r.target.expected_instance_id,"accreditationKey":hex::encode(*r.projection.read_deps[0]),
            "subscriber":id.to_string(),"subscriberCredential":signer.cred_id,"claimKey":hex::encode(&v.record_key),
            "expectedSequence":v.expected_seq_no,"expiresAtMs":v.expires_at_unix_ms,"tier":tier,
            "subject":dn,"dossierSha3":hex::encode(**digest),"maxGas":r.max_debit_gas
        }),
    ))
}

fn verify(args: &[String], chain: &str) -> Result<(), String> {
    let ra = parse_account_id(&required(args, "--ra-account")?)?;
    let subscriber = parse_account_id(&required(args, "--subscriber")?)?;
    let claim_key = hex::decode(required(args, "--claim-key")?).map_err(|e| e.to_string())?;
    let proof: AppProof = read_any(args, "--proof", "--proof-cbor")?;
    let authorities: AppProof = read_any(args, "--ra-proof", "--ra-proof-cbor")?;
    let pins = load_cli_simplex_trust_bundle(args)?;
    let trust = pins.verifier();
    let min = number(args, "--min-height")?;
    let view = proof.verify(
        &AppQuery {
            owner: NamespaceOwner::Account { owner_account: ra },
            slug: ORG_CLAIMS.into(),
            key: Some(claim_key.clone().into()),
        },
        chain,
        &trust,
    )?;
    let spec = view.collection.ok_or("missing organization table")?;
    let r = view.formal.ok_or("missing organization claim")?;
    let Some(ScalarAttr::Uint64 { val }) = r.attrs.get(1) else {
        return Err("missing tier".into());
    };
    let input = OrgClaimInputRef {
        ra_slug: spec.org_template()?.ra_slug,
        org_claims: table(ra, spec.instance_id),
        accreditation_ref: accreditation_ref(),
        claim_key: claim_key.into(),
        claim_seq_no: r.seq_no,
        tier_code: *val,
        claim_digest: claim_digest(&r)?,
    };
    let verified =
        verify_organization_claim(chain, &trust, min, &input, subscriber, &authorities, &proof)?;
    write(args, &input)?;
    println!(
        "{}",
        json!({"height":view.height,"subject":verified.verified_dn,"expiresAtMs":verified.claim_expires_at_unix_ms,"tier":input.tier_code})
    );
    Ok(())
}

pub(super) fn run(args: &[String], url: &str) -> Result<(), String> {
    let sub = args.get(1).ok_or("expected ov-ev command")?.as_str();
    if sub == "claim-inspect" {
        let tx: SignedPasskeyTx = read(args, "--tx")?;
        println!("{}", inspect(&tx)?.1);
        return Ok(());
    }
    let chain = required(args, "--chain-id")?;
    if sub == "claim-verify" {
        return verify(args, &chain);
    }
    if matches!(sub, "claim-cosign" | "claim-submit") {
        let mut tx: SignedPasskeyTx = read(args, "--tx")?;
        if tx.chain_id != chain {
            return Err("wrong claim chain".into());
        }
        let (signer, _) = inspect(&tx)?;
        if sub == "claim-submit" {
            if !tx
                .record_witness
                .as_ref()
                .is_some_and(|w| w.co_signatures.len() == 1 && w.raw_witnesses.is_empty())
            {
                return Err("missing subscriber consent".into());
            }
            return submit_prepared_tx_with_format(url, &tx, cli_wire_format(args)?);
        }
        let key = KeyFile::load(&required(args, "--key")?)?;
        let digest = tx.signing_digest();
        if key.account_id()? != signer.account
            || key.cred_id != signer.cred_id
            || key.alg != "ML-DSA-65"
            || tx.record_witness.is_some()
            || required(args, "--expect-id")? != hex::encode(digest)
        {
            return Err("claim or subscriber credential mismatch".into());
        }
        let signature = key.sign_ml_dsa_bytes(&digest, ACCOUNT_SIGNATURE_CONTEXT)?;
        tx.record_witness = Some(RecordAuthWitnessBundle {
            recovery_pops: vec![],
            co_signatures: vec![signature.into()],
            raw_witnesses: vec![],
        });
        return write(args, &tx);
    }
    if !matches!(
        sub,
        "claim-prepare" | "revoke-claim" | "create-claims" | "request-cert"
    ) {
        return Err("unknown ov-ev command".into());
    }
    let key = KeyFile::load(&required(args, "--key")?)?;
    let sender = key.account_id()?;
    let nonce = if get_opt_checked(args, "--nonce")?.is_some() {
        number(args, "--nonce")?
    } else {
        let (net, n) =
            fetch_next_nonce_with_format(url, &sender.to_string(), cli_wire_format(args)?)?;
        if net != chain {
            return Err("chain id mismatch".into());
        }
        n
    };
    if sub == "request-cert" {
        let csr = fs::read(required(args, "--csr-der")?).map_err(|e| e.to_string())?;
        let evidence = if let Some(ev_path) =
            get_opt_checked(args, "--evidence")?.or(get_opt_checked(args, "--evidence-cbor")?)
        {
            read_canonical_wire_file(&ev_path)?.1
        } else {
            vec![]
        };
        let profile = required(args, "--profile")?;
        let max_gas = if get_opt_checked(args, "--max-gas")?.is_some() {
            number(args, "--max-gas")?
        } else {
            let shortlived = organization_shortlived(&profile)?;
            let quote = chain::x509_quote(url, cli_wire_format(args)?, shortlived)?;
            eprintln!("signing the live quote as the limit: {quote} Gas");
            quote
        };
        let payload = organization_request_from_csr(
            &profile,
            read(args, "--claim-ref")?,
            &csr,
            evidence,
            max_gas,
        )?;
        return submit_signed_tx_with_format(url, &chain, nonce, &key, payload, cli_wire_format(args)?);
    }
    let mut projection = RecordTxProjection::default();
    let mut read_collections = vec![];
    let claim_key = || hex::decode(required(args, "--claim-key")?).map_err(|e| e.to_string());
    let (target, action, max_debit_gas) = if sub == "revoke-claim" {
        (
            table(
                parse_account_id(&required(args, "--ra-account")?)?,
                number(args, "--instance")?,
            ),
            RecordAction::RevokeAppRecord {
                record_key: claim_key()?.into(),
                expected_seq_no: number(args, "--seq")?,
                reason_code: required(args, "--reason")?
                    .parse()
                    .map_err(|_| "bad revocation reason")?,
            },
            0,
        )
    } else {
        let template = OrgTemplate::new(required(args, "--ra-slug")?);
        read_collections.push(accreditation_ref());
        projection.read_deps.push(template.ra_key()?.into());
        let max = number(args, "--max-gas")?;
        if sub == "create-claims" {
            (
                table(sender, 0),
                RecordAction::CreateAppCollection {
                    org_template: Some(template),
                    mutation_mode: MutationMode::RevocableClaim,
                    bond_mode: BondAccountingMode::CollectionVault,
                    vault_bond_gas: number(args, "--vault-gas")?,
                },
                max,
            )
        } else {
            let dn: VerifiedOrgSubjectDn = read_any(args, "--dn", "--dn-cbor")?;
            let account = parse_account_id(&required(args, "--subscriber")?)?;
            projection.co_signers.push(AccountCoSignerClaim {
                account,
                cred_id: required(args, "--subscriber-cred")?,
            });
            let mut digest = [0; 32];
            hex::decode_to_slice(required(args, "--dossier-sha3")?, &mut digest)
                .map_err(|e| e.to_string())?;
            let expiry = if get_opt_checked(args, "--ttl-days")?.is_some() {
                let days = number(args, "--ttl-days")?;
                if !(1..=397).contains(&days) || get_opt_checked(args, "--expires-ms")?.is_some() {
                    return Err("invalid TTL or ambiguous expiry".into());
                }
                number(args, "--at-ms")?
                    .checked_add(days * 86_400_000)
                    .ok_or("expiry overflow")?
            } else {
                number(args, "--expires-ms")?
            };
            let seq = get_opt_checked(args, "--seq")?
                .map(|s| s.parse::<u64>())
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or(0);
            let raw_claim_key = claim_key()?;
            if raw_claim_key.as_slice() == account.as_bytes()
                && !has_flag(args, "--allow-raw-account-key")
            {
                return Err(
                    "raw 16-byte subscriber AccountId claim_key freezes the key for 30+7 days after revocation; include a distinct claim suffix or pass --allow-raw-account-key"
                        .into(),
                );
            }
            let value = dn.claim(
                raw_claim_key.into(),
                seq,
                account,
                number(args, "--tier")?,
                digest,
                expiry,
            )?;
            (
                table(sender, number(args, "--instance")?),
                RecordAction::PutAppRecord { value },
                max,
            )
        }
    };
    let request = RecordRequest {
        target,
        action,
        read_collections,
        projection,
        max_debit_gas,
    };
    request.access_set(sender)?;
    let tx = key.sign_passkey_tx_payload(
        &chain,
        nonce,
        SystemPrimitivePayload::Records {
            request: Box::new(request),
        },
    )?;
    if sub == "claim-prepare" {
        println!("{}", inspect(&tx)?.1);
        write(args, &tx)
    } else {
        submit_prepared_tx_with_format(url, &tx, cli_wire_format(args)?)
    }
}

#[test]
fn records_q3_cli_separate_prepare_inspect_and_cosign() {
    use fips204::traits::Verifier;
    let dir = std::env::temp_dir().join(format!("records-org-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = |s: &str| dir.join(s).to_string_lossy().into_owned();
    let fixture = |seed, file: &str| {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let bytes = pk.clone().into_bytes();
        let id = rta_core::chain_kernel::derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &bytes,
            0,
        );
        KeyFile {
            version: 5,
            cred_id: "pq".into(),
            account_id: id.to_string(),
            alg: "ML-DSA-65".into(),
            derivation_nonce: "0".into(),
            secret_key: ByteBuf::from(sk.into_bytes().to_vec()),
            public_key: ByteBuf::from(bytes.to_vec()),
            jwk: AcmeJwk::from_mldsa65_pk(&bytes),
        }
        .save(&path(file))
        .unwrap();
        (id, pk)
    };
    let (_, ra_pk) = fixture(5, "ra");
    let (subscriber, subscriber_pk) = fixture(6, "user");
    let dn = VerifiedOrgSubjectDn {
        organization_name: "Example Org".into(),
        country_iso2: (*b"US").into(),
        state_or_province: None,
        locality_name: Some("Denver".into()),
        registration_number: None,
        business_category: None,
        jurisdiction_country_iso2: None,
        jurisdiction_state_or_province: None,
        jurisdiction_locality_name: None,
        lei: None,
    };
    fs::write(path("dn"), cbor2::to_canonical_vec(&dn).unwrap()).unwrap();
    let mut args:Vec<_>="ov-ev claim-prepare --chain-id q3 --nonce 1 --subscriber-cred pq --instance 3 --ra-slug test-ra --claim-key 0102 --tier 1 --ttl-days 7 --at-ms 10000 --max-gas 8".split_whitespace().map(String::from).collect();
    args.extend([
        "--key".into(),
        path("ra"),
        "--subscriber".into(),
        subscriber.to_string(),
        "--dn-cbor".into(),
        path("dn"),
        "--dossier-sha3".into(),
        "ab".repeat(32),
        "--out".into(),
        path("request"),
    ]);
    // R-01: Bare 16-byte subscriber AccountId as `--claim-key` is rejected unless explicitly overridden.
    let mut raw_key_args = args.clone();
    let idx = raw_key_args.iter().position(|s| s == "0102").unwrap();
    raw_key_args[idx] = hex::encode(subscriber.as_bytes());
    assert!(run(&raw_key_args, "")
        .unwrap_err()
        .contains("allow-raw-account-key"));
    run(&args, "").unwrap();
    let tx: SignedPasskeyTx = read(&args, "--out").unwrap();
    let digest = tx.signing_digest();
    let (_, summary) = inspect(&tx).unwrap();
    assert_eq!(summary["expiresAtMs"], 604_810_000u64);
    assert_eq!(summary["subscriber"], subscriber.to_string());
    let mut args: Vec<_> = "ov-ev claim-cosign --chain-id q3"
        .split_whitespace()
        .map(String::from)
        .collect();
    args.extend([
        "--key".into(),
        path("user"),
        "--tx".into(),
        path("request"),
        "--out".into(),
        path("signed"),
        "--expect-id".into(),
        "00".repeat(32),
    ]);
    assert!(run(&args, "").is_err());
    *args.last_mut().unwrap() = hex::encode(digest);
    run(&args, "").unwrap();
    let signed: SignedPasskeyTx = read(&args, "--out").unwrap();
    assert_eq!(signed.signing_digest(), digest);
    let sig: &[u8; ml_dsa_65::SIG_LEN] = signed.record_witness.as_ref().unwrap().co_signatures[0]
        .as_slice()
        .try_into()
        .unwrap();
    assert!(subscriber_pk.verify(&digest, sig, ACCOUNT_SIGNATURE_CONTEXT));
    assert!(!ra_pk.verify(&digest, sig, ACCOUNT_SIGNATURE_CONTEXT));
    for name in ["user", "ra", "dn", "request", "signed"] {
        fs::remove_file(path(name)).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}
