use super::*;

#[test]
fn test_onchain_vetkd_timelock_and_cross_module_zk_rejection() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
    let (mut chain, _) = boot_test_sovereign_chain();
    let val_acct = AccountId::GATEWAY_PROPOSER;
    let (bid_pk, bid_sk) = keygen_ml_dsa_65(&mut rng);
    let bid_pk_bytes = bid_pk.into_bytes();
    let bidder = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bid_pk_bytes, 0);

    chain
        .register_derived_account(
            bidder,
            PasskeyCredential {
                webauthn_rp_id_sha256: None,
                cred_id: "bidder-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: bid_pk_bytes.to_vec().into(),
            },
            0,
            true,
            25 * MICRO_QTN,
            1 * MICRO_QTN + 60 * INITIAL_GAS_MINT_RATE_UQTN,
        )
        .unwrap();
    chain
        .mint_gas_by_burning_qtn(bidder, bidder, 60, 60 * INITIAL_GAS_MINT_RATE_UQTN)
        .unwrap();

    let timelock_scope = compute_kernel_vetkd_scope("timelock-seal");
    let sealed_bid = b"SealedBid:1250000_QTN_for_RootDomain";
    let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &timelock_scope, "unlock_height:4", sealed_bid, &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);

    // 1. Too early at block #3 -> TIMELOCK_LOCKED
    let tx_early = sign_passkey_tx(
        bidder,
        "bidder-cose49",
        1,
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height: 4,
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        Some(&bid_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_early])
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));

    // 2. Cross-module replay via `dmsg-vault` rejected IMMEDIATELY by V3 offline IBE scope mandate check!
    let tx_cross = sign_passkey_tx(
        bidder,
        "bidder-cose49",
        1,
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix: "unlock_height:4".into(),
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        Some(&bid_sk),
        None,
    );
    assert!(chain
        .produce_and_finalize_block(val_acct, vec![tx_cross])
        .unwrap_err()
        .contains("VETKD_SCOPE_MISMATCH"));

    // Advance to block #3, then unlock at block #4, collect receipt at block #5
    let blk3 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    assert_eq!(blk3.height, 3);

    let tx_unlock = sign_passkey_tx(
        bidder,
        "bidder-cose49",
        1,
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height: 4,
            ciphertext: ct.clone(),
            tpk,
        },
        Some(&bid_sk),
        None,
    );
    let blk4 = chain
        .produce_and_finalize_block(val_acct, vec![tx_unlock])
        .unwrap();
    assert_eq!(blk4.height, 4);

    let blk5 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
    let ThresholdSyscallReceipt::VetKdDerived {
        aggregated_share, ..
    } = &blk5.delivered_receipts[0]
    else {
        panic!("expected VetKdDerived");
    };
    let opened =
        client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
    assert_eq!(opened.as_slice(), sealed_bid);
}

#[test]
fn test_chrome_cqrp_mtc_committed_expiry_cbor_and_cosignatures() {
    use crate::mtc_plants::{
        assemble_standalone_mtc_x509_der, build_unsigned_mtc_ca_certificate_der,
        sign_cosigned_subtree_mldsa44, verify_mtc_certificate, CosignedSubtree, MtcAuthMode,
        MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy, MtcCosignerSigAlg,
        MtcCosignature, MtcLogEntry, MtcVerifierContext, MtcVerifyError, TbsCertLogEntryParams,
        TrustAnchorId, TrustedCosignerKey, DER_ALG_ID_ML_DSA_65, MTC_MIN_SERIAL,
        QTN_DEFAULT_PEN, TRACK_A_MAX_SERIAL,
    };
    use fips204::ml_dsa_44;
    let mut rng = ChaCha20Rng::seed_from_u64(2027_03_15);
    let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);
    let now_unix = 1_800_000_000u64;
    let track = MtcCaTrack::TrackAPublicWebPki;
    let ca_id = track.ca_id(QTN_DEFAULT_PEN);
    let mut ca_seed = [0u8; 32];
    rng.fill(&mut ca_seed);
    let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&ca_seed);
    let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
        ca_id: ca_id.clone(),
        cosigner_alg: MtcCosignerSigAlg::MlDsa44,
        cosigner_public_key: ca_pk.into_bytes().to_vec(),
        serial_number: 1,
        not_before_unix: now_unix - 86_400,
        not_after_unix: now_unix + 365 * 86_400,
        min_serial: MTC_MIN_SERIAL,
        max_serial: TRACK_A_MAX_SERIAL,
    })
    .unwrap();

    let mut m1_seed = [0u8; 32];
    let mut m2_seed = [0u8; 32];
    rng.fill(&mut m1_seed);
    rng.fill(&mut m2_seed);
    let (m1_pk, m1_sk) = ml_dsa_44::KG::keygen_from_seed(&m1_seed);
    let (m2_pk, m2_sk) = ml_dsa_44::KG::keygen_from_seed(&m2_seed);
    let m1_id = TrustAnchorId::from_arc_list(&[56_556, 1]).unwrap();
    let m2_id = TrustAnchorId::from_arc_list(&[56_557, 1]).unwrap();

    let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let leaf_pk_bytes = leaf_pk_obj.into_bytes();
    let spki_der = encode_spki_ml_dsa_65(&leaf_pk_bytes);
    let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();
    let tbs_entry = (TbsCertLogEntryParams {
        issuer_ca_id: ca_id.clone(),
        track,
        not_before_unix: now_unix - 60,
        not_after_unix: now_unix + 7 * 86_400 - 61,
        common_name: "rootance.org".into(),
        dns_sans: vec!["rootance.org".into()],
        ip_sans: vec![],
        uri_sans: vec![],
        email_sans: vec![],
        spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
        spki_sha256,
        subject_key_id: None,
        authority_key_id: None,
        aia_ca_issuers_url: None,
    })
    .encode_entry()
    .unwrap();

    let (log_no, idx, _) = chain
        .cert_registry
        .append_mtc_entry(
            track,
            &MtcLogEntry::new_tbs_cert(tbs_entry.clone()),
            chain.height,
        )
        .unwrap();
    let cp = chain
        .cert_registry
        .mtc_logs
        .current_log_mut(track)
        .mint_checkpoint(now_unix, |sub: &CosignedSubtree| {
            let mut sigs = Vec::new();
            for (cid, sk) in [(&ca_id, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                let mut target = sub.clone();
                target.cosigner_id = cid.clone();
                let s = sign_cosigned_subtree_mldsa44(sk, &target)?;
                sigs.push(MtcCosignature {
                    cosigner_id: cid.clone(),
                    signature: s.into(),
                });
            }
            Ok(sigs)
        })
        .unwrap();
    let cp_cbor = cbor2::to_canonical_vec(&cp).unwrap();
    let decoded_cp: crate::mtc_plants::tiled_log::MtcCheckpoint =
        cbor2::from_slice(&cp_cbor).unwrap();
    assert_eq!(decoded_cp, cp);

    let (cov_sub, cov_sigs) = decoded_cp.covering_for_index(idx).unwrap();
    let inc_proof = chain
        .cert_registry
        .mtc_logs
        .current_log(track)
        .build_inclusion_proof(cov_sub.start, cov_sub.end, idx)
        .unwrap();
    let cert_der = assemble_standalone_mtc_x509_der(
        &tbs_entry,
        Vec::new(),
        log_no,
        idx,
        &spki_der,
        cov_sub.start,
        cov_sub.end,
        inc_proof,
        cov_sigs.to_vec(),
    )
    .unwrap();

    let ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track,
        MtcCosignerPolicy::track_a_cqrp(),
        track.default_max_lifetime_secs(),
        vec![
            TrustedCosignerKey {
                cosigner_id: m1_id,
                operator_org_id: "mirror-a".into(),
                is_ca_cosigner: false,
                sig_alg: MtcCosignerSigAlg::MlDsa44,
                public_key_bytes: m1_pk.into_bytes().to_vec(),
            },
            TrustedCosignerKey {
                cosigner_id: m2_id,
                operator_org_id: "mirror-b".into(),
                is_ca_cosigner: false,
                sig_alg: MtcCosignerSigAlg::MlDsa44,
                public_key_bytes: m2_pk.into_bytes().to_vec(),
            },
        ],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let verified = verify_mtc_certificate(&cert_der, &ctx, now_unix).unwrap();
    assert!(matches!(verified.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));

    // Mandatory clock check rejects expired certificate even against its own valid cosignatures!
    assert!(matches!(
        verify_mtc_certificate(&cert_der, &ctx, now_unix + 8 * 86_400),
        Err(MtcVerifyError::CertificateExpired { .. })
    ));
}

#[test]
fn test_time_util_utc_generalized_leap_and_dynamic_ari() {
    use crate::time_util::{
        compute_ari_window_rfc3339, format_rfc3339_from_unix, format_x509_time_from_unix,
        leaf_validity_window,
    };
    // 2028-02-29T12:34:56Z (leap day, UTCTime 13 chars)
    let leap_ts: u64 = 1_835_440_496;
    assert_eq!(format_x509_time_from_unix(leap_ts), "280229123456Z");
    assert_eq!(format_rfc3339_from_unix(leap_ts), "2028-02-29T12:34:56Z");
    // 2050-01-01T00:00:00Z (RFC 5280 GeneralizedTime 15 chars)
    let y2050: u64 = 2_524_608_000;
    assert_eq!(format_x509_time_from_unix(y2050), "20500101000000Z");

    let (nb, na, nb_s, na_s) = leaf_validity_window(90);
    // Inclusive validity period (RFC 5280 / CA/B BR): notAfter - notBefore + 1 s == 90 days.
    assert_eq!(na - nb + 1, 90 * 86_400);
    let (snb, sna, _, _) = crate::time_util::leaf_validity_window_at(1_800_000_000, 7);
    assert_eq!((snb, sna - snb + 1), (1_800_000_000 - 300, 604_800));
    assert!(nb_s.ends_with('Z') && na_s.ends_with('Z'));

    let (s_ok, e_ok) = compute_ari_window_rfc3339(nb, na, false);
    assert!(s_ok < e_ok);
    let (s_rev, e_rev) = compute_ari_window_rfc3339(nb, na, true);
    assert!(s_rev < e_rev && s_rev < s_ok);
}

#[test]
fn restored_genesis_uses_the_signed_ca_names_and_checks_the_issuer() {
    use crate::pki_chain::GenesisCertificates;
    use crate::x509::{
        assemble_x509_certificate_der, build_tbs_certificate_der, compute_ski_20, CertProfile,
        TbsCertParams,
    };
    use fips204::traits::Signer;

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[11; 32]);
    let root_pk = pk.into_bytes();
    let ica_pk = ml_dsa_65::KG::keygen_from_seed(&[12; 32]).0.into_bytes();
    // Pre-rename CA names: a restored gateway must keep what its certificates sign.
    let name = |cn: &str| DistinguishedName {
        country: "SG".into(),
        organization: "QuantumTrust Authority".into(),
        common_name: cn.into(),
    };
    let root = name("QuantumTrust Root G1");
    let ica = name("QuantumTrust Issuing CA G1");
    let signed = |issuer, subject, subject_pk, profile| {
        let tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: vec![7; 16],
            issuer,
            subject,
            not_before_utc: "251201000000Z".into(),
            not_after_utc: "301201000000Z".into(),
            subject_pk,
            issuer_ski: compute_ski_20(&root_pk),
            profile,
            dns_sans: vec![],
            email_sans: vec![],
            uri_sans: vec![],
            crl_dp_url: None,
            ca_issuers_url: None,
        });
        assemble_x509_certificate_der(&tbs, &sk.try_sign(&tbs, b"").unwrap())
    };
    let intermediate = CertProfile::IntermediateCa { path_len: 0 };
    let mut certs = GenesisCertificates {
        root_cert_der: signed(
            root.clone(),
            root.clone(),
            root_pk,
            CertProfile::RootCa { path_len: 1 },
        ),
        ica_cert_der: signed(root.clone(), ica.clone(), ica_pk, intermediate),
    };
    let restored = certs.verify(&root_pk, &ica_pk).unwrap();
    assert_eq!(restored.root_dn.to_der(), root.to_der());
    assert_eq!(restored.ica_dn.to_der(), ica.to_der());
    assert!(certs.verify(&root_pk, &root_pk).is_err());
    certs.ica_cert_der = signed(
        QuantumTrustPkiBlockchain::genesis_dns().0,
        ica,
        ica_pk,
        intermediate,
    );
    assert!(certs
        .verify(&root_pk, &ica_pk)
        .unwrap_err()
        .contains("issuer name"));
}

#[test]
fn test_x509_mtls_client_auth_uri_san_aia_cdp_and_pem_roundtrip() {
    use crate::x509::{
        assemble_x509_certificate_der, build_tbs_certificate_der, compute_ski_20, from_pem,
        generate_random_serial_16, to_pem, CertProfile, TbsCertParams, OID_EXT_AIA,
        OID_EXT_CDP, OID_KP_CLIENT_AUTH, OID_KP_SERVER_AUTH,
    };
    use fips204::traits::Signer;
    let mut rng = ChaCha20Rng::seed_from_u64(404_040);
    let (ca_pk, ca_sk) = keygen_ml_dsa_65(&mut rng);
    let (leaf_pk, _) = keygen_ml_dsa_65(&mut rng);
    let ca_pk_b = ca_pk.into_bytes();
    let leaf_pk_b = leaf_pk.into_bytes();
    let uri = "spiffe://rootance.org/ns/prod/agent/router-1";
    let cdp = "https://pki.rootance.org/crl.pem";
    let aia = "https://pki.rootance.org/ica.pem";

    let tbs = build_tbs_certificate_der(&TbsCertParams {
        serial_be: generate_random_serial_16(&mut rng),
        issuer: DistinguishedName {
            country: "SG".into(),
            organization: "Rootance Authority".into(),
            common_name: "Rootance Issuing CA G1".into(),
        },
        subject: DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: "router-1.internal".into(),
        },
        not_before_utc: crate::time_util::x509_offset_secs_utc(-60),
        not_after_utc: crate::time_util::x509_offset_days_utc(90),
        subject_pk: leaf_pk_b,
        issuer_ski: compute_ski_20(&ca_pk_b),
        profile: CertProfile::EndEntityMtlsDual,
        dns_sans: vec!["router-1.internal".into()],
        email_sans: vec![],
        uri_sans: vec![uri.into()],
        crl_dp_url: Some(cdp.into()),
        ca_issuers_url: Some(aia.into()),
    });
    assert!(tbs.windows(OID_KP_SERVER_AUTH.len()).any(|w| w == OID_KP_SERVER_AUTH));
    assert!(tbs.windows(OID_KP_CLIENT_AUTH.len()).any(|w| w == OID_KP_CLIENT_AUTH));
    assert!(tbs.windows(OID_EXT_CDP.len()).any(|w| w == OID_EXT_CDP));
    assert!(tbs.windows(OID_EXT_AIA.len()).any(|w| w == OID_EXT_AIA));
    assert!(tbs.windows(uri.len()).any(|w| w == uri.as_bytes()));

    let sig = ca_sk.try_sign(&tbs, b"").unwrap();
    let cert_der = assemble_x509_certificate_der(&tbs, &sig);
    let pem = to_pem("CERTIFICATE", &cert_der);
    let (lbl, decoded) = from_pem(&pem).unwrap();
    assert_eq!(lbl, "CERTIFICATE");
    assert_eq!(decoded, cert_der);
    let (_, extracted_pk) =
        crate::csr::verify_and_extract_x509_cert_serial_and_pk(&decoded, &ca_pk_b).unwrap();
    assert_eq!(extracted_pk, leaf_pk_b);
}
