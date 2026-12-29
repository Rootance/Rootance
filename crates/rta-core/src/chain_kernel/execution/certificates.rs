use super::*;

pub(super) struct Plan {
    x509_valid_through: u64,
    verified_org: Option<crate::records::OrgClaimOrderRef>,
    caa_valid_through_secs: u64,
    x509_signer_quorum: Vec<NodeId>,
}

impl Chain {
    pub(super) fn plan_certificates(
        &self,
        ctx: &TxContext<'_>,
        tx: &SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
    ) -> Result<Plan, String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            simplex,
            witness_free_replay,
            ..
        } = *ctx.block;
        let TxContext { pv, .. } = *ctx;

        let dacme = staged
            .next_dacme
            .as_deref()
            .unwrap_or(&self.dacme_attestor_pks);
        let dacme_pv = if staged.next_dacme.is_some() {
            None
        } else {
            pv
        };
        let mut x509_valid_through: u64 = u64::MAX;
        let mut verified_org: Option<crate::records::OrgClaimOrderRef> = None;
        let mut caa_valid_through_secs: u64 = u64::MAX;
        let mut x509_signer_quorum: Vec<NodeId> = Vec::new();
        match &tx.payload {
            SystemPrimitivePayload::RevokeCert {
                serial_be,
                reason_code,
                revocation_utc,
            } => {
                let owner = staged
                    .maps
                    .cert_owners
                    .get(serial_be.as_ref())
                    .ok_or("certificate serial not found")?;
                if *owner != tx.sender {
                    return Err("UNAUTHORIZED_REVOCATION: caller does not own certificate".into());
                }
                validate_subscriber_revocation_reason(*reason_code)?;
                if !revocation_utc.is_empty() && parse_x509_time(revocation_utc).is_none() {
                    return Err(
                        "INVALID_REVOCATION_TIME: revocation_utc must be empty or an RFC 5280 UTCTime/GeneralizedTime (the kernel stamps the block time)"
                            .into(),
                    );
                }
            }
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref,
                profile,
                uri_sans,
                email_sans,
                common_name,
                dns_sans,
                subject_pk,
                dacme_attestations,
                ..
            } => {
                if !simplex && *profile != crate::x509::CertProfile::EndEntityTlsServer {
                    return Err("identity profiles require Simplex".into());
                }
                let (mut dns, mut mail, mut uris) =
                    (dns_sans.clone(), email_sans.clone(), uri_sans.clone());
                crate::orders::canonical_sans(&mut dns, &mut mail, &mut uris)?;
                if let Some(reference) = org_claim_ref {
                    let org =
                        reference.resolve(tx.sender, new_height, timestamp_unix_ms, |key| {
                            staged
                                .maps
                                .apps
                                .get(key)
                                .cloned()
                                .ok_or_else(|| "missing organization evidence".into())
                        })?;
                    org.check_sans(tx.sender, *profile, &dns, &uris)?;
                    verified_org = Some(org);
                }
                let required = crate::orders::required_order_domains(
                    *profile,
                    &dns,
                    &mail,
                    &uris,
                    verified_org.is_some(),
                )?;
                if required.is_empty() && !dacme_attestations.is_empty() {
                    return Err("unexpected domain evidence".into());
                }
                for uri in &uris {
                    authorize_identity_claim(&staged.maps.identities, uri, tx.sender, |host| {
                        if required.iter().any(|d| d == host) {
                            Ok(())
                        } else {
                            Err("unproven DNS identity".into())
                        }
                    })?;
                }
                if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                    return Err(format!(
                        "DACME_REJECTED: at most {} attestations per transaction",
                        MAX_DACME_ATTESTATIONS_PER_TX
                    ));
                }
                self.enforce_active_dacme_signatures_valid(
                    dacme,
                    dacme_attestations,
                    dacme_pv,
                    witness_free_replay,
                )?;
                ml_dsa_65::PublicKey::try_from_bytes(**subject_pk)
                    .map_err(|_| "malformed subject ML-DSA-65 PK")?;
                let spki_sha256: Hash256 =
                    <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(subject_pk)).into();
                // Each SAN needs its own attestor quorum. Attestors only corroborate domain
                // control; they do not become the signers.
                // Select the same witnesses for the height and wall-clock cutoffs.
                // An otherwise valid but stale attestation must not extend either one.
                let caa_evidence: Vec<_> = dacme_attestations
                    .iter()
                    .filter(|att| {
                        !staged.accounting.signed_genesis
                            || att.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                    })
                    .cloned()
                    .collect();
                let quorum = bft_quorum(dacme.len());
                let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                for raw_dom in &required {
                    let dom = raw_dom.to_lowercase();
                    if !is_safe_acme_dns_identifier(&dom) {
                        return Err(format!("invalid DNS SAN '{}'", raw_dom));
                    }
                    let (valid_ids, used_pairs) = self
                        .collect_valid_dacme_attestations_preverified(
                            dacme,
                            &staged.maps.used_dacme,
                            &dom,
                            &spki_sha256,
                            tx.sender,
                            new_height,
                            &caa_evidence,
                            dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                            witness_free_replay,
                        );
                    if valid_ids.len() < quorum {
                        return Err(format!(
                            "DACME_QUORUM_REQUIRED: domain '{}' has only {}/{} fresh account-bound attestations from distinct dACME attestors",
                            dom,
                            valid_ids.len(),
                            quorum
                        ));
                    }
                    let mut selected = used_pairs.clone();
                    selected.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                    x509_valid_through = x509_valid_through.min(
                        selected
                            .get(quorum.saturating_sub(1))
                            .ok_or("DACME_QUORUM_REQUIRED")?
                            .1,
                    );
                    if staged.accounting.signed_genesis {
                        let cutoffs: BTreeMap<_, _> = caa_evidence
                            .iter()
                            .map(|a| (a.digest(), a.caa_valid_through(timestamp_unix_ms / 1000)))
                            .collect();
                        for (digest, _) in selected.iter().take(quorum) {
                            caa_valid_through_secs = caa_valid_through_secs.min(
                                cutoffs
                                    .get(digest)
                                    .copied()
                                    .flatten()
                                    .ok_or("CAA_EXPIRED")?,
                            );
                        }
                    }
                    consumed_for_tx.extend(used_pairs);
                }
                crate::orders::subject_common_name(common_name, &dns, &uris)?;
                for (d, exp) in consumed_for_tx {
                    staged.maps.used_dacme.insert(d, exp);
                    tx_dirty.dacme_attestations.insert(d);
                }
                // The ICA committee signs, chosen independently of which attestors answered
                // (as for CRLs and MTC certificates). This is the PREFERRED quorum: at
                // execution `p2p_threshold_sign` swaps unreachable members for live replicas.
                x509_signer_quorum = (1..=self.ica_transcript.threshold as u32).collect();
            }
            SystemPrimitivePayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
                dacme_attestations,
                spki_der,
                ..
            } => {
                if let Some(ref raw_spki) = spki_der {
                    let (alg_tlv, actual_sha256, _ski) =
                        crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                    if alg_tlv != crate::mtc_plants::DER_ALG_ID_ML_DSA_44 {
                        return Err(
                            "MTC_SPKI_ML_DSA_44_REQUIRED: MTC leaf certificates require RFC 9881 ML-DSA-44 SPKI (OID 2.16.840.1.101.3.4.3.17)"
                                .into(),
                        );
                    }
                    if actual_sha256 != **spki_sha256 {
                        return Err(
                            "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256".into()
                        );
                    }
                }
                if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                    return Err(format!(
                        "DACME_REJECTED: at most {} attestations per transaction",
                        MAX_DACME_ATTESTATIONS_PER_TX
                    ));
                }
                self.enforce_active_dacme_signatures_valid(
                    dacme,
                    dacme_attestations,
                    dacme_pv,
                    witness_free_replay,
                )?;
                let quorum = bft_quorum(dacme.len());
                let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                let fresh: Vec<_> = dacme_attestations
                    .iter()
                    .filter(|a| {
                        !staged.accounting.signed_genesis
                            || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                    })
                    .cloned()
                    .collect();
                let authority = authorize_identity_claim(
                    &staged.maps.identities,
                    identity_uri,
                    tx.sender,
                    |host| {
                        let (ids, used_pairs) = self.collect_valid_dacme_attestations_preverified(
                            dacme,
                            &staged.maps.used_dacme,
                            host,
                            spki_sha256,
                            tx.sender,
                            new_height,
                            &fresh,
                            dacme_pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                            witness_free_replay,
                        );
                        if ids.len() >= quorum {
                            consumed_for_tx.extend(used_pairs);
                            Ok(())
                        } else {
                            Err(format!(
                                "DACME_QUORUM_REQUIRED: {}/{} fresh account-bound attestations from distinct dACME attestors",
                                ids.len(),
                                quorum
                            ))
                        }
                    },
                )?;
                if *root_track == RootTrack::PublicCqrpCompliant
                    && !matches!(authority, crate::identity::IdentityAuthority::Dns(_))
                {
                    return Err(
                        "MTC_TRACK_A_DNS_REQUIRED: Track A Public WebPKI log accepts only DNS-authority identities"
                            .into(),
                    );
                }
                for (d, exp) in consumed_for_tx {
                    staged.maps.used_dacme.insert(d, exp);
                    tx_dirty.dacme_attestations.insert(d);
                }
            }
            _ => return Err("invalid certificates action".into()),
        }
        Ok(Plan {
            x509_valid_through,
            verified_org,
            caa_valid_through_secs,
            x509_signer_quorum,
        })
    }

    pub(super) fn settle_certificates(
        &self,
        ctx: &TxContext<'_>,
        tx: SignedPasskeyTx,
        staged: &mut ExecutionOverlay<'_>,
        tx_dirty: &mut DirtyStateTracker,
        plan: Plan,
    ) -> Result<(), String> {
        let BlockContext {
            new_height,
            timestamp_unix_ms,
            block_entropy,
            block_time_utc,
            ..
        } = *ctx.block;
        let TxContext {
            tx_index, gas_cost, ..
        } = *ctx;

        let Plan {
            x509_valid_through,
            verified_org,
            caa_valid_through_secs,
            x509_signer_quorum,
        } = plan;
        match tx.payload {
            SystemPrimitivePayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
                shortlived,
                spki_der,
                ..
            } => {
                let mtc_track = match root_track {
                    RootTrack::PublicCqrpCompliant => MtcCaTrack::TrackAPublicWebPki,
                    RootTrack::SovereignNative => MtcCaTrack::TrackBSovereignAgent,
                };
                let validity_days: u64 = if shortlived {
                    7
                } else if mtc_track == MtcCaTrack::TrackAPublicWebPki {
                    45
                } else {
                    90
                };
                let validity_blocks = (validity_days * 86_400) / 2;
                let nb_unix = (timestamp_unix_ms / 1_000).max(1);
                let na_unix = nb_unix
                    .checked_add(validity_days * 86_400 - 1)
                    .ok_or("MTC certificate validity overflow")?;
                let (common_name, dns_sans, uri_sans) = match mtc_track {
                    MtcCaTrack::TrackAPublicWebPki => {
                        let crate::identity::IdentityAuthority::Dns(host) =
                            crate::identity::classify_identity_uri(&identity_uri)?
                        else {
                            return Err(
                                "MTC_TRACK_A_DNS_REQUIRED: Track A accepts only DNS identities"
                                    .into(),
                            );
                        };
                        (host.clone(), vec![host], Vec::new())
                    }
                    MtcCaTrack::TrackBSovereignAgent => {
                        (String::new(), Vec::new(), vec![identity_uri.clone()])
                    }
                };
                let (spki_alg_tlv, subject_key_id) = match spki_der {
                    Some(ref raw_spki) => {
                        let (alg_tlv, actual_sha256, ski) =
                            crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                        if alg_tlv != crate::mtc_plants::DER_ALG_ID_ML_DSA_44 {
                            return Err(
                                "MTC_SPKI_ML_DSA_44_REQUIRED: MTC leaf certificates require RFC 9881 ML-DSA-44 SPKI (OID 2.16.840.1.101.3.4.3.17)"
                                    .into(),
                            );
                        }
                        if actual_sha256 != *spki_sha256 {
                            return Err(
                                "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256".into(),
                            );
                        }
                        (alg_tlv, Some(ski))
                    }
                    None => (crate::mtc_plants::DER_ALG_ID_ML_DSA_44.to_vec(), None),
                };
                let issuer_ca_id = mtc_track.ca_id(RTA_DEFAULT_PEN);
                let tbs_entry = TbsCertLogEntryParams {
                    issuer_ca_id: issuer_ca_id.clone(),
                    track: mtc_track,
                    not_before_unix: nb_unix,
                    not_after_unix: na_unix,
                    common_name,
                    dns_sans,
                    ip_sans: Vec::new(),
                    uri_sans,
                    email_sans: Vec::new(),
                    spki_alg_tlv,
                    spki_sha256: *spki_sha256,
                    subject_key_id,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                }
                .encode_entry()?;
                let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry);
                let (_log_no, _idx, serial_u64) = staged
                    .maps
                    .smt
                    .append_mtc_entry(mtc_track, mtc_entry, new_height)?;
                let serial_be = serial_u64.to_be_bytes().to_vec();
                let smt_key = cert_smt_key(
                    &crate::mtc_plants::mtc_issuer_ski_20(&issuer_ca_id),
                    &serial_be,
                );
                if staged.maps.smt.records.contains_key(&smt_key)
                    || staged.maps.cert_owners.contains_key(&serial_be)
                {
                    return Err("SERIAL_ALREADY_REGISTERED".into());
                }
                // Re-binding an identity (owner rotation or DNS-proven transfer) supersedes
                // its previous record so stale proofs stop verifying.
                if let Some(old_key) = supersede_identity_record_key(
                    &mut staged.maps.smt,
                    &staged.maps.identities,
                    &identity_uri,
                    block_time_utc,
                    new_height,
                )? {
                    tx_dirty.certs.insert(old_key);
                    if let Some(old_rec) = staged.maps.smt.records.get(&old_key) {
                        tx_dirty.ct_events.push(old_rec.clone());
                    }
                }
                bind_identity(
                    &mut staged.maps.identities,
                    &identity_uri,
                    tx.sender,
                    smt_key,
                    new_height,
                );
                tx_dirty.identities.insert(identity_uri.clone());
                let expires_at_height = new_height
                    .checked_add(validity_blocks)
                    .ok_or("certificate expiry height overflow")?;
                let new_rec = CtCertRecord {
                    serial_bytes: ByteBuf::from(serial_be.clone()),
                    subject_dn: identity_uri,
                    spki_sha256,
                    logged_at_height: new_height,
                    updated_at_height: new_height,
                    expires_at_height,
                    status: CertLifecycleStatus::Active,
                    expires_at_unix_secs: na_unix,
                };
                staged
                    .maps
                    .smt
                    .try_upsert_record(smt_key, new_rec.clone(), new_height)
                    .map_err(String::from)?;
                staged.maps.cert_owners.insert(serial_be, tx.sender);
                tx_dirty.certs.insert(smt_key);
                tx_dirty.ct_events.push(new_rec);
            }
            SystemPrimitivePayload::RevokeCert {
                serial_be,
                reason_code,
                revocation_utc,
            } => {
                let _ = revocation_utc; // informational only (validated above)
                let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                    &self.ica_ski,
                    RTA_DEFAULT_PEN,
                    &serial_be,
                );
                staged
                    .maps
                    .smt
                    .revoke_certificate_at(&smt_key, reason_code, block_time_utc, new_height)
                    .map_err(|e| e.to_string())?;
                tx_dirty.certs.insert(smt_key);
                if let Some(rec) = staged.maps.smt.records.get(&smt_key) {
                    tx_dirty.ct_events.push(rec.clone());
                }
            }
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref,
                validity_days_override,
                profile,
                uri_sans,
                email_sans,
                common_name,
                dns_sans,
                subject_pk,
                shortlived,
                dacme_attestations,
                ..
            } => {
                let validity_days = crate::records::certificate_days(
                    shortlived,
                    validity_days_override,
                    org_claim_ref.as_ref(),
                    profile,
                )?;
                let issued = timestamp_unix_ms / 1000;
                let (validity_blocks, expires_at_unix_secs) = if let Some(org) = &verified_org {
                    let (_, end, _, _) = crate::time_util::leaf_validity_window_clamped(
                        issued,
                        validity_days as i64,
                        Some(org.claim_expires_at_unix_ms / 1000),
                    )?;
                    ((end - issued + 1).div_ceil(2), end)
                } else {
                    let blocks = if shortlived {
                        CHROME_CQRP_SHORTLIVED_BLOCKS
                    } else {
                        DEFAULT_LEAF_VALIDITY_BLOCKS
                    };
                    (blocks, issued.saturating_add(validity_days * 86_400 - 1))
                };
                let call_id = allocate_call_id(&mut staged.next_call_id)?;
                tx_dirty.syscalls.insert(call_id);
                let issuer = rta_zk::threshold::hash(
                    "IssuerKey",
                    &serde_bytes::Bytes::new(&self.ica_transcript.pk_bytes),
                )?;
                let serial_be = crate::orders::derive_x509_serial(
                    &self.chain_id,
                    &issuer,
                    &block_entropy,
                    call_id,
                )?;
                let spki_sha256: Hash256 =
                    <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                if staged.maps.smt.records.contains_key(&smt_key)
                    || staged.maps.cert_owners.contains_key(&serial_be)
                {
                    return Err("SERIAL_ALREADY_REGISTERED".into());
                }
                let mut norm_sans = dns_sans;
                let mut uri_sans = uri_sans;
                let mut email_sans = email_sans;
                crate::orders::canonical_sans(&mut norm_sans, &mut email_sans, &mut uri_sans)?;
                let subj_dn = crate::orders::leaf_subject(
                    crate::orders::subject_common_name(&common_name, &norm_sans, &uri_sans)?,
                    verified_org.as_ref(),
                );
                let expires_at_height = new_height
                    .checked_add(validity_blocks)
                    .ok_or("certificate expiry height overflow")?;
                let new_rec = CtCertRecord {
                    serial_bytes: ByteBuf::from(serial_be.clone()),
                    subject_dn: subj_dn.display_dn(),
                    spki_sha256: ByteArray::new(spki_sha256),
                    logged_at_height: new_height,
                    updated_at_height: new_height,
                    expires_at_height,
                    status: CertLifecycleStatus::PendingIssuance { call_id },
                    expires_at_unix_secs,
                };
                staged
                    .maps
                    .smt
                    .try_upsert_record(smt_key, new_rec.clone(), new_height)
                    .map_err(String::from)?;
                staged.maps.cert_owners.insert(serial_be.clone(), tx.sender);
                tx_dirty.certs.insert(smt_key);
                tx_dirty.ct_events.push(new_rec.clone());
                let mut spec = crate::orders::AuthorizedOrderSpec {
                    issuer_country: self.ica_dn.country.clone(),
                    issuer_org: self.ica_dn.organization.clone(),
                    issuer_cn: self.ica_dn.common_name.clone(),
                    issuer_ski: ByteArray::new(self.ica_ski),
                    entropy: ByteArray::new(block_entropy),
                    issued_secs: timestamp_unix_ms / 1000,
                    validity_days,
                    org_claim_ref: verified_org,
                    subject_pk,
                    common_name: subj_dn.common_name,
                    dns_sans: norm_sans,
                    previous_identities: uri_sans
                        .iter()
                        .map(|u| staged.maps.identities.get(u).cloned())
                        .collect(),
                    profile,
                    uri_sans,
                    email_sans,
                    registration: new_rec,
                    tx_index: tx_index as u64,
                    cdp: crate::pki_chain::DEFAULT_PUBLIC_CRL_URL.into(),
                    aia: crate::pki_chain::DEFAULT_PUBLIC_ICA_URL.into(),
                    authorization_digest: ByteArray::new(
                        crate::pki_chain::compute_dacme_evidence_digest(&dacme_attestations)?,
                    ),
                    tbs_sha256: ByteArray::new([0; 32]),
                    caa_valid_through_secs,
                };
                let tbs_der = spec.render(&self.chain_id, &issuer, call_id, new_height)?;
                spec.tbs_sha256 = ByteArray::new(<Sha256 as sha2::Digest>::digest(&tbs_der).into());
                staged.specs.insert(call_id, (spec, x509_valid_through));
                staged
                    .queued
                    .push(QueuedThresholdSyscall::ThresholdX509Sign {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        signer_quorum: x509_signer_quorum,
                        serial_be: ByteBuf::from(serial_be),
                        tbs_der: ByteBuf::from(tbs_der),
                        paid_gas: gas_cost,
                        execution: None,
                    });
            }
            _ => return Err("invalid certificates action".into()),
        }
        Ok(())
    }
}
