//! Small QVSP client for isolated deployments. Keep application data validation
//! separate from consensus and authenticate every read against local pins.
use rta_core::{
    chain_kernel::{AccountId, SignedPasskeyTx, SystemPrimitivePayload},
    light_client::{verify_app_master_json_with_trust, AppMasterUse, SimplexVerifierTrust},
    pq_vetkd::{PqTransportPublicKey, TransportKeyRef, VetKdEnvelope, VetKdIdentityScope},
    qvsp::*,
};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

pub mod dmsg;
#[cfg(feature = "mobile")]
pub mod mobile;
pub mod pqii;
#[cfg(feature = "mobile")]
uniffi::setup_scaffolding!();

/// Local test transport. Remote deployments can use their own authenticated
/// transport with the same canonical CBOR requests and AppProof verifier.
pub struct LocalClient<'a> {
    pub addr: SocketAddr,
    pub chain_id: &'a str,
    pub trust: SimplexVerifierTrust<'a>,
}

impl LocalClient<'_> {
    fn exchange(&self, path: &str, payload: Option<&[u8]>, cbor: bool) -> Result<Vec<u8>, String> {
        if !self.addr.ip().is_loopback() {
            return Err("local QVSP client requires loopback".into());
        }
        let timeout = Duration::from_secs(20);
        let io = |e: std::io::Error| e.to_string();
        let mut conn = TcpStream::connect_timeout(&self.addr, timeout).map_err(io)?;
        conn.set_read_timeout(Some(timeout)).map_err(io)?;
        conn.set_write_timeout(Some(timeout)).map_err(io)?;
        let method = if payload.is_some() { "POST" } else { "GET" };
        let body = payload.unwrap_or_default();
        let accept = if cbor {
            "application/cbor"
        } else {
            "application/json"
        };
        write!(conn,"{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",self.addr,body.len()).map_err(io)?;
        conn.write_all(body).map_err(io)?;
        let mut response = Vec::new();
        const LIMIT: usize = 16 * 1024 * 1024;
        conn.take(LIMIT as u64 + 1)
            .read_to_end(&mut response)
            .map_err(io)?;
        if response.len() > LIMIT {
            return Err("oversized reply".into());
        }
        let n = response
            .windows(4)
            .position(|s| s == b"\r\n\r\n")
            .ok_or("invalid HTTP response")?;
        let header = std::str::from_utf8(&response[..n]).map_err(|e| e.to_string())?;
        let code = header
            .split_whitespace()
            .nth(1)
            .ok_or("missing HTTP status")?;
        let bytes = &response[n + 4..];
        if !matches!(code, "200" | "202") {
            return Err(format!("HTTP {code} {}", String::from_utf8_lossy(bytes)));
        }
        Ok(bytes.to_vec())
    }
    pub fn submit(&self, tx: &SignedPasskeyTx) -> Result<Value, String> {
        let supported = match &tx.payload {
            SystemPrimitivePayload::Qvsp { .. }
            | SystemPrimitivePayload::RegisterAccount { .. }
            | SystemPrimitivePayload::RotateOrAddPasskey { .. }
            | SystemPrimitivePayload::RevokePasskey { .. }
            | SystemPrimitivePayload::SetGuardianRecovery { .. }
            | SystemPrimitivePayload::StageAccountRecovery { .. }
            | SystemPrimitivePayload::VetoAccountRecovery { .. }
            | SystemPrimitivePayload::ExecuteAccountRecovery { .. } => true,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                org_claim_ref: Some(claim),
                validity_days_override,
                shortlived,
                profile,
                ..
            } => {
                certificate_days(*shortlived, *validity_days_override, Some(claim), *profile)?;
                true
            }
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: VetKdIdentityScope::AccountPrivate { owner },
                dacme_attestations,
                app_read_deps,
                ..
            } => *owner == tx.sender && dacme_attestations.is_empty() && app_read_deps.is_empty(),
            SystemPrimitivePayload::DeriveVetKdByKey {
                scope,
                app_read_deps,
                transport: TransportKeyRef::Inline { .. },
                ..
            } => {
                scope.validate_app_deps(app_read_deps)?;
                scope.app_reference()?.is_some()
                    || matches!(scope,VetKdIdentityScope::AccountPrivate{owner} if *owner==tx.sender)
            }
            _ => false,
        };
        if tx.chain_id != self.chain_id || !supported {
            return Err("unexpected chain or action".into());
        }
        let bytes = cbor2::to_canonical_vec(tx).map_err(|e| e.to_string())?;
        serde_json::from_slice(&self.exchange("/chain/tx", Some(&bytes), false)?)
            .map_err(|e| e.to_string())
    }
    /// Authenticate the current identity master before writing a new envelope.
    /// The key id can come from discovery. The directory proof must select it.
    pub fn seal_app(
        &self,
        master: [u8; 32],
        min_height: u64,
        target: CollectionRef,
        suffix: &str,
        plaintext: &[u8],
    ) -> Result<VetKdEnvelope, String> {
        let scope = VetKdIdentityScope::from(target);
        scope.extraction_input(self.chain_id, suffix)?;
        let (_, _, mpk) = self.app_master(&master, min_height, AppMasterUse::Encrypt)?;
        mpk.seal(
            self.chain_id,
            scope,
            suffix,
            plaintext,
            &mut rta_core::ring::os_seeded_rng(),
        )
    }

    /// Return a payload to sign. Retain the transport secret for local recovery.
    pub fn app_order(
        &self,
        envelope: &[u8],
        min_height: u64,
        tpk: PqTransportPublicKey,
        deps: Vec<[u8; 32]>,
    ) -> Result<SystemPrimitivePayload, String> {
        let e = VetKdEnvelope::from_canonical_bytes(envelope)?;
        if e.chain_id != self.chain_id || e.scope.app_reference()?.is_none() {
            return Err("wrong application envelope".into());
        }
        let app_read_deps = deps.into_iter().map(Into::into).collect::<Vec<_>>();
        e.scope.validate_app_deps(&app_read_deps)?;
        tpk.validate()?;
        self.app_master(&e.master_key_id, min_height, AppMasterUse::Extract)?;
        Ok(SystemPrimitivePayload::DeriveVetKdByKey {
            master_key_id: e.master_key_id,
            scope: e.scope,
            sub_identity: e.identity,
            transport: TransportKeyRef::Inline { tpk },
            app_read_deps,
        })
    }

    fn app_master(
        &self,
        key: &[u8; 32],
        min_height: u64,
        usage: AppMasterUse,
    ) -> Result<rta_core::light_client::VerifiedVetKdMaster, String> {
        let path = format!("/pki/vetkd/keys/{}", hex::encode(key));
        let bundle = serde_json::from_slice(&self.exchange(&path, None, false)?)
            .map_err(|e| e.to_string())?;
        verify_app_master_json_with_trust(
            &bundle,
            self.chain_id,
            min_height,
            &self.trust,
            key,
            usage,
        )
    }

    /// Check both record responses before signing the CSR-derived payload.
    /// Both claims share one archive read and one finality anchor.
    pub fn organization_order(
        &self,
        subscriber: AccountId,
        claim: OrgClaimInputRef,
        min_height: u64,
        profile: &str,
        csr_der: &[u8],
        attestations: Vec<rta_core::pki_chain::DAcmeReplicaAttestation>,
    ) -> Result<SystemPrimitivePayload, String> {
        claim.state_keys()?;
        let query = |r: &CollectionRef, key: &[u8]| AppQuery {
            owner: r.ns_owner.clone(),
            slug: r.collection_slug.clone(),
            key: Some(key.to_vec().into()),
        };
        let queries = [
            query(&claim.accreditation_ref, claim.ra_slug.as_bytes()),
            query(&claim.org_claims, &claim.claim_key),
        ];
        let pair = self.proofs(&queries)?.0.split_batch(&queries)?;
        let verified = verify_organization_claim(
            self.chain_id,
            &self.trust,
            min_height,
            &claim,
            subscriber,
            &pair[0],
            &pair[1],
        )?;
        let payload = organization_request_from_csr(profile, claim, csr_der, attestations)?;
        if let SystemPrimitivePayload::RequestThresholdX509Cert {
            profile,
            dns_sans,
            uri_sans,
            ..
        } = &payload
        {
            verified.check_sans(subscriber, *profile, dns_sans, uri_sans)?;
        }
        Ok(payload)
    }

    fn proofs(&self, queries: &[AppQuery]) -> Result<(AppProof, usize), String> {
        let path = AppQuery::batch_path(queries)?;
        for attempt in 0..3 {
            match self.exchange(&path, None, true) {
                Err(e) if attempt < 2 && e.starts_with("HTTP 503 ") => continue,
                result => {
                    let batch: AppProof = cbor2::from_slice(&result?).map_err(|e| e.to_string())?;
                    return Ok((batch, attempt + 1));
                }
            }
        }
        unreachable!()
    }
    pub fn read_many(
        &self,
        queries: &[AppQuery],
        min_height: u64,
    ) -> Result<Vec<VerifiedAppView>, String> {
        self.read_many_with_attempts(queries, min_height)
            .map(|(views, _)| views)
    }
    /// Return verified views and the number of complete HTTP attempts, including retries.
    pub fn read_many_with_attempts(
        &self,
        queries: &[AppQuery],
        min_height: u64,
    ) -> Result<(Vec<VerifiedAppView>, usize), String> {
        let (proofs, attempts) = self.proofs(queries)?;
        let views = proofs.verify_batch(queries, self.chain_id, &self.trust)?;
        if views.iter().any(|view| view.height < min_height) {
            return Err("stale QVSP batch".into());
        }
        Ok((views, attempts))
    }
    pub fn proof(&self, query: &AppQuery, cbor: bool) -> Result<Vec<u8>, String> {
        self.exchange(&query.path()?, None, cbor)
    }
    pub fn read(&self, query: &AppQuery, min_height: u64) -> Result<VerifiedAppView, String> {
        let proof: AppProof =
            cbor2::from_slice(&self.proof(query, true)?).map_err(|e| e.to_string())?;
        let view = proof.verify(query, self.chain_id, &self.trust)?;
        if view.height < min_height {
            return Err("stale QVSP proof".into());
        }
        Ok(view)
    }
}

pub fn reference(owner: AccountId, slug: &str, instance: u64, policy: u64) -> CollectionRef {
    CollectionRef {
        ns_owner: NamespaceOwner::Account {
            owner_account: owner,
        },
        collection_slug: slug.into(),
        expected_instance_id: instance,
        expected_policy_seq: policy,
    }
}

pub fn request(target: CollectionRef, action: QvspAction, max_debit_gas: u64) -> QvspRequest {
    QvspRequest {
        target,
        action,
        max_debit_gas,
        projection: Default::default(),
        read_collections: vec![],
    }
}
