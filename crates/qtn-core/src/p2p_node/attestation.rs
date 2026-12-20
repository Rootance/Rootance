use super::*;

impl NetworkedP2pCluster {
    pub fn broadcast_verify_http01(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_http01_mode(
            order_id,
            domain,
            http_target_addr,
            token,
            expected_key_auth,
            true,
        )
    }

    pub fn broadcast_verify_http01_mode(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
        allow_loopback: bool,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_http01_for(
            &self.node_auth_pks,
            order_id,
            domain,
            http_target_addr,
            token,
            expected_key_auth,
            allow_loopback,
        )
    }

    /// Queries only the `dACME` attestors present in `allowed_attestors` (with matching socket
    /// addresses in `node_addrs`) and verifies each attestation against `allowed_attestors[&id]`.
    pub fn broadcast_verify_http01_for(
        &self,
        allowed_attestors: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
        allow_loopback: bool,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr, [u8; PK_BYTES])> = allowed_attestors
            .iter()
            .filter_map(|(&id, &pk)| self.node_addrs.get(&id).map(|&a| (id, a, pk)))
            .collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr, pk_bytes)| {
                let req = P2pRpcRequest::VerifyHttp01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    http_target_addr: http_target_addr.to_string(),
                    token: token.to_string(),
                    expected_key_auth: expected_key_auth.to_string(),
                    allow_loopback,
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_key_auth
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Broadcasts an RFC 8555 §8.4 `dns-01` TXT verification request (`_acme-challenge.<domain>`)
    /// across all P2P validator daemons and verifies their `ML-DSA-65` attestations.
    pub fn broadcast_verify_dns01(
        &self,
        order_id: &str,
        domain: &str,
        resolver_addr: &str,
        expected_txt_digest: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_dns01_for(
            &self.node_auth_pks,
            order_id,
            domain,
            resolver_addr,
            expected_txt_digest,
        )
    }

    /// Queries only the `dACME` attestors present in `allowed_attestors` for `dns-01` and verifies
    /// each attestation against `allowed_attestors[&id]`.
    pub fn broadcast_verify_dns01_for(
        &self,
        allowed_attestors: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        order_id: &str,
        domain: &str,
        resolver_addr: &str,
        expected_txt_digest: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr, [u8; PK_BYTES])> = allowed_attestors
            .iter()
            .filter_map(|(&id, &pk)| self.node_addrs.get(&id).map(|&a| (id, a, pk)))
            .collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr, pk_bytes)| {
                let req = P2pRpcRequest::VerifyDns01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    resolver_addr: resolver_addr.to_string(),
                    expected_txt_digest: expected_txt_digest.to_string(),
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_txt_digest
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }
}
