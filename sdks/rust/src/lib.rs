//! Small QVSP client for isolated deployments. Keep application data validation
//! separate from consensus and authenticate every read against local pins.
use qtn_core::{
    chain_kernel::{AccountId, SignedPasskeyTx, SystemPrimitivePayload},
    light_client::SimplexVerifierTrust,
    qvsp::*,
};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};

pub mod dmsg;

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
        if tx.chain_id != self.chain_id
            || !matches!(tx.payload, SystemPrimitivePayload::Qvsp { .. })
        {
            return Err("unexpected chain or action".into());
        }
        let bytes = cbor2::to_canonical_vec(tx).map_err(|e| e.to_string())?;
        serde_json::from_slice(&self.exchange("/chain/tx", Some(&bytes), false)?)
            .map_err(|e| e.to_string())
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
