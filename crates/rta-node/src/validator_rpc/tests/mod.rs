use super::*;
use crate::consensus_node::{
    spawn_qmdb_committer, verify_finalization, FinalizedSimplexEntry, GenesisTemplate,
    SimplexBlock,
};
use crate::gateway_edge::{forward_http_once, spawn_gateway_edge_server, GatewayEdgeConfig};
use crate::mldsa_scheme::{
    default_simplex_namespace, MlDsa65Certificate, MlDsa65PrivateKey, MlDsa65SimplexScheme,
};
use crate::storage_engine::{AnchoredMtcInclusionProof, CommitAnchor, StorageEngine};
use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    simplex::types::{Proposal, Subject as SimplexSubject},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    certificate::{Attester as _, Signer as _},
    sha256::Digest as Sha256Digest,
    Signer as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use commonware_utils::{iter::NonEmpty, ordered::Set, TryCollect};
use rta_core::{
    chain_kernel::{derive_account_id, CosePasskeyAlg, PasskeyCredential, MICRO_QTN},
    mtc_plants::{
        encode_mtc_serial, CertLifecycleStatus, CtCertRecord, MtcLogEntry,
        TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
    },
    system_ops::SystemOp,
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;

fn sign_single_cert(
    scheme: &MlDsa65SimplexScheme,
    block: &SimplexBlock,
    digest: Sha256Digest,
) -> MlDsa65Certificate {
    let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
    let proposal = Proposal::new(round, View::new(block.parent_view), digest);
    let vote = scheme
        .sign::<Sha256Digest>(SimplexSubject::Finalize {
            proposal: &proposal,
        })
        .unwrap();
    scheme
        .assemble(NonEmpty::new(vote, std::iter::empty()), &Sequential)
        .unwrap()
}


fn http_get_with_accept(host_port: &str, path: &str, accept: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(host_port).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let code: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    if code == 200 && (path.starts_with("/chain/randomness/") || path.starts_with("/pki/tsa/"))
    {
        let policy = if path.ends_with("/latest") {
            "no-store"
        } else {
            "public, max-age=31536000, immutable"
        };
        assert!(head.contains(&format!("Cache-Control: {policy}")), "{head}");
        assert!(head.contains("Vary: Accept"));
    }
    let mut ct = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                ct = v.trim().to_string();
            }
        }
    }
    (code, ct, raw[end + 4..].to_vec())
}

mod landmark;
mod proofs;
