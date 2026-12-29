mod records;

use crate::acme_server::start_cached_test_rta_acme_cluster;
use crate::chain_kernel::{
    block_base_emission_urta, compute_kernel_tkd_scope, compute_stake_weighted_median_rate,
    derive_account_id, sign_account_registration_pop, sign_passkey_tx, verify_finalized_block,
    AccountId, CosePasskeyAlg, EmissionEmaState, FaucetAccountOpening, GasRateState,
    PasskeyCredential, Chain, SystemPrimitivePayload, ThresholdSyscallReceipt,
    ACCOUNT_STAKE_BOND_URTA, ARCHIVE_POOL_CAP_BPS, BASE_BLOCK_REWARD_URTA, BURN_RECYCLE_BPS,
    DEFAULT_CHAIN_ID, DEFAULT_TARGET_GAS_PER_WINDOW, EMISSION_DECAY_STEP_BLOCKS, EPOCH_BLOCKS,
    GAS_COST_LIGHT_STATE, GAS_COST_MTC_ENTRY, GAS_COST_MTC_SHORTLIVED, GAS_COST_REVOCATION,
    GAS_COST_THRESHOLD_X509, GAS_COST_THRESHOLD_X509_SHORTLIVED, GAS_OVERHANG_BUFFER_WINDOWS,
    GAS_RATE_WINDOW_BLOCKS, INITIAL_BLOCK_REWARD_URTA, INITIAL_GAS_MINT_RATE_URTA,
    L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, MAX_GAS_MINT_RATE_URTA, MAX_L2_REWARD_BOND_MULTIPLIER,
    MAX_VALIDATOR_DELEGATION_MULTIPLIER, MICRO_RTA, MIN_COUNTERFACTUAL_DEPOSIT_URTA,
    MIN_GAS_MINT_RATE_URTA, MIN_L2_SIGNER_BOND_URTA, PROPOSER_INCLUSION_SHARE_BPS,
    PROPOSER_INCLUSION_TARGET_GAS, RESERVE_RATE_STEP_BLOCKS, TAIL_BLOCK_REWARD_URTA,
    UNBOND_COOLDOWN_BLOCKS,
};
use crate::dkg::{proactive_refresh_shares, reshare_to_new_committee, run_distributed_keygen};
use crate::fast_plane::{
    ConsensusPurpose, ConsensusSession, FastConsensusPlane, PqIccsaCredential,
};
use crate::mtc_plants::{
    cert_smt_key, CertLifecycleStatus, CtCertRecord, CHROME_CQRP_SHORTLIVED_BLOCKS,
    DEFAULT_LEAF_VALIDITY_BLOCKS,
};
use crate::p2p_node::{
    call_p2p_rpc, call_p2p_rpc_raw, spawn_replica_tcp_daemon, AuthenticatedP2pRpcEnvelope,
    P2pRpcRequest, P2pRpcResponse, WireNonceShare, WirePublicBundle,
};
use crate::pki_chain::{DAcmeReplicaAttestation, PkiBlockchain};
use crate::pq_tkd::{
    aggregate_encrypted_tkd_shares, client_decrypt_with_tkd_share,
    derive_quorum_encrypted_tkd_shares, generate_transport_keypair, pq_tkd_encrypt,
    run_pq_tkd_dkg_with_ids, TKD_SHARE_U_PACKED_BYTES,
    TKD_SHARE_V_PACKED_BYTES,
};
use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::shamir::{setup_pairwise_prf_network, NodeId};
use crate::signer::{
    evaluate_single_slot_shares, replica_create_single_slot_share, SlotMaskOpening,
    ThresholdSignError,
};
use crate::stash::{NonceSamplingMode, PqPreSignatureStash, PRESIG_BUNDLE_SLOTS_V3};
use crate::x509::{encode_spki_ml_dsa_65, DistinguishedName};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Verifier};
use p256::ecdsa::SigningKey as P256SigningKey;
use rand::seq::SliceRandom;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn keygen_ml_dsa_65(
    rng: &mut impl RngExt,
) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    ml_dsa_65::KG::keygen_from_seed(&xi)
}

fn keygen_p256(rng: &mut impl RngExt) -> (Vec<u8>, P256SigningKey) {
    loop {
        let mut raw = [0u8; 32];
        rng.fill(&mut raw);
        if let Ok(sk) = P256SigningKey::from_slice(&raw) {
            let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
            return (pk_sec1, sk);
        }
    }
}

/// Builds a faucet account opening with a real `COSE_Sign1` Proof-of-Possession.
fn test_faucet_opening_with_nonce(
    chain_id: &str,
    account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pk_bytes: &[u8; PK_BYTES],
    sk: &ml_dsa_65::PrivateKey,
    pq_lock: bool,
) -> FaucetAccountOpening {
    let pop = sign_account_registration_pop(
        chain_id,
        account_id,
        derivation_nonce,
        cred_id,
        pq_lock,
        Some(sk),
        None,
    );
    FaucetAccountOpening {
        credential: PasskeyCredential {
            webauthn_rp_id_sha256: None,
            cred_id: cred_id.into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk_bytes.to_vec().into(),
        },
        derivation_nonce,
        pq_lock,
        pop_cose_sign1: pop.into(),
    }
}

fn test_faucet_opening(
    chain_id: &str,
    account_id: AccountId,
    cred_id: &str,
    pk_bytes: &[u8; PK_BYTES],
    sk: &ml_dsa_65::PrivateKey,
    pq_lock: bool,
) -> FaucetAccountOpening {
    test_faucet_opening_with_nonce(chain_id, account_id, 0, cred_id, pk_bytes, sk, pq_lock)
}

#[inline(never)]
fn boot_test_sovereign_chain() -> (Box<Chain>, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
    let mut rng = ChaCha20Rng::seed_from_u64(909);
    let (_addr, shared_st) = start_cached_test_rta_acme_cluster("127.0.0.1:0", 19999, 0, false);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    let mut sks = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for id in 1..=13u32 {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        pks.insert(id, pk.into_bytes());
        sks.insert(id, sk);
    }
    chain.dacme_attestor_pks = pks;
    (chain, sks)
}

const HEADLESS_GENESIS_SEED: [u8; 32] = [0x51; 32];

// Standalone setup blocks commit to the next reveal. Simplex proposals supply it explicitly.
fn headless_gateway_randao(chain: &Chain) -> ([u8; 32], [u8; 32]) {
    let proposer = AccountId::GATEWAY_PROPOSER;
    let seed = crate::chain_kernel::derive_validator_randao_master_seed(&HEADLESS_GENESIS_SEED);
    crate::chain_kernel::derive_randao_step(
        &seed,
        &chain.chain_id,
        proposer,
        chain.accounts[&proposer].randao_nonce(),
    )
}

/// Fast headless in-memory `Chain` constructor (zero TCP sockets or background threads).
#[inline(never)]
fn boot_headless_test_chain_seeded(
    seed: u64,
) -> (Box<Chain>, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let (ica_transcript, _) = run_distributed_keygen("rta-headless-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(3, &mut rng);
    let (tkd_mpk, _) =
        run_pq_tkd_dkg_with_ids(1, 2, &[1, 2, 3], 1, &prf, &mut rng).unwrap();
    let empty_cluster = std::sync::Arc::new(crate::p2p_node::NetworkedP2pCluster::new(
        BTreeMap::new(),
        BTreeMap::new(),
        [0u8; ml_dsa_65::SK_LEN],
    ));
    let mut chain = Box::new(Chain::new(
        crate::mtc_plants::CertRegistryLedger::new(),
        fast,
        empty_cluster,
        ica_transcript,
        DistinguishedName {
            country: "US".into(),
            organization: "Rootance".into(),
            common_name: "Rootance Headless ICA".into(),
        },
        [0x51; 20],
        Vec::new(),
        Vec::new(),
        tkd_mpk,
        std::collections::VecDeque::new(),
    ));
    chain.clock = crate::clock::ChainClock::Manual;
    chain.set_local_randao_seed_from_genesis(&HEADLESS_GENESIS_SEED);
    let mut sks = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for id in 1..=13u32 {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        pks.insert(id, pk.into_bytes());
        sks.insert(id, sk);
    }
    chain.dacme_attestor_pks = pks;
    (chain, sks)
}

#[inline(never)]
fn boot_headless_test_chain() -> (Box<Chain>, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
    boot_headless_test_chain_seeded(0x97A0_1102_u64 ^ 0x51AB)
}

#[inline(never)]
fn boot_headless_replica_from(src: &Chain) -> Box<Chain> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x97A0_1102_u64 ^ 0x51AB);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let empty_cluster = std::sync::Arc::new(crate::p2p_node::NetworkedP2pCluster::new(
        BTreeMap::new(),
        BTreeMap::new(),
        [0u8; ml_dsa_65::SK_LEN],
    ));
    let mut r = Box::new(Chain::new(
        crate::mtc_plants::CertRegistryLedger::new(),
        fast,
        empty_cluster,
        src.ica_transcript.clone(),
        src.ica_dn.clone(),
        src.ica_ski,
        src.root_cert_der.clone(),
        src.ica_cert_der.clone(),
        src.tkd_mpk.clone(),
        std::collections::VecDeque::new(),
    ));
    r.chain_id = src.chain_id.clone();
    r.clock = crate::clock::ChainClock::Manual;
    r.beacon_window_blocks = src.beacon_window_blocks;
    r.beacon_window_slots = src.beacon_window_slots;
    r.dacme_attestor_pks = src.dacme_attestor_pks.clone();
    r.tkd_masters = src.tkd_masters.clone();
    r.tkd_directory = src.tkd_directory.clone();
    r
}


/// Re-points the `dead` replicas of `chain`'s cluster at closed local ports (connection
/// refused), keeping keys and the RPC nonce counter so live replicas still accept requests.
/// Suspicion never expires within the test, however slow the host is.
fn with_unreachable_replicas(chain: &mut Chain, dead: &[NodeId]) {
    let old = std::sync::Arc::clone(&chain.p2p_cluster);
    let mut addrs = old.node_addrs.clone();
    for id in dead {
        // The listener is dropped at once, so nothing accepts on this port.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        addrs.insert(*id, closed);
    }
    let mut cluster = crate::p2p_node::NetworkedP2pCluster::new(
        addrs,
        old.node_auth_pks.clone(),
        old.coordinator_sk_bytes,
    );
    cluster.retain_local_daemons_from(&old);
    cluster.set_replica_suspect_ttl(std::time::Duration::from_secs(24 * 3600));
    let next_nonce = old.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
    cluster.next_rpc_nonce.store(next_nonce, std::sync::atomic::Ordering::SeqCst);
    cluster.clone_tkd_verifier_from(&old);
    chain.p2p_cluster = std::sync::Arc::new(cluster);
}

/// Mock recursive resolver (UDP + TCP on the same port) for the hardened DNS client.
fn spawn_mock_dns(
    zone: BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::net::SocketAddr {
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::Ordering;
    fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for l in name.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }
    fn parse_q(q: &[u8]) -> (String, u16, usize) {
        let mut pos = 12;
        let mut labels = Vec::new();
        while q[pos] != 0 {
            let l = q[pos] as usize;
            labels.push(String::from_utf8_lossy(&q[pos + 1..pos + 1 + l]).to_string());
            pos += 1 + l;
        }
        let qtype = u16::from_be_bytes([q[pos + 1], q[pos + 2]]);
        (labels.join("."), qtype, pos + 5)
    }
    let answer = move |q: &[u8], zone: &BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>>, tcp: bool| -> Vec<Vec<u8>> {
        let (qname, qtype, qend) = parse_q(q);
        let mk = |txid: &[u8], flags: u16, question: &[u8], rrs: &[(String, u16, Vec<u8>)]| {
            let mut r = Vec::new();
            r.extend_from_slice(txid);
            r.extend_from_slice(&flags.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&(rrs.len() as u16).to_be_bytes());
            r.extend_from_slice(&[0, 0, 0, 0]);
            r.extend_from_slice(question);
            for (owner, t, rdata) in rrs {
                r.extend_from_slice(&wire_name(owner));
                r.extend_from_slice(&t.to_be_bytes());
                r.extend_from_slice(&1u16.to_be_bytes());
                r.extend_from_slice(&60u32.to_be_bytes());
                r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                r.extend_from_slice(rdata);
            }
            r
        };
        let question = &q[12..qend];
        let rrs = zone.get(&(qname.clone(), qtype)).cloned().unwrap_or_default();
        if qname == "fail.test" {
            return vec![mk(&q[0..2], 0x8182, question, &[])]; // SERVFAIL
        }
        if qname == "big.test" && !tcp {
            return vec![mk(&q[0..2], 0x8380, question, &[])]; // TC=1, no answers
        }
        let mut out = Vec::new();
        if qname == "spoof.test" {
            let forged = vec![(qname.clone(), 16u16, b"\x04evil".to_vec())];
            let bad_id = [q[0] ^ 0xFF, q[1]];
            out.push(mk(&bad_id, 0x8180, question, &forged)); // wrong txid
            out.push(mk(&q[0..2], 0x8180, &[wire_name("other.test"), vec![0, 16, 0, 1]].concat(), &forged)); // wrong question
        }
        out.push(mk(&q[0..2], 0x8180, question, &rrs));
        out
    };
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).unwrap();
    udp.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let (zone_u, stop_u) = (zone.clone(), stop.clone());
    std::thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !stop_u.load(Ordering::SeqCst) {
            if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                for r in answer(&buf[..n], &zone_u, false) {
                    let _ = udp.send_to(&r, peer);
                }
            }
        }
    });
    std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match tcp.accept() {
                Ok((mut c, _)) => {
                    c.set_nonblocking(false).unwrap();
                    let mut lb = [0u8; 2];
                    if c.read_exact(&mut lb).is_err() {
                        continue;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                    if c.read_exact(&mut q).is_err() {
                        continue;
                    }
                    let r = answer(&q, &zone, true).pop().unwrap();
                    let _ = c.write_all(&[(r.len() as u16).to_be_bytes().to_vec(), r].concat());
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
    });
    addr
}

fn open_test_staker(
    chain: &mut Chain,
    rng: &mut ChaCha20Rng,
    cred_id: &str,
    bond_urta: u64,
) -> (AccountId, ml_dsa_65::PrivateKey) {
    let (pk, sk) = keygen_ml_dsa_65(rng);
    let pk_b = pk.into_bytes();
    let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
    let open = test_faucet_opening(&chain.chain_id, id, cred_id, &pk_b, &sk, true);
    chain
        .faucet_credit_devnet(id, Some(open), bond_urta, 5 * MICRO_RTA, 50)
        .unwrap();
    (id, sk)
}

fn open_test_l2_staker(
    chain: &mut Chain,
    rng: &mut ChaCha20Rng,
    cred_id: &str,
    l2_bond_urta: u64,
) -> (AccountId, ml_dsa_65::PrivateKey) {
    let (pk, sk) = keygen_ml_dsa_65(rng);
    let pk_b = pk.into_bytes();
    let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
    let open = test_faucet_opening(&chain.chain_id, id, cred_id, &pk_b, &sk, true);
    chain
        .faucet_credit_devnet(id, Some(open), 0, 5 * MICRO_RTA, 50)
        .unwrap();
    if l2_bond_urta > 0 {
        chain.seed_genesis_l2_signer_bond(id, l2_bond_urta).unwrap();
    }
    (id, sk)
}

fn assert_reward_pools_solvent(chain: &Chain) {
    let (pv, ps) = chain.staking_rewards.pending_totals();
    assert_eq!(
        chain.accounts[&AccountId::VALIDATOR_POOL].liquid_urta,
        pv + chain.staking_rewards.validator_carry_urta
    );
    assert_eq!(
        chain.accounts[&AccountId::SIGNER_POOL].liquid_urta,
        ps + chain.staking_rewards.signer_carry_urta
    );
}

mod accounts;
mod certificates;
mod committee;
mod credentials;
mod dacme;
mod disputes;
mod dns;
mod economics;
mod encoding;
mod finality;
mod identity;
mod issuance;
mod parsers;
mod persistence;
mod proposal;
mod regressions;
mod replay;
mod replicas;
mod resharing;
mod signing;
mod simplex;
mod threshold;
mod transport;
