//! A single pinned test validator serves a real certified block and QMDB proofs.
//! The worker exercises its normal HTTP challenge, candidate files and job dispatch.
use super::*;
use crate::{
    consensus_node::FinalizedSimplexEntry,
    mldsa_scheme::MlDsa65PrivateKey,
    storage_engine::StorageEngine,
    validator_rpc::{serve_http, write_http_response},
};
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::types::{Proposal, Subject},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    certificate::{Attester as _, Signer as _},
    sha256::Digest,
    Signer as _,
};
use commonware_parallel::Sequential;
use commonware_runtime::{deterministic, Supervisor as _};
use commonware_utils::iter::NonEmpty;
use rta_core::{
    chain_kernel::{PasskeyCredential, Chain},
    pq_tkd::{
        lifecycle::{MasterBudget, MasterLifecycleStatus, Purpose},
        protocol::epoch_pair_commitment,
        ReplicaTkdShare,
    },
    system_ops::SystemOp,
};
use std::{
    net::TcpListener,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

pub(crate) fn template() -> GenesisTemplate {
    let pk = MlDsa65PrivateKey::from_seed_bytes([121; 32]).public_key();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
    GenesisTemplate::deterministic("handover", 714, 0, [(pk, acct)].into())
}

pub(crate) fn record(
    shares: &BTreeMap<u32, ReplicaTkdShare>,
    generation: u64,
) -> TkdMasterRecord {
    let share = &shares[&1];
    let id = Id::new(share.mpk.master_key_id().unwrap());
    let purpose = Purpose::UtcLong {
        first_year: 2025 + generation as u16 * 2,
        span_years: 1,
        tiered: true,
    };
    let mut pairs = BTreeMap::new();
    for (&i, share) in shares {
        for &j in shares.keys().filter(|&&j| j > i) {
            let root = epoch_pair_commitment(
                "handover",
                &id,
                share.epoch,
                (i, j),
                1,
                share.prf_book.peer_seed(j).unwrap(),
            )
            .unwrap();
            pairs.insert((i, j), Id::new(root));
        }
    }
    TkdMasterRecord {
        master_key_id: id,
        generation,
        purpose,
        status: MasterLifecycleStatus::Active,
        plan_id: [generation as u8; 32].into(),
        activated_height: 1,
        activated_epoch: share.epoch,
        mpk: share.mpk.clone(),
        anchor_commitments: shares
            .iter()
            .map(|(&n, s)| {
                (
                    n,
                    s.public_anchor
                        .anchor_commitment(s.epoch, n)
                        .unwrap()
                        .into(),
                )
            })
            .collect(),
        epoch_pool_capacity: [(share.epoch, 4)].into(),
        epoch_slots_used: BTreeMap::new(),
        budget: MasterBudget::prepare(id, purpose).unwrap(),
        pair_commitments: pairs,
        prior_anchor_generations: BTreeMap::new(),
        retired_effective_height: None,
        authority: None,
    }
}

fn register(
    chain: &mut Chain,
    key: &MlDsa65PrivateKey,
) -> rta_core::account_id::AccountId {
    let alg = CosePasskeyAlg::MlDsa65PostQuantum;
    let account = derive_account_id(alg, key.raw_pk_bytes(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account,
            add_bond_urta: MIN_L2_SIGNER_BOND_URTA,
            add_liquid_urta: 0,
            derivation_nonce: 0,
            pq_lock: true,
            credential: PasskeyCredential {
                cred_id: "member".into(),
                webauthn_rp_id_sha256: None,
                alg,
                public_key_bytes: key.raw_pk_bytes().to_vec().into(),
            },
        })
        .unwrap();
    account
}

pub(crate) struct CertifiedWorker {
    pub worker: WorkerNetwork,
    pub pool_outputs: BTreeMap<Hash, Hash>,
    stop: Arc<AtomicBool>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Drop for CertifiedWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.server.take().unwrap().join().unwrap();
    }
}

pub(crate) async fn certified_worker(
    ctx: deterministic::Context,
    mut genesis: GenesisTemplate,
    next: &SignerVaultData,
    records: Vec<TkdMasterRecord>,
    dir: &Path,
) -> CertifiedWorker {
    let sk = MlDsa65PrivateKey::from_seed_bytes([121; 32]);
    let pk = sk.public_key();
    let pins: Set<_> = [pk.clone()].into_iter().try_collect().unwrap();
    let scheme =
        MlDsa65SimplexScheme::signer(&genesis.chain_id, pins.clone(), sk.clone())
            .unwrap();
    let mut chain = genesis
        .instantiate_chain(&genesis.genesis_snapshot)
        .unwrap();
    let proposer = register(&mut chain, &sk);
    let seed = rta_core::chain_kernel::derive_validator_randao_master_seed(sk.seed_bytes());
    let randao = rta_core::chain_kernel::derive_randao_step(&seed, &genesis.chain_id, proposer, 0);
    chain.accounts.get_mut(&proposer).unwrap().set_randao_commit(
        crate::genesis::initial_validator_randao_commit(&genesis.chain_id, proposer, &sk),
    );
    let mut members = BTreeMap::new();
    for &node in records[0].anchor_commitments.keys() {
        let key = MlDsa65PrivateKey::from_seed_bytes(if node == next.node_id {
            *next.auth_sk_seed
        } else {
            [node as u8; 32]
        });
        let account = register(&mut chain, &key);
        chain
            .move_genesis_l1_bond_to_l2_signer(
                account,
                rta_core::chain_kernel::MIN_L2_SIGNER_BOND_URTA,
            )
            .unwrap();
        let kem_ek = if node == next.node_id {
            next.kem_ek.clone()
        } else {
            use fips203::traits::{KeyGen, SerDes};
            let (ek, _) = fips203::ml_kem_768::KG::keygen_from_seed([node as u8; 32], [73; 32]);
            ek.into_bytes().to_vec().into()
        };
        chain.l2_signers.insert(
            account,
            L2SignerRegistration {
                account,
                auth_pk: (*key.raw_pk_bytes()).into(),
                kem_ek,
                endpoint_hint: format!("member-{node}"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(node, account);
    }
    let state = CommitteeEpochState {
        key_slot: Slot::Tkd,
        epoch: next.epoch,
        threshold: records[0].mpk.threshold,
        public_key_bytes: cbor2::to_canonical_vec(genesis.tkd_mpk.as_ref())
            .unwrap()
            .into(),
        members,
        share_commitments: records[0].anchor_commitments.clone(),
        pending_reshare: None,
        transport_keys: BTreeMap::new(),
        pairwise_seed_commitments: records[0].pair_commitments.clone(),
        pair_versions: records[0]
            .pair_commitments
            .keys()
            .map(|&p| (p, 1))
            .collect(),
        active_signing_disputes: BTreeMap::new(),
    };
    chain.committee_epochs.insert(Slot::Tkd, state.clone());
    chain.threshold_accounting.signed_genesis = true;
    chain.threshold_accounting.ceremonies.insert(
        Slot::Tkd,
        rta_core::threshold::CeremonyState {
            active_epoch: next.epoch,
            sequence: next.epoch,
            passed_rotation: None,
        },
    );
    let mut directory = TkdDirectorySummary {
        version: 1,
        rho_a: genesis.tkd_mpk.rho_a,
        ..Default::default()
    };
    let mut pool_outputs = BTreeMap::new();
    for rec in records {
        let committee = rec.order_committee(&state).unwrap();
        let output = pool::pool_output(&committee, &committee.share_commitments).unwrap();
        pool_outputs.insert(*rec.master_key_id, *output);
        directory.entries.push(TkdDirectoryEntry {
            master_key_id: rec.master_key_id,
            generation: rec.generation,
            purpose: rec.purpose,
            status: rec.status,
            mpk_digest: rec.mpk.mpk_digest,
            activated_epoch: rec.activated_epoch,
        });
        chain.tkd_masters.insert(*rec.master_key_id, rec);
    }
    chain.tkd_directory = Some(directory);
    genesis.set_genesis_state_from_chain(&mut chain);
    let parent = digest_bytes(&genesis.genesis_digest());
    genesis.trust = Some(Arc::new(crate::genesis::Trust {
        validator_count: 1,
        anchor: chain.export_genesis_static_anchor(),
        attestors: BTreeMap::new(),
        digest: parent,
        landmark_wots: None,
        epoch_start: None,
        q3: None,
    }));
    let mut store = StorageEngine::open_simulation(ctx.child("ledger"), "maintenance-ledger")
        .await
        .unwrap();
    store.seed_genesis_if_empty(&chain, parent).await.unwrap();
    let prepared = chain
        .prepare_simplex_block_with_randao(
            proposer,
            1,
            2_000,
            1,
            [9; 32],
            Some(randao),
            vec![],
            vec![],
        )
        .unwrap();
    let (token, roots) = store
        .prepare_speculative_block(parent, 1, prepared.state_delta())
        .await
        .unwrap();
    let (ledger, delta) = chain
        .finalize_prepared_simplex_block(prepared, Some(roots))
        .unwrap();
    let block = SimplexBlock {
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: parent.into(),
        height: 1,
        timestamp_unix_ms: ledger.timestamp_unix_ms,
        proposer_pk: (*sk.raw_pk_bytes()).into(),
        proposer_account: proposer,
        block_entropy: ledger.block_entropy.into(),
        system_ops: vec![],
        txs: vec![],
        expected_block_state_root: ledger.block_state_root.into(),
        expected_header_hash: ledger.header_hash().into(),
        randao_reveal: ledger.pos_seal.randao_reveal,
        next_randao_commit: ledger.pos_seal.next_randao_commit,
        latest_strong_beacon: chain.latest_strong_beacon.into(),
        latest_strong_beacon_round: chain.latest_strong_beacon_round,
        settled_strong_beacon: None,
        chain_id: genesis.chain_id.clone(),
        header: None,
        canonical_sys_ops: vec![],
        canonical_txs: vec![],
        detached_witnesses: None,
    };
    let digest = block.digest();
    let proposal = Proposal::new(
        Round::new(Epoch::new(0), View::new(1)),
        View::new(0),
        digest,
    );
    let vote = scheme
        .sign::<Digest>(Subject::Finalize {
            proposal: &proposal,
        })
        .unwrap();
    let cert = scheme
        .assemble(NonEmpty::new(vote, std::iter::empty()), &Sequential)
        .unwrap();
    let mut entry = FinalizedSimplexEntry {
        epoch: 0,
        view: 1,
        height: 1,
        digest,
        certified_digest: digest,
        simplex_block: block,
        ledger_block: ledger,
        encoded_certificate: cert.encode().to_vec(),
        certificate: cert,
    };
    let packet = FinalityPacket::encode(&entry).unwrap();
    store
        .register_speculative_block(
            token,
            digest_bytes(&digest),
            entry.ledger_block.header_hash(),
        )
        .unwrap();
    store.commit_entry(&mut entry, &delta).await.unwrap();
    let (height, proofs) = store.threshold_proofs(Slot::Tkd, 0, None).await.unwrap();
    let bundle = cbor2::to_canonical_vec(&ProofBundle {
        height,
        packet: packet.into(),
        suffix: vec![],
        proofs: proofs.into_iter().map(|(k, p)| (k.into(), p)).collect(),
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let chain_id = genesis.chain_id.clone();
    let server = std::thread::spawn(move || {
        serve_http(listener, &stopping, 8192, |s, req| {
            if req.path == "/rpc/threshold/head" {
                let mut report = HeadReport {
                    chain_id: chain_id.clone(),
                    height,
                    digest: digest_bytes(&digest).into(),
                    challenge: Id::new(req.body[..32].try_into().unwrap()),
                    action: Id::new(req.body[32..].try_into().unwrap()),
                    validator: (*sk.raw_pk_bytes()).into(),
                    signature: ByteBuf::new(),
                };
                report.signature = sk
                    .sign_deterministic(
                        crate::authorization::HEAD_DOMAIN,
                        &report.message().unwrap(),
                    )
                    .as_array()
                    .to_vec()
                    .into();
                write_http_response(
                    s,
                    200,
                    "OK",
                    "application/cbor",
                    &cbor2::to_canonical_vec(&report).unwrap(),
                );
            } else if req.path == format!("/rpc/threshold/proofs/{}/0", Slot::Tkd.tag_byte()) {
                write_http_response(s, 200, "OK", "application/cbor", &bundle);
            } else {
                write_http_response(s, 404, "Not Found", "text/plain", b"");
            }
        })
    });
    let http = UpstreamKeepAlivePool::new();
    let chain_id = genesis.chain_id.clone();
    let worker = WorkerNetwork {
        reports: head_readers(&http, 1).unwrap(),
        http,
        genesis,
        scheme: MlDsa65SimplexScheme::verifier(&chain_id, pins),
        dev_tkd: None,
        validators: vec![(pk, address)],
        peers: BTreeMap::new(),
        successor_peers: BTreeMap::new(),
        dev: true,
        beacon_dir: Some(dir.join("beacon")),
        hint_bundle: std::sync::Mutex::new(None),
    };
    CertifiedWorker {
        worker,
        pool_outputs,
        stop,
        server: Some(server),
    }
}
