use super::*;
use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey};
use crate::pq_transport::{
    CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER, CH_CONSENSUS_VOTES,
};
use commonware_p2p::simulated::{Config as SimConfig, Link, Network as SimNetwork, Oracle};
use commonware_runtime::{deterministic, Quota, Runner as _};
use commonware_utils::{iter::NonEmpty, ordered::Set, probability, TryCollect, NZU32};
use fips204::traits::SerDes;
use rta_core::{
    chain_kernel::{
        derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload, MICRO_QTN,
    },
    system_ops::SystemOp,
};


/// Wires one validator into the simulated network: consensus state, QMDB/MMR archive task,
/// `CH_BACKFILL` actor and Simplex engine.
async fn spawn_sim_validator(
    context: &deterministic::Context,
    oracle: &Oracle<MlDsa65PublicKey, deterministic::Context>,
    index: usize,
    scheme: MlDsa65SimplexScheme,
    template: &QtnGenesisTemplate,
) -> (Arc<Mutex<QtnConsensusState>>, ArchiveSender) {
    let quota = Quota::per_second(NZU32!(500));
    let pk = scheme
        .signing_key()
        .expect("validator signing key")
        .public_key();
    let vctx = context.child("validator").with_attribute("index", index);
    let ctrl = oracle.control(pk.clone());
    let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
    let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
    let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
    let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

    let state = Arc::new(Mutex::new(QtnConsensusState::new(
        template.clone(),
        scheme.clone(),
    )));
    let (archive, archive_rx) = futures::channel::mpsc::unbounded();
    let store = QtnStorageEngine::open_simulation(vctx.child("store"), &format!("val-{index}"))
        .await
        .unwrap();
    spawn_qmdb_committer(vctx.child("committer"), store, Arc::clone(&state), archive_rx);
    let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive.clone()));
    spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
    start_simplex_engine(
        vctx.child("engine"),
        format!("qtn-simplex-val-{index}"),
        scheme,
        oracle.control(pk),
        automaton,
        template.genesis_digest(),
        &SimplexTimingConfig::default(),
        votes,
        certs,
        resolver,
    );
    (state, archive)
}

/// Four validators' signing schemes and a matching empty genesis template.
fn four_validator_setup(seed: u8) -> (QtnGenesisTemplate, Vec<MlDsa65SimplexScheme>) {
    let sks: Vec<MlDsa65PrivateKey> = (0..4u8)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([seed.wrapping_add(i); 32]))
        .collect();
    let participants: Set<MlDsa65PublicKey> = sks
        .iter()
        .map(|s| s.public_key())
        .try_collect()
        .expect("unique PKs");
    let accounts = participants
        .iter()
        .map(|pk| {
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
            (pk.clone(), acct)
        })
        .collect();
    let template = QtnGenesisTemplate::deterministic(
        rta_core::chain_kernel::DEFAULT_CHAIN_ID,
        u64::from(seed),
        1_750_000_000_000,
        accounts,
    );
    let schemes = sks
        .into_iter()
        .map(|sk| {
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants.clone(), sk)
                .unwrap()
        })
        .collect();
    (template, schemes)
}

#[test]
fn devnet_issuer_policy_separates_genesis_and_preserves_legacy_replay() {
    let (mut template, _) = four_validator_setup(54);
    let new_digest = template.genesis_digest();
    let new = template.genesis_snapshot.clone();
    let current = template.instantiate_chain(&new).unwrap();
    assert_eq!(current.ica_dn.organization, "Rootance Authority");
    template
        .genesis_snapshot
        .threshold_accounting
        .rootance_issuer_urls = false;
    assert_ne!(template.genesis_digest(), new_digest);
    assert_eq!(
        template.genesis_digest(),
        Sha256::hash(&[
            b"QTN-SIMPLEX-GENESIS-V1|",
            template.chain_id.as_bytes(),
            new.last_block_header_hash.as_ref(),
        ])
    );
    assert!(template.instantiate_chain(&new).is_err());
    let old = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    assert_eq!(old.ica_dn.organization, "QuantumTrust Network");
    assert_eq!(old.ica_dn.common_name, "QuantumTrust ICA");
}

/// A Simplex finalization of `block` signed by validators `0..3` (a 3-of-4 quorum).
fn finalization_certificate(
    schemes: &[MlDsa65SimplexScheme],
    block: &QtnSimplexBlock,
    digest: Sha256Digest,
) -> MlDsa65Certificate {
    let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
    let proposal = Proposal::new(round, View::new(block.parent_view), digest);
    let votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| {
            s.sign::<Sha256Digest>(SimplexSubject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
        })
        .collect();
    schemes[0]
        .assemble(
            NonEmpty::new(votes[0].clone(), votes[1..].iter().cloned()),
            &Sequential,
        )
        .unwrap()
}

mod backfill;
mod batches;
mod beacon;
mod landmark;
mod proposals;
