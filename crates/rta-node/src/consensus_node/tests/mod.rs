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
    template: &GenesisTemplate,
) -> (Arc<Mutex<ConsensusState>>, ArchiveSender) {
    let start = template.epoch_start(0).unwrap();
    spawn_sim_validator_at(context, oracle, index, scheme, template, &start).await
}

/// Continues from the committed blocks in the validator's store, in the epoch of `start`.
async fn spawn_sim_validator_at(
    context: &deterministic::Context,
    oracle: &Oracle<MlDsa65PublicKey, deterministic::Context>,
    index: usize,
    scheme: MlDsa65SimplexScheme,
    template: &GenesisTemplate,
    start: &crate::genesis::EpochStart,
) -> (Arc<Mutex<ConsensusState>>, ArchiveSender) {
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

    let mut state = ConsensusState::new(template.clone(), scheme.clone());
    state.set_validator_epoch(start.epoch);
    let (archive, archive_rx) = futures::channel::mpsc::unbounded();
    let mut store = StorageEngine::open_simulation(vctx.child("store"), &format!("val-{index}"))
        .await
        .unwrap();
    restore_sim_node(&mut state, &mut store, template).await;
    store.check_epoch_start(start).await.unwrap();
    let state = Arc::new(Mutex::new(state));
    spawn_qmdb_committer(vctx.child("committer"), store, Arc::clone(&state), archive_rx);
    let automaton = SimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive.clone()));
    spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
    let mut timing = SimplexTimingConfig::default();
    timing.epoch = start.epoch;
    start_simplex_engine(
        vctx.child("engine"),
        format!("qtn-simplex-val-{index}"),
        scheme,
        oracle.control(pk),
        automaton,
        Sha256Digest::from(*start.digest),
        &timing,
        votes,
        certs,
        resolver,
    );
    (state, archive)
}

/// Seeds an empty store, or restores `state` from its committed blocks like `rta-validator`.
async fn restore_sim_node(
    state: &mut ConsensusState,
    store: &mut StorageEngine<deterministic::Context>,
    template: &GenesisTemplate,
) {
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    match store.restore_chain_state(&mut chain).await.unwrap() {
        Some(anchor) if anchor.height > 0 => {
            state.restore_checkpoint_chain(Sha256Digest::from(*anchor.simplex_digest), chain);
        }
        _ => {
            store
                .seed_genesis_if_empty(&chain, digest_bytes(&template.genesis_digest()))
                .await
                .unwrap();
        }
    }
}

/// Four validators' signing schemes and a matching empty genesis template.
fn four_validator_setup(seed: u8) -> (GenesisTemplate, Vec<MlDsa65SimplexScheme>) {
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
    let template = GenesisTemplate::deterministic(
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

/// A Simplex finalization of `block` signed by validators `0..3` (a 3-of-4 quorum).
fn finalization_certificate(
    schemes: &[MlDsa65SimplexScheme],
    block: &SimplexBlock,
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
mod epoch;
mod landmark;
mod proposals;
