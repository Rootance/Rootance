use super::*;
use crate::mldsa_scheme::MlDsa65PrivateKey;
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
        SystemPrimitivePayload, MICRO_RTA,
    },
    system_ops::SystemOp,
};


/// Connects the validators of `schemes` over a lossless simulated network.
async fn sim_network(
    context: &deterministic::Context,
    schemes: &[MlDsa65SimplexScheme],
) -> Oracle<MlDsa65PublicKey, deterministic::Context> {
    let pks: Vec<MlDsa65PublicKey> = schemes
        .iter()
        .map(|s| s.signing_key().unwrap().public_key())
        .collect();
    let (sim_net, oracle) = SimNetwork::new_with_peers(
        context.child("sim_net"),
        SimConfig {
            max_size: 4 * 1024 * 1024,
            max_peers_per_set: NZUsize!(16),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(2),
        },
        pks.clone(),
    )
    .await;
    sim_net.start();
    let link = Link {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(5),
        success_rate: probability!(1.0),
    };
    for a in &pks {
        for b in &pks {
            if a != b {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }
    oracle
}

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
    let votes = CH_CONSENSUS_VOTES;
    spawn_sim_validator_on(context, oracle, index, scheme, template, start, votes).await
}

async fn spawn_sim_validator_on(
    context: &deterministic::Context,
    oracle: &Oracle<MlDsa65PublicKey, deterministic::Context>,
    index: usize,
    scheme: MlDsa65SimplexScheme,
    template: &GenesisTemplate,
    start: &crate::genesis::EpochStart,
    vote_channel: u64,
) -> (Arc<Mutex<ConsensusState>>, ArchiveSender) {
    let quota = Quota::per_second(NZU32!(500));
    let scheme = scheme.with_epoch_start(start);
    let pk = scheme
        .signing_key()
        .expect("validator signing key")
        .public_key();
    let vctx = context.child("validator").with_attribute("index", index);
    let ctrl = oracle.control(pk.clone());
    let votes = ctrl.register(vote_channel, quota).await.unwrap();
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
    let pending = store.take_pending_blocks();
    let state = Arc::new(Mutex::new(state));
    spawn_qmdb_committer(vctx.child("committer"), store, Arc::clone(&state), archive_rx);
    let automaton = SimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive.clone()));
    automaton.restore_pending_blocks(pending).await;
    spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
    let mut timing = SimplexTimingConfig::default();
    timing.epoch = start.epoch;
    start_simplex_engine(
        vctx.child("engine"),
        format!("rta-simplex-val-{index}"),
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

type SimStore = StorageEngine<deterministic::Context>;

/// Opens the store `name` and restores its committed blocks.
async fn open_node(
    context: deterministic::Context,
    name: &str,
    template: &GenesisTemplate,
    scheme: MlDsa65SimplexScheme,
) -> (ConsensusState, SimStore) {
    let mut store = StorageEngine::open_simulation(context, name).await.unwrap();
    let mut state = ConsensusState::new(template.clone(), scheme);
    restore_sim_node(&mut state, &mut store, template).await;
    (state, store)
}

/// Finalizes and commits `count` blocks of `epoch` on top of the tip. The same calls produce the
/// same blocks on every node. Returns the digest of each block.
async fn extend(
    state: &mut ConsensusState,
    store: &mut SimStore,
    schemes: &[MlDsa65SimplexScheme],
    epoch: u64,
    count: u64,
) -> Vec<[u8; 32]> {
    let mut digests = Vec::new();
    for view in 1..=count {
        let (mut entry, delta) = finalize_next(state, store, schemes, epoch, view).await;
        store.commit_entry(&mut entry, &delta).await.unwrap();
        digests.push(digest_bytes(&entry.digest));
    }
    digests
}

/// Finalizes the block of `view` on top of the tip, but leaves it to the caller to commit it.
async fn finalize_next(
    state: &mut ConsensusState,
    store: &mut SimStore,
    schemes: &[MlDsa65SimplexScheme],
    epoch: u64,
    view: u64,
) -> (FinalizedSimplexEntry, StateDelta) {
    let parent = (View::new(view - 1), state.tip_digest);
    let ctx = SimplexContext {
        round: Round::new(Epoch::new(epoch), View::new(view)),
        leader: schemes[0].signing_key().unwrap().public_key(),
        parent,
    };
    let pending = state.prepare_proposal(&ctx).unwrap();
    let (token, commitments) = store
        .prepare_speculative_block(
            digest_bytes(&parent.1),
            pending.prepared.height(),
            pending.prepared.state_delta(),
        )
        .await
        .unwrap();
    let (digest, block, header) = state
        .finish_proposal(&ctx, pending, Some(commitments))
        .unwrap();
    store
        .register_speculative_block(token, digest_bytes(&digest), header)
        .unwrap();
    let cert = finalization_certificate(schemes, &block, digest);
    let mut committed = state
        .try_commit_finalization(epoch, view, digest, cert)
        .unwrap();
    committed.pop().unwrap()
}

fn four_validator_setup(seed: u8) -> (GenesisTemplate, Vec<MlDsa65SimplexScheme>) {
    validator_setup(seed, 4)
}

/// The validators' signing schemes and a matching empty genesis template.
fn validator_setup(seed: u8, count: u8) -> (GenesisTemplate, Vec<MlDsa65SimplexScheme>) {
    let sks: Vec<MlDsa65PrivateKey> = (0..count)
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
            MlDsa65SimplexScheme::signer(&template.chain_id, participants.clone(), sk).unwrap()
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
    use commonware_cryptography::certificate::{Attester as _, Signer as _};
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

mod admission;
mod operators;
mod backfill;
mod batches;
mod beacon;
mod dissemination;
mod epoch;
mod landmark;
mod limits;
mod proposals;
mod relay;
mod restart;
