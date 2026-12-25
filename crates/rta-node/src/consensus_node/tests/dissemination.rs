//! How little is sent for a block: compact proposals under load, and certificate forwarding.

use super::*;
use crate::consensus_node::gossip::CertificateGossip;
use crate::pq_transport::CH_MEMPOOL_BATCH;
use commonware_p2p::{CheckedSender, LimitedSender};
use proposals::synthetic_block;

const VALIDATORS: u16 = 64;

fn public_keys(count: u8) -> Vec<MlDsa65PublicKey> {
    (1..=count)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([i; 32]).public_key())
        .collect()
}

fn unsigned_tx(template: &GenesisTemplate, id: u128, signature_bytes: usize) -> SignedPasskeyTx {
    let sender = AccountId::from_u128((1u128 << 64) + id);
    SignedPasskeyTx {
        chain_id: template.chain_id.clone(),
        sender,
        cred_id: "k".into(),
        nonce: 1,
        payload: SystemPrimitivePayload::TransferGas {
            to: sender,
            amount: 1,
        },
        signature: ByteBuf::from(vec![0x5A; signature_bytes]),
        qvsp_witness: None,
    }
}

fn batch_store() -> VerifiedBatchStore {
    let mut store = VerifiedBatchStore::new();
    store.validator_count = VALIDATORS.into();
    store.micro_batch_enabled = true;
    store
}

fn batch(origin: u16, seq: u64, txs: &[SignedPasskeyTx]) -> MicroBatch {
    MicroBatch::from_txs_and_sysops(origin, 0, seq, &[], txs).unwrap()
}

/// 1,008 transactions in four flushes of 64 validators, where the leader sees its own ones between
/// the batches of others. In arrival order this took 504 slices, so the whole block was sent.
#[test]
fn busy_block_refers_to_each_batch_once() {
    let (template, _) = four_validator_setup(0xD0);
    let mut store = batch_store();
    let mut mempool = VecDeque::new();
    let mut ids = 0u128..;
    for seq in 1..=4 {
        let mut txs = |n| -> Vec<_> {
            let ids = ids.by_ref().take(n);
            ids.map(|id| unsigned_tx(&template, id, 64)).collect()
        };
        let own = txs(63);
        store.insert_verified_batch(batch(0, seq, &own));
        for (origin, own) in (1..VALIDATORS).zip(own) {
            let theirs = txs(3);
            store.insert_verified_batch(batch(origin, seq, &theirs));
            for tx in std::iter::once(own).chain(theirs) {
                let digest = tx.signing_digest();
                mempool.push_back(MempoolTxEntry::new(tx, digest, None));
            }
        }
    }
    let selected: Vec<_> = crate::consensus_node::scheduling::select_entries(
        &mempool,
        &mut { usize::MAX },
        BTreeMap::new(),
        true,
        |id| store.batch_of(id),
    )
    .into_iter()
    .map(|(tx, _)| tx)
    .collect();
    assert_eq!(selected.len(), 1008);

    let pks = public_keys(VALIDATORS as u8);
    let block = synthetic_block(&template, &pks[0], &selected);
    let (proposal, leftovers) = CompactProposal::with_leftovers(&block, &mut store).unwrap();
    assert!(leftovers.is_empty());
    assert_eq!(proposal.batch_slices.len(), 256);
    assert!(proposal.inline_txs.is_empty());
    assert!(cbor2::serialized_size(&proposal).unwrap() < 16 * 1024);
    assert_eq!(proposal.try_assemble_block(&store, &pks).unwrap(), Ok(block));
}

/// A leader may propose transactions before their batch was sent. Those go out as batches, so the
/// ones that everybody has are not repeated.
#[test]
fn leader_sends_only_what_no_batch_carries() {
    let (template, _) = four_validator_setup(0xD4);
    let pks = public_keys(VALIDATORS as u8);
    let mut txs: Vec<_> = (0..140).map(|id| unsigned_tx(&template, id, 3_400)).collect();
    let known = batch(7, 1, &txs[..40]);
    let mut leader = batch_store();
    let mut follower = batch_store();
    leader.insert_verified_batch(known.clone());
    follower.insert_verified_batch(known);

    let block = synthetic_block(&template, &pks[0], &txs);
    let (proposal, leftovers) = CompactProposal::with_leftovers(&block, &mut leader).unwrap();
    assert_eq!(
        leftovers.iter().map(|b| b.tx_entries.len()).sum::<usize>(),
        100
    );
    assert!(leftovers.iter().all(|b| {
        b.origin_validator_idx == 0
            && b.tx_entries.len() <= MAX_MICRO_BATCH_TXS
            && cbor2::serialized_size(b).unwrap() < MAX_MICRO_BATCH_BYTES as u64 + 1024
    }));
    let missing = proposal.try_assemble_block(&follower, &pks).unwrap();
    assert_eq!(missing.unwrap_err().len(), leftovers.len());
    for batch in leftovers {
        follower.insert_verified_batch(batch);
    }
    assert_eq!(
        proposal.try_assemble_block(&follower, &pks).unwrap(),
        Ok(block)
    );

    // No batch can carry this one, so only the whole block will do.
    txs.push(unsigned_tx(&template, 1_000, MAX_MICRO_BATCH_BYTES + 1));
    let block = synthetic_block(&template, &pks[0], &txs);
    let batches = follower.batch_count();
    assert!(CompactProposal::with_leftovers(&block, &mut follower).is_none());
    assert_eq!(follower.batch_count(), batches);
}

/// With 1,024 slices allowed, one large batch named by all of them would be copied 1,024 times.
#[test]
fn proposal_cannot_repeat_or_miscount_batch_entries() {
    let (template, _) = four_validator_setup(0xD8);
    let pks = public_keys(VALIDATORS as u8);
    let txs: Vec<_> = (0..20).map(|id| unsigned_tx(&template, id, 64)).collect();
    let mut store = batch_store();
    store.insert_verified_batch(batch(3, 1, &txs));
    let block = synthetic_block(&template, &pks[0], &txs);
    let (proposal, _) = CompactProposal::with_leftovers(&block, &mut store).unwrap();

    let mut repeated = proposal.clone();
    repeated.batch_slices.push(repeated.batch_slices[0].clone());
    assert_eq!(
        repeated.try_assemble_block(&store, &pks).unwrap_err(),
        "COMPACT_PROPOSAL_REPEATED_ENTRY"
    );
    let mut short = proposal;
    short.batch_slices[0].tx_accept_mask &= !1;
    // Refused before the missing batch is even asked for.
    assert_eq!(
        short.try_assemble_block(&batch_store(), &pks).unwrap_err(),
        "COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH"
    );
}

#[test]
fn busy_validators_do_not_push_out_the_batches_of_others() {
    let (template, _) = four_validator_setup(0xDC);
    let mut store = batch_store();
    let quiet = store.insert_verified_batch(batch(60, 1, &[unsigned_tx(&template, 0, 64)]));
    let mut id = 1;
    for origin in 0..20 {
        for seq in 0..20 {
            id += 1;
            let tx = unsigned_tx(&template, id, MAX_MICRO_BATCH_BYTES - 1024);
            store.insert_verified_batch(batch(origin, seq, &[tx]));
        }
        assert!(store.validator_batch_count(origin) <= 16);
    }
    assert!(store.total_bytes() <= MAX_VERIFIED_BATCH_STORE_BYTES);
    assert!(store.total_bytes() > MAX_VERIFIED_BATCH_STORE_BYTES - 2 * MAX_MICRO_BATCH_BYTES);
    assert!(store.contains_batch(&quiet));
}

/// The batches of a proposal are needed even if we cannot verify all of their transactions yet.
/// A forged copy in one must not be taken for the real transaction, though.
#[test]
fn requested_batch_is_kept_but_forged_transactions_are_not_indexed() {
    deterministic::Runner::seeded(0x51AB_9930).start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0xE0);
        let key = MlDsa65PrivateKey::from_seed_bytes([0x77; 32]);
        let account = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            key.public_key().as_array(),
            0,
        );
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_uqtn: 0,
                add_liquid_uqtn: MICRO_QTN,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "user".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: key.public_key().as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut chain);
        let signer = fips204::ml_dsa_65::PrivateKey::try_from_bytes(*key.raw_sk_bytes()).unwrap();
        let payload = SystemPrimitivePayload::ClaimStakingRewards;
        let sign = |nonce| {
            let payload = payload.clone();
            sign_passkey_tx(account, "user", nonce, payload, Some(&signer), None)
        };
        let (real, other) = (sign(1), sign(2));
        let mut forged = real.clone();
        forged.signature[16] ^= 0xFF;

        let oracle = sim_network(&context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let pks: Vec<_> = schemes[0].participants().iter().cloned().collect();
        let ours = schemes[0].signing_key().unwrap().public_key();
        let peer = pks.iter().position(|pk| *pk != ours).unwrap();
        let register = |pk: &MlDsa65PublicKey| {
            let control = oracle.control(pk.clone());
            async move { control.register(CH_MEMPOOL_BATCH, quota).await.unwrap() }
        };
        let (tx, rx) = register(&ours).await;
        let (mut peer_tx, _peer_rx) = register(&pks[peer]).await;
        let state = ConsensusState::new(template.clone(), schemes[0].clone());
        let store = Arc::clone(&state.batch_store);
        let state = Arc::new(Mutex::new(state));
        spawn_micro_batch_actor(context.child("batches"), state, tx, rx);

        let batch = batch(peer as u16, 1, &[forged, other.clone()]);
        let digest = batch.batch_digest();
        let msg = MicroBatchWireMessage::AnnounceMicroBatch { batch };
        let wire = cbor2::to_canonical_vec(&msg).unwrap();
        let mut send = || {
            let to = Recipients::One(ours.clone());
            let _ = peer_tx.send(to, IoBuf::from(wire.clone()), true);
        };
        send();
        context.sleep(Duration::from_millis(100)).await;
        assert!(!store.lock().unwrap().contains_batch(&digest));

        let outbox = store.lock().unwrap().outbox.clone().unwrap();
        outbox
            .unbounded_send((
                Recipients::One(pks[peer].clone()),
                MicroBatchWireMessage::RequestMicroBatch {
                    origin_validator_idx: peer as u16,
                    batch_digest: ByteArray::new(digest),
                },
            ))
            .unwrap();
        context.sleep(Duration::from_millis(100)).await;
        send();
        context.sleep(Duration::from_millis(100)).await;
        let store = store.lock().unwrap();
        assert!(store.contains_batch(&digest));
        assert_eq!(store.batch_of(&other.signing_digest()), Some(digest));
        assert_eq!(store.batch_of(&real.signing_digest()), None);
        assert!(!store.has_observed_tx(&real.signing_digest()));
    });
}

/// Reports whom a message would go to.
#[derive(Clone)]
struct Addressed(Vec<MlDsa65PublicKey>);

impl LimitedSender for Addressed {
    type PublicKey = MlDsa65PublicKey;
    type Checked<'a> = Addressed;

    fn check(
        &mut self,
        recipients: Recipients<MlDsa65PublicKey>,
    ) -> Result<Addressed, std::time::SystemTime> {
        Ok(match recipients {
            Recipients::All => self.clone(),
            Recipients::Some(pks) => Addressed(pks),
            Recipients::One(pk) => Addressed(vec![pk]),
        })
    }
}

impl CheckedSender for Addressed {
    type PublicKey = MlDsa65PublicKey;

    fn recipients(&self) -> Vec<MlDsa65PublicKey> {
        self.0.clone()
    }

    fn send(
        self,
        _: impl Into<commonware_runtime::IoBufs> + Send,
        _: bool,
    ) -> commonware_actor::Unreliable<commonware_actor::Feedback> {
        unreachable!("only asked for recipients")
    }
}

#[test]
fn certificates_go_to_a_few_validators_that_change_each_time() {
    let (_, schemes) = validator_setup(0x10, 64);
    let own = schemes[5].signing_key().unwrap().public_key();
    let pks: Vec<_> = schemes[5].participants().iter().cloned().collect();
    let inner = Addressed(pks.clone());
    let mut rng = ChaCha20Rng::seed_from_u64(7);
    let mut gossip = CertificateGossip::new(inner.clone(), &schemes[5], &mut rng);
    let mut reached = BTreeSet::new();
    for _ in 0..60 {
        let recipients = gossip.check(Recipients::All).unwrap().recipients();
        let distinct: BTreeSet<_> = recipients.iter().cloned().collect();
        assert_eq!(recipients.len(), CERTIFICATE_FANOUT);
        assert_eq!(distinct.len(), CERTIFICATE_FANOUT);
        reached.extend(distinct);
    }
    assert!(!reached.contains(&own));
    assert_eq!(reached.len(), 63);
    let one = Recipients::One(pks[0].clone());
    assert_eq!(gossip.check(one).unwrap().recipients(), pks[..1]);

    // Too few validators to leave any out.
    let (_, schemes) = validator_setup(0x10, 4);
    let mut gossip = CertificateGossip::new(inner, &schemes[0], &mut rng);
    let everyone = gossip.check(Recipients::All).unwrap().recipients();
    assert_eq!(everyone.len(), pks.len());
}

/// Forwarding exists for validators that miss votes. One that gets none at all still keeps up.
#[test]
fn forwarded_certificates_are_enough_to_follow() {
    deterministic::Runner::seeded(0x51AB_9931).start(|context| async move {
        let (template, schemes) = validator_setup(0x20, 13);
        let oracle = sim_network(&context, &schemes).await;
        let start = template.epoch_start(0).unwrap();
        let mut states = Vec::new();
        for (i, scheme) in schemes.iter().enumerate() {
            // Nobody else uses the vote channel of the first validator.
            let votes = if i == 0 { 99 } else { CH_CONSENSUS_VOTES };
            let scheme = scheme.clone();
            let (state, _) =
                spawn_sim_validator_on(&context, &oracle, i, scheme, &template, &start, votes)
                    .await;
            states.push(state);
        }
        context.sleep(Duration::from_secs(20)).await;
        let height = |i: usize| states[i].lock().unwrap().canonical_chain.height;
        assert!(height(1) >= 5, "network finalized only {} blocks", height(1));
        assert!(
            height(0) + 1 >= height(1),
            "{} of {} blocks without votes",
            height(0),
            height(1)
        );
    });
}
