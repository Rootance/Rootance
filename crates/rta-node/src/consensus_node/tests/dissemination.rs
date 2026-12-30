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
        record_witness: None,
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
        |_| None,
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
    let mut extra_op = proposal.clone();
    extra_op.batch_slices[0].sysop_accept_mask = 1;
    assert_eq!(
        extra_op.try_assemble_block(&batch_store(), &pks).unwrap_err(),
        "COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH"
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
                add_bond_urta: 0,
                add_liquid_urta: MICRO_RTA,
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
        let msg = MicroBatchWireMessage::AnnounceMicroBatch {
            batch,
            proposal_view: None,
        };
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
    type Name = MlDsa65PublicKey;
    type Checked<'a> = Addressed;

    fn check(
        &mut self,
        recipients: Recipients<MlDsa65PublicKey>,
    ) -> Result<Addressed, std::time::SystemTime> {
        Ok(match recipients {
            Recipients::All => self.clone(),
            Recipients::AllBut(excluded) => Addressed(
                self.0
                    .iter()
                    .filter(|pk| **pk != excluded)
                    .cloned()
                    .collect(),
            ),
            Recipients::Some(pks) => Addressed(pks),
            Recipients::One(pk) => Addressed(vec![pk]),
        })
    }
}

impl CheckedSender for Addressed {
    type Name = MlDsa65PublicKey;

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
        for _ in 0..200 {
            context.sleep(Duration::from_millis(100)).await;
            let h1 = states[1].lock().unwrap().canonical_chain.height;
            let h0 = states[0].lock().unwrap().canonical_chain.height;
            if h1 >= 15 && h0 + 1 >= h1 {
                break;
            }
        }
        let height = |i: usize| states[i].lock().unwrap().canonical_chain.height;
        assert!(height(1) >= 15, "network finalized only {} blocks", height(1));
        assert!(
            height(0) + 1 >= height(1),
            "{} of {} blocks without votes",
            height(0),
            height(1)
        );
    });
}

#[test]
fn with_leftovers_preserves_referenced_batches_when_proposer_cache_is_full() {
    let (template, _) = four_validator_setup(0xE2);
    let pks = public_keys(VALIDATORS as u8);
    let mut leader = batch_store();
    let mut follower = batch_store();

    // Fill proposer 0's entire `4 MiB` per-validator budget with 16 full batches (`B_1..B_16`).
    let mut first_batch_txs = Vec::new();
    let mut first_digest = [0u8; 32];
    let mut next_id = 1u128;
    for seq in 1..=16u64 {
        let txs: Vec<_> = (0..64)
            .map(|_| {
                let t = unsigned_tx(&template, next_id, 3_800);
                next_id += 1;
                t
            })
            .collect();
        let b = batch(0, seq, &txs);
        let d = leader.insert_verified_batch(b.clone());
        if seq == 1 {
            first_batch_txs = txs;
            first_digest = d;
            follower.insert_verified_batch(b);
        }
    }
    assert!(
        leader.contains_batch(&first_digest),
        "oldest batch B_1 must still fit inside proposer 0's 4 MiB cache"
    );

    // Propose `B_1`'s 64 oldest txs plus 40 brand-new unbatched txs (`> 16` inline cap).
    // Inserting leftovers must evict unreferenced newer batches (`B_2..`), NOT `B_1`!
    let mut selected = first_batch_txs;
    for _ in 0..40 {
        selected.push(unsigned_tx(&template, next_id, 3_800));
        next_id += 1;
    }
    let block = synthetic_block(&template, &pks[0], &selected);
    let (proposal, leftovers) = CompactProposal::with_leftovers(&block, &mut leader)
        .expect("referenced oldest batch must be protected while packing leftovers");
    assert!(leader.contains_batch(&first_digest));
    assert_eq!(leftovers.len(), 1);
    assert_eq!(leftovers[0].tx_entries.len(), 40);
    for b in leftovers {
        follower.insert_verified_batch(b);
    }
    assert_eq!(
        proposal.try_assemble_block(&follower, &pks).unwrap(),
        Ok(block)
    );

    // Also cover the fragmented 4 MiB case where all 16 existing batches of proposer 0 contribute
    // 2 surviving txs (`32 > 16` txs) so Pass 2 repacks any evicted dead-weight batch cleanly.
    let mut fragmented = batch_store();
    let mut follower_frag = batch_store();
    let mut frag_selected = Vec::new();
    for seq in 1..=16u64 {
        let txs: Vec<_> = (0..64)
            .map(|_| {
                let t = unsigned_tx(&template, next_id, 3_800);
                next_id += 1;
                t
            })
            .collect();
        frag_selected.extend_from_slice(&txs[..2]);
        let b = batch(0, seq, &txs);
        fragmented.insert_verified_batch(b.clone());
        follower_frag.insert_verified_batch(b);
    }
    for _ in 0..60 {
        frag_selected.push(unsigned_tx(&template, next_id, 3_800));
        next_id += 1;
    }
    let frag_block = synthetic_block(&template, &pks[0], &frag_selected);
    let (frag_prop, frag_leftovers) = CompactProposal::with_leftovers(&frag_block, &mut fragmented)
        .expect("fragmented 4 MiB proposer cache must repack cleanly on second pass");
    assert!(fragmented.total_bytes() <= fragmented.max_bytes_per_validator());
    for b in frag_leftovers {
        follower_frag.insert_verified_batch(b);
    }
    assert_eq!(
        frag_prop.try_assemble_block(&follower_frag, &pks).unwrap(),
        Ok(frag_block)
    );
}

#[test]
fn followers_keep_leader_leftovers_under_full_mempool_and_repackaged_primary_txs() {
    deterministic::Runner::seeded(0x51AB_9932).start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0xE6);
        let pks: Vec<MlDsa65PublicKey> = schemes[0].participants().iter().cloned().collect();
        let leader_pk = ConsensusState::new(template.clone(), schemes[0].clone())
            .leader_of(0, 1)
            .unwrap();
        let leader_idx = pks.iter().position(|pk| pk == &leader_pk).unwrap();
        let follower_idx = (leader_idx + 1) % 4;

        // Pick a user account whose deterministic `primary(sender)` is NOT `leader_idx` so
        // `leader`'s leftover batch is a non-primary repackage of `primary`'s transactions.
        let (user_key, account) = (1u8..=64)
            .map(|s| {
                let k = MlDsa65PrivateKey::from_seed_bytes([s; 32]);
                let a = derive_account_id(
                    CosePasskeyAlg::MlDsa65PostQuantum,
                    k.public_key().as_array(),
                    0,
                );
                (k, a)
            })
            .find(|(_, a)| primary_backup_validators_for_sender(a, 4).0 != leader_idx)
            .unwrap();
        let primary_idx = primary_backup_validators_for_sender(&account, 4).0;

        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_urta: 50 * MICRO_RTA,
                add_liquid_urta: 50 * MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "user".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: user_key.public_key().as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        let mint_rate = chain.next_block_gas_mint_rate_urta();
        template.set_genesis_state_from_chain(&mut chain);

        let signer =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_key.raw_sk_bytes()).unwrap();
        let txs: Vec<SignedPasskeyTx> = (1..=20u64)
            .map(|nonce| {
                sign_passkey_tx(
                    account,
                    "user",
                    nonce,
                    SystemPrimitivePayload::BurnRtaForGas {
                        recipient: account,
                        gas_amount: 1,
                        max_burn_urta: 2 * mint_rate,
                    },
                    Some(&signer),
                    None,
                )
            })
            .collect();

        let oracle = sim_network(&context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let mut mb_chans = Vec::new();
        let mut bf_chans = Vec::new();
        for pk in &pks {
            let ctrl = oracle.control(pk.clone());
            mb_chans.push(Some(ctrl.register(CH_MEMPOOL_BATCH, quota).await.unwrap()));
            bf_chans.push(Some(ctrl.register(CH_BACKFILL, quota).await.unwrap()));
        }

        // Leader holds the 20 txs directly in its mempool (no batch in `leader`'s store yet).
        let mut leader_st = ConsensusState::new(template.clone(), schemes[leader_idx].clone());
        for t in &txs {
            assert_eq!(leader_st.try_submit_tx(t.clone()), Ok(true));
        }
        // Clear outbox so the 50 ms primary/backup tick doesn't race `with_leftovers`.
        let _ = leader_st.drain_micro_batch_outbox(1024);
        let leader_state = Arc::new(Mutex::new(leader_st));
        let (l_mb_tx, l_mb_rx) = mb_chans[leader_idx].take().unwrap();
        let (l_bf_tx, _l_bf_rx) = bf_chans[leader_idx].take().unwrap();
        spawn_micro_batch_actor(
            context.child("leader_mb"),
            Arc::clone(&leader_state),
            l_mb_tx,
            l_mb_rx,
        );
        let mut leader_auto = SimplexAutomaton::new(Arc::clone(&leader_state), l_bf_tx, None)
            .with_background(context.child("leader_bg"));

        // Follower already holds `primary`'s batch for `txs`, AND its mempool is completely full
        // (`64 MiB`) when `leader` broadcasts its `leftovers` + `CompactProposal`.
        let mut follower_st = ConsensusState::new(template.clone(), schemes[follower_idx].clone());
        let primary_batch = batch(primary_idx as u16, 1, &txs);
        let primary_digest = follower_st
            .batch_store
            .lock()
            .unwrap()
            .insert_verified_batch(primary_batch);
        for filler_id in 0..100u128 {
            let filler = unsigned_tx(&template, 10_000 + filler_id, 1_000_000);
            if follower_st.try_submit_tx(filler).is_err() {
                break;
            }
        }
        assert!(follower_st.mempool.is_full());
        let _ = follower_st.drain_micro_batch_outbox(1024);
        let follower_state = Arc::new(Mutex::new(follower_st));
        let (f_mb_tx, f_mb_rx) = mb_chans[follower_idx].take().unwrap();
        let (f_bf_tx, f_bf_rx) = bf_chans[follower_idx].take().unwrap();
        spawn_micro_batch_actor(
            context.child("follower_mb"),
            Arc::clone(&follower_state),
            f_mb_tx,
            f_mb_rx,
        );
        // Let the follower's micro-batch actor observe `mempool_full = true` on its 50 ms tick.
        context.sleep(Duration::from_millis(60)).await;

        let mut follower_auto = SimplexAutomaton::new(Arc::clone(&follower_state), f_bf_tx, None)
            .with_background(context.child("follower_bg"));
        spawn_backfill_actor(
            context.child("follower_bf"),
            follower_auto.clone(),
            f_bf_rx,
        );

        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: leader_pk,
            parent: (View::new(0), template.genesis_digest()),
        };
        let proposed_digest = leader_auto.propose(ctx.clone()).await.await.unwrap();
        let verified = follower_auto.verify(ctx, proposed_digest).await;
        // Assemble on arrival (or first 25 ms grace poll) with 0 pull round-trips
        // (< 15 ms link + 50 ms fetch grace = 65 ms before any pull wave could even be sent).
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(
            futures::FutureExt::now_or_never(verified),
            Some(Ok(true)),
            "follower must retain leader-tagged leftovers batch even when mempool_full and repackaged"
        );
        // Primary-sticky `tx_to_batch` mapping on follower must remain pinned to `primary_digest`.
        assert_eq!(
            follower_state
                .lock()
                .unwrap()
                .batch_store
                .lock()
                .unwrap()
                .batch_of(&txs[0].signing_digest()),
            Some(primary_digest)
        );
    });
}

/// The missing next nonce can push a sender's highest nonces out of every mempool. The batches that
/// carried those are still around, which must not keep them from being sent again.
#[test]
fn displaced_transaction_reaches_every_validator_when_submitted_again() {
    deterministic::Runner::seeded(0x51AB_9933).start(|context| async move {
        let (mut template, schemes) = four_validator_setup(0xEA);
        let user = MlDsa65PrivateKey::from_seed_bytes([33; 32]);
        let account = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            user.public_key().as_array(),
            0,
        );
        let mut chain = template.instantiate_chain(&template.genesis_snapshot).unwrap();
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account,
                add_bond_urta: 50 * MICRO_RTA,
                add_liquid_urta: 50 * MICRO_RTA,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "user".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: user.public_key().as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut chain);
        let signer = fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user.raw_sk_bytes()).unwrap();
        // Large enough to reach the sender's limit within the 64 nonces that validators accept.
        let sign = |nonce| {
            let payload = SystemPrimitivePayload::ReportThresholdFraud {
                header_evidence: vec![7; 30_000].into(),
            };
            sign_passkey_tx(account, "user", nonce, payload, Some(&signer), None)
        };

        let oracle = sim_network(&context, &schemes).await;
        let pks: Vec<_> = schemes[0].participants().iter().cloned().collect();
        let mut states = Vec::new();
        for pk in &pks {
            let own = |s: &&MlDsa65SimplexScheme| s.signing_key().unwrap().public_key() == *pk;
            let scheme = schemes.iter().find(own).unwrap().clone();
            let state = Arc::new(Mutex::new(ConsensusState::new(template.clone(), scheme)));
            let quota = Quota::per_second(NZU32!(500));
            let channel = oracle.control(pk.clone()).register(CH_MEMPOOL_BATCH, quota).await;
            let (tx, rx) = channel.unwrap();
            spawn_micro_batch_actor(context.child("batches"), Arc::clone(&state), tx, rx);
            states.push(state);
        }
        // The gateway sends every transaction to the sender's primary and backup validators.
        let (primary, backup) = primary_backup_validators_for_sender(&account, 4);
        let submit = |tx: &SignedPasskeyTx| {
            [primary, backup].map(|i| states[i].lock().unwrap().try_submit_tx(tx.clone()))
        };
        let holders = |tx: &SignedPasskeyTx| {
            let id = tx.signing_digest();
            let holds = |s: &&Arc<Mutex<ConsensusState>>| {
                s.lock().unwrap().mempool.iter().any(|e| e.digest == id)
            };
            states.iter().filter(holds).count()
        };

        let mut highest = sign(2);
        while submit(&highest) == [Ok(true); 2] {
            highest = sign(highest.nonce + 1);
        }
        let highest = sign(highest.nonce - 1);
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(holders(&highest), 4);

        let first = sign(1);
        assert_eq!(submit(&first), [Ok(true); 2]);
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!((holders(&first), holders(&highest)), (4, 0));

        // Finalized blocks make room, and the sender tries again.
        for state in &states {
            state.lock().unwrap().mempool.retain(|e| e.tx.nonce > 5);
        }
        assert_eq!(submit(&highest), [Ok(true); 2]);
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(holders(&highest), 4);
    });
}

#[test]
fn announced_relay_frames_shrink_broadcasts_and_reject_forged_fills() {
    use crate::consensus_node::gossip::{
        compute_cert_list_digest, salted_part_tag, RelayControlFrame, TAG_CERT_ANNOUNCE,
    };

    let subject_bytes = vec![0u8; 46];
    let signers_bytes = vec![0xFFu8; 9];
    let sigs: Vec<[u8; rta_core::ring::SIG_BYTES]> = (0..43u8)
        .map(|i| [i.wrapping_add(1); rta_core::ring::SIG_BYTES])
        .collect();
    let list_digest = compute_cert_list_digest(&subject_bytes, &signers_bytes, &sigs);

    let announce = RelayControlFrame::Announce {
        subject_bytes: subject_bytes.clone(),
        signers_bytes: signers_bytes.clone(),
        list_digest,
    };
    let wire = announce.encode_frame();
    assert_eq!(wire[0], TAG_CERT_ANNOUNCE);
    // 43-of-64 full ML-DSA-65 certificate is ~142,350 B; Announce frame is < 100 B (>1,400x smaller)!
    assert!(wire.len() < 100, "announce frame was {} bytes", wire.len());
    assert_eq!(
        RelayControlFrame::decode_frame(&wire, 64).unwrap(),
        announce
    );

    // Per-ask secret salt + 8-byte tags distinguish poisoned local vote signatures from the
    // certificate's committed signature.
    let salt = [0x42u8; 16];
    let honest_tag = salted_part_tag(&salt, &sigs[0]);
    let mut poisoned_sig = sigs[0];
    poisoned_sig[17] ^= 0x80;
    assert_ne!(salted_part_tag(&salt, &poisoned_sig), honest_tag);

    let mut have_bitmap = vec![0u8; 43usize.div_ceil(8)];
    have_bitmap[0] = 0b0000_0011;
    let ask = RelayControlFrame::Ask {
        list_digest,
        salt,
        signer_count: 43,
        have_bitmap,
        have_tags: vec![honest_tag, salted_part_tag(&salt, &sigs[1])],
    };
    let ask_wire = ask.encode_frame();
    assert_eq!(RelayControlFrame::decode_frame(&ask_wire, 64).unwrap(), ask);

    // Non-zero trailing padding bits in Ask bitmap must be rejected.
    let bad_ask = RelayControlFrame::Ask {
        list_digest,
        salt,
        signer_count: 43,
        have_bitmap: vec![0, 0, 0, 0, 0, 0b1000_0000],
        have_tags: vec![],
    };
    assert!(RelayControlFrame::decode_frame(&bad_ask.encode_frame(), 64).is_err());

    // Any tampered Fill signature changes `compute_cert_list_digest`, failing closed before Simplex.
    let mut tampered = sigs.clone();
    tampered[5][0] ^= 0x01;
    assert_ne!(
        compute_cert_list_digest(&subject_bytes, &signers_bytes, &tampered),
        list_digest
    );
}

#[test]
fn announced_relay_rejects_forged_raw_cert_and_fill_without_blocking_honest_peers() {
    use crate::consensus_node::gossip::{
        compute_cert_list_digest, start_announced_certificate_relay, RelayControlFrame,
    };
    use crate::mldsa_scheme::MlDsa65Signature;
    use commonware_codec::{types::lazy::Lazy, Encode};
    use commonware_consensus::simplex::types::{
        Certificate as SimplexCertificate, Finalization, Proposal,
    };
    use commonware_p2p::{Receiver as _, Sender as _};

    deterministic::Runner::seeded(0x51AB_9950).start(|context| async move {
        let (template, schemes) = four_validator_setup(0x38);
        let oracle = sim_network(&context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let pks: Vec<MlDsa65PublicKey> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();

        // Validator 0 runs the relay; validator 1 is Byzantine; validator 2 is honest.
        let v0_ctrl = oracle.control(pks[0].clone());
        let v0_votes = v0_ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
        let v0_certs = v0_ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
        let mut relay_ctx = context.child("v0_relay");
        let (_v0_vote_pair, (_v0_cert_tx, mut v0_cert_rx), _v0_blocker) =
            start_announced_certificate_relay(
                &mut relay_ctx,
                &schemes[0],
                Sequential,
                0,
                v0_votes,
                v0_certs,
                v0_ctrl,
            );

        let v1_ctrl = oracle.control(pks[1].clone());
        let (mut byz_cert_tx, mut byz_cert_rx) =
            v1_ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
        let v2_ctrl = oracle.control(pks[2].clone());
        let (mut honest_cert_tx, mut honest_cert_rx) =
            v2_ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();

        // Build a real Finalization certificate for view 1 AND a structurally valid forged copy.
        let mut proposer = ConsensusState::new(template.clone(), schemes[0].clone());
        let leader = proposer.leader_of(0, 1).unwrap();
        let ctx1 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader,
            parent: (View::new(0), template.genesis_digest()),
        };
        let (digest, block) = proposer.build_proposal(&ctx1).unwrap();
        let real_cert = finalization_certificate(&schemes, &block, digest);
        let proposal = Proposal::new(ctx1.round, View::new(0), digest);
        let real_simplex = SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::Finalization(
            Finalization {
                proposal: proposal.clone(),
                certificate: real_cert.clone(),
            },
        );
        let real_wire: IoBuf = real_simplex.encode().into();

        // Forged certificate with 3 random invalid signatures for the same (epoch=0, view=1, Finalize).
        let fake_sigs = vec![[0xABu8; rta_core::ring::SIG_BYTES]; real_cert.signatures.len()];
        let forged_cert = MlDsa65Certificate {
            signers: real_cert.signers.clone(),
            signatures: fake_sigs
                .iter()
                .map(|s| Lazy::from(MlDsa65Signature::from_bytes(*s)))
                .collect(),
        };
        let forged_wire: IoBuf =
            SimplexCertificate::<MlDsa65SimplexScheme, Sha256Digest>::Finalization(Finalization {
                proposal: proposal.clone(),
                certificate: forged_cert,
            })
            .encode()
            .into();

        // 1. Byzantine peer sends a forged direct raw Finalization certificate first.
        let _ = byz_cert_tx.send(Recipients::One(pks[0].clone()), forged_wire.clone(), true);
        let (raw_from, raw_delivered) = v0_cert_rx.recv().await.unwrap();
        assert_eq!(raw_from, pks[1]);
        assert_eq!(raw_delivered, forged_wire);

        // 2. Byzantine peer ALSO sends a forged Announce whose list_digest commits to `fake_sigs`,
        //    then answers v0's Ask with a matching Fill carrying those invalid signatures.
        let mut subject_bytes = vec![2u8];
        subject_bytes.extend_from_slice(proposal.encode().as_ref());
        let signers_bytes = real_cert.signers.encode().to_vec();
        let fake_list_digest =
            compute_cert_list_digest(&subject_bytes, &signers_bytes, &fake_sigs);
        let fake_announce = RelayControlFrame::Announce {
            subject_bytes: subject_bytes.clone(),
            signers_bytes: signers_bytes.clone(),
            list_digest: fake_list_digest,
        };
        let _ = byz_cert_tx.send(
            Recipients::One(pks[0].clone()),
            IoBuf::from(fake_announce.encode_frame()),
            true,
        );
        // Wait for v0's Ask (25 ms grace + 15 ms link) and reply with a matching invalid Fill.
        context.sleep(Duration::from_millis(80)).await;
        if let Some(Ok((_, ask_bytes))) = futures::FutureExt::now_or_never(byz_cert_rx.recv()) {
            assert!(matches!(
                RelayControlFrame::decode_frame(ask_bytes.as_ref(), 4),
                Ok(RelayControlFrame::Ask { list_digest, .. }) if list_digest == fake_list_digest
            ));
            let fill = RelayControlFrame::Fill {
                list_digest: fake_list_digest,
                entries: fake_sigs
                    .iter()
                    .enumerate()
                    .map(|(i, s)| (i as u16, Box::new(*s)))
                    .collect(),
            };
            let _ = byz_cert_tx.send(
                Recipients::One(pks[0].clone()),
                IoBuf::from(fill.encode_frame()),
                false,
            );
        }
        context.sleep(Duration::from_millis(50)).await;
        // Forged Fill must NOT be delivered to Simplex nor cover the slot!
        assert!(futures::FutureExt::now_or_never(v0_cert_rx.recv()).is_none());

        // 3. Honest peer 2 now announces the REAL Finalization certificate for view 1.
        //    v0 must NOT treat the slot as covered (or deliver forged bytes blamed on peer 2);
        //    it must pull from honest peer 2 and deliver the valid certificate cleanly!
        let real_sigs: Vec<[u8; rta_core::ring::SIG_BYTES]> = real_cert
            .signatures
            .iter()
            .map(|l| *l.get().unwrap().as_array())
            .collect();
        let real_list_digest =
            compute_cert_list_digest(&subject_bytes, &signers_bytes, &real_sigs);
        let real_announce = RelayControlFrame::Announce {
            subject_bytes,
            signers_bytes,
            list_digest: real_list_digest,
        };
        let _ = honest_cert_tx.send(
            Recipients::One(pks[0].clone()),
            IoBuf::from(real_announce.encode_frame()),
            true,
        );
        // Wait for v0's Ask on honest peer 2 and answer with the real signatures.
        let (ask_from, ask_wire) = honest_cert_rx.recv().await.unwrap();
        assert_eq!(ask_from, pks[0]);
        assert!(matches!(
            RelayControlFrame::decode_frame(ask_wire.as_ref(), 4),
            Ok(RelayControlFrame::Ask { list_digest, .. }) if list_digest == real_list_digest
        ));
        let real_fill = RelayControlFrame::Fill {
            list_digest: real_list_digest,
            entries: real_sigs
                .iter()
                .enumerate()
                .map(|(i, s)| (i as u16, Box::new(*s)))
                .collect(),
        };
        let _ = honest_cert_tx.send(
            Recipients::One(pks[0].clone()),
            IoBuf::from(real_fill.encode_frame()),
            false,
        );
        let (delivered_from, delivered_cert) = v0_cert_rx.recv().await.unwrap();
        assert_eq!(delivered_from, pks[2]);
        assert_eq!(delivered_cert, real_wire);
    });
}

#[test]
fn beacon_shuffled_elector_visits_every_validator_per_window_and_repermutes_across_windows() {
    let (_, schemes) = validator_setup(0x30, 13);
    let participants = schemes[0].participants();
    let cfg_a = BeaconShuffledElectorConfig::new([0xA5; 32]);
    let cfg_b = BeaconShuffledElectorConfig::new([0x5A; 32]);
    let elector_a =
        <BeaconShuffledElectorConfig as ElectorConfig<MlDsa65SimplexScheme>>::build(cfg_a, participants);
    let elector_b =
        <BeaconShuffledElectorConfig as ElectorConfig<MlDsa65SimplexScheme>>::build(cfg_b, participants);

    let mut prev_window_order = None;
    let mut changed_across_windows = false;
    for window in 0..4u64 {
        let start_view = window * 13 + 1;
        let order: Vec<usize> = (start_view..start_view + 13)
            .map(|v| usize::from(elector_a.elect_round(Round::new(Epoch::new(0), View::new(v)))))
            .collect();
        let unique: BTreeSet<usize> = order.iter().copied().collect();
        assert_eq!(
            unique.len(),
            13,
            "every 13-view window starting at view 1 must be a full bijection over 0..13"
        );
        if let Some(prev) = prev_window_order.replace(order.clone()) {
            if prev != order {
                changed_across_windows = true;
            }
        }
    }
    assert!(
        changed_across_windows,
        "consecutive N-view windows must re-permute leader order instead of repeating static cyclic rotation"
    );

    let order_a: Vec<usize> = (1..=13)
        .map(|v| usize::from(elector_a.elect_round(Round::new(Epoch::new(0), View::new(v)))))
        .collect();
    let order_b: Vec<usize> = (1..=13)
        .map(|v| usize::from(elector_b.elect_round(Round::new(Epoch::new(0), View::new(v)))))
        .collect();
    assert_ne!(
        order_a, order_b,
        "distinct StrongBeacon seeds must produce distinct window permutations"
    );
}
