//! Which peer blocks are taken in, how missing ones are fetched, and that none of it holds up
//! the consensus voter.

use super::*;

type PeerSender = commonware_p2p::simulated::Sender<MlDsa65PublicKey, deterministic::Context>;
type PeerReceiver = commonware_p2p::simulated::Receiver<MlDsa65PublicKey>;

/// Four connected validators' `CH_BACKFILL` channels, and the first two leaders of epoch 0.
struct Peers {
    template: GenesisTemplate,
    schemes: Vec<MlDsa65SimplexScheme>,
    pks: Vec<MlDsa65PublicKey>,
    channels: Vec<Option<(PeerSender, PeerReceiver)>>,
    leaders: [usize; 2],
}

impl Peers {
    async fn connect(context: &deterministic::Context, seed: u8) -> Self {
        let (template, schemes) = four_validator_setup(seed);
        let oracle = sim_network(context, &schemes).await;
        let pks: Vec<_> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();
        let mut channels = Vec::new();
        for pk in &pks {
            let quota = Quota::per_second(NZU32!(500));
            let channel = oracle.control(pk.clone()).register(CH_BACKFILL, quota).await;
            channels.push(Some(channel.unwrap()));
        }
        let state = ConsensusState::new(template.clone(), schemes[0].clone());
        let leaders = [1, 2].map(|view| {
            let leader = state.leader_of(0, view).unwrap();
            pks.iter().position(|pk| *pk == leader).unwrap()
        });
        Self {
            template,
            schemes,
            pks,
            channels,
            leaders,
        }
    }

    fn state(&self, index: usize) -> ConsensusState {
        ConsensusState::new(self.template.clone(), self.schemes[index].clone())
    }

    /// The automaton of validator `index`, running like under a consensus engine.
    fn automaton(
        &mut self,
        context: &deterministic::Context,
        index: usize,
    ) -> (SimplexAutomaton<PeerSender>, PeerReceiver) {
        let (tx, rx) = self.channels[index].take().unwrap();
        let state = Arc::new(Mutex::new(self.state(index)));
        let automaton = SimplexAutomaton::new(state, tx, None)
            .with_background(context.child("background"));
        (automaton, rx)
    }

    /// The round and parent of the first block.
    fn first_context(&self) -> SimplexContext<Sha256Digest, MlDsa65PublicKey> {
        SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: self.pks[self.leaders[0]].clone(),
            parent: (View::new(0), self.template.genesis_digest()),
        }
    }

    fn first_block(&self) -> (Sha256Digest, SimplexBlock) {
        self.state(self.leaders[0])
            .build_proposal(&self.first_context())
            .unwrap()
    }

    /// Digests of the blocks that validator `index` was asked for since the last call.
    fn requests(&mut self, index: usize) -> Vec<Sha256Digest> {
        self.messages(index)
            .into_iter()
            .filter_map(|m| match m {
                BackfillMessage::RequestBlock { digest } => Some(Sha256Digest::from(*digest)),
                _ => None,
            })
            .collect()
    }

    fn messages(&mut self, index: usize) -> Vec<BackfillMessage> {
        let (_, rx) = self.channels[index].as_mut().unwrap();
        let mut messages = Vec::new();
        while let Some(Ok((_, bytes))) = futures::FutureExt::now_or_never(rx.recv()) {
            messages.push(cbor2::from_slice(bytes.as_ref()).unwrap());
        }
        messages
    }

    async fn announce(&mut self, from: usize, to: usize, block: SimplexBlock) {
        let msg = cbor2::to_canonical_vec(&BackfillMessage::AnnounceBlock { block }).unwrap();
        let to = Recipients::One(self.pks[to].clone());
        let _ = self.channels[from].as_mut().unwrap().0.send(to, IoBuf::from(msg), true);
    }
}

/// `block` with another view and an unknown parent, `height` blocks above genesis.
fn made_up(block: &SimplexBlock, view: u64, height: u64, salt: u64) -> SimplexBlock {
    let mut parent = [0xEE; 32];
    parent[..8].copy_from_slice(&salt.to_le_bytes());
    let mut block = block.clone();
    block.view = view;
    block.height = height;
    block.parent_digest = ByteArray::new(parent);
    let header = block.header.as_mut().unwrap();
    header.view = view;
    header.height = height;
    header.parent_digest = block.parent_digest;
    block
}

/// One validator used to stop the whole network by announcing about a thousand blocks that
/// nobody can verify: they filled the buffer, and real blocks were dropped from then on.
#[test]
fn made_up_blocks_do_not_crowd_out_real_ones() {
    deterministic::Runner::seeded(0x51AB_9920).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xC0).await;
        let [leader, attacker] = peers.leaders;
        let victim = (0..4).find(|i| !peers.leaders.contains(i)).unwrap();
        let (automaton, rx) = peers.automaton(&context, victim);
        spawn_backfill_actor(context.child("backfill"), automaton.clone(), rx);

        let (digest, block) = peers.first_block();
        // In the leader's name, and in the attacker's own name for every view it leads.
        let mut attacker_ctx = peers.first_context();
        attacker_ctx.round = Round::new(Epoch::new(0), View::new(2));
        attacker_ctx.leader = peers.pks[attacker].clone();
        let (_, own) = peers.state(attacker).build_proposal(&attacker_ctx).unwrap();
        for i in 0..1_200u64 {
            let junk = match i % 2 {
                0 => made_up(&block, 1, 32, i),
                _ => made_up(&own, 1 + ((i / 2) % 64), 32, i),
            };
            peers.announce(attacker, victim, junk).await;
            context.sleep(Duration::from_millis(3)).await;
        }
        context.sleep(Duration::from_millis(100)).await;
        // Across the two 4-view bijection windows `1..=8` ahead of `current_view = 0`, the
        // attacker leads exactly 2 views regardless of the shuffled permutation seed.
        let attacker_pk = &peers.pks[attacker];
        let attacker_views_in_window = (1..=crate::consensus_node::admission::MAX_ANNOUNCED_VIEWS_AHEAD)
            .filter(|&v| peers.state(victim).leader_of(0, v).as_ref() == Some(attacker_pk))
            .count();
        assert_eq!(attacker_views_in_window, 2);
        assert_eq!(
            automaton.state.lock().unwrap().received_raw.len(),
            attacker_views_in_window * crate::consensus_node::admission::MAX_ANNOUNCED_BLOCKS_PER_VIEW
        );
        assert!(peers.requests(attacker).is_empty(), "made-up parents are not looked for");

        peers.announce(leader, victim, block).await;
        context.sleep(Duration::from_millis(100)).await;
        let mut state = automaton.state.lock().unwrap();
        assert!(state.verified_blocks.contains_key(&digest));

        // Advancing past `MAX_ANNOUNCED_VIEWS_AHEAD + 1` (`oldest = view - 1 >= 9`) frees every
        // unverified block in `1..=8` regardless of which slots in `1..=8` the attacker led.
        state.enter_view(0, crate::consensus_node::admission::MAX_ANNOUNCED_VIEWS_AHEAD + 2);
        assert_eq!(state.received_raw.keys().collect::<Vec<_>>(), [&digest]);
    });
}

#[test]
fn other_validators_can_only_send_the_blocks_consensus_waits_for() {
    deterministic::Runner::seeded(0x51AB_9921).start(|context| async move {
        let peers = Peers::connect(&context, 0xC4).await;
        let [leader, other] = peers.leaders;
        let (leader_pk, other_pk) = (&peers.pks[leader], &peers.pks[other]);
        let (digest, block) = peers.first_block();
        let mut state = peers.state(other);

        assert!(!state.admit_block(other_pk, &block), "nobody asked for it");
        let (tx, rx) = oneshot::channel();
        let waiter = (peers.first_context(), tx);
        state.pending_verifies.insert(digest, vec![waiter]);
        let mut bad_body = block.clone();
        bad_body.detached_witnesses = None;
        assert_eq!(bad_body.digest(), digest);
        assert!(!state.admit_block(other_pk, &bad_body));
        assert!(!state.admit_block(leader_pk, &bad_body));
        assert!(state.admit_block(other_pk, &block));
        drop(rx);
        assert!(!state.admit_block(other_pk, &block), "consensus gave up on it");

        // While a block is awaited, so are its ancestors.
        let child = made_up(&block, 2, 2, 7);
        let parent = Sha256Digest::from(*child.parent_digest);
        assert_eq!(state.awaited_missing(parent), None);
        let round = Round::new(Epoch::new(0), View::new(2));
        let (tx, _rx) = oneshot::channel();
        state.pending_certifies.insert(child.digest(), vec![(round, tx)]);
        assert_eq!(state.awaited_missing(child.digest()), Some(child.digest()));
        state.received_raw.insert(child.digest(), child.clone());
        assert_eq!(state.awaited_missing(child.digest()), Some(parent));
        assert_eq!(state.awaited_missing(parent), Some(parent));

        // A leader announces its own views only, close to ours, and twice at most.
        let mut state = peers.state(other);
        assert!(!state.admit_block(leader_pk, &made_up(&block, 2, 2, 0)));
        assert!(!state.admit_block(leader_pk, &made_up(&block, 13, 2, 0)));
        assert!(state.admit_block(leader_pk, &block));
        assert!(!state.admit_block(leader_pk, &block), "the same block again");
        assert!(state.admit_block(leader_pk, &made_up(&block, 1, 2, 1)));
        assert!(!state.admit_block(leader_pk, &made_up(&block, 1, 2, 2)));
    });
}

#[test]
fn proposing_returns_at_once_and_sends_the_block_once() {
    deterministic::Runner::seeded(0x51AB_9922).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xC8).await;
        let leader = peers.leaders[0];
        let (mut automaton, _rx) = peers.automaton(&context, leader);
        let ctx = peers.first_context();

        // The voter must not wait for the pacing timer, which never fires here.
        automaton.pace_proposals = true;
        automaton.slot_timer = Some(Arc::new(|_| Box::pin(futures::future::pending())));
        let now = 1_750_000_000_000;
        automaton.state.lock().unwrap().set_wall_clock(move || now);
        automaton
            .state
            .lock()
            .unwrap()
            .parent_received_instant
            .insert(ctx.parent.1, std::time::Instant::now());
        let mut paced = futures::FutureExt::now_or_never(automaton.propose(ctx.clone()))
            .expect("propose must not wait for its own work");
        context.sleep(Duration::from_millis(50)).await;
        assert!(paced.try_recv().is_err());

        automaton.slot_timer = None;
        let digest = automaton.propose(ctx.clone()).await.await.unwrap();
        automaton.broadcast(digest, Plan::Propose { round: ctx.round });
        context.sleep(Duration::from_millis(100)).await;
        let others: Vec<usize> = (0..4).filter(|i| *i != leader).collect();
        for &i in &others {
            assert_eq!(peers.messages(i).len(), 1);
        }

        // A block that consensus relays without a prior `propose` still goes out, and a
        // forwarded one goes only where it is needed.
        *automaton.announced.lock().unwrap() = None;
        automaton.broadcast(digest, Plan::Propose { round: ctx.round });
        let recipients = Recipients::One(peers.pks[others[0]].clone());
        let round = ctx.round;
        automaton.broadcast(digest, Plan::Forward { round, recipients });
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(others.iter().map(|i| peers.messages(*i).len()).collect::<Vec<_>>(), [2, 1, 1]);
    });
}

/// Every reply to a request is a whole block, so a validator must not ask for one that is on its
/// way, nor ask everybody.
#[test]
fn a_missing_block_is_requested_late_and_from_the_leader_first() {
    deterministic::Runner::seeded(0x51AB_9923).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xCC).await;
        let leader = peers.leaders[0];
        let victim = (leader + 1) % 4;
        let others = [(leader + 2) % 4, (leader + 3) % 4];
        let (automaton, rx) = peers.automaton(&context, victim);
        spawn_backfill_actor(context.child("backfill"), automaton.clone(), rx);
        let (digest, block) = peers.first_block();

        // Consensus asks for the block while we are still executing it.
        let in_progress = |busy: bool| {
            let mut state = automaton.state.lock().unwrap();
            if busy {
                state.blocks_in_progress.insert(digest);
            } else {
                state.blocks_in_progress.remove(&digest);
            }
        };
        in_progress(true);
        let mut voter = automaton.clone();
        let mut verified = voter.verify(peers.first_context(), digest).await;
        context.sleep(Duration::from_millis(400)).await;
        for i in [leader, others[0], others[1]] {
            assert!(peers.requests(i).is_empty());
        }

        // It never got through: ask the leader, and others only when the leader stays silent.
        in_progress(false);
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(peers.requests(leader), [digest]);
        assert!(peers.requests(others[0]).is_empty() && peers.requests(others[1]).is_empty());
        context.sleep(Duration::from_millis(500)).await;
        assert_eq!(peers.requests(others[0]), [digest]);
        assert_eq!(peers.requests(others[1]), [digest]);
        assert!(verified.try_recv().is_err());

        peers.announce(others[0], victim, block).await;
        assert!(verified.await.unwrap());
        peers.requests(leader);
        context.sleep(Duration::from_secs(10)).await;
        assert!((0..4).filter(|i| *i != victim).all(|i| peers.requests(i).is_empty()));
        assert!(automaton.state.lock().unwrap().fetching.is_empty());
    });
}

/// A storage error says nothing about the block. A refusal would make consensus give up on it.
#[test]
fn storage_errors_give_no_answer_instead_of_a_refusal() {
    deterministic::Runner::seeded(0x51AB_9942).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xF0).await;
        let leader = peers.leaders[0];
        let (digest, block) = peers.first_block();
        let ctx = peers.first_context();
        for (offset, storage_works) in [(1, true), (2, false)] {
            let index = (leader + offset) % 4;
            let (tx, rx) = peers.channels[index].take().unwrap();
            let state = Arc::new(Mutex::new(peers.state(index)));
            let (archive, mut requests) = futures::channel::mpsc::unbounded();
            context.child("storage").spawn(move |_| async move {
                while let Some(request) = requests.next().await {
                    if let ArchiveRequest::SpeculativePrepare { reply, .. } = request {
                        // Commitments that do not match the block, or an I/O error.
                        reply.send_lossy(if storage_works {
                            Ok((1, ExternalBlockCommitments {
                                state_root: [1; 32],
                                block_mmb_root: [2; 32],
                                ct_mmb_root: [3; 32],
                            }))
                        } else {
                            Err("disk error".into())
                        });
                    }
                }
            });
            let mut automaton = SimplexAutomaton::new(Arc::clone(&state), tx, Some(archive));
            spawn_backfill_actor(context.child("backfill"), automaton.clone(), rx);
            let expected = storage_works.then_some(false);

            // Consensus asks before the block arrives.
            let verified = automaton.verify(ctx.clone(), digest).await;
            let certified = automaton.certify(ctx.round, digest).await;
            peers.announce(leader, index, block.clone()).await;
            assert_eq!((verified.await.ok(), certified.await.ok()), (expected, expected));

            // And once it is here.
            state.lock().unwrap().received_raw.insert(digest, block.clone());
            let verified = automaton.verify(ctx.clone(), digest).await;
            let certified = automaton.certify(ctx.round, digest).await;
            assert_eq!((verified.await.ok(), certified.await.ok()), (expected, expected));
        }
    });
}

/// An in-flight reply for an older deferred finalization must still be admitted and committed
/// even after a newer view finalizes before the newer block itself arrives.
#[test]
fn earlier_deferred_finalization_stays_awaited_when_newer_view_finalizes() {
    use commonware_consensus::simplex::types::Finalization;

    deterministic::Runner::seeded(0x51AB_9943).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xF4).await;
        let [leader1, leader2] = peers.leaders;
        let victim = (0..4).find(|i| !peers.leaders.contains(i)).unwrap();
        let helper = (0..4)
            .find(|i| *i != victim && !peers.leaders.contains(i))
            .unwrap();
        let (mut automaton, rx) = peers.automaton(&context, victim);
        spawn_backfill_actor(context.child("backfill"), automaton.clone(), rx);

        let mut proposer = peers.state(leader1);
        let ctx1 = peers.first_context();
        let (d1, block1) = proposer.build_proposal(&ctx1).unwrap();
        let cert1 = finalization_certificate(&peers.schemes, &block1, d1);

        let ctx2 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(2)),
            leader: peers.pks[leader2].clone(),
            parent: (View::new(1), d1),
        };
        let (d2, block2) = proposer.build_proposal(&ctx2).unwrap();
        let cert2 = finalization_certificate(&peers.schemes, &block2, d2);

        // Report finalization of view 1, then view 2 (advancing `current_view` to 3 so view 1 is
        // outside `current_view - 1..=current_view + 8`) before `block1` or `block2` arrives.
        let fin1 = Finalization {
            proposal: Proposal::new(ctx1.round, View::new(0), d1),
            certificate: cert1,
        };
        let fin2 = Finalization {
            proposal: Proposal::new(ctx2.round, View::new(1), d2),
            certificate: cert2,
        };
        automaton.report(Activity::Finalization(fin1));
        context.sleep(Duration::from_millis(150)).await;
        assert_eq!(peers.requests(leader1), [d1]);
        automaton.report(Activity::Finalization(fin2));

        // Non-leader `helper` delivers `block1` while `block2` is still missing: `block1` must be
        // admitted as an awaited deferred finalization and committed right away.
        peers.announce(helper, victim, block1).await;
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(automaton.state.lock().unwrap().canonical_chain.height, 1);

        peers.announce(leader2, victim, block2).await;
        context.sleep(Duration::from_millis(50)).await;
        assert_eq!(automaton.state.lock().unwrap().canonical_chain.height, 2);
        assert!(automaton
            .state
            .lock()
            .unwrap()
            .deferred_finalizations
            .is_empty());
    });
}

/// A validator far behind defers one finalization after another. Every reply is a whole block that
/// it cannot use yet, so it asks for one of them at a time and catches up with batches instead.
#[test]
fn only_the_newest_finalized_block_is_requested() {
    use commonware_consensus::simplex::types::Finalization;

    deterministic::Runner::seeded(0x51AB_9944).start(|context| async move {
        let mut peers = Peers::connect(&context, 0xF8).await;
        let victim = (0..4).find(|i| !peers.leaders.contains(i)).unwrap();
        let (mut automaton, rx) = peers.automaton(&context, victim);
        spawn_backfill_actor(context.child("backfill"), automaton.clone(), rx);

        let (digest, block) = peers.first_block();
        let certificate = finalization_certificate(&peers.schemes, &block, digest);
        let mut newest = digest;
        for view in 1_001..=1_010 {
            newest = made_up(&block, view, view, view).digest();
            let round = Round::new(Epoch::new(0), View::new(view));
            automaton.report(Activity::Finalization(Finalization {
                proposal: Proposal::new(round, View::new(view - 1), newest),
                certificate: certificate.clone(),
            }));
            context.sleep(Duration::from_secs(1)).await;
        }
        // Give the earlier requests time to notice that a newer finalization replaced them.
        context.sleep(Duration::from_secs(5)).await;
        let others = (0..4).filter(|i| *i != victim);
        others.clone().for_each(|i| drop(peers.messages(i)));

        context.sleep(Duration::from_secs(20)).await;
        let requests: Vec<_> = others.flat_map(|i| peers.requests(i)).collect();
        assert!(!requests.is_empty() && requests.iter().all(|d| *d == newest));
        assert!(requests.len() <= 18, "{} requests in 20 s", requests.len());
        let state = automaton.state.lock().unwrap();
        assert_eq!(state.deferred_finalizations.len(), 10);
        assert_eq!(state.fetching.len(), 1);
    });
}
