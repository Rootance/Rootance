//! The certificate relay with peers that answer late, refuse, misbehave or were blocked for a while.

use super::*;
use crate::consensus_node::gossip::{
    compute_cert_list_digest, salted_part_tag, start_announced_certificate_relay, RelayBlocker,
    RelayCertSender, RelayControlFrame, RelayReceiver, RelayVoteSender,
};
use crate::mldsa_scheme::MlDsa65Signature;
use commonware_consensus::simplex::types::{Finalize, Vote as SimplexVote};
use commonware_cryptography::certificate::Attestation;
use commonware_p2p::simulated::{Control, Receiver as SimReceiver, Sender as SimSender};
use futures::FutureExt as _;
use rta_core::ring::SIG_BYTES;

type Context = deterministic::Context;
type Channel = (
    SimSender<MlDsa65PublicKey, Context>,
    SimReceiver<MlDsa65PublicKey>,
);
type Finalization = Proposal<Sha256Digest>;

/// Validator 0 runs the relay. The test plays the other three.
struct RelaySetup {
    oracle: Oracle<MlDsa65PublicKey, Context>,
    schemes: Vec<MlDsa65SimplexScheme>,
    pks: Vec<MlDsa65PublicKey>,
    /// What the relay passes on to the engine.
    votes_in: RelayReceiver,
    certs_in: RelayReceiver,
    /// The relay stops once the engine's ends are gone.
    _engine: (
        RelayVoteSender<SimSender<MlDsa65PublicKey, Context>>,
        RelayCertSender,
        RelayBlocker<Control<MlDsa65PublicKey, Context>>,
    ),
    votes: Vec<Channel>,
    certs: Vec<Channel>,
    proposal: Finalization,
    /// A finalization of `proposal` by validators 0 to 2.
    signers_bytes: Vec<u8>,
    signatures: Vec<[u8; SIG_BYTES]>,
}

impl RelaySetup {
    async fn new(context: &Context, seed: u8) -> Self {
        let (template, schemes) = four_validator_setup(seed);
        let oracle = sim_network(context, &schemes).await;
        let quota = Quota::per_second(NZU32!(500));
        let pks: Vec<_> = schemes
            .iter()
            .map(|s| s.signing_key().unwrap().public_key())
            .collect();
        let (mut votes, mut certs) = (Vec::new(), Vec::new());
        for pk in &pks {
            let control = oracle.control(pk.clone());
            votes.push(control.register(CH_CONSENSUS_VOTES, quota).await.unwrap());
            certs.push(control.register(CH_CONSENSUS_CERTS, quota).await.unwrap());
        }
        let ((vote_tx, votes_in), (cert_tx, certs_in), blocker) = start_announced_certificate_relay(
            &mut context.child("relay"),
            &schemes[0],
            Sequential,
            0,
            votes.remove(0),
            certs.remove(0),
            oracle.control(pks[0].clone()),
        );

        let mut proposer = ConsensusState::new(template.clone(), schemes[0].clone());
        let round = Round::new(Epoch::new(0), View::new(1));
        let (digest, block) = proposer
            .build_proposal(&SimplexContext {
                round,
                leader: proposer.leader_of(0, 1).unwrap(),
                parent: (View::new(0), template.genesis_digest()),
            })
            .unwrap();
        let certificate = finalization_certificate(&schemes, &block, digest);
        Self {
            oracle,
            pks,
            votes_in,
            certs_in,
            _engine: (vote_tx, cert_tx, blocker),
            votes,
            certs,
            proposal: Proposal::new(round, View::new(0), digest),
            signers_bytes: certificate.signers.encode().to_vec(),
            signatures: certificate
                .signatures
                .iter()
                .map(|sig| *sig.get().unwrap().as_array())
                .collect(),
            schemes,
        }
    }

    fn subject_with_tag(&self, tag: u8, view: u64) -> Vec<u8> {
        let mut proposal = self.proposal.clone();
        proposal.round = Round::new(Epoch::new(0), View::new(view));
        let mut subject = vec![tag];
        subject.extend_from_slice(&proposal.encode());
        subject
    }

    fn subject(&self, view: u64) -> Vec<u8> {
        self.subject_with_tag(2, view)
    }

    fn list_digest(&self) -> [u8; 32] {
        compute_cert_list_digest(&self.subject(1), &self.signers_bytes, &self.signatures)
    }

    fn announce_with_tag(&mut self, from: usize, tag: u8, view: u64, list_digest: [u8; 32]) {
        let frame = RelayControlFrame::Announce {
            subject_bytes: self.subject_with_tag(tag, view),
            signers_bytes: self.signers_bytes.clone(),
            list_digest,
        };
        self.send(from, frame);
    }

    /// Sends `frame` to the relay as validator `from`.
    fn send(&mut self, from: usize, frame: RelayControlFrame) {
        let to = Recipients::One(self.pks[0].clone());
        let _ = self.certs[from - 1]
            .0
            .send(to, IoBuf::from(frame.encode_frame()), true);
    }

    fn announce(&mut self, from: usize, view: u64, list_digest: [u8; 32]) {
        let frame = RelayControlFrame::Announce {
            subject_bytes: self.subject(view),
            signers_bytes: self.signers_bytes.clone(),
            list_digest,
        };
        self.send(from, frame);
    }

    /// Answers `ask` for `view` like an honest holder of its finalization certificate.
    fn fill_for_view(&mut self, from: usize, view: u64, ask: &RelayControlFrame) -> [u8; 32] {
        let RelayControlFrame::Ask {
            list_digest,
            salt,
            have_bitmap,
            have_tags,
            ..
        } = ask
        else {
            panic!("not an ask: {ask:?}");
        };
        let mut prop = self.proposal.clone();
        prop.round = Round::new(Epoch::new(0), View::new(view));
        let sigs: Vec<[u8; SIG_BYTES]> = if view == 1 {
            self.signatures.clone()
        } else {
            (0..3)
                .map(|i| {
                    let v = Finalize::sign(&self.schemes[i], prop.clone()).unwrap();
                    *v.attestation.signature.get().unwrap().as_array()
                })
                .collect()
        };
        let mut tags = have_tags.iter();
        let entries = (0u16..)
            .zip(&sigs)
            .filter(|(pos, sig)| {
                let named = have_bitmap[usize::from(pos / 8)] >> (pos % 8) & 1 == 1;
                !named || *tags.next().unwrap() != salted_part_tag(salt, sig)
            })
            .map(|(pos, sig)| (pos, Box::new(*sig)))
            .collect();
        let frame = RelayControlFrame::Fill {
            list_digest: *list_digest,
            entries,
        };
        self.send(from, frame);
        *list_digest
    }

    /// Answers `ask` like an honest holder of the certificate.
    fn fill(&mut self, from: usize, ask: &RelayControlFrame) {
        self.fill_for_view(from, 1, ask);
    }

    /// Sends the finalize vote of validator `from` to the relay, with another signature if given.
    fn vote(&mut self, from: usize, signature: Option<[u8; SIG_BYTES]>) {
        let mut vote = Finalize::sign(&self.schemes[from], self.proposal.clone()).unwrap();
        if let Some(signature) = signature {
            vote.attestation = Attestation {
                signer: vote.attestation.signer,
                signature: MlDsa65Signature::from_bytes(signature).into(),
            };
        }
        let to = Recipients::One(self.pks[0].clone());
        let wire = SimplexVote::Finalize(vote).encode();
        let _ = self.votes[from - 1].0.send(to, IoBuf::from(wire), true);
    }

    /// The asks for `list_digest` that validator `at` has received since the last call.
    fn asks(&mut self, at: usize, list_digest: [u8; 32]) -> Vec<RelayControlFrame> {
        let mut asks = Vec::new();
        while let Some(Ok((_, frame))) = self.certs[at - 1].1.recv().now_or_never() {
            let frame = RelayControlFrame::decode_frame(frame.as_ref(), 4).unwrap();
            if matches!(&frame, RelayControlFrame::Ask { list_digest: d, .. } if *d == list_digest) {
                asks.push(frame);
            }
        }
        asks
    }
}

/// With a round trip of more than 120 ms, every answer arrives after others have been asked too.
#[test]
fn late_fill_still_completes_the_certificate() {
    deterministic::Runner::seeded(0x51AB_9960).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x50).await;
        let digest = relay.list_digest();
        relay.announce(1, 1, digest);
        relay.announce(2, 1, digest);
        context.sleep(Duration::from_millis(90)).await;
        let (mut first, second) = (relay.asks(1, digest), relay.asks(2, digest));
        assert_eq!(first.len() + second.len(), 1, "one announcer is asked first");
        let asked = if first.is_empty() { 2 } else { 1 };
        first.extend(second);

        // The other one is asked meanwhile, but never answers.
        context.sleep(Duration::from_millis(130)).await;
        assert_eq!(relay.asks(3 - asked, digest).len(), 1);
        relay.fill(asked, &first[0]);
        context.sleep(Duration::from_millis(60)).await;
        let (from, _) = relay.certs_in.recv().now_or_never().expect("late answer").unwrap();
        assert_eq!(from, relay.pks[asked]);
    });
}

/// A voter that changes its signature between two asks must not make the answer to the first one
/// look forged.
#[test]
fn answer_to_an_earlier_ask_does_not_get_an_honest_peer_blocked() {
    deterministic::Runner::seeded(0x51AB_9961).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x54).await;
        let digest = relay.list_digest();
        relay.vote(1, None);
        context.sleep(Duration::from_millis(30)).await;
        relay.announce(2, 1, digest);
        context.sleep(Duration::from_millis(90)).await;
        let first = relay.asks(2, digest);
        assert_eq!(first.len(), 1);
        assert!(matches!(&first[0], RelayControlFrame::Ask { have_tags, .. } if have_tags.len() == 1));

        relay.vote(1, Some([0xAB; SIG_BYTES]));
        context.sleep(Duration::from_millis(130)).await;
        assert_eq!(relay.asks(2, digest).len(), 1, "the only announcer is asked again");
        relay.fill(2, &first[0]);
        context.sleep(Duration::from_millis(60)).await;
        assert!(relay.oracle.blocked().await.unwrap().is_empty());
        let (from, _) = relay.certs_in.recv().now_or_never().expect("certificate").unwrap();
        assert_eq!(from, relay.pks[2]);
    });
}

#[test]
fn one_validator_cannot_crowd_out_what_others_announce() {
    deterministic::Runner::seeded(0x51AB_9962).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x58).await;
        for fake in 0..8 {
            relay.announce(1, 1, [fake; 32]);
        }
        context.sleep(Duration::from_millis(30)).await;
        let digest = relay.list_digest();
        relay.announce(2, 1, digest);
        // Sent last, so without a limit these replace the older view.
        context.sleep(Duration::from_millis(5)).await;
        for fake in 0..40 {
            relay.announce(1, u64::MAX - fake, [0xF0; 32]);
        }
        // Single-flight per view waits for validator 1's first 120 ms ask window to become overdue
        // (including simulated 15±5 ms one-way link delays) before failing over to validator 2.
        context.sleep(Duration::from_millis(75)).await;
        assert!(relay.asks(2, digest).is_empty());
        context.sleep(Duration::from_millis(115)).await;
        let asks = relay.asks(2, digest);
        assert_eq!(asks.len(), 1);
        relay.fill(2, &asks[0]);
        context.sleep(Duration::from_millis(40)).await;
        assert!(relay.certs_in.recv().now_or_never().is_some());
    });
}

#[test]
fn only_one_certificate_offer_per_view_is_pulled_at_a_time() {
    deterministic::Runner::seeded(0x51AB_9965).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x64).await;
        let fin_digest = relay.list_digest();
        let alt_digest = [0xD1; 32];
        let notarize_digest = [0xD2; 32];

        // Peer 1 announces both a Notarization and a competing Finalization subset; peers 2 and 3
        // both announce `fin_digest` (`2 > faults = 1` corroboration at N = 4).
        relay.announce_with_tag(1, 0, 1, notarize_digest);
        relay.announce(1, 1, alt_digest);
        relay.announce(2, 1, fin_digest);
        relay.announce(3, 1, fin_digest);

        context.sleep(Duration::from_millis(70)).await;
        assert!(relay.asks(1, notarize_digest).is_empty());
        assert!(relay.asks(1, alt_digest).is_empty());
        let mut asks = relay.asks(2, fin_digest);
        let asks_3 = relay.asks(3, fin_digest);
        assert_eq!(
            asks.len() + asks_3.len(),
            1,
            "view 1 must keep only a single in-flight ask across competing digests and kinds"
        );
        let responder = if asks.is_empty() {
            asks = asks_3;
            3
        } else {
            2
        };
        relay.fill(responder, &asks[0]);
        context.sleep(Duration::from_millis(40)).await;
        assert!(relay.certs_in.recv().now_or_never().is_some());
        // Once Finalization covers view 1, neither competing digest nor Notarization is ever asked.
        context.sleep(Duration::from_millis(200)).await;
        assert!(relay.asks(1, notarize_digest).is_empty());
        assert!(relay.asks(1, alt_digest).is_empty());
    });
}

#[test]
fn verified_fill_rtt_adapts_subsequent_retry_interval() {
    deterministic::Runner::seeded(0x51AB_9966).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x68).await;
        let digest1 = relay.list_digest();
        relay.announce(1, 1, digest1);
        context.sleep(Duration::from_millis(90)).await;
        let asks1 = relay.asks(1, digest1);
        assert_eq!(asks1.len(), 1);

        // Simulate a ~280 ms WAN round-trip before peer 1 delivers its verified Fill.
        context.sleep(Duration::from_millis(220)).await;
        let _ = relay.asks(1, digest1); // drain the overdue retry on view 1
        relay.fill(1, &asks1[0]);
        context.sleep(Duration::from_millis(40)).await;
        assert!(relay.certs_in.recv().now_or_never().is_some());

        // View 2 from peer 1 should now inherit an RTT-adapted retry interval (~420 ms) rather
        // than firing a redundant retry at 120 ms!
        let mut prop2 = relay.proposal.clone();
        prop2.round = Round::new(Epoch::new(0), View::new(2));
        let sigs2: Vec<[u8; SIG_BYTES]> = (0..3)
            .map(|i| {
                let v = Finalize::sign(&relay.schemes[i], prop2.clone()).unwrap();
                *v.attestation.signature.get().unwrap().as_array()
            })
            .collect();
        let digest2 = compute_cert_list_digest(&relay.subject(2), &relay.signers_bytes, &sigs2);
        relay.announce(1, 2, digest2);
        context.sleep(Duration::from_millis(90)).await;
        let asks2 = relay.asks(1, digest2);
        assert_eq!(asks2.len(), 1);

        // At +160 ms (~205 ms after view-2 Ask was sent: well past 120 ms default + link delay,
        // well below ~420 ms RTT-adapted interval), NO duplicate ask is sent!
        context.sleep(Duration::from_millis(160)).await;
        assert!(
            relay.asks(1, digest2).is_empty(),
            "RTT-adapted retry interval must suppress premature 120 ms retry on 220 ms peer"
        );
        relay.fill_for_view(1, 2, &asks2[0]);
        context.sleep(Duration::from_millis(40)).await;
        assert!(relay.certs_in.recv().now_or_never().is_some());
    });
}

#[test]
fn first_announcer_spam_and_multi_peer_far_future_flood_cannot_evict_current_view() {
    deterministic::Runner::seeded(0x51AB_9967).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x6C).await;
        let digest = relay.list_digest();

        // Byzantine peer 1 announces the REAL view-1 digest 1 ms ahead of honest peer 2 (becoming
        // `first_announcer`), peer 2 corroborates it, and inside the 25 ms grace window peer 1
        // plus peer 3 flood far-future views to overflow both `MAX_OFFERS_PER_PEER` and `MAX_WANTED_SLOTS`.
        relay.announce(1, 1, digest);
        relay.announce(2, 1, digest);
        for k in 0..24 {
            relay.announce(1, u64::MAX - k, [0xA1; 32]);
            relay.announce(3, u64::MAX - 100 - k, [0xA3; 32]);
        }

        context.sleep(Duration::from_millis(60)).await;
        let (mut a1, a2) = (relay.asks(1, digest), relay.asks(2, digest));
        assert_eq!(
            a1.len() + a2.len(),
            1,
            "corroborated view-1 offer must survive both first-announcer spam and far-future flood"
        );
        if a1.is_empty() {
            relay.fill(2, &a2[0]);
        } else {
            // Peer 1 stays silent; after retry interval relay widens to honest peer 2.
            a1.clear();
            context.sleep(Duration::from_millis(140)).await;
            let a2 = relay.asks(2, digest);
            assert_eq!(a2.len(), 1);
            relay.fill(2, &a2[0]);
        }
        context.sleep(Duration::from_millis(40)).await;
        assert!(relay.certs_in.recv().now_or_never().is_some());
    });
}

#[test]
fn refused_asks_are_repeated_at_the_retry_interval() {
    deterministic::Runner::seeded(0x51AB_9963).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x5C).await;
        let digest = relay.list_digest();
        relay.announce(1, 1, digest);
        let mut asked = 0;
        for _ in 0..200 {
            context.sleep(Duration::from_millis(5)).await;
            for _ in relay.asks(1, digest) {
                asked += 1;
                let refuse = RelayControlFrame::Refuse {
                    list_digest: digest,
                };
                relay.send(1, refuse);
            }
        }
        assert!((5..=9).contains(&asked), "{asked} asks in one second");
    });
}

/// P2P lets a blocked peer connect again after a while. From then on its votes count again.
#[test]
fn votes_are_heard_again_once_p2p_lifts_a_block() {
    deterministic::Runner::seeded(0x51AB_9964).start(|context| async move {
        let mut relay = RelaySetup::new(&context, 0x60).await;
        let to = Recipients::One(relay.pks[0].clone());
        let _ = relay.certs[0].0.send(to, IoBuf::from(vec![0xFF]), true);
        context.sleep(Duration::from_millis(50)).await;
        let block = (relay.pks[0].clone(), relay.pks[1].clone());
        assert_eq!(relay.oracle.blocked().await.unwrap(), [block.clone()]);

        relay.oracle.unblock(block.0, block.1).await.unwrap();
        context.sleep(Duration::from_millis(50)).await;
        relay.vote(1, None);
        context.sleep(Duration::from_millis(50)).await;
        let (from, _) = relay.votes_in.recv().now_or_never().expect("vote").unwrap();
        assert_eq!(from, relay.pks[1]);
    });
}

/// Running a 4-validator Simplex cluster with [`start_announced_certificate_relay`] twice under the
/// exact same deterministic seed must yield a byte-identical `Auditor::state()` digest.
#[test]
fn single_seed_simplex_with_announced_relay_reproduces_auditor_digest() {
    fn run_once(seed: u64) -> (String, [u8; 32]) {
        deterministic::Runner::seeded(seed).start(|context| async move {
            let (template, schemes) = four_validator_setup(0x74);
            let oracle = sim_network(&context, &schemes).await;
            let quota = Quota::per_second(NZU32!(500));
            let genesis_digest = template.genesis_digest();
            let timing = SimplexTimingConfig {
                epoch: 0,
                leader_timeout: Duration::from_millis(500),
                certification_timeout: Duration::from_millis(1_000),
                timeout_retry: Duration::from_secs(3),
                fetch_timeout: Duration::from_millis(400),
                skip_timeout: Duration::from_secs(5),
                view_retention: 32,
            };

            let mut states = Vec::with_capacity(schemes.len());
            for (i, scheme) in schemes.into_iter().enumerate() {
                let pk = scheme.signing_key().unwrap().public_key();
                let vctx = context.child("validator").with_attribute("index", i);
                let ctrl = oracle.control(pk.clone());
                let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
                let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
                let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
                let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

                let state = Arc::new(Mutex::new(ConsensusState::new(
                    template.clone(),
                    scheme.clone(),
                )));
                let automaton = SimplexAutomaton::new(Arc::clone(&state), bf_tx, None);
                spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
                start_simplex_engine(
                    vctx.child("engine"),
                    format!("rta-relay-det-{i}"),
                    scheme,
                    oracle.control(pk),
                    automaton,
                    genesis_digest,
                    &timing,
                    votes,
                    certs,
                    resolver,
                );
                states.push(state);
            }

            let waiters: Vec<_> = states
                .iter()
                .map(|st| st.lock().unwrap().wait_for_finalized_count(3))
                .collect();
            for waiter in waiters {
                let _ = waiter.await.expect("3 finalized blocks");
            }
            let tip_hash = states[0]
                .lock()
                .unwrap()
                .finalized_entries()
                .get(2)
                .expect("block #3")
                .ledger_block
                .header_hash();
            (context.auditor().state(), tip_hash)
        })
    }

    let (digest_a, hash_a) = run_once(0xD37E_2027);
    let (digest_b, hash_b) = run_once(0xD37E_2027);
    assert_eq!(
        digest_a, digest_b,
        "single-seed deterministic Auditor digest with AnnouncedCertificateRelay must match byte-for-byte"
    );
    assert_eq!(hash_a, hash_b);
}
