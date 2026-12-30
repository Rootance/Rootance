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

    fn subject(&self, view: u64) -> Vec<u8> {
        let mut proposal = self.proposal.clone();
        proposal.round = Round::new(Epoch::new(0), View::new(view));
        let mut subject = vec![2];
        subject.extend_from_slice(&proposal.encode());
        subject
    }

    fn list_digest(&self) -> [u8; 32] {
        compute_cert_list_digest(&self.subject(1), &self.signers_bytes, &self.signatures)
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

    /// Answers `ask` like an honest holder of the certificate.
    fn fill(&mut self, from: usize, ask: &RelayControlFrame) {
        let RelayControlFrame::Ask {
            salt,
            have_bitmap,
            have_tags,
            ..
        } = ask
        else {
            panic!("not an ask: {ask:?}");
        };
        let mut tags = have_tags.iter();
        let entries = (0u16..)
            .zip(&self.signatures)
            .filter(|(pos, sig)| {
                let named = have_bitmap[usize::from(pos / 8)] >> (pos % 8) & 1 == 1;
                !named || *tags.next().unwrap() != salted_part_tag(salt, sig)
            })
            .map(|(pos, sig)| (pos, Box::new(*sig)))
            .collect();
        let frame = RelayControlFrame::Fill {
            list_digest: self.list_digest(),
            entries,
        };
        self.send(from, frame);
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
        context.sleep(Duration::from_millis(90)).await;
        let asks = relay.asks(2, digest);
        assert_eq!(asks.len(), 1);
        relay.fill(2, &asks[0]);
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
