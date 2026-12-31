//! Runs ceremonies whose parties all live in this process, one thread per party.

use crate::protocol_core::{
    ProtocolAction, ProtocolOutput, SansIoParty, StepInput, WalFsyncReceipt,
};
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use rta_core::shamir::NodeId;
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

/// Prefix of the error a party returns because another party stopped first.
const PEER_STOPPED: &str = "PEER_STOPPED:";

/// `(sender, wire frame)`, or `(sender, None)` when that party stopped before it finished.
type Message = (NodeId, Option<Vec<u8>>);

/// One party's senders to every inbox.
struct Outbox {
    my_id: NodeId,
    inboxes: BTreeMap<NodeId, Sender<Message>>,
    finished: bool,
}

impl Outbox {
    fn send(&self, to: NodeId, wire: Vec<u8>) -> Result<(), String> {
        self.inboxes
            .get(&to)
            .and_then(|inbox| inbox.send((self.my_id, Some(wire))).ok())
            .ok_or_else(|| format!("{PEER_STOPPED}{to}"))
    }
}

impl Drop for Outbox {
    /// Every party holds senders to all inboxes, so `recv` cannot notice that one of them is gone.
    /// A party that fails or panics must say so, or the others would wait for it forever.
    fn drop(&mut self) {
        if !self.finished {
            for inbox in self.inboxes.values() {
                let _ = inbox.send((self.my_id, None));
            }
        }
    }
}

/// Runs every party to completion and returns the outputs by node id.
///
/// If one party fails, the others stop too and its error is returned.
pub(crate) fn run_in_process_ceremony<P: SansIoParty + Send>(
    parties: Vec<(P, ChaCha20Rng)>,
    simulated_wan_rtt: Duration,
) -> Result<BTreeMap<NodeId, ProtocolOutput>, String> {
    let mut inboxes = BTreeMap::new();
    let mut receivers = Vec::with_capacity(parties.len());
    for (party, _) in &parties {
        let (tx, rx) = mpsc::channel();
        inboxes.insert(party.local_id(), tx);
        receivers.push(rx);
    }

    let results: Vec<(NodeId, Result<ProtocolOutput, String>)> = std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(parties.len());
        for ((party, rng), inbox) in parties.into_iter().zip(receivers) {
            let id = party.local_id();
            let outbox = Outbox {
                my_id: id,
                inboxes: inboxes.clone(),
                finished: false,
            };
            let thread = std::thread::Builder::new()
                .name(format!("ceremony-{id}"))
                .stack_size(2 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    run_party(party, rng, outbox, inbox, simulated_wan_rtt)
                })
                .expect("spawn ceremony thread");
            threads.push((id, thread));
        }
        threads
            .into_iter()
            .map(|(id, thread)| {
                let result = thread
                    .join()
                    .unwrap_or_else(|_| Err(format!("PARTY_PANICKED:{id}")));
                (id, result)
            })
            .collect()
    });

    let mut outputs = BTreeMap::new();
    let mut failure: Option<String> = None;
    for (id, result) in results {
        match result {
            Ok(output) => {
                outputs.insert(id, output);
            }
            Err(e) => {
                // Report the cause, not the `PEER_STOPPED` errors it triggered in other parties.
                if failure.as_ref().is_none_or(|f| f.starts_with(PEER_STOPPED)) {
                    failure = Some(e);
                }
            }
        }
    }
    failure.map_or(Ok(outputs), Err)
}

fn run_party<P: SansIoParty>(
    mut party: P,
    mut rng: ChaCha20Rng,
    mut outbox: Outbox,
    inbox: Receiver<Message>,
    simulated_wan_rtt: Duration,
) -> Result<ProtocolOutput, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    let result = step_until_done(&mut party, &mut rng, &outbox, &inbox, simulated_wan_rtt);
    outbox.finished = result.is_ok();
    result
}

fn step_until_done<P: SansIoParty>(
    party: &mut P,
    rng: &mut ChaCha20Rng,
    outbox: &Outbox,
    inbox: &Receiver<Message>,
    simulated_wan_rtt: Duration,
) -> Result<ProtocolOutput, String> {
    rta_ct::wiped!(65536, {
        let mut next_entropy = || {
            let mut entropy = [0u8; 32];
            rng.fill(&mut entropy);
            entropy
        };
        let mut effects = party.step(StepInput::start(next_entropy()))?;
        loop {
            let actions = if let Some(barrier) = effects.pre_send_wal_barrier().cloned() {
                let receipt = WalFsyncReceipt::attest_durable(&barrier);
                party.notify_wal_persisted(&barrier);
                effects.release_after_wal_fsync(receipt)?
            } else {
                effects.release_immediate()?
            };

            let mut sent = false;
            let mut output = None;
            for action in actions {
                match action {
                    ProtocolAction::SendDirect { to, payload, .. } => {
                        outbox.send(to, payload)?;
                        sent = true;
                    }
                    ProtocolAction::BroadcastSigned { payload, .. } => {
                        for &to in outbox.inboxes.keys().filter(|&&to| to != outbox.my_id) {
                            outbox.send(to, payload.clone())?;
                        }
                        sent = true;
                    }
                    ProtocolAction::Completed(result) => output = Some(result),
                    ProtocolAction::PersistWalBarrier(_)
                    | ProtocolAction::EmitDisputeEvidence(_) => {}
                }
            }
            if sent && !simulated_wan_rtt.is_zero() {
                std::thread::sleep(simulated_wan_rtt);
            }
            if let Some(output) = output {
                return Ok(output);
            }

            let (from, wire) = inbox
                .recv()
                .map_err(|_| "CEREMONY_INBOX_CLOSED".to_string())?;
            let wire = wire.ok_or_else(|| format!("{PEER_STOPPED}{from}"))?;
            effects = party.step(StepInput::inbound(from, &wire, Some(next_entropy())))?;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::online::SignAttemptOutcome;
    use crate::protocol_core::{ProtocolPhase, StepEffects};
    use rand::SeedableRng;

    /// What party 3 does while party 2 is already waiting for it.
    #[derive(Clone, Copy)]
    enum Ending {
        Frame,
        Error,
        Panic,
    }

    /// Party 1 finishes at once and party 2 needs one frame from party 3.
    struct Scripted {
        id: NodeId,
        ending: Ending,
    }

    impl SansIoParty for Scripted {
        fn local_id(&self) -> NodeId {
            self.id
        }

        fn phase(&self) -> ProtocolPhase {
            ProtocolPhase::Online
        }

        fn is_complete(&self) -> bool {
            false
        }

        fn step(&mut self, input: StepInput<'_>) -> Result<StepEffects, String> {
            let done = ProtocolAction::Completed(ProtocolOutput::OnlineSign(
                SignAttemptOutcome::AllSlotsRejected {
                    bundle_id: 1,
                    evaluated_slots: 0,
                },
            ));
            if self.id == 2 && input.from_peer.is_none() {
                return Ok(StepEffects::none());
            }
            if self.id != 3 {
                return Ok(StepEffects::immediate(vec![done]));
            }
            std::thread::sleep(Duration::from_millis(50));
            match self.ending {
                Ending::Frame => Ok(StepEffects::immediate(vec![
                    ProtocolAction::SendDirect {
                        to: 2,
                        channel: 0,
                        payload: vec![1],
                    },
                    done,
                ])),
                Ending::Error => Err("SCRIPTED_FAILURE".into()),
                Ending::Panic => panic!("scripted panic"),
            }
        }
    }

    #[test]
    fn only_a_party_that_stops_early_ends_the_ceremony() {
        for (ending, expected) in [
            (Ending::Frame, None),
            (Ending::Error, Some("SCRIPTED_FAILURE")),
            (Ending::Panic, Some("PARTY_PANICKED:3")),
        ] {
            let (done_tx, done_rx) = mpsc::channel();
            std::thread::spawn(move || {
                let parties = (1..=3)
                    .map(|id| (Scripted { id, ending }, ChaCha20Rng::from_seed([0; 32])))
                    .collect();
                let _ = done_tx.send(run_in_process_ceremony(parties, Duration::ZERO).err());
            });
            let error = done_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("party 2 waited forever");
            assert_eq!(error.as_deref(), expected);
        }
    }
}
