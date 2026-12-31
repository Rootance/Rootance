//! Deterministic Single-Threaded Sans-I/O Protocol Meter, WAL Simulator & Programmable
//! Wire Tamper Sandbox (`RTA-CN-UPGRADE` §3.1 & §2.4).
//!
//! Ported and adapted from `crypto-notes/notes/000001-threshold-ml-dsa/code/common/harness/src/meter.rs`
//! and `code/tools/altered.py`:
//! - Drives `N` [`SansIoParty`] state machines in deterministic single-threaded order from a fixed
//!   32-byte `harness_seed` (zero OS RNG, zero threads, zero sockets, 100% reproducible hop indices).
//! - Records per-phase, per-round, and busiest-party `sent` / `received` byte counters, WAL fsync
//!   counts, and CPU execution time, exporting regression snapshots to JSON.
//! - Enforces [`StepEffects::release_after_wal_fsync`] via [`SimulatedWalDisk`] so any protocol
//!   that tries to send network frames before fsyncing its declared [`WalBarrierKind`] fails closed.
//! - Supports programmable [`TamperPlan`] fault injection (bit-flips, dropped hops, reordered
//!   rounds, silent peers, and VM-snapshot rollback) AND transparent `ALTER=list` /
//!   `ALTER=<hop>:<byte>` environment hooks for `scripts/ct_altered_runner.py`.

use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rta_core::shamir::NodeId;
use rta_mpc::online::ThresholdDisputeEvidence;
use rta_mpc::protocol_core::{
    ProtocolAction, ProtocolOutput, ProtocolPhase, SansIoParty, StepEffects, StepInput,
    WalBarrierKind, WalFsyncReceipt,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

static GLOBAL_METER_COUNTER: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_HOP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Resets global `ALTER` meter/hop counters at the start of an isolated harness run.
pub fn reset_global_alter_counters() {
    GLOBAL_METER_COUNTER.store(0, Ordering::SeqCst);
    GLOBAL_HOP_COUNTER.store(0, Ordering::SeqCst);
}

/// Initializes global `ALTER` meter/hop counters to a known phase start offset when running
/// phase-isolated altered-message sweeps in `scripts/ct_altered_runner.py`.
pub fn set_global_alter_counters(meter_id: usize, hop_index: usize) {
    GLOBAL_METER_COUNTER.store(meter_id, Ordering::SeqCst);
    GLOBAL_HOP_COUNTER.store(hop_index, Ordering::SeqCst);
}

/// Metadata identifying a single wire message hop passing through [`ProtocolMeter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireHopMeta {
    pub hop_index: usize,
    pub meter_id: usize,
    pub phase: ProtocolPhase,
    pub step: u64,
    pub from_party: NodeId,
    pub to_party: NodeId,
    pub channel: u64,
    pub is_broadcast: bool,
    pub byte_len: usize,
    pub aead_domain: Option<u8>,
}

/// Programmable network & crash-rollback fault plan for [`ProtocolMeter`].
#[derive(Clone, Debug, Default)]
pub enum TamperPlan {
    #[default]
    None,
    /// Flips bits (`payload[byte_idx] ^= bit_mask`) on the exact `hop` index.
    FlipBit {
        hop: usize,
        byte_idx: usize,
        bit_mask: u8,
    },
    /// Drops the wire packet at `hop` without delivering it to `to_party`.
    DropHop {
        hop: usize,
    },
    /// Reverses delivery order of all queued packets during `step`.
    ReverseStepOrder {
        step: u64,
    },
    /// Simulates unresponsive / partitioned peers whose outbound packets are blackholed.
    SilentPeers {
        peers: BTreeSet<NodeId>,
    },
}

/// Simulated non-volatile WAL disk tracking durable [`WalBarrierKind`] records per party.
#[derive(Clone, Debug, Default)]
pub struct SimulatedWalDisk {
    barriers_by_party: BTreeMap<NodeId, Vec<WalBarrierKind>>,
    fsync_calls: u64,
}

impl SimulatedWalDisk {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates `write + f.sync_all() + sync_dir()` and issues the causal [`WalFsyncReceipt`].
    pub fn fsync_barrier(&mut self, party: NodeId, barrier: &WalBarrierKind) -> WalFsyncReceipt {
        self.fsync_calls += 1;
        self.barriers_by_party
            .entry(party)
            .or_default()
            .push(barrier.clone());
        WalFsyncReceipt::attest_durable(barrier)
    }

    pub fn barriers_for(&self, party: NodeId) -> &[WalBarrierKind] {
        self.barriers_by_party
            .get(&party)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn total_fsyncs(&self) -> u64 {
        self.fsync_calls
    }
}

/// Quantitative communication, WAL, and CPU telemetry recorded for one ceremony execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseTrafficReport {
    pub ceremony_name: String,
    pub phase: String,
    pub num_parties: usize,
    pub logical_steps: u64,
    pub total_messages: u64,
    pub total_wire_bytes: u64,
    pub busiest_party_sent_bytes: u64,
    pub busiest_party_recv_bytes: u64,
    pub wal_fsync_count: u64,
    pub cpu_micros: u64,
}

/// Outcome of driving a multi-party Sans-I/O ceremony through [`ProtocolMeter`].
pub struct MeterRunResult {
    pub outputs: BTreeMap<NodeId, ProtocolOutput>,
    pub disputes: Vec<(NodeId, ThresholdDisputeEvidence)>,
    pub errors: BTreeMap<NodeId, String>,
    pub wal_disk: SimulatedWalDisk,
    pub report: PhaseTrafficReport,
    pub recorded_hops: Vec<WireHopMeta>,
}

#[derive(Clone, Debug)]
struct QueuedPacket {
    from: NodeId,
    to: NodeId,
    channel: u64,
    is_broadcast: bool,
    step: u64,
    payload: Vec<u8>,
}

fn apply_env_alter_hook(meter_id: usize, meta: &WireHopMeta, mut payload: Vec<u8>) -> Vec<u8> {
    let alter_var = std::env::var("RTA_ALTER").or_else(|_| std::env::var("ALTER"));
    let Ok(spec) = alter_var else {
        return payload;
    };
    if spec == "list" {
        let dir_tag = if meta.is_broadcast {
            format!("bcast_{}", meta.from_party)
        } else {
            format!("p{}to{}", meta.from_party, meta.to_party)
        };
        eprintln!(
            "hop {} {} {} {} {} {}",
            meta.hop_index,
            payload.len(),
            meter_id,
            meta.phase.as_str(),
            meta.step,
            dir_tag
        );
        return payload;
    }
    if let Some((k_s, i_s)) = spec.split_once(':') {
        if let (Ok(target_hop), Ok(byte_idx)) = (k_s.parse::<usize>(), i_s.parse::<usize>()) {
            if target_hop == meta.hop_index && byte_idx < payload.len() {
                payload[byte_idx] ^= 0x01;
            }
        }
    }
    payload
}

/// Deterministic single-threaded driver for `N` [`SansIoParty`] instances.
pub struct ProtocolMeter {
    meter_id: usize,
    ceremony_name: String,
    rng: ChaCha20Rng,
    tamper: TamperPlan,
    bypass_wal_for_rule_drop_audit: bool,
}

impl ProtocolMeter {
    pub fn new(ceremony_name: impl Into<String>, harness_seed: [u8; 32]) -> Self {
        Self {
            meter_id: GLOBAL_METER_COUNTER.fetch_add(1, Ordering::SeqCst),
            ceremony_name: ceremony_name.into(),
            rng: ChaCha20Rng::from_seed(harness_seed),
            tamper: TamperPlan::None,
            bypass_wal_for_rule_drop_audit: false,
        }
    }

    pub fn with_tamper(mut self, tamper: TamperPlan) -> Self {
        self.tamper = tamper;
        self
    }

    /// Used ONLY in `dropped_rules_audit` to verify that [`StepEffects::release_immediate`] fails
    /// when `RULE_CONSUME_WAL_BEFORE_OPEN` is enabled and succeeds when dropped.
    pub fn with_unfsynced_release_attempt(mut self, bypass_wal: bool) -> Self {
        self.bypass_wal_for_rule_drop_audit = bypass_wal;
        self
    }

    fn next_entropy(&mut self) -> [u8; 32] {
        let mut e = [0u8; 32];
        self.rng.fill(&mut e);
        e
    }

    fn unpack_effects<P: SansIoParty + ?Sized>(
        &self,
        party: &mut P,
        wal_disk: &mut SimulatedWalDisk,
        effects: StepEffects,
    ) -> Result<Vec<ProtocolAction>, String> {
        if self.bypass_wal_for_rule_drop_audit {
            return effects.release_immediate();
        }
        if let Some(barrier) = effects.pre_send_wal_barrier().cloned() {
            let receipt = wal_disk.fsync_barrier(party.local_id(), &barrier);
            party.notify_wal_persisted(&barrier);
            effects.release_after_wal_fsync(receipt)
        } else {
            effects.release_immediate()
        }
    }

    /// Drives `parties` from `Start` until every non-errored party reaches completion or the
    /// message queue drains.
    pub fn run<P: SansIoParty>(
        &mut self,
        parties: &mut BTreeMap<NodeId, P>,
    ) -> MeterRunResult {
        self.run_with_wal(parties, SimulatedWalDisk::new())
    }

    /// Drives `parties` against an existing [`SimulatedWalDisk`] (supporting crash/restart tests).
    pub fn run_with_wal<P: SansIoParty>(
        &mut self,
        parties: &mut BTreeMap<NodeId, P>,
        mut wal_disk: SimulatedWalDisk,
    ) -> MeterRunResult {
        let t0 = Instant::now();
        let roster: Vec<NodeId> = parties.keys().copied().collect();
        let phase = parties
            .values()
            .next()
            .map(|p| p.phase())
            .unwrap_or(ProtocolPhase::Online);

        let mut sent_by_party: BTreeMap<NodeId, u64> = roster.iter().map(|&id| (id, 0)).collect();
        let mut recv_by_party: BTreeMap<NodeId, u64> = roster.iter().map(|&id| (id, 0)).collect();
        let mut outputs: BTreeMap<NodeId, ProtocolOutput> = BTreeMap::new();
        let mut disputes: Vec<(NodeId, ThresholdDisputeEvidence)> = Vec::new();
        let mut errors: BTreeMap<NodeId, String> = BTreeMap::new();
        let mut recorded_hops: Vec<WireHopMeta> = Vec::new();
        let mut queue: VecDeque<QueuedPacket> = VecDeque::new();
        let mut total_messages = 0u64;
        let mut total_wire_bytes = 0u64;
        let mut logical_steps = 1u64;

        let silent_set = match &self.tamper {
            TamperPlan::SilentPeers { peers } => peers.clone(),
            _ => BTreeSet::new(),
        };

        // Helper closure translating `Vec<ProtocolAction>` from `sender` at `step_no` into queued packets.
        let enqueue_actions = |sender: NodeId,
                                   step_no: u64,
                                   actions: Vec<ProtocolAction>,
                                   q: &mut VecDeque<QueuedPacket>,
                                   outs: &mut BTreeMap<NodeId, ProtocolOutput>,
                                   disps: &mut Vec<(NodeId, ThresholdDisputeEvidence)>| {
            let sender_silent = silent_set.contains(&sender);
            for act in actions {
                match act {
                    ProtocolAction::PersistWalBarrier(_) => {}
                    ProtocolAction::SendDirect {
                        to,
                        channel,
                        payload,
                    } => {
                        if !sender_silent {
                            q.push_back(QueuedPacket {
                                from: sender,
                                to,
                                channel,
                                is_broadcast: false,
                                step: step_no,
                                payload,
                            });
                        }
                    }
                    ProtocolAction::BroadcastSigned { channel, payload } => {
                        if !sender_silent {
                            for &peer in &roster {
                                if peer != sender {
                                    q.push_back(QueuedPacket {
                                        from: sender,
                                        to: peer,
                                        channel,
                                        is_broadcast: true,
                                        step: step_no,
                                        payload: payload.clone(),
                                    });
                                }
                            }
                        }
                    }
                    ProtocolAction::EmitDisputeEvidence(ev) => {
                        disps.push((sender, ev));
                    }
                    ProtocolAction::Completed(out) => {
                        outs.insert(sender, out);
                    }
                }
            }
        };

        // Bootstrap step (`Start`) for all parties in canonical `NodeId` order:
        for &id in &roster {
            if silent_set.contains(&id) {
                continue;
            }
            let ent = self.next_entropy();
            let party = parties.get_mut(&id).unwrap();
            match party
                .step(StepInput::start(ent))
                .and_then(|eff| self.unpack_effects(party, &mut wal_disk, eff))
            {
                Ok(actions) => {
                    enqueue_actions(id, 1, actions, &mut queue, &mut outputs, &mut disputes);
                }
                Err(e) => {
                    errors.insert(id, e);
                }
            }
        }

        // Wave-by-wave synchronous BFS delivery:
        while !queue.is_empty() {
            let wave_len = queue.len();
            let mut wave_packets: Vec<QueuedPacket> = (0..wave_len)
                .filter_map(|_| queue.pop_front())
                .collect();
            let cur_step = wave_packets.first().map(|p| p.step).unwrap_or(logical_steps);
            if let TamperPlan::ReverseStepOrder { step } = self.tamper {
                if step == cur_step {
                    wave_packets.reverse();
                }
            }

            let next_step = cur_step + 1;
            logical_steps = logical_steps.max(cur_step);

            for pkt in wave_packets {
                if errors.contains_key(&pkt.to) || silent_set.contains(&pkt.to) {
                    continue;
                }
                let hop_idx = GLOBAL_HOP_COUNTER.fetch_add(1, Ordering::SeqCst);
                if matches!(self.tamper, TamperPlan::DropHop { hop } if hop == hop_idx) {
                    continue;
                }

                let mut meta = WireHopMeta {
                    hop_index: hop_idx,
                    meter_id: self.meter_id,
                    phase,
                    step: pkt.step,
                    from_party: pkt.from,
                    to_party: pkt.to,
                    channel: pkt.channel,
                    is_broadcast: pkt.is_broadcast,
                    byte_len: pkt.payload.len(),
                    aead_domain: rta_mpc::protocol_core::inspect_wire_aead_domain(&pkt.payload),
                };
                let mut wire = pkt.payload;
                if let TamperPlan::FlipBit {
                    hop,
                    byte_idx,
                    bit_mask,
                } = self.tamper
                {
                    if hop == hop_idx && byte_idx < wire.len() {
                        wire[byte_idx] ^= bit_mask;
                    }
                }
                wire = apply_env_alter_hook(self.meter_id, &meta, wire);
                meta.aead_domain = rta_mpc::protocol_core::inspect_wire_aead_domain(&wire);

                let bytes = wire.len() as u64;
                total_messages += 1;
                total_wire_bytes += bytes;
                *sent_by_party.get_mut(&pkt.from).unwrap() += bytes;
                *recv_by_party.get_mut(&pkt.to).unwrap() += bytes;
                recorded_hops.push(meta);

                let ent = self.next_entropy();
                let party = parties.get_mut(&pkt.to).unwrap();
                if party.is_complete() {
                    continue;
                }
                match party
                    .step(StepInput::inbound(pkt.from, &wire, Some(ent)))
                    .and_then(|eff| self.unpack_effects(party, &mut wal_disk, eff))
                {
                    Ok(actions) => {
                        if !actions.is_empty() {
                            logical_steps = logical_steps.max(next_step);
                        }
                        enqueue_actions(
                            pkt.to,
                            next_step,
                            actions,
                            &mut queue,
                            &mut outputs,
                            &mut disputes,
                        );
                    }
                    Err(e) => {
                        errors.insert(pkt.to, e);
                    }
                }
            }
        }

        let cpu_micros = t0.elapsed().as_micros() as u64;
        let report = PhaseTrafficReport {
            ceremony_name: self.ceremony_name.clone(),
            phase: phase.as_str().to_string(),
            num_parties: roster.len(),
            logical_steps,
            total_messages,
            total_wire_bytes,
            busiest_party_sent_bytes: sent_by_party.values().copied().max().unwrap_or(0),
            busiest_party_recv_bytes: recv_by_party.values().copied().max().unwrap_or(0),
            wal_fsync_count: wal_disk.total_fsyncs(),
            cpu_micros,
        };

        MeterRunResult {
            outputs,
            disputes,
            errors,
            wal_disk,
            report,
            recorded_hops,
        }
    }
}

/// Writes a deterministic suite of [`PhaseTrafficReport`] benchmarks to `path` as formatted JSON
/// (omitting volatile `cpu_micros` from regression diffs when comparing wire byte budgets).
pub fn write_meter_benchmark_snapshot(
    path: &Path,
    reports: &[PhaseTrafficReport],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(reports).map_err(|e| e.to_string())?;
    std::fs::write(path, json + "\n").map_err(|e| e.to_string())
}
