//! `rta-signer --driver` ephemeral `StrongBeacon` scheduler (`Phase 4A`).
//!
//! Keeps one committee-signed `BeaconPkBatchRecord` ahead of the chain: every local vetKD worker
//! deals with its own randomness (`Job::BeaconDeal`), the driver only relays the sealed shares
//! (`Job::BeaconAccept`), sums the public contributions into the round keys, and collects
//! available member signatures up to the manifest threshold (`Job::BeaconSign`). Once the validator reports the next round
//! frozen with at least one seed, the driver collects reveals (`Job::BeaconReveal`), reconstructs
//! `(s_r, e_r)` and submits `SettleEphemeralBeaconRound`. Both ops go to `POST /rpc/beacon/op`.

use super::*;
use rta_core::beacon_pke::{
    assemble_beacon_round_pks, beacon_batch_manifest_with_transcript,
    compute_beacon_dealer_transcript_root, reconstruct_beacon_round_secret,
    verify_beacon_batch_record, verify_beacon_batch_signature_with_digest, BeaconBatchParams,
    BeaconPkBatchRecord, BEACON_DEALER_CHUNK_ROUNDS, BEACON_DEALER_MASK_COUNT,
    BEACON_PKE_VEC_PACKED_BYTES,
};
use rta_core::system_ops::SystemOp;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::Value;
use std::path::Path;

/// Maximum rounds per generated batch (`~64 min` at one round per minute).
const BATCH_ROUNDS: u64 = 64;
/// Deal the next batch once the active one covers this few rounds ahead.
const LOW_WATER_ROUNDS: u64 = 16;
/// Keep every worker RPC frame (including `Reply::BeaconDealt` with `7` sacrificial mask shares
/// and `BeaconShortnessAir` STARK chunk proofs) strictly below `worker_rpc::MAX_JOB` (`18 MiB`).
const MAX_DEALING_FRAME_BYTES: u64 = 15 * 1024 * 1024;
/// Conservative upper bound on one serialized `BeaconShortnessChunkProof` (`61.8 KB` masked
/// constants + `~305 KB` 58-query STARK proof + framing margin).
const MAX_CHUNK_PROOF_WIRE_BYTES: u64 = 420_000;

fn estimated_max_beacon_dealt_frame_bytes(
    member_count: usize,
    threshold: u32,
    count: u64,
) -> u64 {
    let n = member_count as u64;
    let t = threshold.max(2) as u64;
    let vec_bytes = BEACON_PKE_VEC_PACKED_BYTES as u64;
    let pair_bytes = 2 * vec_bytes;
    let masks = BEACON_DEALER_MASK_COUNT as u64;
    let bind_bytes = rta_core::beacon_pke::BEACON_BIND_BYTES as u64;
    let per_member_sealed =
        (count + masks) * pair_bytes + 1_280 + (count + 1) * bind_bytes;
    let all_sealed = n * per_member_sealed;
    let pk_contribs = count * (vec_bytes + 16);
    let num_chunks = count.div_ceil(BEACON_DEALER_CHUNK_ROUNDS as u64);
    let proof_bytes = n * 48
        + masks * (vec_bytes + 16)
        + masks * (t - 1) * (pair_bytes + 16)
        + t * (bind_bytes + 8)
        + num_chunks * MAX_CHUNK_PROOF_WIRE_BYTES;
    all_sealed + pk_contribs + proof_bytes + 8_192
}

fn select_beacon_batch_rounds(member_count: usize, threshold: u32) -> u64 {
    for count in (1..=BATCH_ROUNDS).rev() {
        if estimated_max_beacon_dealt_frame_bytes(member_count, threshold, count)
            <= MAX_DEALING_FRAME_BYTES
        {
            return count;
        }
    }
    1
}

fn should_attempt_frozen_round_settle(
    active: &Value,
    next_round: u64,
    next_round_frozen: bool,
    next_round_seeds: u64,
) -> Option<u64> {
    let id = active["batch_id"].as_u64()?;
    let start = active["start_round"].as_u64()?;
    let end = active["end_round"].as_u64()?;
    // `P2-1`: Do NOT gate frozen-round settlement on `vetkd_epoch == active["epoch"]`. If an epoch
    // rotation lands while `next_round` has buffered seeds, L1 forbids switching batches until the
    // frozen round settles, and surviving/outgoing holders still at `batch.manifest.epoch` can
    // reveal and settle `next_round` cleanly without waiting for weak-beacon timeout.
    (next_round_frozen && next_round_seeds > 0 && (start..end).contains(&next_round)).then_some(id)
}

/// `P1-3`: Returns `Some(batch_id)` whenever the active ephemeral beacon batch belongs to an
/// outgoing epoch (`active["epoch"] != vetkd_epoch`), covers `next_round`, AND L1 already has
/// `>= 1` buffered seed (`next_round_seeds > 0`) — whether `next_round` is open OR frozen.
/// From the first buffered seed onward, L1 forbids switching batches mid-round, so outgoing epoch
/// shares MUST be retained until `next_round` settles or expires on L1.
fn outgoing_seeded_batch(
    active: &Value,
    next_round: u64,
    next_round_seeds: u64,
    vetkd_epoch: Option<u64>,
) -> Option<u64> {
    let id = active["batch_id"].as_u64()?;
    let active_ep = active["epoch"].as_u64()?;
    let cur_ep = vetkd_epoch?;
    let start = active["start_round"].as_u64()?;
    let end = active["end_round"].as_u64()?;
    (active_ep != cur_ep && next_round_seeds > 0 && (start..end).contains(&next_round))
        .then_some(id)
}

#[derive(Default)]
pub(super) struct Scheduler {
    /// Latest batch this driver dealt (registered or still waiting for a round boundary).
    record: Option<BeaconPkBatchRecord>,
    auth_epoch: Option<u64>,
    auth_pids: BTreeMap<u32, u32>,
    eligible_signers: Option<BTreeSet<u32>>,
    awaiting_reconciliation: bool,
    signing_failures: Option<(u64, u8)>,
    auth_pks: BTreeMap<u32, [u8; rta_core::ring::PK_BYTES]>,
    keygen_after: Option<Instant>,
    register_after: Option<Instant>,
    pruned_before: Option<u64>,
    settle_after: BTreeMap<u64, Instant>,
}

/// Monotonic highest allocated beacon batch ID persisted BEFORE issuing any `Job::BeaconDeal`
/// (`P1-2`), ensuring abandoned or expired pending-sign batches never have their batch IDs reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, cbor2::Cbor)]
struct AllocatedBatchFloor {
    #[cbor(key = 1)]
    max_batch_id: u64,
}

fn allocated_batch_floor_path(dir: &Path) -> PathBuf {
    dir.join("beacon-allocated-batch-id.cbor")
}

fn load_allocated_batch_floor(dir: &Path) -> Result<u64, String> {
    let mut floor = match std::fs::read(allocated_batch_floor_path(dir)) {
        Ok(raw) => {
            let decoded: AllocatedBatchFloor = cbor2::from_slice(&raw)
                .map_err(|e| format!("corrupt beacon-allocated-batch-id.cbor: {e}"))?;
            decoded.max_batch_id
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("read beacon-allocated-batch-id.cbor: {e}")),
    };
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read beacon driver dir: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read beacon driver dir entry: {e}"))?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(id) = s
            .strip_prefix("beacon-batch-")
            .or_else(|| s.strip_prefix("beacon-pending-sign-"))
            .and_then(|n| n.strip_suffix(".cbor"))
            .and_then(|n| n.parse::<u64>().ok())
        {
            floor = floor.max(id);
        }
    }
    Ok(floor)
}

fn record_allocated_batch_id(dir: &Path, batch_id: u64) -> Result<(), String> {
    let next = load_allocated_batch_floor(dir)?.max(batch_id);
    let raw = cbor2::to_canonical_vec(&AllocatedBatchFloor { max_batch_id: next })
        .map_err(|e| e.to_string())?;
    save_driver_command(&allocated_batch_floor_path(dir), &raw)
}

/// Durable reconstructed settlement payload persisted BEFORE posting `SettleEphemeralBeaconRound`
/// (`P1-4`). Once `(s, e)` is reconstructed from `t` worker reveals and persisted here, retries
/// and restarts resubmit directly to L1 without needing outgoing epoch worker shares again.
#[derive(Clone, Debug, PartialEq, Eq, cbor2::Cbor)]
struct PendingSettleOp {
    #[cbor(key = 1)]
    batch_id: u64,
    #[cbor(key = 2)]
    round: u64,
    #[cbor(key = 3)]
    frozen_root: ByteArray<32>,
    #[cbor(key = 4)]
    op_cbor: ByteBuf,
}

/// Typed outcome of [`Scheduler::settle`] (`P1-4`), separating waiting for shares / reveal
/// cooldown from a durably persisted & submitted settlement payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettleOutcome {
    /// Reconstructed (or reloaded from `beacon-pending-settle-*`) and posted to L1.
    Submitted,
    /// Reconstructed and durably persisted on disk; awaiting retry cooldown or L1 finality.
    PendingResubmit,
    /// Not yet reconstructed (`< t` reveals or in reveal-retry cooldown); no durable payload yet.
    WaitingShares,
}

fn pending_settle_path(dir: &Path, batch_id: u64, round: u64) -> PathBuf {
    dir.join(format!("beacon-pending-settle-{batch_id}-{round}.cbor"))
}

fn load_pending_settle(
    dir: &Path,
    batch_id: u64,
    round: u64,
    frozen_root: [u8; 32],
) -> Option<PendingSettleOp> {
    let raw = std::fs::read(pending_settle_path(dir, batch_id, round)).ok()?;
    let pending: PendingSettleOp = cbor2::from_slice(&raw).ok()?;
    (pending.batch_id == batch_id
        && pending.round == round
        && *pending.frozen_root == frozen_root)
        .then_some(pending)
}

/// `P1-2`: Removes `beacon-pending-settle-{batch}-{round}.cbor` ONLY for rounds strictly older
/// than `floor_round` (`r < floor_round`), i.e. rounds already finalized on L1. Never deletes
/// current or future rounds based on exact `(batch_id, next_round)` equality or `next_round_seeds == 0`.
fn prune_pending_settles_before(dir: &Path, floor_round: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        let Some(rest) = s
            .strip_prefix("beacon-pending-settle-")
            .and_then(|n| n.strip_suffix(".cbor"))
        else {
            continue;
        };
        let Some((_, r_str)) = rest.split_once('-') else {
            continue;
        };
        let Ok(r) = r_str.parse::<u64>() else {
            continue;
        };
        if r < floor_round {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// `P1-2`: Prune `beacon-pending-settle-*` ONLY for rounds strictly `<= latest_round` (already
/// finalized on L1). A lagging validator reporting an earlier `next_round` or `next_round_seeds == 0`
/// has `latest_round < file_round`, so durable pending settlements for unfinalized rounds are kept.
fn prune_obsolete_pending_settles(dir: &Path, status: &Value) {
    let latest_round = status["latest_round"]
        .as_u64()
        .or_else(|| status["next_round"].as_u64().map(|n| n.saturating_sub(1)));
    if let Some(latest_round) = latest_round {
        prune_pending_settles_before(dir, latest_round.saturating_add(1));
    }
}

/// Durable pre-signature checkpoint persisted BEFORE issuing the first `Job::BeaconSign` (`P1-3`),
/// allowing a restarted driver to resume signature collection for the exact same manifest without
/// re-dealing a conflicting transcript that already-signed workers would refuse to overwrite.
#[derive(Clone, Debug, PartialEq, Eq, cbor2::Cbor)]
struct PendingSignBatch {
    #[cbor(key = 1)]
    params: BeaconBatchParams,
    #[cbor(key = 2)]
    manifest: rta_core::beacon_pke::BeaconPkBatchManifest,
    #[cbor(key = 3)]
    round_pks: Vec<ByteBuf>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    acceptance_receipts: BTreeMap<u32, ByteBuf>,
    #[cbor(key = 5)]
    #[serde(default)]
    member_images: BTreeMap<u32, Vec<ByteBuf>>,
}

fn pending_sign_path(dir: &Path, batch_id: u64) -> PathBuf {
    dir.join(format!("beacon-pending-sign-{batch_id}.cbor"))
}

fn load_latest_pending_sign(dir: &Path) -> Option<PendingSignBatch> {
    let id = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_prefix("beacon-pending-sign-")?
                .strip_suffix(".cbor")?
                .parse::<u64>()
                .ok()
        })
        .max()?;
    cbor2::from_slice(&std::fs::read(pending_sign_path(dir, id)).ok()?).ok()
}

fn remove_pending_sign(dir: &Path, batch_id: u64) {
    let _ = std::fs::remove_file(pending_sign_path(dir, batch_id));
}

fn pending_sign_eligible(
    pending: &PendingSignBatch,
    active_id: Option<u64>,
    next_round: u64,
    vetkd_epoch: Option<u64>,
) -> bool {
    active_id.is_none_or(|id| pending.manifest.batch_id > id)
        && pending.manifest.end_round > next_round.saturating_add(1)
        && vetkd_epoch.is_none_or(|ep| pending.manifest.epoch == ep)
}

fn refusal_ref(id: u32, reply: &Reply) -> String {
    match reply {
        Reply::Refused { reason } => format!("worker {id} refused: {reason}"),
        _ => format!("worker {id} sent an unexpected reply"),
    }
}

fn refusal(id: u32, reply: Reply) -> String {
    refusal_ref(id, &reply)
}

/// Public operator inbox. Only already authorized operations are relayed. A 202
/// response is not finality, so keep the candidate until the directory advances.
pub(super) fn relay_master_ops(
    dir: &Path,
    target: &str,
    path: &str,
    status: &Value,
) -> Result<(), String> {
    let inbox = dir.join("lifecycle");
    if !inbox.is_dir() {
        return Ok(());
    }
    let masters = status["vetkd_masters"]
        .as_array()
        .ok_or("missing master state")?;
    let mut entries: Vec<_> = std::fs::read_dir(inbox)
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    let mut first_error = None;
    for entry in entries {
        let file = entry.path();
        if file.extension().is_none_or(|s| s != "cbor")
            || !entry.file_type().is_ok_and(|t| t.is_file())
        {
            continue;
        }
        let size = entry.metadata().map_err(|e| e.to_string())?.len();
        if size > rta_node::validator_rpc::MAX_BEACON_OP_HTTP_BYTES as u64 {
            eprintln!(
                "[driver] lifecycle op {} exceeds 1 MiB ({size} bytes)",
                file.display()
            );
            continue;
        }
        let bytes = std::fs::read(&file).map_err(|e| e.to_string())?;
        let Ok(op) = cbor2::from_slice::<SystemOp>(&bytes) else {
            continue;
        };
        if cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())? != bytes {
            continue;
        }
        let known = |id: &[u8; 32]| {
            let key = hex::encode(id);
            masters.iter().find(|m| m["key_id"] == key)
        };
        let done = match &op {
            SystemOp::RegisterVetKdMaster { master_record, .. } => {
                known(&master_record.master_key_id).is_some()
            }
            SystemOp::TransitionVetKdMasterStatus {
                target_master_key_id,
                new_status,
                ..
            } => known(target_master_key_id)
                .is_some_and(|m| m["retired"] == true || m["status"] == format!("{new_status:?}")),
            SystemOp::CompleteVetKdBatchHandover {
                target_epoch,
                master_anchors,
                ..
            } => master_anchors.keys().all(|id| {
                known(id).is_some_and(|m| {
                    m["retired"] == true
                        || m["activated_epoch"]
                            .as_u64()
                            .is_some_and(|ep| ep >= *target_epoch)
                })
            }),
            _ => continue,
        };
        // A lagging status source must not cause a signed command to be lost.
        if !done {
            if let Err(e) = post_op(target, path, &op) {
                first_error.get_or_insert(e);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn post_op(target: &str, path: &str, op: &SystemOp) -> Result<(), String> {
    let bytes = cbor2::to_canonical_vec(op).map_err(|e| e.to_string())?;
    match forward_http_once(
        target,
        "POST",
        path,
        "application/cbor",
        &bytes,
        Duration::from_secs(10),
    )? {
        (code, _, _, _) if (200..300).contains(&code) => Ok(()),
        (code, _, _, body) => Err(format!(
            "validator refused {} ({code}): {}",
            op.kind(),
            String::from_utf8_lossy(&body)
        )),
    }
}

fn record_path(dir: &Path, batch_id: u64) -> PathBuf {
    dir.join(format!("beacon-batch-{batch_id}.cbor"))
}

fn load_record(dir: &Path, batch_id: u64) -> Option<BeaconPkBatchRecord> {
    cbor2::from_slice(&std::fs::read(record_path(dir, batch_id)).ok()?).ok()
}

fn latest_record(dir: &Path) -> Option<BeaconPkBatchRecord> {
    let id = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_prefix("beacon-batch-")?
                .strip_suffix(".cbor")?
                .parse::<u64>()
                .ok()
        })
        .max()?;
    load_record(dir, id)
}

/// Retain the active and any newer pending batch. Historical records are in the block archive.
fn prune_records(dir: &Path, active: u64) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_prefix("beacon-batch-"))
            .and_then(|n| n.strip_suffix(".cbor"))
            .and_then(|s| s.parse::<u64>().ok())
        {
            if id < active {
                std::fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
            }
        } else if let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_prefix("beacon-pending-sign-"))
            .and_then(|n| n.strip_suffix(".cbor"))
            .and_then(|s| s.parse::<u64>().ok())
        {
            if id <= active {
                std::fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

fn pending_record_eligible(
    record: Option<&BeaconPkBatchRecord>,
    active_id: Option<u64>,
    next_round: u64,
    vetkd_epoch: Option<u64>,
) -> bool {
    record.is_some_and(|r| {
        active_id.is_none_or(|id| r.manifest.batch_id > id)
            && r.manifest.end_round > next_round.saturating_add(1)
            && vetkd_epoch.is_none_or(|ep| r.manifest.epoch == ep)
    })
}

fn next_batch_start_round(next_round: u64, next_round_seeds: u64) -> u64 {
    // Even a frozen, seedless round may still need its first covering batch.
    next_round.saturating_add(u64::from(next_round_seeds != 0))
}

/// `P2-7`: Collects `Job::BeaconAcceptFinish` confirmations across `members` via `exchange_each`,
/// caching each confirmed worker's `(share_root, dealer_transcript_root)` and retrying ONLY still-
/// unconfirmed workers up to 3 attempts. If a worker disconnects after persisting `batch-{id}.vault`
/// to disk, `reconnect` respawns/reconnects it and the retry carries `(params, active_batch_id)` so
/// the worker recovers its verified receipt from disk and re-confirms against a fresh L1 head.
fn collect_beacon_accept_finish(
    workers: &mut Workers,
    params: &BeaconBatchParams,
    active_batch_id: Option<u64>,
    expected_transcript_root: [u8; 32],
    reconnect: &mut dyn FnMut(&mut Workers, u32) -> bool,
) -> Result<
    (
        BTreeMap<u32, ByteArray<32>>,
        BTreeMap<u32, ByteBuf>,
        BTreeMap<u32, Vec<ByteBuf>>,
    ),
    String,
> {
    let mut images = BTreeMap::new();
    let batch_id = params.batch_id;
    let mut receipts = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut pending_finish: Vec<u32> = params.members.clone();
    for attempt in 0..3 {
        if attempt > 0 {
            #[cfg(test)]
            std::thread::sleep(Duration::from_millis(20));
            #[cfg(not(test))]
            std::thread::sleep(Duration::from_millis(500));
        }
        let reqs: Vec<(u32, Job)> = pending_finish
            .iter()
            .map(|&id| {
                (
                    id,
                    Job::BeaconAcceptFinish {
                        batch_id,
                        finish_params: Some(params.clone()),
                        active_batch_id,
                    },
                )
            })
            .collect();
        let finished = exchange_each(workers, &reqs, Instant::now() + Duration::from_secs(60))?;
        let mut next_pending = Vec::new();
        for (id, reply) in finished.replies {
            match reply {
                Reply::BeaconAccepted {
                    share_root,
                    dealer_transcript_root,
                    acceptance_signature,
                    public_images,
                } => {
                    images.insert(id, public_images);
                    if *dealer_transcript_root != expected_transcript_root {
                        return Err(format!(
                            "worker {id} dealer transcript root mismatch against coordinator"
                        ));
                    }
                    receipts.insert(id, acceptance_signature);
                    roots.insert(id, share_root);
                }
                Reply::Refused { reason } => {
                    eprintln!(
                        "[driver] beacon batch {batch_id} finish attempt {} refused by worker {id}: {reason}",
                        attempt + 1
                    );
                    next_pending.push(id);
                }
                other => return Err(refusal(id, other)),
            }
        }
        for id in finished.failed {
            if workers.contains_key(&id) || reconnect(workers, id) {
                next_pending.push(id);
            } else {
                return Err(format!(
                    "worker {id} disconnected during BeaconAcceptFinish for batch {batch_id}"
                ));
            }
        }
        next_pending.sort_unstable();
        pending_finish = next_pending;
        if pending_finish.is_empty() {
            break;
        }
    }
    if !pending_finish.is_empty() {
        return Err(format!(
            "beacon batch {batch_id} finish unconfirmed by workers {pending_finish:?}"
        ));
    }
    Ok((roots, receipts, images))
}

impl Scheduler {
    /// Both accept and reveal workers authenticate the active batch at a finalized head.
    fn prune_verified_batch(&mut self, dir: &Path, active: Option<u64>) {
        if let Some(id) = active.filter(|id| self.pruned_before.is_none_or(|prior| *id > prior)) {
            // `P2-4`: Persist observed batch-ID floor BEFORE pruning any older records on disk.
            if let Err(e) = record_allocated_batch_id(dir, id) {
                eprintln!("[driver] persisting beacon batch floor before prune: {e}");
                return;
            }
            match prune_records(dir, id) {
                Ok(()) => self.pruned_before = Some(id),
                Err(e) => eprintln!("[driver] pruning historical beacon records: {e}"),
            }
        }
    }

    /// `P2-6`: Fetch `/rpc/beacon/status` at most once per driver tick and share it between
    /// pre-rotation outgoing settlement coordination and steady-state beacon scheduling.
    pub(super) fn fetch_status(&self, upstream: &str, chain: &str) -> Option<Value> {
        let Ok((200, _, _, body)) = forward_http_once(
            upstream,
            "GET",
            "/rpc/beacon/status",
            "",
            &[],
            Duration::from_secs(5),
        ) else {
            return None;
        };
        let v = serde_json::from_slice::<Value>(&body).ok()?;
        (v["chain_id"].as_str() == Some(chain) && v["strong_beacon_enabled"] == true).then_some(v)
    }

    /// `P1-3` / `P1-4`: Evaluates whether an outgoing-epoch StrongBeacon round must retain
    /// outgoing epoch worker shares BEFORE `Job::ReconcileRotation` runs (never starts new keygen).
    ///
    /// - If `active_batch.epoch != vetkd_epoch` and `next_round_seeds > 0`:
    ///   - Open (not yet frozen): defer rotation (`true`) without calling `BeaconReveal` yet.
    ///   - Frozen: attempt/resume durable settlement (`SettleOutcome`) and consistently defer
    ///     rotation (`true`) across both `WaitingShares` (failure OR cooldown) and
    ///     `Submitted`/`PendingResubmit` until L1 finalizes settlement or clears the round via
    ///     weak-beacon timeout.
    /// - Otherwise: prune stale `beacon-pending-settle-*` files and allow rotation (`false`).
    pub(super) fn poll_outgoing_before_rotation(
        &mut self,
        workers: &mut Workers,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
        v: &Value,
    ) -> bool {
        let Some(next_round) = v["next_round"].as_u64() else {
            return false;
        };
        let active = &v["active_batch"];
        let seeds = v["next_round_seeds"].as_u64().unwrap_or(0);
        let frozen = v["next_round_frozen"] == true;
        let vetkd_epoch = v["vetkd_epoch"].as_u64();
        let Some(batch_id) = outgoing_seeded_batch(active, next_round, seeds, vetkd_epoch) else {
            // `P1-2`: Prune ONLY rounds strictly `<= latest_round` finalized on L1, so a lagging
            // validator or zero-seed snapshot can never wipe an unfinalized pending settlement!
            prune_obsolete_pending_settles(dir, v);
            return false;
        };
        if !frozen {
            // `P1-3`: Round already has buffered seeds under the outgoing batch; L1 forbids
            // switching batches mid-round. Retain outgoing epoch shares until freeze & settlement,
            // without revealing prematurely.
            return true;
        }
        let Some(root_hex) = v["frozen_seed_root"].as_str() else {
            return true;
        };
        let mut root = [0u8; 32];
        if hex::decode_to_slice(root_hex, &mut root).is_err() {
            return true;
        }
        if self.record.is_none() {
            self.record = latest_record(dir);
        }
        match self.settle(
            workers,
            submit_target,
            submit_path,
            dir,
            chain,
            batch_id,
            next_round,
            root.into(),
        ) {
            Ok(SettleOutcome::Submitted)
            | Ok(SettleOutcome::PendingResubmit)
            | Ok(SettleOutcome::WaitingShares) => true,
            Err(err) => {
                eprintln!(
                    "[driver] pre-rotation beacon round {next_round} settle waiting for shares: {err}"
                );
                true
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn poll_with_status(
        &mut self,
        all_reconciled: bool,
        workers: &mut Workers,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
        v: &Value,
        reconnect: &mut dyn FnMut(&mut Workers, u32) -> bool,
    ) {
        self.awaiting_reconciliation = !all_reconciled;
        if let Err(e) = self.step(
            workers,
            submit_target,
            submit_path,
            dir,
            chain,
            v,
            reconnect,
        ) {
            eprintln!("[driver] beacon: {e}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        workers: &mut Workers,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
        v: &Value,
        reconnect: &mut dyn FnMut(&mut Workers, u32) -> bool,
    ) -> Result<(), String> {
        let next_round = v["next_round"].as_u64().ok_or("malformed beacon status")?;
        let vetkd_epoch = v["vetkd_epoch"].as_u64();
        self.pin_auth_epoch(vetkd_epoch);
        self.eligible_signers = v["eligible_signers"].as_array().map(|ids| {
            ids.iter()
                .filter_map(|x| u32::try_from(x.as_u64()?).ok())
                .collect()
        });
        let active = &v["active_batch"];
        let active_id = active["batch_id"].as_u64();
        if self.record.is_none() {
            self.record = latest_record(dir);
        }
        let next_round_seeds = v["next_round_seeds"].as_u64().unwrap_or(0);
        if let Some(id) = should_attempt_frozen_round_settle(
            active,
            next_round,
            v["next_round_frozen"] == true,
            next_round_seeds,
        ) {
            let mut root = [0; 32];
            hex::decode_to_slice(
                v["frozen_seed_root"]
                    .as_str()
                    .ok_or("missing frozen root")?,
                &mut root,
            )
            .map_err(|_| "invalid frozen root")?;
            if let Err(err) = self.settle(
                workers,
                submit_target,
                submit_path,
                dir,
                chain,
                id,
                next_round,
                root.into(),
            ) {
                eprintln!("[driver] beacon round {next_round} settle attempt deferred: {err}");
            }
        } else {
            prune_obsolete_pending_settles(dir, v);
        }
        self.pin_auth_epoch(vetkd_epoch);
        let mut active_pending_sign = load_latest_pending_sign(dir);
        if let Some(ref staged) = active_pending_sign {
            // `P1-1` / `P2-4`: Persist observed batch-ID floor BEFORE removing any expired or
            // wrong-epoch `beacon-pending-sign-*` (protecting upgrades without an existing floor file).
            let obsolete = rta_core::beacon_pke::verify_beacon_member_checks(&staged.manifest)
                .is_err()
                || !staged
                    .acceptance_receipts
                    .keys()
                    .eq(staged.params.members.iter())
                || v["committee"].as_array().is_some_and(|ids| {
                    let current: BTreeSet<_> = ids.iter().filter_map(Value::as_u64).collect();
                    !staged
                        .params
                        .members
                        .iter()
                        .copied()
                        .map(u64::from)
                        .eq(current)
                });
            if obsolete || !pending_sign_eligible(staged, active_id, next_round, vetkd_epoch) {
                record_allocated_batch_id(dir, staged.manifest.batch_id)?;
                remove_pending_sign(dir, staged.manifest.batch_id);
                active_pending_sign = None;
            }
        }
        let pending =
            pending_record_eligible(self.record.as_ref(), active_id, next_round, vetkd_epoch)
            && self.record.as_ref().is_some_and(|record| {
                rta_core::beacon_pke::verify_beacon_member_checks(&record.manifest).is_ok()
                    && self.eligible_signers.as_ref().is_none_or(|set|
                        record.committee_signatures.keys().all(|id| set.contains(id)))
            });
        if pending {
            if next_round_seeds == 0
                && self
                    .record
                    .as_ref()
                    .is_some_and(|r| r.manifest.start_round <= next_round)
                && self.register_after.is_none_or(|t| t <= Instant::now())
            {
                self.register_after = Some(Instant::now() + Duration::from_secs(30));
                if let Some(record) = &self.record {
                    post_op(
                        submit_target,
                        submit_path,
                        &SystemOp::RegisterBeaconPkBatch {
                            batch: record.clone(),
                        },
                    )?;
                }
            }
        } else if let Some(staged) = active_pending_sign {
            // `P1-1`: All `n` members already accepted and committed `member_share_roots`; L1 only
            // requires `>= threshold` (`t`) signatures. Resume signing whenever at least `threshold`
            // original members are online, while preserving `beacon-pending-sign-*` if `< t` are up.
            let online_count = staged
                .params
                .members
                .iter()
                .filter(|id| {
                    workers.contains_key(id)
                        && self
                            .eligible_signers
                            .as_ref()
                            .is_none_or(|set| set.contains(id))
                })
                .count();
            if online_count >= staged.manifest.threshold as usize
                && self.keygen_after.is_none_or(|t| t <= Instant::now())
            {
                self.keygen_after = Some(Instant::now() + Duration::from_secs(15));
                let id = staged.manifest.batch_id;
                if let Err(e) = self.finish_signing_pending(workers, dir, chain, staged) {
                    let count = self
                        .signing_failures
                        .filter(|(batch, _)| *batch == id)
                        .map_or(1, |(_, n)| n.saturating_add(1));
                    self.signing_failures = Some((id, count));
                    // A missing quorum pauses retries. Repeated failures with a
                    // quorum online abandon this transcript, never its ID floor.
                    if count >= 4 {
                        record_allocated_batch_id(dir, id)?;
                        std::fs::remove_file(pending_sign_path(dir, id))
                            .map_err(|e| e.to_string())?;
                        self.signing_failures = None;
                        eprintln!("[driver] abandoned unsigned beacon batch {id} after {count} failed signing attempts");
                    }
                    return Err(e);
                }
                self.signing_failures = None;
                self.register_after = None;
            }
        } else if !self.awaiting_reconciliation
            && (active["end_round"].as_u64().unwrap_or(0)
                <= next_round.saturating_add(LOW_WATER_ROUNDS)
                || active["start_round"].as_u64().is_some_and(|start| start > next_round)
                || vetkd_epoch.is_some_and(|ep| {
                    active["epoch"]
                        .as_u64()
                        .is_some_and(|active_ep| active_ep != ep)
                }))
            && self.keygen_after.is_none_or(|t| t <= Instant::now())
        {
            self.keygen_after = Some(Instant::now() + Duration::from_secs(60));
            // `P1-2` / `P2-4`: Include persisted `beacon-allocated-batch-id.cbor` floor (failing
            // closed on read/corrupt errors) so abandoned or expired batch IDs are NEVER reused.
            let floor = active_id
                .unwrap_or(0)
                .max(self.record.as_ref().map_or(0, |r| r.manifest.batch_id))
                .max(load_allocated_batch_floor(dir)?);
            self.keygen(workers, dir, chain, v, next_round, floor, reconnect)?;
            self.register_after = None;
        }
        Ok(())
    }

    fn pin_auth_epoch(&mut self, epoch: Option<u64>) {
        if self.auth_epoch != epoch {
            self.auth_epoch = epoch;
            self.auth_pks.clear();
            self.auth_pids.clear();
        }
    }

    fn identities(
        &mut self,
        workers: &mut Workers,
        members: &[u32],
    ) -> Result<BTreeMap<u32, ByteBuf>, String> {
        let mut recipients = BTreeMap::new();
        for (id, reply) in exchange(workers, members, &Job::BeaconIdentity)? {
            let Reply::BeaconIdentity {
                epoch,
                auth_pk,
                kem_ek,
            } = reply
            else {
                return Err(refusal(id, reply));
            };
            if self.auth_epoch != Some(epoch) {
                return Err(format!("worker {id} beacon epoch mismatch"));
            }
            self.auth_pids.insert(id, workers[&id].child.id());
            self.auth_pks.insert(id, *auth_pk);
            recipients.insert(id, kem_ek);
        }
        Ok(recipients)
    }

    #[allow(clippy::too_many_arguments)]
    fn keygen(
        &mut self,
        workers: &mut Workers,
        dir: &Path,
        chain: &str,
        v: &Value,
        next_round: u64,
        floor_batch_id: u64,
        reconnect: &mut dyn FnMut(&mut Workers, u32) -> bool,
    ) -> Result<(), String> {
        let active_id = v["active_batch"]["batch_id"].as_u64();
        let epoch = v["vetkd_epoch"]
            .as_u64()
            .ok_or("no active vetKD committee")?;
        let committee_threshold = v["vetkd_threshold"]
            .as_u64()
            .ok_or("no active vetKD committee")?;
        let committee: BTreeSet<u64> = v["committee"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let members: Vec<u32> = workers
            .keys()
            .copied()
            .filter(|id| committee.contains(&u64::from(*id)))
            .collect();
        let threshold = u32::try_from(committee_threshold.max(2)).map_err(|_| "bad threshold")?;
        if (members.len() as u32) < threshold || members.len() != committee.len() {
            return Err(format!(
                "beacon dealing requires local worker pipes for all committee members, have {}/{}",
                members.len(),
                committee.len()
            ));
        }
        if self
            .eligible_signers
            .as_ref()
            .is_some_and(|ids| ids.len() < threshold as usize)
        {
            return Err("insufficient bonded signers for beacon batch".into());
        }
        let start_round =
            next_batch_start_round(next_round, v["next_round_seeds"].as_u64().unwrap_or(0));
        let batch_id = floor_batch_id
            .max(load_allocated_batch_floor(dir)?)
            .checked_add(1)
            .ok_or("batch id overflow")?;
        let params = BeaconBatchParams {
            batch_id,
            epoch,
            start_round,
            count: select_beacon_batch_rounds(members.len(), threshold),
            threshold,
            members: members.clone(),
        };
        params.validate()?;
        let recipients = self.identities(workers, &members)?;
        // `P1-2`: Persist the newly allocated monotonic batch ID BEFORE issuing the first
        // `Job::BeaconDeal` so abandoned or expired dealings never reuse `batch_id`.
        record_allocated_batch_id(dir, batch_id)?;
        let mut contributions = BTreeMap::new();
        let mut dealer_outputs = BTreeMap::new();
        let mut dealer_signatures = BTreeMap::new();
        let mut to_member: BTreeMap<u32, BTreeMap<u32, ByteBuf>> = BTreeMap::new();
        let deal = Job::BeaconDeal {
            params: params.clone(),
            recipients,
        };
        for (dealer, reply) in exchange(workers, &members, &deal)? {
            let Reply::BeaconDealt {
                pk_contributions,
                sealed,
                dealer_proof,
                dealer_signature,
            } = reply
            else {
                return Err(refusal(dealer, reply));
            };
            dealer_outputs.insert(dealer, (pk_contributions.clone(), dealer_proof));
            dealer_signatures.insert(dealer, dealer_signature);
            contributions.insert(dealer, pk_contributions);
            for (id, share) in sealed {
                to_member.entry(id).or_default().insert(dealer, share);
            }
        }
        let expected_transcript_root =
            compute_beacon_dealer_transcript_root(chain, &params, &dealer_outputs)?;

        // Stream dealer records one frame per dealer (`P1-7`), keeping every frame `< 4.5 MiB`
        // (`< MAX_JOB = 18 MiB`) across `9-of-13`, `13-of-19`, `21-of-31`, and `43-of-64`.
        let begin_job = Job::BeaconAcceptBegin {
            params: params.clone(),
            active_batch_id: active_id,
        };
        for (id, reply) in exchange(workers, &members, &begin_job)? {
            let Reply::BeaconAcceptAck { accepted_dealers } = reply else {
                return Err(refusal(id, reply));
            };
            if accepted_dealers != 0 {
                return Err(format!("worker {id} returned non-zero initial beacon ack"));
            }
        }
        for (idx, &dealer) in params.members.iter().enumerate() {
            let (ref dealer_pks, ref dealer_proof) = dealer_outputs[&dealer];
            let dealer_sig = &dealer_signatures[&dealer];
            let mut requests = Vec::with_capacity(members.len());
            for &id in &members {
                let sealed_share = to_member
                    .get_mut(&id)
                    .and_then(|m| m.remove(&dealer))
                    .ok_or_else(|| format!("missing dealer {dealer} share for worker {id}"))?;
                requests.push((
                    id,
                    Job::BeaconAcceptDealer {
                        batch_id: params.batch_id,
                        dealer,
                        sealed_share,
                        pk_contributions: dealer_pks.clone(),
                        dealer_proof: dealer_proof.clone(),
                        dealer_signature: dealer_sig.clone(),
                    },
                ));
            }
            let acked =
                exchange_each(workers, &requests, Instant::now() + Duration::from_secs(60))?;
            if let Some(id) = acked.failed.first() {
                return Err(format!(
                    "worker {id} did not accept dealer {dealer}'s beacon share"
                ));
            }
            for (id, reply) in acked.replies {
                let Reply::BeaconAcceptAck { accepted_dealers } = reply else {
                    return Err(refusal(id, reply));
                };
                if accepted_dealers != (idx + 1) as u32 {
                    return Err(format!(
                        "worker {id} beacon dealer stream desync at dealer {dealer}"
                    ));
                }
            }
        }
        let (roots, acceptance_receipts, member_images) = collect_beacon_accept_finish(
            workers,
            &params,
            active_id,
            expected_transcript_root,
            reconnect,
        )?;
        let (pks, batch_pk_root, _) = assemble_beacon_round_pks(&params, &contributions)?;
        self.prune_verified_batch(dir, active_id);
        let mut manifest = beacon_batch_manifest_with_transcript(
            &params,
            batch_pk_root,
            roots,
            Some(expected_transcript_root),
        )?;
        manifest.member_image_digests = rta_core::beacon_pke::verify_beacon_member_images(
            &params,
            &member_images,
            &batch_pk_root,
        )?;
        rta_node::signer_beacon::verify_acceptance_receipts(
            chain,
            &params,
            &manifest,
            &acceptance_receipts,
            &self.auth_pks,
        )?;
        let binding = Job::BeaconBind {
            params: params.clone(),
            beacon_manifest: manifest.clone(),
            acceptance_receipts: acceptance_receipts.clone(),
        };
        let mut acceptance_receipts = acceptance_receipts;
        for (id, reply) in exchange(workers, &members, &binding)? {
            let Reply::BeaconBound {
                checks,
                check_signature,
            } = reply
            else {
                return Err(refusal(id, reply));
            };
            manifest.member_checks.insert(id, checks);
            acceptance_receipts
                .get_mut(&id)
                .ok_or("missing initial acceptance")?
                .extend_from_slice(&check_signature);
        }
        rta_node::signer_beacon::verify_acceptance_receipts(
            chain,
            &params,
            &manifest,
            &acceptance_receipts,
            &self.auth_pks,
        )?;
        let pending = PendingSignBatch {
            member_images,
            acceptance_receipts,
            params,
            manifest,
            round_pks: pks.into_iter().map(|pk| pk.pk_packed).collect(),
        };
        // `P1-3`: Persist the exact pre-sign `(params, manifest, round_pks)` BEFORE sending any
        // `Job::BeaconSign` so a crash mid-signing resumes collecting signatures for this manifest
        // instead of re-dealing a conflicting transcript under the same `batch_id`.
        let pending_raw = cbor2::to_canonical_vec(&pending).map_err(|e| e.to_string())?;
        save_driver_command(&pending_sign_path(dir, pending.manifest.batch_id), &pending_raw)?;
        self.finish_signing_pending(workers, dir, chain, pending)
    }

    /// An unknown member gets its identity request and then its operation on the same
    /// pipe. Known members can complete either signing or reveal concurrently.
    fn member_jobs(
        &mut self,
        workers: &mut Workers,
        ids: &[u32],
        job: &Job,
        timeout: Duration,
        mut quorum: impl FnMut(u32, &Reply, &BTreeMap<u32, [u8; rta_core::ring::PK_BYTES]>) -> bool,
    ) -> Result<DirectedReplies, String> {
        let pids: BTreeMap<_, _> = ids
            .iter()
            .filter_map(|id| Some((*id, workers.get(id)?.child.id())))
            .collect();
        for (&id, &pid) in &pids {
            if self.auth_pids.get(&id).is_some_and(|p| *p != pid) {
                self.auth_pks.remove(&id);
            }
        }
        let operation = job_frame(job)?;
        let identity = job_frame(&Job::BeaconIdentity)?;
        let frames = ids
            .iter()
            .map(|&id| {
                let frame = if self.auth_pks.contains_key(&id) {
                    &operation
                } else {
                    &identity
                };
                (id, Arc::clone(frame))
            })
            .collect();
        Ok(exchange_frames(
            workers,
            frames,
            Instant::now() + timeout,
            |id, reply| {
                if let std::collections::btree_map::Entry::Vacant(entry) = self.auth_pks.entry(id) {
                    if let Reply::BeaconIdentity { epoch, auth_pk, .. } = reply {
                        if self.auth_epoch.is_some_and(|ep| *epoch != ep) {
                            return AfterReply::Done;
                        }
                        self.auth_pids.insert(id, pids[&id]);
                        entry.insert(**auth_pk);
                        return AfterReply::Next(Arc::clone(&operation));
                    }
                    eprintln!(
                        "[driver] beacon identity skipped for worker {id}: {}",
                        refusal_ref(id, reply)
                    );
                    return AfterReply::Done;
                }
                if quorum(id, reply, &self.auth_pks) {
                    AfterReply::Quorum
                } else {
                    AfterReply::Done
                }
            },
        ))
    }

    fn finish_signing_pending(
        &mut self,
        workers: &mut Workers,
        dir: &Path,
        chain: &str,
        pending: PendingSignBatch,
    ) -> Result<(), String> {
        pending.params.validate()?;
        let batch_id = pending.manifest.batch_id;
        let threshold = pending.manifest.threshold as usize;
        let online: Vec<u32> = pending
            .params
            .members
            .iter()
            .copied()
            .filter(|id| {
                workers.contains_key(id)
                    && self
                        .eligible_signers
                        .as_ref()
                        .is_none_or(|set| set.contains(id))
            })
            .collect();
        if online.len() < threshold {
            return Err(format!(
                "only {}/{threshold} beacon batch {batch_id} members online for signing",
                online.len()
            ));
        }
        let signing_digest = pending.manifest.signing_digest(chain)?;
        let mut committee_signatures = BTreeMap::new();
        let mut invalid_keys = Vec::new();
        let job = Job::BeaconSign {
            params: pending.params,
            member_images: pending.member_images,
            beacon_manifest: pending.manifest.clone(),
            acceptance_receipts: pending.acceptance_receipts,
        };
        self.member_jobs(
            workers,
            &online,
            &job,
            Duration::from_secs(60),
            |id, reply, keys| {
                match reply {
                    Reply::BeaconSigned { batch_signature } => {
                        match verify_beacon_batch_signature_with_digest(
                            &signing_digest,
                            &pending.manifest,
                            id,
                            batch_signature,
                            keys,
                        ) {
                            Ok(()) => {
                                committee_signatures.insert(id, batch_signature.clone());
                            }
                            Err(e) => {
                                invalid_keys.push(id);
                                eprintln!("[driver] beacon batch {batch_id}, worker {id}: {e}");
                            }
                        }
                    }
                    other => {
                        eprintln!(
                            "[driver] beacon batch {batch_id} sign skipped for worker {id}: {}",
                            refusal_ref(id, other)
                        );
                    }
                }
                committee_signatures.len() >= threshold
            },
        )?;
        for id in invalid_keys {
            self.auth_pks.remove(&id);
            self.auth_pids.remove(&id);
        }
        if committee_signatures.len() < threshold {
            return Err(format!(
                "beacon batch {batch_id} collected only {}/{threshold} valid signatures",
                committee_signatures.len()
            ));
        }
        let record = BeaconPkBatchRecord {
            manifest: pending.manifest,
            committee_signatures,
            round_pks: pending.round_pks,
        };
        verify_beacon_batch_record(chain, &record, &self.auth_pks)?;
        let raw = cbor2::to_canonical_vec(&record).map_err(|e| e.to_string())?;
        save_driver_command(&record_path(dir, batch_id), &raw)?;
        remove_pending_sign(dir, batch_id);
        eprintln!(
            "[driver] beacon batch {} signed by {}/{} workers for rounds {}..{}",
            batch_id,
            record.committee_signatures.len(),
            record.manifest.member_share_roots.len(),
            record.manifest.start_round,
            record.manifest.end_round
        );
        self.record = Some(record);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn settle(
        &mut self,
        workers: &mut Workers,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
        batch_id: u64,
        round: u64,
        frozen_root: Id,
    ) -> Result<SettleOutcome, String> {
        // `P1-4`: If we already reconstructed `(s, e)` and durably persisted the complete
        // `SettleEphemeralBeaconRound` op for `(batch_id, round, frozen_root)`, resubmit directly
        // without asking workers to reveal again!
        if let Some(saved) = load_pending_settle(dir, batch_id, round, *frozen_root) {
            if self
                .settle_after
                .get(&round)
                .is_some_and(|t| *t > Instant::now())
            {
                return Ok(SettleOutcome::PendingResubmit);
            }
            self.settle_after.retain(|r, _| r.saturating_add(8) > round);
            self.settle_after
                .insert(round, Instant::now() + Duration::from_secs(5));
            let op: SystemOp = cbor2::from_slice(&saved.op_cbor)
                .map_err(|e| format!("corrupt pending beacon settle op: {e}"))?;
            return match post_op(submit_target, submit_path, &op) {
                Ok(()) => Ok(SettleOutcome::Submitted),
                Err(err) => {
                    eprintln!("[driver] beacon round {round} resubmit deferred: {err}");
                    Ok(SettleOutcome::PendingResubmit)
                }
            };
        }
        if self
            .settle_after
            .get(&round)
            .is_some_and(|t| *t > Instant::now())
        {
            // `P1-4`: Reveal-retry cooldown with NO durable settlement payload yet is STILL
            // `WaitingShares`, never mistaken for a submitted settlement.
            return Ok(SettleOutcome::WaitingShares);
        }
        self.settle_after.retain(|r, _| r.saturating_add(8) > round);
        self.settle_after
            .insert(round, Instant::now() + Duration::from_secs(10));
        let record = match &self.record {
            Some(r) if r.manifest.batch_id == batch_id => r.clone(),
            _ => load_record(dir, batch_id)
                .ok_or_else(|| format!("no local record of beacon batch {batch_id}"))?,
        };
        self.pin_auth_epoch(Some(record.manifest.epoch));
        let members: Vec<u32> = record
            .manifest
            .member_share_roots
            .keys()
            .copied()
            .filter(|id| workers.contains_key(id))
            .collect();
        let job = Job::BeaconReveal {
            batch_id,
            round,
            frozen_root,
        };
        // Collect all available openings for the existing reconstruction and attribution checks.
        // An identity refusal only removes that member's opening from this attempt.
        let revealed = self.member_jobs(
            workers,
            &members,
            &job,
            Duration::from_secs(40),
            |_, _, _| false,
        )?;
        let reveals: Vec<_> = revealed
            .replies
            .into_iter()
            .filter_map(|(id, reply)| match reply {
                Reply::BeaconRevealed { share }
                    if share.node_id == id && self.auth_pks.contains_key(&id) =>
                {
                    Some(share)
                }
                _ => None,
            })
            .collect();
        let (pk, pk_proof) = record
            .round_pk_with_proof(round)
            .ok_or_else(|| format!("round {round} is not in beacon batch {batch_id}"))?;
        let (sk, inconsistent) = reconstruct_beacon_round_secret(
            chain,
            &record.manifest,
            &pk,
            &pk_proof,
            &reveals,
            &self.auth_pks,
        )?;
        self.prune_verified_batch(dir, Some(batch_id));
        if !inconsistent.is_empty() {
            eprintln!(
                "[driver] beacon round {round}: shares off the polynomial from {inconsistent:?}"
            );
        }
        // The proposer stamps the settling block's height and timestamp.
        let op = SystemOp::SettleEphemeralBeaconRound {
            round,
            height: 0,
            timestamp_unix_ms: 0,
            pk,
            pk_proof,
            sk_s_packed: ByteBuf::from(sk.pack_s()),
            sk_e_packed: ByteBuf::from(sk.pack_e()),
        };
        // `P1-4`: Persist the reconstructed settlement op atomically (file + parent dir fsync)
        // BEFORE posting to L1 so retries and restarts never lose a reconstructed round secret.
        let op_cbor = cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())?;
        let pending = PendingSettleOp {
            batch_id,
            round,
            frozen_root,
            op_cbor: ByteBuf::from(op_cbor),
        };
        let pending_raw = cbor2::to_canonical_vec(&pending).map_err(|e| e.to_string())?;
        save_driver_command(&pending_settle_path(dir, batch_id, round), &pending_raw)?;
        prune_pending_settles_before(dir, round);
        match post_op(submit_target, submit_path, &op) {
            Ok(()) => Ok(SettleOutcome::Submitted),
            Err(err) => {
                eprintln!("[driver] beacon round {round} initial post deferred (persisted for retry): {err}");
                Ok(SettleOutcome::PendingResubmit)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rta_core::beacon_pke::BeaconPkBatchManifest;
    use serde_bytes::ByteArray;

    const QUORUM_TEST_CHAIN: &str = "beacon-driver-quorum";

    fn quorum_batch() -> (
        PendingSignBatch,
        BTreeMap<u32, rta_core::beacon_pke::BeaconMemberBatchVault>,
    ) {
        let params = BeaconBatchParams {
            batch_id: 6,
            epoch: 1,
            start_round: 20,
            count: 4,
            threshold: 2,
            members: vec![1, 2, 3],
        };
        let (manifest, keys, shares) = rta_core::beacon_pke::run_beacon_batch_keygen(
            QUORUM_TEST_CHAIN,
            6,
            1,
            20,
            4,
            2,
            &params.members,
            &mut rta_core::ring::os_seeded_rng(),
        )
        .unwrap();
        (
            PendingSignBatch {
                member_images: BTreeMap::new(),
                acceptance_receipts: params
                    .members
                    .iter()
                    .map(|&id| (id, ByteBuf::new()))
                    .collect(),
                params,
                manifest,
                round_pks: keys.into_values().map(|(k, _)| k.pk_packed).collect(),
            },
            shares,
        )
    }

    #[test]
    fn beacon_quorum_abandons_only_repeated_online_refusals() {
        let (pending, _) = quorum_batch();
        let mut sched = Scheduler::default();
        let mut workers: Workers = (1..=3).map(|id| (id, DriverWorker::mock(|_| {
            Ok(Reply::Refused { reason: "not ready".into() })
        }))).collect();
        let dir = std::env::temp_dir().join(format!("qtn-beacon-refusals-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = pending_sign_path(&dir, 6);
        save_driver_command(&path, &cbor2::to_canonical_vec(&pending).unwrap()).unwrap();
        let status = serde_json::json!({"vetkd_epoch":1,"committee":[1,2,3],"next_round":20});
        for attempt in 1..=4 {
            sched.keygen_after = None;
            assert!(sched.step(&mut workers, "127.0.0.1:9", "/rpc/beacon/op", &dir,
                QUORUM_TEST_CHAIN, &status, &mut |_,_| false).is_err());
            assert_eq!(path.exists(),attempt < 4);
        }
        assert_eq!(load_allocated_batch_floor(&dir).unwrap(),6);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn beacon_quorum_retries_a_full_worker_mailbox_until_its_deadline() {
        let mut worker = DriverWorker::mock(|_| Err("unused mailbox".into()));
        let (send, receive) = mpsc::sync_channel(0);
        let (reply, replies) = mpsc::sync_channel(1);
        worker.requests = send;
        worker.replies = replies;
        // A rendezvous mailbox reports Full until the receiver is ready.
        let mut unsent = Some(job_frame(&Job::Discard).unwrap());
        assert!(worker.poll_frame(&mut unsent).unwrap().is_none());
        assert!(unsent.is_some());
        std::thread::scope(|scope| {
            scope.spawn(move || {
                receive.recv().unwrap();
                reply.send(Ok(Reply::Discarded)).unwrap();
            });
            let mut workers = Workers::from([(3, worker)]);
            let answer = exchange_each(
                &mut workers,
                &[(3, Job::Discard)],
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            assert!(answer.failed.is_empty() && workers.contains_key(&3));
            assert!(matches!(answer.replies.as_slice(), [(3, Reply::Discarded)]));
        });
    }

    #[test]
    fn beacon_identity_rejects_another_epoch_and_reloads_restarted_child() {
        let mut sched = Scheduler::default();
        sched.pin_auth_epoch(Some(2));
        let worker = |epoch| DriverWorker::mock(move |job| match job {
            Job::BeaconIdentity => Ok(Reply::BeaconIdentity {
                epoch, auth_pk: [epoch as u8; rta_core::ring::PK_BYTES].into(), kem_ek: ByteBuf::new(),
            }),
            _ => Ok(Reply::Discarded),
        });
        let mut workers = Workers::from([(1, worker(1))]);
        let run = |s: &mut Scheduler, w: &mut Workers| {
            s.member_jobs(w, &[1], &Job::Status, Duration::from_secs(1), |_, _, _| false).unwrap();
        };
        run(&mut sched, &mut workers);
        assert!(!sched.auth_pks.contains_key(&1));
        workers.insert(1, worker(2));
        run(&mut sched, &mut workers);
        assert_eq!(sched.auth_pks[&1][0], 2);
        workers.insert(1, worker(1));
        run(&mut sched, &mut workers);
        assert!(!sched.auth_pks.contains_key(&1));
    }

    #[test]
    fn beacon_quorum_uses_fast_uncached_signer_before_slow_cached_reply() {
        let dir =
            std::env::temp_dir().join(format!("qtn-beacon-fast-quorum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (pending, _) = quorum_batch();
        let mut sched = Scheduler::default();
        let mut workers = Workers::new();
        let (release, wait) = mpsc::channel();
        let mut wait = Some(wait);
        for id in [1, 2, 3] {
            let seed = [id as u8; 32];
            let pk = *MlDsa65PrivateKey::from_seed_bytes(seed).raw_pk_bytes();
            if id != 3 {
                sched.auth_pks.insert(id, pk);
            }
            let slow = if id == 1 { wait.take() } else { None };
            workers.insert(
                id,
                DriverWorker::mock(move |job| match job {
                    Job::BeaconIdentity => Ok(Reply::BeaconIdentity {
                        epoch: 1,
                        auth_pk: pk.into(),
                        kem_ek: ByteBuf::new(),
                    }),
                    Job::BeaconSign {
                        beacon_manifest, ..
                    } => {
                        if let Some(wait) = &slow {
                            let _ = wait.recv_timeout(Duration::from_secs(2));
                        }
                        Ok(Reply::BeaconSigned {
                            batch_signature: rta_core::beacon_pke::sign_beacon_batch_manifest(
                                QUORUM_TEST_CHAIN,
                                &beacon_manifest,
                                &seed,
                            )?,
                        })
                    }
                    _ => Err("unexpected quorum test job".into()),
                }),
            );
        }
        sched
            .finish_signing_pending(&mut workers, &dir, QUORUM_TEST_CHAIN, pending)
            .unwrap();
        let _ = release.send(());
        let record = sched.record.unwrap();
        assert_eq!(
            record
                .committee_signatures
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            [2, 3]
        );
        verify_beacon_batch_record(QUORUM_TEST_CHAIN, &record, &sched.auth_pks).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn beacon_quorum_cold_resume_drains_late_identity_and_settles_with_a_refusal() {
        let dir =
            std::env::temp_dir().join(format!("qtn-beacon-settle-quorum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (pending, mut shares) = quorum_batch();
        let mut sched = Scheduler::default();
        let mut workers = Workers::new();
        let all_started = Arc::new(std::sync::Barrier::new(3));
        let (release, wait) = mpsc::channel();
        let mut wait = Some(wait);
        for id in [1, 2, 3] {
            let seed = [id as u8; 32];
            let pk = *MlDsa65PrivateKey::from_seed_bytes(seed).raw_pk_bytes();
            let share = shares.remove(&id).unwrap();
            let all_started = Arc::clone(&all_started);
            let mut first_identity = true;
            let slow = if id == 3 { wait.take() } else { None };
            workers.insert(
                id,
                DriverWorker::mock(move |job| match job {
                    Job::BeaconIdentity => {
                        if first_identity {
                            first_identity = false;
                            all_started.wait();
                            if let Some(wait) = &slow {
                                wait.recv_timeout(Duration::from_secs(2))
                                    .map_err(|e| e.to_string())?;
                            }
                        } else if id == 3 {
                            return Ok(Reply::Refused {
                                reason: "identity temporarily unavailable".into(),
                            });
                        }
                        Ok(Reply::BeaconIdentity {
                            epoch: 1,
                            auth_pk: pk.into(),
                            kem_ek: ByteBuf::new(),
                        })
                    }
                    Job::BeaconSign {
                        beacon_manifest, ..
                    } => Ok(Reply::BeaconSigned {
                        batch_signature: rta_core::beacon_pke::sign_beacon_batch_manifest(
                            QUORUM_TEST_CHAIN,
                            &beacon_manifest,
                            &seed,
                        )?,
                    }),
                    Job::BeaconReveal { round, .. } => Ok(Reply::BeaconRevealed {
                        share: share.reveal_round(QUORUM_TEST_CHAIN, round, &seed)?,
                    }),
                    _ => Err("unexpected quorum test job".into()),
                }),
            );
        }
        sched
            .finish_signing_pending(&mut workers, &dir, QUORUM_TEST_CHAIN, pending)
            .unwrap();
        assert_eq!(sched.auth_pks.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert!(workers[&3].discard_next_reply);
        release.send(()).unwrap();
        let root = Id::new([0x44; 32]);
        let outcome = sched
            .settle(
                &mut workers,
                "127.0.0.1:0",
                "/rpc/beacon/op",
                &dir,
                QUORUM_TEST_CHAIN,
                6,
                20,
                root,
            )
            .unwrap();
        assert_eq!(outcome, SettleOutcome::PendingResubmit);
        assert!(load_pending_settle(&dir, 6, 20, *root).is_some());
        assert!(
            workers.contains_key(&3),
            "a late reply must not cost a healthy pipe"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prune_only_superseded_batch_records() {
        let dir = std::env::temp_dir().join(format!("qtn-beacon-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for id in 1..=3 {
            std::fs::write(record_path(&dir, id), []).unwrap();
        }
        std::fs::write(dir.join("call-1.cbor"), []).unwrap();
        prune_records(&dir, 2).unwrap();
        prune_records(&dir, 2).unwrap();
        assert!(!record_path(&dir, 1).exists());
        assert!(record_path(&dir, 2).exists() && record_path(&dir, 3).exists());
        assert!(dir.join("call-1.cbor").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pending_batch_waits_for_start_without_spending_registration_retry() {
        let (pending, _) = quorum_batch();
        let mut sched = Scheduler::default();
        sched.record = Some(BeaconPkBatchRecord {
            manifest: pending.manifest,
            round_pks: pending.round_pks,
            committee_signatures: BTreeMap::new(),
        });
        let dir = std::env::temp_dir().join(format!("qtn-next-batch-{}", std::process::id()));
        for seeds in [1, 0, 1] {
            let status =
                serde_json::json!({"next_round":19, "next_round_seeds":seeds, "vetkd_epoch":1});
            sched
                .step(
                    &mut Workers::new(),
                    "127.0.0.1:1",
                    "/rpc/beacon/op",
                    &dir,
                    QUORUM_TEST_CHAIN,
                    &status,
                    &mut |_, _| false,
                )
                .unwrap();
            assert!(sched.register_after.is_none() && sched.keygen_after.is_none());
        }
    }

    #[test]
    fn cold_start_covers_round_one_and_epoch_rotation_invalidates_pending_batch() {
        assert_eq!(next_batch_start_round(1, 0), 1);
        assert_eq!(next_batch_start_round(1, 1), 2);
        assert_eq!(next_batch_start_round(11, 0), 11);
        assert_eq!(next_batch_start_round(11, 1), 12);

        let rec = BeaconPkBatchRecord {
            manifest: BeaconPkBatchManifest {
                batch_id: 2,
                epoch: 1,
                start_round: 49,
                end_round: 113,
                threshold: 2,
                batch_pk_root: ByteArray::new([0u8; 32]),
                member_share_roots: BTreeMap::new(),
                member_image_digests: BTreeMap::new(),
                member_checks: BTreeMap::new(),
                dealer_transcript_root: None,
            },
            committee_signatures: BTreeMap::new(),
            round_pks: Vec::new(),
        };
        assert!(pending_record_eligible(Some(&rec), Some(1), 49, Some(1)));
        // Committee rotated from epoch 1 -> 2: stale epoch-1 batch must NOT block new keygen!
        assert!(!pending_record_eligible(Some(&rec), Some(1), 49, Some(2)));

        // `P2-1`: A frozen round with buffered seeds in active epoch-1 batch MUST still attempt
        // settlement even after the chain's vetKD committee rotates to epoch 2!
        let active_json = serde_json::json!({
            "batch_id": 1,
            "epoch": 1,
            "start_round": 1,
            "end_round": 65
        });
        assert_eq!(
            should_attempt_frozen_round_settle(&active_json, 12, true, 3),
            Some(1)
        );
        assert_eq!(
            should_attempt_frozen_round_settle(&active_json, 12, false, 3),
            None
        );
        assert_eq!(
            should_attempt_frozen_round_settle(&active_json, 12, true, 0),
            None
        );
    }

    #[test]
    fn large_committee_beacon_rpc_frames_fit_max_job_budget() {
        use rta_core::beacon_pke::{BeaconDealerProof, BeaconShortnessChunkProof};
        use rta_node::worker_rpc::{read_frame, write_frame, MAX_JOB};

        let vec_bytes = BEACON_PKE_VEC_PACKED_BYTES;
        let pair_bytes = 2 * vec_bytes;
        for (n, t) in [(13usize, 9u32), (19, 13), (25, 17), (31, 21)] {
            let count = select_beacon_batch_rounds(n, t);
            assert!(count >= 32, "unexpectedly small batch count {count} for {t}-of-{n}");
            let members: Vec<u32> = (1..=n as u32).collect();
            let params = BeaconBatchParams {
                batch_id: 7,
                epoch: 3,
                start_round: 100,
                count,
                threshold: t,
                members: members.clone(),
            };
            let per_member_sealed_len = (count as usize + BEACON_DEALER_MASK_COUNT) * pair_bytes
                + 1088
                + 12
                + 16
                + (count as usize + 1) * rta_core::beacon_pke::BEACON_BIND_BYTES;
            let sealed: BTreeMap<u32, ByteBuf> = members
                .iter()
                .map(|&id| (id, ByteBuf::from(vec![0x42; per_member_sealed_len])))
                .collect();
            let pk_contributions: Vec<ByteBuf> = (0..count)
                .map(|_| ByteBuf::from(vec![0x11; vec_bytes]))
                .collect();
            let num_chunks = (count as usize).div_ceil(BEACON_DEALER_CHUNK_ROUNDS);
            let chunk_proofs: Vec<BeaconShortnessChunkProof> = (0..num_chunks)
                .map(|_| BeaconShortnessChunkProof {
                    const_commitment: ByteArray::new([0x33; 32]),
                    chunk_masked_consts: (0..BEACON_DEALER_MASK_COUNT)
                        .map(|_| ByteBuf::from(vec![0x22; pair_bytes]))
                        .collect(),
                    // Measured `BeaconShortnessAir` proof is ~304 KB; test with 320 KB.
                    stark_proof: ByteBuf::from(vec![0x55; 320_000]),
                })
                .collect();
            let dealer_proof =
                BeaconDealerProof {
                    member_share_hashes: members
                        .iter()
                        .map(|&id| (id, ByteArray::new([0x66; 32])))
                        .collect(),
                    mask_pks: (0..BEACON_DEALER_MASK_COUNT)
                        .map(|_| ByteBuf::from(vec![0x77; vec_bytes]))
                        .collect(),
                    masked_higher_degrees: (0..BEACON_DEALER_MASK_COUNT * (t as usize - 1))
                        .map(|_| ByteBuf::from(vec![0x88; pair_bytes]))
                        .collect(),
                    chunk_proofs,
                    pad_polynomials: ByteBuf::from(
                        vec![0; t as usize * rta_core::beacon_pke::BEACON_BIND_BYTES],
                    ),
                };

            // 1. `Reply::BeaconDealt` must fit `MAX_JOB` (`18 MiB`).
            let dealt = Reply::BeaconDealt {
                pk_contributions: pk_contributions.clone(),
                sealed: sealed.clone(),
                dealer_proof: dealer_proof.clone(),
                dealer_signature: ByteBuf::from(vec![0xAB; 3309]),
            };
            let mut buf = Vec::new();
            write_frame(&mut buf, &dealt)
                .unwrap_or_else(|e| panic!("BeaconDealt overflowed MAX_JOB for {t}-of-{n}: {e}"));
            assert!(buf.len() - 4 <= MAX_JOB);
            let mut cur = std::io::Cursor::new(&buf);
            assert!(read_frame(&mut cur).unwrap().is_some());

            // 2. `Job::BeaconAcceptDealer` (streamed per-dealer) must fit `MAX_JOB`.
            let accept_dealer = Job::BeaconAcceptDealer {
                batch_id: params.batch_id,
                dealer: 1,
                sealed_share: sealed[&1].clone(),
                pk_contributions: pk_contributions.clone(),
                dealer_proof,
                dealer_signature: ByteBuf::from(vec![0xAB; 3309]),
            };
            buf.clear();
            write_frame(&mut buf, &accept_dealer).unwrap_or_else(|e| {
                panic!("BeaconAcceptDealer overflowed MAX_JOB for {t}-of-{n}: {e}")
            });
            assert!(buf.len() - 4 <= MAX_JOB);

            // 3. `Job::BeaconSign` must fit `MAX_JOB`.
            let roots = members
                .iter()
                .map(|&id| (id, ByteArray::new([0x99; 32])))
                .collect();
            let mut manifest =
                beacon_batch_manifest_with_transcript(&params, [0xAA; 32], roots, Some([0xBB; 32]))
                    .unwrap();
            manifest.member_image_digests = members
                .iter()
                .map(|&id| (id, vec![ByteArray::new([0x57; 32]); count as usize]))
                .collect();
            manifest.member_checks = members.iter().map(|&id| (id, ByteBuf::from(
                vec![0;count as usize * rta_core::beacon_pke::BEACON_BIND_BYTES]))).collect();
            let sign = Job::BeaconSign {
                params,
                member_images: members
                    .iter()
                    .map(|&id| (id, pk_contributions.clone()))
                    .collect(),
                beacon_manifest: manifest,
                acceptance_receipts: members
                    .iter()
                    .map(|&id| (id, vec![9; 2 * 3309].into()))
                    .collect(),
            };
            buf.clear();
            write_frame(&mut buf, &sign)
                .unwrap_or_else(|e| panic!("BeaconSign overflowed MAX_JOB for {t}-of-{n}: {e}"));
            assert!(buf.len() - 4 <= MAX_JOB);
        }
    }

    #[test]
    fn pending_sign_batch_persists_resumes_eligibility_and_prunes_once_active() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-pending-sign-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mk_pending = |batch_id: u64, epoch: u64, start_round: u64, count: u64| {
            let params = BeaconBatchParams {
                batch_id,
                epoch,
                start_round,
                count,
                threshold: 2,
                members: vec![1, 2, 3],
            };
            let manifest = beacon_batch_manifest_with_transcript(
                &params,
                [batch_id as u8; 32],
                BTreeMap::from([
                    (1, ByteArray::new([0x11; 32])),
                    (2, ByteArray::new([0x22; 32])),
                    (3, ByteArray::new([0x33; 32])),
                ]),
                Some([0xAA; 32]),
            )
            .unwrap();
            PendingSignBatch {
                member_images: BTreeMap::new(),
                acceptance_receipts: params
                    .members
                    .iter()
                    .map(|&id| (id, ByteBuf::new()))
                    .collect(),
                params,
                manifest,
                round_pks: vec![ByteBuf::from(vec![0x55; 32]); count as usize],
            }
        };

        let p2 = mk_pending(2, 1, 20, 64);
        let p3 = mk_pending(3, 1, 80, 64);
        save_driver_command(
            &pending_sign_path(&dir, 2),
            &cbor2::to_canonical_vec(&p2).unwrap(),
        )
        .unwrap();
        save_driver_command(
            &pending_sign_path(&dir, 3),
            &cbor2::to_canonical_vec(&p3).unwrap(),
        )
        .unwrap();

        // `load_latest_pending_sign` picks the highest pending-sign batch ID (`3`).
        let loaded = load_latest_pending_sign(&dir).unwrap();
        assert_eq!(loaded, p3);

        // Eligibility checks active batch ID, remaining round window, and committee epoch (`P1-3`).
        assert!(pending_sign_eligible(&loaded, Some(2), 80, Some(1)));
        assert!(!pending_sign_eligible(&loaded, Some(3), 80, Some(1)));
        assert!(!pending_sign_eligible(&loaded, Some(2), 143, Some(1)));
        assert!(!pending_sign_eligible(&loaded, Some(2), 80, Some(2)));

        // `prune_records` deletes `beacon-pending-sign-{id}` for `id <= active` and retains newer.
        prune_records(&dir, 2).unwrap();
        assert!(!pending_sign_path(&dir, 2).exists());
        assert!(pending_sign_path(&dir, 3).exists());

        remove_pending_sign(&dir, 3);
        assert!(load_latest_pending_sign(&dir).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduler_preserves_offline_pending_sign_monotone_batch_ids_and_outgoing_round_protection() {
        use std::sync::{Arc, Mutex};

        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-sched-regressions-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. `P1-1` (sub-threshold `< t` offline): With ONLY 1 of 3 online (`< threshold = 2`),
        //    driver MUST preserve `beacon-pending-sign-6.cbor` and NOT re-deal.
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen as _, SerDes as _};
        use rta_core::beacon_pke::{
            assemble_beacon_round_pks, sign_beacon_batch_manifest, BeaconPkBatchManifest,
        };

        let seeds: BTreeMap<u32, [u8; 32]> =
            BTreeMap::from([(1, [0xA1; 32]), (2, [0xA2; 32]), (3, [0xA3; 32])]);
        let auth_pks_real: BTreeMap<u32, [u8; rta_core::ring::PK_BYTES]> = seeds
            .iter()
            .map(|(&id, seed)| {
                let (pk, _) = ml_dsa_65::KG::keygen_from_seed(seed);
                (id, pk.into_bytes())
            })
            .collect();
        let mk_real_pending = |batch_id: u64, epoch: u64, start_round: u64, count: u64| {
            let params = BeaconBatchParams {
                batch_id,
                epoch,
                start_round,
                count,
                threshold: 2,
                members: vec![1, 2, 3],
            };
            let pk_contribs: BTreeMap<u32, Vec<ByteBuf>> = [1u32, 2, 3]
                .into_iter()
                .map(|id| {
                    (
                        id,
                        vec![ByteBuf::from(vec![0u8; BEACON_PKE_VEC_PACKED_BYTES]); count as usize],
                    )
                })
                .collect();
            let (round_pks_struct, pk_root, _) =
                assemble_beacon_round_pks(&params, &pk_contribs).unwrap();
            let mut manifest: BeaconPkBatchManifest = beacon_batch_manifest_with_transcript(
                &params,
                pk_root,
                BTreeMap::from([
                    (1, ByteArray::new([0x11; 32])),
                    (2, ByteArray::new([0x22; 32])),
                    (3, ByteArray::new([0x33; 32])),
                ]),
                Some([0xAA; 32]),
            )
            .unwrap();
            manifest.member_image_digests =
                rta_core::beacon_pke::verify_beacon_member_images(&params, &pk_contribs, &pk_root)
                    .unwrap();
            manifest.member_checks = params.members.iter().map(|&id| (id, ByteBuf::from(
                vec![0;count as usize * rta_core::beacon_pke::BEACON_BIND_BYTES]))).collect();
            PendingSignBatch {
                member_images: pk_contribs,
                acceptance_receipts: params
                    .members
                    .iter()
                    .map(|&id| (id, ByteBuf::new()))
                    .collect(),
                params,
                manifest,
                round_pks: round_pks_struct
                    .into_iter()
                    .map(|pk| pk.pk_packed)
                    .collect(),
            }
        };

        let p6 = mk_real_pending(6, 1, 20, 4);
        save_driver_command(
            &pending_sign_path(&dir, 6),
            &cbor2::to_canonical_vec(&p6).unwrap(),
        )
        .unwrap();
        // Deliberately do NOT write `beacon-allocated-batch-id.cbor` yet so step 2 tests the
        // `P2-4` upgrade path (only `beacon-pending-sign-6.cbor` exists on disk)!

        let seen_jobs: Arc<Mutex<Vec<(u32, String, Option<u64>)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let mock_epoch = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let make_mock_worker =
            |id: u32,
             seed: [u8; 32],
             pk_bytes: [u8; rta_core::ring::PK_BYTES],
             log: Arc<Mutex<Vec<(u32, String, Option<u64>)>>>| {
                let epoch = Arc::clone(&mock_epoch);
                DriverWorker::mock(move |job| match job {
                    Job::BeaconIdentity => {
                        log.lock().unwrap().push((id, "Identity".into(), None));
                        Ok(Reply::BeaconIdentity {
                            epoch: epoch.load(std::sync::atomic::Ordering::Relaxed),
                            auth_pk: ByteArray::new(pk_bytes),
                            kem_ek: ByteBuf::from(vec![id as u8; 1184]),
                        })
                    }
                    Job::BeaconSign {
                        beacon_manifest, ..
                    } => {
                        log.lock().unwrap().push((
                            id,
                            "Sign".into(),
                            Some(beacon_manifest.batch_id),
                        ));
                        let sig = sign_beacon_batch_manifest("test-chain", &beacon_manifest, &seed)
                            .unwrap();
                        Ok(Reply::BeaconSigned {
                            batch_signature: sig,
                        })
                    }
                    Job::BeaconDeal { params, .. } => {
                        log.lock()
                            .unwrap()
                            .push((id, "Deal".into(), Some(params.batch_id)));
                        Err("mock deal stop".into())
                    }
                    Job::BeaconReveal { batch_id, .. } => {
                        log.lock()
                            .unwrap()
                            .push((id, "Reveal".into(), Some(batch_id)));
                        Ok(Reply::Refused {
                            reason: "insufficient shares".into(),
                        })
                    }
                    other => Err(format!(
                        "unexpected mock job: {:?}",
                        std::mem::discriminant(&other)
                    )),
                })
            };

        // 1a. Sub-threshold (only 1 of 3 online): preserve `beacon-pending-sign-6.cbor`, 0 deals.
        let mut workers: Workers = BTreeMap::from([(
            1,
            make_mock_worker(1, seeds[&1], auth_pks_real[&1], Arc::clone(&seen_jobs)),
        )]);
        let mut sched = Scheduler::default();
        let status_p1 = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 21,
            "next_round_frozen": false,
            "next_round_seeds": 0,
            "vetkd_epoch": 1,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        sched
            .step(
                &mut workers,
                "127.0.0.1:1",
                "/rpc/beacon/op",
                &dir,
                "test-chain",
                &status_p1,
                &mut |_, _| false,
            )
            .unwrap();
        assert!(
            pending_sign_path(&dir, 6).exists(),
            "P1-1: sub-threshold online members MUST NOT delete beacon-pending-sign-6.cbor"
        );
        assert!(
            seen_jobs.lock().unwrap().is_empty(),
            "P1-1: must not deal or sign while < threshold members are online"
        );

        // 1b. `P1-1`: Threshold (`2-of-3`) online with member 3 STILL OFFLINE MUST sign, verify
        //     under `verify_beacon_batch_record`, persist `beacon-batch-6.cbor`, and clean pending!
        workers.insert(
            2,
            make_mock_worker(2, seeds[&2], auth_pks_real[&2], Arc::clone(&seen_jobs)),
        );
        sched
            .step(
                &mut workers,
                "127.0.0.1:1",
                "/rpc/beacon/op",
                &dir,
                "test-chain",
                &status_p1,
                &mut |_, _| false,
            )
            .unwrap();
        assert!(
            !pending_sign_path(&dir, 6).exists(),
            "P1-1: 2-of-3 threshold online must complete signing and remove pending-sign-6"
        );
        let completed6 = load_record(&dir, 6).expect("P1-1: beacon-batch-6.cbor must be persisted");
        assert_eq!(completed6.committee_signatures.len(), 2);
        verify_beacon_batch_record("test-chain", &completed6, &auth_pks_real).unwrap();
        // Clean up batch 6 record and re-seed ONLY `beacon-pending-sign-6.cbor` (with NO floor file!)
        // to test the `P2-4` upgrade scenario directly!
        let _ = std::fs::remove_file(record_path(&dir, 6));
        let _ = std::fs::remove_file(allocated_batch_floor_path(&dir));
        sched.record = None;
        sched.keygen_after = None;
        seen_jobs.lock().unwrap().clear();
        save_driver_command(
            &pending_sign_path(&dir, 6),
            &cbor2::to_canonical_vec(&p6).unwrap(),
        )
        .unwrap();

        // 2. `P1-2` & `P2-4`: Upgrading with ONLY `beacon-pending-sign-6.cbor` (no floor file yet)
        //    and `active_id = 5`: when epoch rotates `1 -> 2` expiring pending-sign-6, driver MUST
        //    persist floor `6` BEFORE deleting `beacon-pending-sign-6.cbor`, so the very next
        //    `BeaconDeal` allocates `batch_id == 7` (NEVER reusing `6`!).
        workers.insert(
            3,
            make_mock_worker(3, seeds[&3], auth_pks_real[&3], Arc::clone(&seen_jobs)),
        );
        mock_epoch.store(2, std::sync::atomic::Ordering::Relaxed);
        let status_p2 = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 25,
            "next_round_frozen": false,
            "next_round_seeds": 0,
            "vetkd_epoch": 2,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        let _ = sched.step(
            &mut workers,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_p2,
            &mut |_, _| false,
        );
        assert!(
            !pending_sign_path(&dir, 6).exists(),
            "expired/wrong-epoch pending-sign-6 should be removed"
        );
        let dealt_ids: Vec<u64> = seen_jobs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, kind, _)| kind == "Deal")
            .filter_map(|(_, _, id)| *id)
            .collect();
        assert!(
            !dealt_ids.is_empty() && dealt_ids.iter().all(|&id| id == 7),
            "P1-2/P2-4: abandoned batch 6 MUST NOT be reused on upgrade; expected batch_id=7, got {dealt_ids:?}"
        );
        assert_eq!(load_allocated_batch_floor(&dir).unwrap(), 7);
        // `P2-4`: Corrupting `beacon-allocated-batch-id.cbor` MUST fail closed (never reset to 0).
        let saved_floor = std::fs::read(allocated_batch_floor_path(&dir)).unwrap();
        std::fs::write(allocated_batch_floor_path(&dir), b"corrupt-floor").unwrap();
        assert!(load_allocated_batch_floor(&dir).is_err());
        std::fs::write(allocated_batch_floor_path(&dir), saved_floor).unwrap();

        // 3. `P1-3`: Outgoing-epoch round with `next_round_seeds == 1` and `next_round_frozen == false`
        //    MUST defer rotation (`true`) on consecutive checks WITHOUT issuing any `BeaconReveal`!
        seen_jobs.lock().unwrap().clear();
        mock_epoch.store(1, std::sync::atomic::Ordering::Relaxed);
        let status_seeded_open = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 25,
            "next_round_frozen": false,
            "next_round_seeds": 1,
            "vetkd_epoch": 2,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        assert!(sched.poll_outgoing_before_rotation(
            &mut workers,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_seeded_open,
        ));
        assert!(sched.poll_outgoing_before_rotation(
            &mut workers,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_seeded_open,
        ));
        assert!(
            seen_jobs.lock().unwrap().is_empty(),
            "P1-3: must NOT call BeaconReveal before round freezes"
        );

        // 4. `P1-4`: Frozen outgoing round where `< t` reveals arrive: BOTH the failed attempt AND
        //    the immediate retry during 10 s cooldown MUST return `true` (consistent decision,
        //    never flipping between `false` on error and `true` on cooldown)!
        let status_frozen_fail = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 25,
            "next_round_frozen": true,
            "next_round_seeds": 2,
            "frozen_seed_root": hex::encode([0x44u8; 32]),
            "vetkd_epoch": 2,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        let mut workers2: Workers = BTreeMap::from([
            (
                1,
                make_mock_worker(1, seeds[&1], auth_pks_real[&1], Arc::clone(&seen_jobs)),
            ),
            (
                2,
                make_mock_worker(2, seeds[&2], auth_pks_real[&2], Arc::clone(&seen_jobs)),
            ),
            (
                3,
                make_mock_worker(3, seeds[&3], auth_pks_real[&3], Arc::clone(&seen_jobs)),
            ),
        ]);
        let r_try1 = sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_frozen_fail,
        );
        let r_try2 = sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_frozen_fail,
        );
        assert!(
            r_try1,
            "P1-4: failed reveal attempt must defer rotation consistently"
        );
        assert!(
            r_try2,
            "P1-4: cooldown after failed reveal must match attempt 1 (defer rotation)"
        );

        // 5. `P1-2` (same-epoch restart retention!): Driver restart calls
        //    `poll_outgoing_before_rotation` when `active_batch.epoch == vetkd_epoch == 1` while
        //    round 25 is STILL frozen with `next_round_seeds == 2` -> MUST return `false` AND
        //    MUST PRESERVE `beacon-pending-settle-5-25.cbor`!
        let pending_op = PendingSettleOp {
            batch_id: 5,
            round: 25,
            frozen_root: ByteArray::new([0x44; 32]),
            op_cbor: ByteBuf::from(vec![0xA1, 0x01, 0x02]),
        };
        save_driver_command(
            &pending_settle_path(&dir, 5, 25),
            &cbor2::to_canonical_vec(&pending_op).unwrap(),
        )
        .unwrap();
        assert_eq!(
            load_pending_settle(&dir, 5, 25, [0x44; 32]),
            Some(pending_op)
        );
        assert!(load_pending_settle(&dir, 5, 25, [0x99; 32]).is_none());
        let status_same_epoch_frozen = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 25,
            "next_round_frozen": true,
            "next_round_seeds": 2,
            "frozen_seed_root": hex::encode([0x44u8; 32]),
            "vetkd_epoch": 1,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        assert!(!sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_same_epoch_frozen,
        ));
        assert!(
            pending_settle_path(&dir, 5, 25).exists(),
            "P1-2: driver restart on same-epoch frozen round MUST preserve beacon-pending-settle-5-25.cbor"
        );

        // Once L1 clears round 25 (`next_round == 26, next_round_seeds == 0`), stale file is pruned.
        let status_settled = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "next_round": 26,
            "next_round_frozen": false,
            "next_round_seeds": 0,
            "vetkd_epoch": 2,
            "vetkd_threshold": 2,
            "committee": [1, 2, 3],
            "active_batch": {
                "batch_id": 5,
                "epoch": 1,
                "start_round": 1,
                "end_round": 30
            }
        });
        assert!(!sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &status_settled,
        ));
        assert!(!pending_settle_path(&dir, 5, 25).exists());

        // 6. `P2-7`: `collect_beacon_accept_finish` retries ONLY unconfirmed worker 2 after a
        //    transient refusal without re-querying already-confirmed workers 1 and 3!
        let finish_counts: Arc<Mutex<BTreeMap<u32, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let expected_tr = [0xCCu8; 32];
        let finish_params = BeaconBatchParams {
            epoch: 1,
            batch_id: 9,
            start_round: 1,
            count: 4,
            threshold: 2,
            members: vec![1, 2, 3],
        };
        let mut finish_workers: Workers = [1u32, 2, 3]
            .into_iter()
            .map(|id| {
                let counts = Arc::clone(&finish_counts);
                let w = DriverWorker::mock(move |job| match job {
                    Job::BeaconAcceptFinish { batch_id: 9, .. } => {
                        let mut map = counts.lock().unwrap();
                        let n = map.entry(id).or_insert(0);
                        *n += 1;
                        if id == 2 && *n == 1 {
                            Ok(Reply::Refused {
                                reason: "transient fresh head timeout".into(),
                            })
                        } else {
                            Ok(Reply::BeaconAccepted {
                                acceptance_signature: ByteBuf::new(),
                                public_images: Vec::new(),
                                share_root: ByteArray::new([id as u8; 32]),
                                dealer_transcript_root: ByteArray::new(expected_tr),
                            })
                        }
                    }
                    other => Err(format!("unexpected finish job: {:?}", std::mem::discriminant(&other))),
                });
                (id, w)
            })
            .collect();
        let (collected_roots, _, _) = collect_beacon_accept_finish(
            &mut finish_workers,
            &finish_params,
            Some(8),
            expected_tr,
            &mut |_, _| false,
        )
        .unwrap();
        assert_eq!(collected_roots.len(), 3);
        let counts = finish_counts.lock().unwrap();
        assert_eq!(counts[&1], 1);
        assert_eq!(counts[&2], 2);
        assert_eq!(counts[&3], 1);

        // 7. `P1-2`: Lagging validator states (`next_round = 24` OR `next_round = 25` with
        //    `next_round_seeds = 0`) MUST NOT wipe persisted round-25 settlement, and
        //    `prune_pending_settles_before` must keep `>= round` while deleting `< round`.
        let pending_24 = PendingSettleOp {
            batch_id: 5,
            round: 24,
            frozen_root: ByteArray::new([0x43; 32]),
            op_cbor: ByteBuf::from(vec![0xA1, 0x01, 0x01]),
        };
        let pending_25 = PendingSettleOp {
            batch_id: 5,
            round: 25,
            frozen_root: ByteArray::new([0x44; 32]),
            op_cbor: ByteBuf::from(vec![0xA1, 0x01, 0x02]),
        };
        let pending_26 = PendingSettleOp {
            batch_id: 5,
            round: 26,
            frozen_root: ByteArray::new([0x45; 32]),
            op_cbor: ByteBuf::from(vec![0xA1, 0x01, 0x03]),
        };
        for p in [&pending_24, &pending_25, &pending_26] {
            save_driver_command(
                &pending_settle_path(&dir, p.batch_id, p.round),
                &cbor2::to_canonical_vec(p).unwrap(),
            )
            .unwrap();
        }
        let lagging_r24 = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "latest_round": 23,
            "next_round": 24,
            "next_round_frozen": false,
            "next_round_seeds": 0,
            "vetkd_epoch": 1,
            "active_batch": { "batch_id": 5, "epoch": 1, "start_round": 1, "end_round": 30 }
        });
        assert!(!sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &lagging_r24,
        ));
        assert!(
            pending_settle_path(&dir, 5, 25).exists(),
            "P1-2: lagging validator reporting round 24 MUST NOT delete persisted round 25"
        );
        let lagging_r25_no_seeds = serde_json::json!({
            "chain_id": "test-chain",
            "strong_beacon_enabled": true,
            "latest_round": 24,
            "next_round": 25,
            "next_round_frozen": false,
            "next_round_seeds": 0,
            "vetkd_epoch": 1,
            "active_batch": { "batch_id": 5, "epoch": 1, "start_round": 1, "end_round": 30 }
        });
        assert!(!sched.poll_outgoing_before_rotation(
            &mut workers2,
            "127.0.0.1:1",
            "/rpc/beacon/op",
            &dir,
            "test-chain",
            &lagging_r25_no_seeds,
        ));
        assert!(
            !pending_settle_path(&dir, 5, 24).exists(),
            "round 24 <= latest_round(24) should be pruned"
        );
        assert!(
            pending_settle_path(&dir, 5, 25).exists(),
            "P1-2: validator reporting round 25 with 0 seeds MUST NOT delete persisted round 25"
        );
        // Settling round 25 prunes strictly `< 25` and keeps both 25 and 26.
        save_driver_command(
            &pending_settle_path(&dir, 5, 24),
            &cbor2::to_canonical_vec(&pending_24).unwrap(),
        )
        .unwrap();
        prune_pending_settles_before(&dir, 25);
        assert!(!pending_settle_path(&dir, 5, 24).exists());
        assert!(pending_settle_path(&dir, 5, 25).exists());
        assert!(pending_settle_path(&dir, 5, 26).exists());
        // Once L1 finalizes round 25 (`latest_round = 25, next_round = 26`), round 25 IS pruned.
        prune_obsolete_pending_settles(&dir, &status_settled);
        assert!(!pending_settle_path(&dir, 5, 25).exists());
        assert!(pending_settle_path(&dir, 5, 26).exists());

        // 8. `P1-3`: In a 2-of-3 batch where workers 1 & 2 return valid signatures, an extra
        //    unverifiable signature from worker 3 (whose `BeaconIdentity` failed so `auth_pks`
        //    lacks 3, OR whose signature is corrupted) MUST NOT poison the valid threshold batch!
        {
            let p8 = mk_real_pending(8, 1, 20, 4);
            let mut sched_p13 = Scheduler::default();
            let mut w_p13: Workers = BTreeMap::from([
                (
                    1,
                    make_mock_worker(1, seeds[&1], auth_pks_real[&1], Arc::clone(&seen_jobs)),
                ),
                (
                    2,
                    make_mock_worker(2, seeds[&2], auth_pks_real[&2], Arc::clone(&seen_jobs)),
                ),
                (
                    3,
                    DriverWorker::mock({
                        let s3 = seeds[&3];
                        move |job| match job {
                            Job::BeaconIdentity => Ok(Reply::Refused {
                                reason: "transient identity failure".into(),
                            }),
                            Job::BeaconSign {
                                beacon_manifest, ..
                            } => Ok(Reply::BeaconSigned {
                                batch_signature: sign_beacon_batch_manifest(
                                    "test-chain",
                                    &beacon_manifest,
                                    &s3,
                                )
                                .unwrap(),
                            }),
                            other => Err(format!(
                                "unexpected job: {:?}",
                                std::mem::discriminant(&other)
                            )),
                        }
                    }),
                ),
            ]);
            // Pre-populate ONLY workers 1 & 2's auth_pks? Test WITHOUT pre-populating too!
            sched_p13
                .finish_signing_pending(&mut w_p13, &dir, "test-chain", p8.clone())
                .unwrap();
            let rec8 = load_record(&dir, 8).expect("P1-3: batch 8 must succeed despite member 3 missing auth_pk");
            assert_eq!(rec8.committee_signatures.len(), 2);
            assert!(rec8.committee_signatures.contains_key(&1));
            assert!(rec8.committee_signatures.contains_key(&2));
            verify_beacon_batch_record("test-chain", &rec8, &auth_pks_real).unwrap();

            // Also verify corrupted signature from member 3 with known auth_pk does not poison batch 9.
            let p9 = mk_real_pending(9, 1, 20, 4);
            let mut sched_bad_sig = Scheduler::default();
            sched_bad_sig.auth_pks = auth_pks_real.clone();
            let mut w_bad_sig: Workers = BTreeMap::from([
                (
                    1,
                    make_mock_worker(1, seeds[&1], auth_pks_real[&1], Arc::clone(&seen_jobs)),
                ),
                (
                    2,
                    make_mock_worker(2, seeds[&2], auth_pks_real[&2], Arc::clone(&seen_jobs)),
                ),
                (
                    3,
                    DriverWorker::mock(|job| match job {
                        Job::BeaconSign { .. } => Ok(Reply::BeaconSigned {
                            batch_signature: ByteBuf::from(vec![0xFF; rta_core::ring::SIG_BYTES]),
                        }),
                        other => Err(format!(
                            "unexpected job: {:?}",
                            std::mem::discriminant(&other)
                        )),
                    }),
                ),
            ]);
            sched_bad_sig
                .finish_signing_pending(&mut w_bad_sig, &dir, "test-chain", p9)
                .unwrap();
            let rec9 = load_record(&dir, 9).expect("P1-3: corrupted extra signature must be dropped");
            assert_eq!(rec9.committee_signatures.len(), 2);
            verify_beacon_batch_record("test-chain", &rec9, &auth_pks_real).unwrap();
        }

        // 9. `P2-7`: Worker 3 disconnects during `BeaconAcceptFinish` after persisting to disk;
        //    reconnect callback respawns worker 3 and retries ONLY worker 3 with `finish_params`,
        //    leaving already-confirmed workers 1 & 2 at exactly 1 request each!
        {
            let counts_dc: Arc<Mutex<BTreeMap<u32, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
            let saw_params_on_reconnect = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut dc_workers: Workers = [1u32, 2, 3]
                .into_iter()
                .map(|id| {
                    let counts = Arc::clone(&counts_dc);
                    let w = DriverWorker::mock(move |job| match job {
                        Job::BeaconAcceptFinish { batch_id: 9, .. } => {
                            *counts.lock().unwrap().entry(id).or_insert(0) += 1;
                            if id == 3 {
                                // Simulate abrupt pipe disconnect right after writing disk.
                                Err("worker 3 pipe dropped after disk persist".into())
                            } else {
                                Ok(Reply::BeaconAccepted {
                                    acceptance_signature: ByteBuf::new(),
                                    public_images: Vec::new(),
                                    share_root: ByteArray::new([id as u8; 32]),
                                    dealer_transcript_root: ByteArray::new(expected_tr),
                                })
                            }
                        }
                        other => Err(format!(
                            "unexpected job: {:?}",
                            std::mem::discriminant(&other)
                        )),
                    });
                    (id, w)
                })
                .collect();
            let counts_rc = Arc::clone(&counts_dc);
            let saw_rc = Arc::clone(&saw_params_on_reconnect);
            let mut reconnect = |w: &mut Workers, id: u32| -> bool {
                if id != 3 {
                    return false;
                }
                let counts = Arc::clone(&counts_rc);
                let saw = Arc::clone(&saw_rc);
                w.insert(
                    3,
                    DriverWorker::mock(move |job| match job {
                        Job::BeaconAcceptFinish {
                            batch_id: 9,
                            finish_params,
                            ..
                        } => {
                            *counts.lock().unwrap().entry(3).or_insert(0) += 1;
                            if finish_params.is_some() {
                                saw.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            Ok(Reply::BeaconAccepted {
                                acceptance_signature: ByteBuf::new(),
                                public_images: Vec::new(),
                                share_root: ByteArray::new([3u8; 32]),
                                dealer_transcript_root: ByteArray::new(expected_tr),
                            })
                        }
                        other => Err(format!(
                            "unexpected job on reconnected worker 3: {:?}",
                            std::mem::discriminant(&other)
                        )),
                    }),
                );
                true
            };
            let (roots_dc, _, _) = collect_beacon_accept_finish(
                &mut dc_workers,
                &finish_params,
                Some(8),
                expected_tr,
                &mut reconnect,
            )
            .unwrap();
            assert_eq!(roots_dc.len(), 3);
            assert!(
                saw_params_on_reconnect.load(std::sync::atomic::Ordering::SeqCst),
                "P2-7: reconnected worker 3 must receive finish_params to recover receipt from disk"
            );
            let map = counts_dc.lock().unwrap();
            assert_eq!(map[&1], 1);
            assert_eq!(map[&2], 1);
            assert_eq!(map[&3], 2);
        }

        // 10. `P2-8`: When 2-of-3 valid signatures are already collected and member 3 stalls by
        //     400 ms, `finish_signing_pending` MUST return early (< 200 ms) AND a subsequent job
        //     on worker 3 must cleanly discard its late stale reply without desyncing or killing it!
        {
            let p10 = mk_real_pending(10, 1, 20, 4);
            let mut sched_fast = Scheduler::default();
            sched_fast.auth_pks = auth_pks_real.clone();
            let pk3 = auth_pks_real[&3];
            let s3 = seeds[&3];
            let mut w_fast: Workers = BTreeMap::from([
                (
                    1,
                    make_mock_worker(1, seeds[&1], auth_pks_real[&1], Arc::clone(&seen_jobs)),
                ),
                (
                    2,
                    make_mock_worker(2, seeds[&2], auth_pks_real[&2], Arc::clone(&seen_jobs)),
                ),
                (
                    3,
                    DriverWorker::mock(move |job| match job {
                        Job::BeaconSign {
                            beacon_manifest, ..
                        } => {
                            std::thread::sleep(Duration::from_millis(400));
                            Ok(Reply::BeaconSigned {
                                batch_signature: sign_beacon_batch_manifest(
                                    "test-chain",
                                    &beacon_manifest,
                                    &s3,
                                )
                                .unwrap(),
                            })
                        }
                        Job::BeaconIdentity => Ok(Reply::BeaconIdentity {
                            epoch: 1,
                            auth_pk: ByteArray::new(pk3),
                            kem_ek: ByteBuf::from(vec![3u8; 1184]),
                        }),
                        other => Err(format!(
                            "unexpected job on slow worker 3: {:?}",
                            std::mem::discriminant(&other)
                        )),
                    }),
                ),
            ]);
            let t0 = Instant::now();
            sched_fast
                .finish_signing_pending(&mut w_fast, &dir, "test-chain", p10)
                .unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(250),
                "P2-8: driver must return early once threshold valid signatures arrive, took {elapsed:?}"
            );
            assert!(
                w_fast.contains_key(&3),
                "P2-8: mildly slow worker 3 must remain connected with stale_replies tracking"
            );
            // Send a follow-up `Job::BeaconIdentity` to worker 3: the stale late `BeaconSigned`
            // reply MUST be drained/discarded and the fresh `BeaconIdentity` returned cleanly!
            let follow = exchange_each(
                &mut w_fast,
                &[(3, Job::BeaconIdentity)],
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            assert!(follow.failed.is_empty());
            assert!(matches!(
                follow.replies.as_slice(),
                [(3, Reply::BeaconIdentity { auth_pk, .. })] if **auth_pk == pk3
            ));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
