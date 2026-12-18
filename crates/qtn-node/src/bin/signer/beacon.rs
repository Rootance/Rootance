//! `qtn-signer --driver` ephemeral `StrongBeacon` scheduler (`Phase 4A`).
//!
//! Keeps one committee-signed `BeaconPkBatchRecord` ahead of the chain: every local vetKD worker
//! deals with its own randomness (`Job::BeaconDeal`), the driver only relays the sealed shares
//! (`Job::BeaconAccept`), sums the public contributions into the round keys, and collects every
//! member's manifest signature (`Job::BeaconSign`). Once the validator reports the next round
//! frozen with at least one seed, the driver collects reveals (`Job::BeaconReveal`), reconstructs
//! `(s_r, e_r)` and submits `SettleEphemeralBeaconRound`. Both ops go to `POST /rpc/beacon/op`.

use super::*;
use qtn_core::beacon_pke::{
    assemble_beacon_round_pks, beacon_batch_manifest_with_transcript,
    compute_beacon_dealer_transcript_root, reconstruct_beacon_round_secret,
    verify_beacon_batch_record, BeaconBatchParams, BeaconPkBatchRecord,
    BEACON_DEALER_CHUNK_ROUNDS, BEACON_DEALER_MASK_COUNT, BEACON_PKE_VEC_PACKED_BYTES,
};
use qtn_core::system_ops::SystemOp;
use serde_bytes::ByteBuf;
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
    let per_member_sealed = (count + masks) * pair_bytes + 1_280;
    let all_sealed = n * per_member_sealed;
    let pk_contribs = count * (vec_bytes + 16);
    let num_chunks = count.div_ceil(BEACON_DEALER_CHUNK_ROUNDS as u64);
    let proof_bytes = n * 48
        + masks * (vec_bytes + 16)
        + masks * (t - 1) * (pair_bytes + 16)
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

#[derive(Default)]
pub(super) struct Scheduler {
    /// Latest batch this driver dealt (registered or still waiting for a round boundary).
    record: Option<BeaconPkBatchRecord>,
    auth_pks: BTreeMap<u32, [u8; qtn_core::ring::PK_BYTES]>,
    keygen_after: Option<Instant>,
    register_after: Option<Instant>,
    pruned_before: Option<u64>,
    settle_after: BTreeMap<u64, Instant>,
    /// Bounded grace deadline per outgoing `(batch_id, round)` while waiting for a just-submitted
    /// `SettleEphemeralBeaconRound` to finalize before rotating/erasing outgoing epoch keys (`P1-4`).
    outgoing_settle_until: Option<((u64, u64), Instant)>,
}

/// Durable pre-signature checkpoint persisted BEFORE issuing the first `Job::BeaconSign` (`P1-3`),
/// allowing a restarted driver to resume signature collection for the exact same manifest without
/// re-dealing a conflicting transcript that already-signed workers would refuse to overwrite.
#[derive(Clone, Debug, PartialEq, Eq, cbor2::Cbor)]
struct PendingSignBatch {
    #[cbor(key = 1)]
    params: BeaconBatchParams,
    #[cbor(key = 2)]
    manifest: qtn_core::beacon_pke::BeaconPkBatchManifest,
    #[cbor(key = 3)]
    round_pks: Vec<ByteBuf>,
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

fn refusal(id: u32, reply: Reply) -> String {
    match reply {
        Reply::Refused { reason } => format!("worker {id} refused: {reason}"),
        _ => format!("worker {id} sent an unexpected reply"),
    }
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

fn next_batch_start_round(
    active_id: Option<u64>,
    next_round: u64,
    next_round_seeds: u64,
    next_round_frozen: bool,
) -> u64 {
    if active_id.is_none() && next_round_seeds == 0 && !next_round_frozen {
        next_round
    } else {
        next_round.saturating_add(1)
    }
}

impl Scheduler {
    /// Both accept and reveal workers authenticate the active batch at a finalized head.
    fn prune_verified_batch(&mut self, dir: &Path, active: Option<u64>) {
        if let Some(id) = active.filter(|id| self.pruned_before.is_none_or(|prior| *id > prior)) {
            match prune_records(dir, id) {
                Ok(()) => self.pruned_before = Some(id),
                Err(e) => eprintln!("[driver] pruning historical beacon records: {e}"),
            }
        }
    }

    /// `P1-4`: Attempts to settle any currently frozen StrongBeacon round BEFORE `ReconcileRotation`
    /// rotates/erases outgoing epoch keys (never initiates new batch keygen/dealing).
    ///
    /// Returns `true` only when an outgoing-epoch frozen round (`active_batch.epoch != vetkd_epoch`)
    /// has a live settlement submission within a bounded 15-second grace window so `qtn-signer`
    /// avoids erasing outgoing epoch shares right before the frozen round finalizes.
    pub(super) fn poll_settle_frozen_before_rotation(
        &mut self,
        workers: &mut Workers,
        upstream: &str,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
    ) -> bool {
        let Ok((200, _, _, body)) = forward_http_once(
            upstream,
            "GET",
            "/rpc/beacon/status",
            "",
            &[],
            Duration::from_secs(5),
        ) else {
            return false;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return false;
        };
        if v["chain_id"].as_str() != Some(chain) || v["strong_beacon_enabled"] != true {
            return false;
        }
        let Some(next_round) = v["next_round"].as_u64() else {
            return false;
        };
        let active = &v["active_batch"];
        let Some(batch_id) = should_attempt_frozen_round_settle(
            active,
            next_round,
            v["next_round_frozen"] == true,
            v["next_round_seeds"].as_u64().unwrap_or(0),
        ) else {
            self.outgoing_settle_until = None;
            return false;
        };
        let outgoing_epoch = active["epoch"].as_u64().is_some_and(|active_ep| {
            v["vetkd_epoch"]
                .as_u64()
                .is_some_and(|cur_ep| active_ep != cur_ep)
        });
        let Some(root_hex) = v["frozen_seed_root"].as_str() else {
            return false;
        };
        let mut root = [0u8; 32];
        if hex::decode_to_slice(root_hex, &mut root).is_err() {
            return false;
        }
        if self.record.is_none() {
            self.record = latest_record(dir);
        }
        let now = Instant::now();
        let already_in_grace = self
            .outgoing_settle_until
            .is_some_and(|(key, until)| key == (batch_id, next_round) && until > now);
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
            Ok(()) => {
                if !outgoing_epoch {
                    return false;
                }
                if !already_in_grace {
                    let started_new = self
                        .outgoing_settle_until
                        .is_none_or(|(key, _)| key != (batch_id, next_round));
                    if started_new {
                        self.outgoing_settle_until =
                            Some(((batch_id, next_round), now + Duration::from_secs(15)));
                        return true;
                    }
                    return false;
                }
                true
            }
            Err(err) => {
                eprintln!(
                    "[driver] pre-rotation beacon round {next_round} settle attempt deferred: {err}"
                );
                false
            }
        }
    }

    pub(super) fn poll(
        &mut self,
        workers: &mut Workers,
        upstream: &str,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
    ) {
        let Ok((200, _, _, body)) = forward_http_once(
            upstream,
            "GET",
            "/rpc/beacon/status",
            "",
            &[],
            Duration::from_secs(5),
        ) else {
            return;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&body) else {
            return;
        };
        if v["chain_id"].as_str() != Some(chain) || v["strong_beacon_enabled"] != true {
            return;
        }
        if let Err(e) = self.step(workers, submit_target, submit_path, dir, chain, &v) {
            eprintln!("[driver] beacon: {e}");
        }
    }

    fn step(
        &mut self,
        workers: &mut Workers,
        submit_target: &str,
        submit_path: &str,
        dir: &Path,
        chain: &str,
        v: &Value,
    ) -> Result<(), String> {
        let next_round = v["next_round"].as_u64().ok_or("malformed beacon status")?;
        let vetkd_epoch = v["vetkd_epoch"].as_u64();
        let active = &v["active_batch"];
        let active_id = active["batch_id"].as_u64();
        if self.record.is_none() {
            self.record = latest_record(dir);
        }
        if let Some(id) = should_attempt_frozen_round_settle(
            active,
            next_round,
            v["next_round_frozen"] == true,
            v["next_round_seeds"].as_u64().unwrap_or(0),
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
        }
        let pending = pending_record_eligible(self.record.as_ref(), active_id, next_round, vetkd_epoch);
        if pending {
            if self.register_after.is_none_or(|t| t <= Instant::now()) {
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
        } else if let Some(staged) = load_latest_pending_sign(dir) {
            // `P1-3`: Resume signature collection for a batch that crashed after workers accepted
            // shares and before all `Job::BeaconSign` replies were saved into `beacon-batch-*.cbor`.
            if pending_sign_eligible(&staged, active_id, next_round, vetkd_epoch)
                && staged.params.members.iter().all(|id| workers.contains_key(id))
            {
                if self.keygen_after.is_none_or(|t| t <= Instant::now()) {
                    self.keygen_after = Some(Instant::now() + Duration::from_secs(15));
                    let _ = self.identities(workers, &staged.params.members)?;
                    self.finish_signing_pending(workers, dir, chain, staged)?;
                    self.register_after = None;
                }
            } else {
                remove_pending_sign(dir, staged.manifest.batch_id);
            }
        } else if (active["end_round"].as_u64().unwrap_or(0)
            <= next_round.saturating_add(LOW_WATER_ROUNDS)
            || vetkd_epoch.is_some_and(|ep| {
                active["epoch"]
                    .as_u64()
                    .is_some_and(|active_ep| active_ep != ep)
            }))
            && self.keygen_after.is_none_or(|t| t <= Instant::now())
        {
            self.keygen_after = Some(Instant::now() + Duration::from_secs(60));
            let floor = active_id
                .unwrap_or(0)
                .max(self.record.as_ref().map_or(0, |r| r.manifest.batch_id));
            self.keygen(workers, dir, chain, v, next_round, active_id, floor)?;
            self.register_after = None;
        }
        Ok(())
    }

    fn identities(
        &mut self,
        workers: &mut Workers,
        members: &[u32],
    ) -> Result<BTreeMap<u32, ByteBuf>, String> {
        let mut recipients = BTreeMap::new();
        for (id, reply) in exchange(workers, members, &Job::BeaconIdentity)? {
            let Reply::BeaconIdentity { auth_pk, kem_ek } = reply else {
                return Err(refusal(id, reply));
            };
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
        active_id: Option<u64>,
        floor_batch_id: u64,
    ) -> Result<(), String> {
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
        if (members.len() as u32) < threshold {
            return Err(format!(
                "{} local committee workers cannot cover threshold {threshold}",
                members.len()
            ));
        }
        // On cold start (`active_batch == None`, no seeds yet, round still open), start at
        // `next_round` directly so round 1 is covered immediately with 0 MP12 derivations.
        let start_round = next_batch_start_round(
            active_id,
            next_round,
            v["next_round_seeds"].as_u64().unwrap_or(0),
            v["next_round_frozen"] == true,
        );
        let params = BeaconBatchParams {
            batch_id: floor_batch_id.checked_add(1).ok_or("batch id overflow")?,
            epoch,
            start_round,
            count: select_beacon_batch_rounds(members.len(), threshold),
            threshold,
            members: members.clone(),
        };
        params.validate()?;
        let recipients = self.identities(workers, &members)?;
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
        let finish_job = Job::BeaconAcceptFinish {
            batch_id: params.batch_id,
        };
        let mut roots = BTreeMap::new();
        for (id, reply) in exchange(workers, &members, &finish_job)? {
            let Reply::BeaconAccepted {
                share_root,
                dealer_transcript_root,
            } = reply
            else {
                return Err(refusal(id, reply));
            };
            if *dealer_transcript_root != expected_transcript_root {
                return Err(format!(
                    "worker {id} dealer transcript root mismatch against coordinator"
                ));
            }
            roots.insert(id, share_root);
        }
        let (pks, batch_pk_root, _) = assemble_beacon_round_pks(&params, &contributions)?;
        self.prune_verified_batch(dir, active_id);
        let manifest = beacon_batch_manifest_with_transcript(
            &params,
            batch_pk_root,
            roots,
            Some(expected_transcript_root),
        )?;
        let pending = PendingSignBatch {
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

    fn finish_signing_pending(
        &mut self,
        workers: &mut Workers,
        dir: &Path,
        chain: &str,
        pending: PendingSignBatch,
    ) -> Result<(), String> {
        let members = pending.params.members.clone();
        let batch_id = pending.manifest.batch_id;
        let sign = Job::BeaconSign {
            params: pending.params,
            contributions: BTreeMap::new(),
            beacon_manifest: pending.manifest.clone(),
        };
        let mut committee_signatures = BTreeMap::new();
        for (id, reply) in exchange(workers, &members, &sign)? {
            let Reply::BeaconSigned { batch_signature } = reply else {
                return Err(refusal(id, reply));
            };
            committee_signatures.insert(id, batch_signature);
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
            "[driver] beacon batch {} dealt by {} workers for rounds {}..{}",
            batch_id,
            members.len(),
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
    ) -> Result<(), String> {
        if self
            .settle_after
            .get(&round)
            .is_some_and(|t| *t > Instant::now())
        {
            return Ok(());
        }
        self.settle_after.retain(|r, _| r.saturating_add(8) > round);
        self.settle_after
            .insert(round, Instant::now() + Duration::from_secs(10));
        let record = match &self.record {
            Some(r) if r.manifest.batch_id == batch_id => r.clone(),
            _ => load_record(dir, batch_id)
                .ok_or_else(|| format!("no local record of beacon batch {batch_id}"))?,
        };
        let members: Vec<u32> = record
            .manifest
            .member_share_roots
            .keys()
            .copied()
            .filter(|id| workers.contains_key(id))
            .collect();
        if members.iter().any(|id| !self.auth_pks.contains_key(id)) {
            self.identities(workers, &members)?;
        }
        let requests: Vec<(u32, Job)> = members
            .iter()
            .map(|&id| {
                (
                    id,
                    Job::BeaconReveal {
                        batch_id,
                        round,
                        frozen_root,
                    },
                )
            })
            .collect();
        // A holder can try four eight-second finalized-head challenges before opening its share.
        let revealed = exchange_each(workers, &requests, Instant::now() + Duration::from_secs(40))?;
        let reveals: Vec<_> = revealed
            .replies
            .into_iter()
            .filter_map(|(_, reply)| match reply {
                Reply::BeaconRevealed { share } => Some(share),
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
        post_op(
            submit_target,
            submit_path,
            &SystemOp::SettleEphemeralBeaconRound {
                round,
                height: 0,
                timestamp_unix_ms: 0,
                pk,
                pk_proof,
                sk_s_packed: ByteBuf::from(sk.pack_s()),
                sk_e_packed: ByteBuf::from(sk.pack_e()),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::beacon_pke::BeaconPkBatchManifest;
    use serde_bytes::ByteArray;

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
    fn cold_start_covers_round_one_and_epoch_rotation_invalidates_pending_batch() {
        assert_eq!(next_batch_start_round(None, 1, 0, false), 1);
        assert_eq!(next_batch_start_round(None, 1, 1, false), 2);
        assert_eq!(next_batch_start_round(None, 1, 0, true), 2);
        assert_eq!(next_batch_start_round(Some(1), 49, 0, false), 50);

        let rec = BeaconPkBatchRecord {
            manifest: BeaconPkBatchManifest {
                batch_id: 2,
                epoch: 1,
                start_round: 49,
                end_round: 113,
                threshold: 2,
                batch_pk_root: ByteArray::new([0u8; 32]),
                member_share_roots: BTreeMap::new(),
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
        use qtn_core::beacon_pke::{BeaconDealerProof, BeaconShortnessChunkProof};
        use qtn_node::worker_rpc::{read_frame, write_frame, MAX_JOB};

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
            let per_member_sealed_len =
                (count as usize + BEACON_DEALER_MASK_COUNT) * pair_bytes + 1088 + 12 + 16;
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
            let dealer_proof = BeaconDealerProof {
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
                pk_contributions,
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
            let manifest = beacon_batch_manifest_with_transcript(
                &params,
                [0xAA; 32],
                roots,
                Some([0xBB; 32]),
            )
            .unwrap();
            let sign = Job::BeaconSign {
                params,
                contributions: BTreeMap::new(),
                beacon_manifest: manifest,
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
}
