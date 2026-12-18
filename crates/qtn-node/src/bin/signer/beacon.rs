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
    assemble_beacon_round_pks, beacon_batch_manifest, reconstruct_beacon_round_secret,
    verify_beacon_batch_record, BeaconBatchParams, BeaconPkBatchRecord,
    BEACON_PKE_VEC_PACKED_BYTES,
};
use qtn_core::system_ops::SystemOp;
use serde_bytes::ByteBuf;
use serde_json::Value;
use std::path::Path;

/// Rounds per generated batch (`~64 min` at one round per minute).
const BATCH_ROUNDS: u64 = 64;
/// Deal the next batch once the active one covers this few rounds ahead.
const LOW_WATER_ROUNDS: u64 = 16;
/// Keep every worker frame (sealed shares for all members) well below `MAX_JOB`.
const MAX_DEALING_FRAME_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Scheduler {
    /// Latest batch this driver dealt (registered or still waiting for a round boundary).
    record: Option<BeaconPkBatchRecord>,
    auth_pks: BTreeMap<u32, [u8; qtn_core::ring::PK_BYTES]>,
    keygen_after: Option<Instant>,
    register_after: Option<Instant>,
    pruned_before: Option<u64>,
    settle_after: BTreeMap<u64, Instant>,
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
        let id = name
            .to_str()
            .and_then(|n| n.strip_prefix("beacon-batch-"))
            .and_then(|n| n.strip_suffix(".cbor"))
            .and_then(|s| s.parse::<u64>().ok());
        if id.is_some_and(|id| id < active) {
            std::fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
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
        if let (Some(id), Some(start), Some(end)) = (
            active_id,
            active["start_round"].as_u64(),
            active["end_round"].as_u64(),
        ) {
            let epoch_matches =
                vetkd_epoch.is_none_or(|ep| active["epoch"].as_u64().is_none_or(|a_ep| a_ep == ep));
            if epoch_matches
                && v["next_round_frozen"] == true
                && v["next_round_seeds"].as_u64().unwrap_or(0) > 0
                && (start..end).contains(&next_round)
            {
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
        let per_round = members.len() as u64 * 2 * BEACON_PKE_VEC_PACKED_BYTES as u64
            + BEACON_PKE_VEC_PACKED_BYTES as u64;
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
            count: BATCH_ROUNDS.min(MAX_DEALING_FRAME_BYTES / per_round).max(1),
            threshold,
            members: members.clone(),
        };
        params.validate()?;
        let recipients = self.identities(workers, &members)?;
        let mut contributions = BTreeMap::new();
        let mut dealer_outputs = BTreeMap::new();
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
            } = reply
            else {
                return Err(refusal(dealer, reply));
            };
            dealer_outputs.insert(dealer, (pk_contributions.clone(), dealer_proof));
            contributions.insert(dealer, pk_contributions);
            for (id, share) in sealed {
                to_member.entry(id).or_default().insert(dealer, share);
            }
        }
        let requests: Vec<(u32, Job)> = members
            .iter()
            .map(|&id| {
                let sealed = to_member.remove(&id).unwrap_or_default();
                (
                    id,
                    Job::BeaconAccept {
                        params: params.clone(),
                        sealed,
                        active_batch_id: active_id,
                        dealer_outputs: dealer_outputs.clone(),
                    },
                )
            })
            .collect();
        let accepted = exchange_each(workers, &requests, Instant::now() + Duration::from_secs(60))?;
        if let Some(id) = accepted.failed.first() {
            return Err(format!("worker {id} did not accept its beacon shares"));
        }
        let mut roots = BTreeMap::new();
        for (id, reply) in accepted.replies {
            let Reply::BeaconAccepted { share_root } = reply else {
                return Err(refusal(id, reply));
            };
            roots.insert(id, share_root);
        }
        let (pks, batch_pk_root, _) = assemble_beacon_round_pks(&params, &contributions)?;
        self.prune_verified_batch(dir, active_id);
        let manifest = beacon_batch_manifest(&params, batch_pk_root, roots)?;
        let sign = Job::BeaconSign {
            params: params.clone(),
            contributions,
            beacon_manifest: manifest.clone(),
        };
        let mut committee_signatures = BTreeMap::new();
        for (id, reply) in exchange(workers, &members, &sign)? {
            let Reply::BeaconSigned { batch_signature } = reply else {
                return Err(refusal(id, reply));
            };
            committee_signatures.insert(id, batch_signature);
        }
        let record = BeaconPkBatchRecord {
            manifest,
            committee_signatures,
            round_pks: pks.into_iter().map(|pk| pk.pk_packed).collect(),
        };
        verify_beacon_batch_record(chain, &record, &self.auth_pks)?;
        let raw = cbor2::to_canonical_vec(&record).map_err(|e| e.to_string())?;
        save_driver_command(&record_path(dir, params.batch_id), &raw)?;
        eprintln!(
            "[driver] beacon batch {} dealt by {} workers for rounds {}..{}",
            params.batch_id,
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
            },
            committee_signatures: BTreeMap::new(),
            round_pks: Vec::new(),
        };
        assert!(pending_record_eligible(Some(&rec), Some(1), 49, Some(1)));
        // Committee rotated from epoch 1 -> 2: stale epoch-1 batch must NOT block new keygen!
        assert!(!pending_record_eligible(Some(&rec), Some(1), 49, Some(2)));
    }
}
