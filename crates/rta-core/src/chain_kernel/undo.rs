//! Recovery of ledger changes made before transaction staging.

use super::*;

/// Zero-clone key-level undo log for [`Chain::settle_gateway_operation`] and
/// [`Chain::apply_system_ops_atomic`]: captures ONLY the pre-images of keys referenced
/// by `ops`, plus dual-track MTC log sizes (`O(|ops|)` instead of full-table `.clone()`).
pub(super) struct LedgerUndo {
    stake_header: StakeHeader,
    reward_carries: (u64, u64),
    stake_keys: BTreeMap<StakeKey, Option<StakeRow>>,
    accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    cert_records: BTreeMap<Hash256, Option<CtCertRecord>>,
    revocation_dates: BTreeMap<Hash256, Option<String>>,
    cert_owners: BTreeMap<Vec<u8>, Option<AccountId>>,
    identities: BTreeMap<String, Option<IdentityRegistration>>,
    beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    tkd_masters: BTreeMap<Hash256, Option<TkdMasterRecord>>,
    tkd_directory: Option<TkdDirectorySummary>,
    tkd_committee_epoch: Option<(bool, Option<CommitteeEpochState>)>,
    tkd_epoch_capacity: Option<BTreeMap<u64, u64>>,
    active_beacon_batch_id: Option<u64>,
    latest_strong_beacon: Hash256,
    latest_strong_beacon_round: u64,
    active_beacon_round_start_height: u64,
    active_beacon_round_start_slot: u64,
    cert_counts: (u64, u64, u64),
    prev_mtc_logs_full: Option<crate::mtc_plants::tiled_log::MtcDualTrackTiledStore>,
    mtc_undo: Option<crate::mtc_plants::tiled_log::MtcDualTrackUndo>,
    gas_rate: GasRateState,
    emission_ema: EmissionEmaState,
    totals: [u64; 7],
    pending_system_ops: Vec<SystemOp>,
}

impl LedgerUndo {
    pub(super) fn capture(c: &Chain, ops: &[SystemOp]) -> Self {
        let mut accounts = BTreeMap::new();
        let mut cert_records = BTreeMap::new();
        let mut revocation_dates = BTreeMap::new();
        let mut cert_owners = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut beacon_buffer = BTreeMap::new();
        let mut beacon_entries = BTreeMap::new();
        let mut tkd_masters = BTreeMap::new();
        let mut save_acct = |id: AccountId| {
            accounts
                .entry(id)
                .or_insert_with(|| c.accounts.get(&id).cloned());
        };
        fn save_cert_key_into(
            c: &Chain,
            cert_records: &mut BTreeMap<Hash256, Option<CtCertRecord>>,
            revocation_dates: &mut BTreeMap<Hash256, Option<String>>,
            k: Hash256,
        ) {
            cert_records
                .entry(k)
                .or_insert_with(|| c.cert_registry.records.get(&k).cloned());
            revocation_dates
                .entry(k)
                .or_insert_with(|| c.cert_registry.revocation_dates.get(&k).cloned());
        }
        let mut save_owner = |s: &[u8]| {
            cert_owners
                .entry(s.to_vec())
                .or_insert_with(|| c.cert_owners.get(s).copied());
        };

        let mut touch_mtc_a = false;
        let mut touch_mtc_b = false;
        let mut touch_mtc_lifecycle = false;
        let mut touch_legacy_tkd_pool = false;
        for op in ops {
            match op {
                SystemOp::Threshold { .. }
                | SystemOp::EnqueueGatewayOrder { .. }
                | SystemOp::SubmitTkdDisputeProof { .. } => {}
                SystemOp::FaucetCredit { account, .. }
                | SystemOp::RegisterAccount { account, .. }
                | SystemOp::SeedSponsorAccount { account, .. }
                | SystemOp::RotateCredential { account, .. } => {
                    save_acct(*account);
                }
                SystemOp::MintGasByBurn {
                    payer, recipient, ..
                } => {
                    save_acct(*payer);
                    save_acct(*recipient);
                }
                SystemOp::UpsertCertRecord {
                    record_key, record, ..
                } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    save_owner(&record.serial_bytes);
                }
                SystemOp::AppendMtcLogEntry {
                    track,
                    record_key,
                    record,
                    expected_log_number,
                    expected_index,
                    ..
                } => {
                    match track {
                        MtcCaTrack::TrackAPublicWebPki => touch_mtc_a = true,
                        MtcCaTrack::TrackBSovereignAgent => touch_mtc_b = true,
                    }
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    save_owner(&record.serial_bytes);
                    if let Ok(su) =
                        crate::mtc_plants::encode_mtc_serial(*expected_log_number, *expected_index)
                    {
                        let sb = su.to_be_bytes();
                        save_owner(&sb);
                        save_cert_key_into(
                            c,
                            &mut cert_records,
                            &mut revocation_dates,
                            crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                                &c.ica_ski,
                                RTA_DEFAULT_PEN,
                                &sb,
                            ),
                        );
                    }
                }
                SystemOp::RevokeCertRecord { record_key, .. } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                }
                SystemOp::SetCertOwner { serial_be, .. } => {
                    save_owner(serial_be);
                }
                SystemOp::BindIdentity {
                    record_key,
                    identity_uri,
                    ..
                } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    if !identities.contains_key(identity_uri.as_str()) {
                        let prev = c.identity_registry.get(identity_uri).cloned();
                        if let Some(ref reg) = prev {
                            save_cert_key_into(
                                c,
                                &mut cert_records,
                                &mut revocation_dates,
                                *reg.record_key,
                            );
                        }
                        identities.insert(identity_uri.clone(), prev);
                    }
                }
                SystemOp::SupersedeIdentity { identity_uri, .. } => {
                    if !identities.contains_key(identity_uri.as_str()) {
                        let prev = c.identity_registry.get(identity_uri).cloned();
                        if let Some(ref reg) = prev {
                            save_cert_key_into(
                                c,
                                &mut cert_records,
                                &mut revocation_dates,
                                *reg.record_key,
                            );
                        }
                        identities.insert(identity_uri.clone(), prev);
                    }
                }
                SystemOp::SlashValidator { account, .. } => {
                    save_acct(*account);
                    save_acct(c.insurance_pool_account);
                }
                SystemOp::SubmitBeaconSeed { round, account, .. } => {
                    let k = (*round, *account);
                    beacon_buffer
                        .entry(k)
                        .or_insert_with(|| c.beacon_buffer.get(&k).cloned());
                }
                SystemOp::AnchorTimestampDigest { digest, .. } => {
                    let k = tsa_digest_state_key(&**digest);
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    master_key_id,
                    ..
                } => {
                    let k = match master_key_id {
                        Some(kid) => {
                            timelock_utc_key_scoped_state_key(kid.as_ref(), *unlock_unix_secs)
                        }
                        None => timelock_utc_state_key(*unlock_unix_secs),
                    };
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                }
                SystemOp::RegisterBeaconPkBatch { batch } => {
                    let k = beacon_batch_state_key(batch.manifest.batch_id);
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                    if let Some(prev_id) = c.active_beacon_batch_id {
                        let pk = beacon_batch_state_key(prev_id);
                        beacon_entries
                            .entry(pk)
                            .or_insert_with(|| c.beacon_entries.get(&pk).cloned());
                    }
                }
                SystemOp::SubmitEphemeralBeaconSeed { round, account, .. } => {
                    let k = (*round, *account);
                    beacon_buffer
                        .entry(k)
                        .or_insert_with(|| c.beacon_buffer.get(&k).cloned());
                }
                SystemOp::SettleEphemeralBeaconRound { round, .. } => {
                    let rk = beacon_round_state_key(*round);
                    beacon_entries
                        .entry(rk)
                        .or_insert_with(|| c.beacon_entries.get(&rk).cloned());
                    let round_keys: Vec<(u64, AccountId)> = c
                        .beacon_buffer
                        .range((*round, AccountId::MIN)..=(*round, AccountId::MAX))
                        .map(|(k, _)| *k)
                        .collect();
                    for bk in round_keys {
                        beacon_buffer
                            .entry(bk)
                            .or_insert_with(|| c.beacon_buffer.get(&bk).cloned());
                        save_acct(bk.1);
                    }
                    save_acct(c.insurance_pool_account);
                }
                SystemOp::RegisterTkdMaster { master_record, .. } => {
                    for (kid, rec) in &c.tkd_masters {
                        tkd_masters.entry(*kid).or_insert_with(|| Some(rec.clone()));
                    }
                    tkd_masters
                        .entry(*master_record.master_key_id)
                        .or_insert_with(|| {
                            c.tkd_masters
                                .get(master_record.master_key_id.as_ref())
                                .cloned()
                        });
                }
                SystemOp::TransitionTkdMasterStatus {
                    target_master_key_id,
                    new_status,
                    ..
                } => {
                    let kid = **target_master_key_id;
                    tkd_masters
                        .entry(kid)
                        .or_insert_with(|| c.tkd_masters.get(&kid).cloned());
                    if matches!(
                        new_status,
                        crate::pq_tkd::lifecycle::MasterLifecycleStatus::Retired { .. }
                    ) {
                        for &(_, owner) in c
                            .tkd_master_reservations
                            .range((kid, AccountId::MIN)..=(kid, AccountId::MAX))
                        {
                            let rk = crate::state_delta::tkd_reservation_state_key(&kid, &owner);
                            beacon_entries
                                .entry(rk)
                                .or_insert_with(|| c.beacon_entries.get(&rk).cloned());
                        }
                    }
                }
                SystemOp::CompleteTkdBatchHandover { .. } => {
                    for (kid, rec) in &c.tkd_masters {
                        tkd_masters.entry(*kid).or_insert_with(|| Some(rec.clone()));
                    }
                }
                SystemOp::ReplenishTkdMasterPool {
                    target_master_key_id,
                    ..
                } => {
                    let kid = **target_master_key_id;
                    tkd_masters
                        .entry(kid)
                        .or_insert_with(|| c.tkd_masters.get(&kid).cloned());
                }
                SystemOp::PlanTkdMaster {
                    purpose,
                    target_generation,
                    ..
                } => {
                    let k = crate::state_delta::tkd_plan_state_key(*purpose, *target_generation);
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                }
                SystemOp::ReplenishLegacyTkdPool { .. } => {
                    touch_legacy_tkd_pool = true;
                }
                SystemOp::RotateMtcLog { .. } | SystemOp::PruneExpiredMtcLogs { .. } => {
                    touch_mtc_lifecycle = true;
                }
            }
        }

        let prev_mtc_logs_full = touch_mtc_lifecycle.then(|| c.cert_registry.mtc_logs.clone());
        let mtc_undo = (touch_mtc_a || touch_mtc_b).then(|| {
            c.cert_registry
                .mtc_logs
                .capture_dual_track_undo(touch_mtc_a, touch_mtc_b)
        });
        let mut stake_keys = BTreeMap::new();
        {
            use crate::stake::StakeObject;
            for w in &c.staking_rewards.header.windows {
                for object in std::iter::once(StakeObject::Global).chain(
                    accounts
                        .keys()
                        .map(|&account| StakeObject::SelfBond { account }),
                ) {
                    let key = StakeKey::Checkpoint(w.observation.id, object);
                    stake_keys.insert(key, c.stake_rows.get(&key).cloned());
                }
            }
        }
        Self {
            stake_header: c.staking_rewards.header.clone(),
            reward_carries: (
                c.staking_rewards.validator_carry_urta,
                c.staking_rewards.signer_carry_urta,
            ),
            stake_keys,
            accounts,
            cert_records,
            revocation_dates,
            cert_owners,
            identities,
            beacon_buffer,
            beacon_entries,
            tkd_masters,
            tkd_directory: c.tkd_directory.clone(),
            tkd_committee_epoch: touch_legacy_tkd_pool.then(|| {
                (
                    true,
                    c.committee_epochs
                        .get(&ThresholdKeySlot::Tkd)
                        .cloned(),
                )
            }),
            tkd_epoch_capacity: touch_legacy_tkd_pool
                .then(|| c.threshold_accounting.tkd_epoch_capacity.clone()),
            active_beacon_batch_id: c.active_beacon_batch_id,
            latest_strong_beacon: c.latest_strong_beacon,
            latest_strong_beacon_round: c.latest_strong_beacon_round,
            active_beacon_round_start_height: c.active_beacon_round_start_height,
            active_beacon_round_start_slot: c.active_beacon_round_start_slot,
            cert_counts: (
                c.cert_registry.block_height,
                c.cert_registry.active_count(),
                c.cert_registry.revoked_count(),
            ),
            prev_mtc_logs_full,
            mtc_undo,
            gas_rate: c.gas_rate.clone(),
            emission_ema: c.emission_ema.clone(),
            totals: [
                c.total_liquid_and_locked_supply_urta,
                c.cumulative_burned_urta,
                c.cumulative_slashed_urta,
                c.total_gas_supply,
                c.cumulative_gas_minted,
                c.cumulative_gas_consumed,
                c.cumulative_gas_refunded,
            ],
            pending_system_ops: c.pending_system_ops.clone(),
        }
    }

    pub(super) fn restore(self, c: &mut Chain) {
        c.staking_rewards.header = self.stake_header;
        c.staking_rewards.validator_carry_urta = self.reward_carries.0;
        c.staking_rewards.signer_carry_urta = self.reward_carries.1;
        for (k, row) in self.stake_keys {
            if let Some(v) = row {
                c.stake_rows.insert(k, v);
            } else {
                c.stake_rows.remove(&k);
            }
        }
        for (id, opt) in self.accounts {
            match opt {
                Some(v) => {
                    c.accounts.insert(id, v);
                }
                None => {
                    c.accounts.remove(&id);
                }
            }
        }
        if let Some(full) = self.prev_mtc_logs_full {
            c.cert_registry
                .mtc_logs
                .restore_full_snapshot_after_undo(full, self.mtc_undo)
                .expect("MTC store lifecycle + append rollback must succeed");
        } else if let Some(mtc_undo) = self.mtc_undo {
            c.cert_registry
                .mtc_logs
                .rollback_dual_track_undo(mtc_undo)
                .expect("in-memory/frontier-only MTC log rollback must succeed");
        }
        for (k, opt) in self.cert_records {
            match opt {
                Some(rec) => {
                    let h = self.cert_counts.0;
                    c.cert_registry.upsert_record(k, rec, h);
                }
                None => {
                    if let Some(removed) = c.cert_registry.records.remove(&k) {
                        // Re-sync exact O(1) active/revoked counters by re-upserting or restoring below:
                        let _ = removed;
                    }
                }
            }
        }
        // Recompute exact active/revoked counters only if any record was rolled back from insertion:
        c.cert_registry.block_height = self.cert_counts.0;
        for (k, opt) in self.revocation_dates {
            match opt {
                Some(dt) => {
                    c.cert_registry.revocation_dates.insert(k, dt);
                }
                None => {
                    c.cert_registry.revocation_dates.remove(&k);
                }
            }
        }
        c.cert_registry.sync_counts_to(self.cert_counts.1, self.cert_counts.2);
        for (s, opt) in self.cert_owners {
            match opt {
                Some(o) => {
                    c.cert_owners.insert(s, o);
                }
                None => {
                    c.cert_owners.remove(&s);
                }
            }
        }
        for (u, opt) in self.identities {
            match opt {
                Some(reg) => {
                    c.identity_registry.insert(u, reg);
                }
                None => {
                    c.identity_registry.remove(&u);
                }
            }
        }
        for (k, opt) in self.beacon_buffer {
            match opt {
                Some(rec) => {
                    c.beacon_buffer.insert(k, rec);
                }
                None => {
                    c.beacon_buffer.remove(&k);
                }
            }
        }
        for (k, opt) in self.beacon_entries {
            let old = match &opt {
                Some(entry) => c.beacon_entries.insert(k, entry.clone()),
                None => c.beacon_entries.remove(&k),
            };
            c.sync_tkd_limit_entry(old.as_ref(), opt.as_ref());
        }
        for (k, opt) in self.tkd_masters {
            match opt {
                Some(rec) => {
                    c.tkd_masters.insert(k, rec);
                }
                None => {
                    c.tkd_masters.remove(&k);
                }
            }
        }
        c.tkd_directory = self.tkd_directory;
        if let Some((_, prev_ep)) = self.tkd_committee_epoch {
            match prev_ep {
                Some(st) => {
                    c.committee_epochs.insert(ThresholdKeySlot::Tkd, st);
                }
                None => {
                    c.committee_epochs.remove(&ThresholdKeySlot::Tkd);
                }
            }
        }
        if let Some(prev_cap) = self.tkd_epoch_capacity {
            c.threshold_accounting.tkd_epoch_capacity = prev_cap;
        }
        c.active_beacon_batch_id = self.active_beacon_batch_id;
        c.latest_strong_beacon = self.latest_strong_beacon;
        c.latest_strong_beacon_round = self.latest_strong_beacon_round;
        c.active_beacon_round_start_height = self.active_beacon_round_start_height;
        c.active_beacon_round_start_slot = self.active_beacon_round_start_slot;
        c.gas_rate = self.gas_rate;
        c.emission_ema = self.emission_ema;
        [
            c.total_liquid_and_locked_supply_urta,
            c.cumulative_burned_urta,
            c.cumulative_slashed_urta,
            c.total_gas_supply,
            c.cumulative_gas_minted,
            c.cumulative_gas_consumed,
            c.cumulative_gas_refunded,
        ] = self.totals;
        c.pending_system_ops = self.pending_system_ops;
    }
}
