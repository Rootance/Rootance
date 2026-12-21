use super::*;

impl ConsensusState {
    /// Deterministically builds an FO-IBE encrypted 32-byte `StrongBeacon` seed `SystemOp` for
    /// `proposer_account` on `chain` when an active `VetKd` committee is collecting seeds for
    /// `latest_strong_beacon_round + 1` and the collection window is still open (`R2-TB-01`, `R2-TB-02`).
    pub(super) fn maybe_build_beacon_seed_sysop(
        randao_master_seed: &[u8; 32],
        validated: Option<&rta_core::pq_vetkd::ValidatedVetKdMpk>,
        cached: &mut Option<Arc<SystemOp>>,
        chain: &Chain,
        proposer_account: AccountId,
        next_height: u64,
        next_ts: u64,
    ) -> Option<Arc<SystemOp>> {
        Self::maybe_build_beacon_seed_sysop_with_batch(
            randao_master_seed,
            validated,
            cached,
            chain,
            None,
            proposer_account,
            next_height,
            next_ts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn maybe_build_beacon_seed_sysop_with_batch(
        randao_master_seed: &[u8; 32],
        validated: Option<&rta_core::pq_vetkd::ValidatedVetKdMpk>,
        cached: &mut Option<Arc<SystemOp>>,
        chain: &Chain,
        pending_batch_switch: Option<&rta_core::beacon_pke::BeaconPkBatchRecord>,
        proposer_account: AccountId,
        next_height: u64,
        next_ts: u64,
    ) -> Option<Arc<SystemOp>> {
        if !chain.strong_beacon_enabled() || proposer_account.is_system_reserved() {
            return None;
        }
        if !chain.beacon_l1_validators.is_empty()
            && !chain.beacon_l1_validators.contains(&proposer_account)
        {
            return None;
        }
        let acct = chain.accounts.get(&proposer_account)?;
        if acct.validator_bond() < rta_core::chain_kernel::MIN_BEACON_CONTRIBUTOR_BOND_UQTN {
            return None;
        }
        let active_round = chain.latest_strong_beacon_round.saturating_add(1);
        if let Some(new_batch) = pending_batch_switch {
            if new_batch.manifest.contains_round(active_round) {
                return Self::build_ephemeral_beacon_seed(
                    randao_master_seed,
                    cached,
                    chain,
                    Some(new_batch),
                    proposer_account,
                    active_round,
                    next_height,
                    next_ts,
                );
            }
            // A same-block batch switch is activating a batch that starts after `active_round`;
            // do not attach an incompatible seed encrypted under the old batch.
            return None;
        }
        if chain.active_beacon_batch_covers_base(active_round) {
            return Self::build_ephemeral_beacon_seed(
                randao_master_seed,
                cached,
                chain,
                None,
                proposer_account,
                active_round,
                next_height,
                next_ts,
            );
        }
        let state = chain
            .committee_epochs
            .get(&rta_core::committee::ThresholdKeySlot::VetKd)?;
        let usage = &chain.threshold_accounting;
        if usage.signed_genesis && !usage.active(state.key_slot, state.epoch) {
            return None;
        }
        let scoped = chain.beacon_master_for_round(active_round);
        if let Some(master) = scoped {
            if !master.beacon_ready(active_round, state) {
                return None;
            }
        } else if usage.master.retired
            || usage.master.used >= usage.master.limit
            || usage.vetkd_epoch_remaining_slots(state.epoch) == 0
            || usage
                .vetkd_budget()
                .ok()?
                .is_some_and(|b| b.free().unwrap_or(0) < rta_core::pq_vetkd::lifecycle::ATTEMPTS)
        {
            return None;
        }
        let next_slot = if chain.genesis_unix_ms > 0 {
            rta_core::clock::wall_slot(chain.genesis_unix_ms, next_ts)
        } else {
            next_height
        };
        if chain.is_beacon_round_frozen_at(active_round, next_height, next_slot)
            || chain.beacon_buffer.contains_key(&(active_round, proposer_account))
        {
            return None;
        }
        let current_count = chain
            .beacon_buffer
            .range((active_round, AccountId::MIN)..=(active_round, AccountId::MAX))
            .count();
        if current_count >= chain.max_beacon_seed_contributors() {
            return None;
        }

        // Competing parents can select different keys for an unseeded round.
        let scoped_handle = scoped
            .map(|m| rta_core::pq_vetkd::ValidatedVetKdMpk::try_new(m.mpk.clone()))
            .transpose()
            .ok()?;
        let validated = scoped_handle
            .as_ref()
            .or_else(|| validated.filter(|mpk| mpk.mpk_digest() == &*chain.vetkd_mpk.mpk_digest))?;
        let key_id = scoped.map(|r| r.master_key_id);
        if matches!(cached.as_deref(), Some(SystemOp::SubmitBeaconSeed { round, account, ciphertext })
            if *round == active_round && *account == proposer_account && ciphertext.beacon_master_key_id == key_id)
        {
            return cached.clone();
        }
        let secret_seed =
            Self::beacon_validator_seed(randao_master_seed, chain, proposer_account, active_round);

        let mut rng_h = Sha3_256::new();
        rng_h.update(b"QTN-STRONG-BEACON-IBE-RNG-V1|");
        rng_h.update(randao_master_seed);
        rng_h.update((chain.chain_id.len() as u32).to_be_bytes());
        rng_h.update(chain.chain_id.as_bytes());
        rng_h.update(proposer_account.as_bytes());
        rng_h.update(active_round.to_be_bytes());
        if let Some(master) = scoped {
            rng_h.update(*master.master_key_id);
        }
        let mut enc_rng = ChaCha20Rng::from_seed(rng_h.finalize().into());

        let ciphertext = if scoped.is_some() {
            validated.encrypt_registered_beacon_seed(
                &chain.chain_id,
                active_round,
                &secret_seed,
                &mut enc_rng,
            )
        } else {
            let scope = rta_core::pq_vetkd::VetKdIdentityScope::BeaconRound {
                round: active_round,
            }
            .canonical_scope_for_chain(&chain.chain_id);
            validated.encrypt(
                &scope,
                rta_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
                secret_seed.as_slice(),
                &mut enc_rng,
            )
        }
        .ok()?;
        let op = Arc::new(SystemOp::SubmitBeaconSeed {
            round: active_round,
            account: proposer_account,
            ciphertext,
        });
        *cached = Some(op.clone());
        Some(op)
    }

    pub(super) fn beacon_validator_seed(
        randao_master_seed: &[u8; 32],
        chain: &Chain,
        proposer_account: AccountId,
        round: u64,
    ) -> Zeroizing<[u8; 32]> {
        let mut seed_h = Sha3_256::new();
        seed_h.update(b"QTN-STRONG-BEACON-VALIDATOR-SEED-V1|");
        seed_h.update(randao_master_seed);
        seed_h.update((chain.chain_id.len() as u32).to_be_bytes());
        seed_h.update(chain.chain_id.as_bytes());
        seed_h.update(proposer_account.as_bytes());
        seed_h.update(round.to_be_bytes());
        Zeroizing::new(<[u8; 32]>::from(seed_h.finalize()))
    }

    /// `SubmitEphemeralBeaconSeed` encrypted under the round key that the active (or same-block
    /// switching) batch carries in committed state (`Phase 4A`): no MP12 master or vetKD budget.
    #[allow(clippy::too_many_arguments)]
    fn build_ephemeral_beacon_seed(
        randao_master_seed: &[u8; 32],
        cached: &mut Option<Arc<SystemOp>>,
        chain: &Chain,
        override_batch: Option<&rta_core::beacon_pke::BeaconPkBatchRecord>,
        proposer_account: AccountId,
        active_round: u64,
        next_height: u64,
        next_ts: u64,
    ) -> Option<Arc<SystemOp>> {
        let next_slot = if chain.genesis_unix_ms > 0 {
            rta_core::clock::wall_slot(chain.genesis_unix_ms, next_ts)
        } else {
            next_height
        };
        let committed = chain
            .beacon_buffer
            .range((active_round, AccountId::MIN)..=(active_round, AccountId::MAX))
            .count();
        if chain.is_beacon_round_frozen_at(active_round, next_height, next_slot)
            || chain.beacon_buffer.contains_key(&(active_round, proposer_account))
            || committed >= chain.max_beacon_seed_contributors()
        {
            return None;
        }
        let batch = match override_batch {
            Some(b) => b,
            None => {
                let batch_id = chain.active_beacon_batch_id?;
                match chain
                    .beacon_entries
                    .get(&rta_core::state_delta::beacon_batch_state_key(batch_id))
                {
                    Some(rta_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch }) => {
                        batch
                    }
                    _ => return None,
                }
            }
        };
        let batch_id = batch.manifest.batch_id;
        // `P1-3` / `P1-5`: Never auto-open a brand-new round (`committed == 0`) under an
        // outdated-epoch batch after the VetKd committee has rotated.
        if committed == 0 {
            if let Some(st) = chain
                .committee_epochs
                .get(&rta_core::committee::ThresholdKeySlot::VetKd)
            {
                if batch.manifest.epoch != st.epoch {
                    return None;
                }
            }
        }
        if matches!(
            cached.as_deref(),
            Some(SystemOp::SubmitEphemeralBeaconSeed {
                round,
                account,
                ephemeral_ciphertext,
            }) if *round == active_round
                && *account == proposer_account
                && ephemeral_ciphertext.batch_id == batch_id
        ) {
            return cached.clone();
        }
        let pk = batch.round_pk(active_round)?;
        let secret_seed =
            Self::beacon_validator_seed(randao_master_seed, chain, proposer_account, active_round);
        let mut rng_h = Sha3_256::new();
        rng_h.update(b"QTN-STRONG-BEACON-PKE-RNG-V1|");
        rng_h.update(randao_master_seed);
        rng_h.update((chain.chain_id.len() as u32).to_be_bytes());
        rng_h.update(chain.chain_id.as_bytes());
        rng_h.update(proposer_account.as_bytes());
        rng_h.update(active_round.to_be_bytes());
        let mut enc_rng = ChaCha20Rng::from_seed(rng_h.finalize().into());
        let ephemeral_ciphertext =
            rta_core::beacon_pke::beacon_pke_encrypt(&chain.chain_id, &pk, &secret_seed, &mut enc_rng)
                .ok()?;
        let op = Arc::new(SystemOp::SubmitEphemeralBeaconSeed {
            round: active_round,
            account: proposer_account,
            ephemeral_ciphertext,
        });
        *cached = Some(op.clone());
        Some(op)
    }

    /// Pool ops to place ahead of the proposer seed: the frozen round's settlement (stamped with
    /// this block's height / time), then a batch registration only where it keeps the next
    /// collected round covered, then multi-master ops. Bounded to [`MAX_PROPOSAL_BEACON_OP_BYTES`]
    /// so beacon ops can never starve user transaction wire budget. The kernel re-validates all.
    pub(super) fn beacon_pool_ops_for(
        chain: &Chain,
        pool: &[Arc<SystemOp>],
        next_height: u64,
        next_ts: u64,
    ) -> Vec<SystemOp> {
        let next_round = chain.latest_strong_beacon_round.saturating_add(1);
        let settling = pool.iter().any(|op| {
            matches!(op.as_ref(), SystemOp::SettleEphemeralBeaconRound { round, .. } if *round == next_round)
        });
        let boundary = if settling {
            next_round.saturating_add(1)
        } else {
            next_round
        };
        let mut selected = Vec::new();
        let mut used_bytes = 0usize;
        let mut selected_register = false;
        for op in pool.iter().filter(|op| !beacon_op_stale(chain, op)) {
            let eligible = match op.as_ref() {
                SystemOp::SettleEphemeralBeaconRound { round, .. } => *round == next_round,
                SystemOp::RegisterBeaconPkBatch { batch } => {
                    !selected_register && batch.manifest.start_round <= boundary
                }
                _ => true,
            };
            if !eligible {
                continue;
            }
            let mut op_owned = (**op).clone();
            if let SystemOp::SettleEphemeralBeaconRound {
                height,
                timestamp_unix_ms,
                ..
            } = &mut op_owned
            {
                *height = next_height;
                *timestamp_unix_ms = next_ts;
            }
            let Some(sz) = cbor2::serialized_size(&op_owned)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if used_bytes.saturating_add(sz) > MAX_PROPOSAL_BEACON_OP_BYTES {
                continue;
            }
            used_bytes = used_bytes.saturating_add(sz);
            if matches!(op_owned, SystemOp::RegisterBeaconPkBatch { .. }) {
                selected_register = true;
            }
            selected.push(op_owned);
        }
        selected
    }

    pub(super) fn prune_stale_beacon_ops(&mut self) {
        let chain = &self.canonical_chain;
        let len = self.beacon_op_pool.len();
        self.beacon_op_pool.retain(|(added, op)| {
            chain.height.saturating_sub(*added) < BEACON_OP_POOL_TTL_BLOCKS
                && !beacon_op_stale(chain, op)
        });
        if len != self.beacon_op_pool.len() {
            self.beacon_op_revision = self.beacon_op_revision.wrapping_add(1);
        }
    }

    /// Admits a committee-signed ephemeral beacon or multi-master `SystemOp` into the proposal
    /// pool after full lock-free cryptographic and semantic verification (`true` if new).
    /// Inclusion re-runs the full kernel validation.
    pub fn submit_beacon_op(state: &Mutex<Self>, op: SystemOp) -> Result<bool, String> {
        let rank = beacon_op_rank(&op).ok_or("unsupported beacon system op")?;
        let op_bytes = cbor2::serialized_size(&op)
            .map_err(|e| e.to_string())
            .and_then(|n| usize::try_from(n).map_err(|_| "beacon system op too large".to_string()))?;
        if op_bytes > MAX_PROPOSAL_BEACON_OP_BYTES {
            return Err(format!(
                "beacon system op exceeds {MAX_PROPOSAL_BEACON_OP_BYTES}-byte limit"
            ));
        }
        let key = beacon_op_key(&op)?;

        // Phase 1 (brief lock): cheap capacity/dedup check + capture immutable preflight snapshot.
        let (expected_tip, expected_beacon_state, preflight) = {
            let mut st = state.lock().map_err(|_| "consensus unavailable")?;
            st.prune_stale_beacon_ops();
            let c = &st.canonical_chain;
            if beacon_op_stale(c, &op) {
                return Err("stale beacon system op".into());
            }
            if st
                .beacon_op_pool
                .iter()
                .any(|(_, o)| beacon_op_key(o).is_ok_and(|k| k == key))
            {
                return Ok(false);
            }
            beacon_pool_keep(&st.beacon_op_pool, rank, op_bytes)?;
            let preflight = c.capture_beacon_op_preflight(&op)?;
            let vetkd_epoch = c
                .committee_epochs
                .get(&rta_core::committee::ThresholdKeySlot::VetKd)
                .map(|e| e.epoch);
            let beacon_state = (
                c.active_beacon_batch_id,
                c.latest_strong_beacon_round,
                vetkd_epoch,
            );
            (st.tip_digest, beacon_state, preflight)
        };

        // Phase 2 & 3: ALWAYS run `preflight.verify(&op)` completely OUTSIDE `state.lock()` (`P2-10`)!
        let mut expected_tip = expected_tip;
        let mut expected_beacon_state = expected_beacon_state;
        let mut preflight = preflight;
        for attempt in 0..3u8 {
            if let Err(err) = preflight.verify(&op) {
                if err != "BEACON_BATCH_SWITCH_TOO_EARLY" {
                    return Err(err);
                }
            }

            let mut st = state.lock().map_err(|_| "consensus unavailable")?;
            st.prune_stale_beacon_ops();
            let c = &st.canonical_chain;
            if beacon_op_stale(c, &op) {
                return Err("stale beacon system op".into());
            }
            let cur_vetkd_epoch = c
                .committee_epochs
                .get(&rta_core::committee::ThresholdKeySlot::VetKd)
                .map(|e| e.epoch);
            let cur_beacon_state = (
                c.active_beacon_batch_id,
                c.latest_strong_beacon_round,
                cur_vetkd_epoch,
            );
            if st.tip_digest != expected_tip
                && (cur_beacon_state != expected_beacon_state
                    || c.is_beacon_pool_op_stale(&op)
                    || matches!(
                        op,
                        SystemOp::RegisterVetKdMaster { .. }
                            | SystemOp::CompleteVetKdBatchHandover { .. }
                            | SystemOp::ReplenishVetKdMasterPool { .. }
                            | SystemOp::PlanVetKdMaster { .. }
                            | SystemOp::ReplenishLegacyVetKdPool { .. }
                            | SystemOp::SubmitVetKdDisputeProof { .. }
                    ))
            {
                if attempt == 2 {
                    return Err("head advanced, retry against new state".into());
                }
                expected_tip = st.tip_digest;
                expected_beacon_state = cur_beacon_state;
                preflight = c.capture_beacon_op_preflight(&op)?;
                drop(st);
                continue;
            }
            if st
                .beacon_op_pool
                .iter()
                .any(|(_, o)| beacon_op_key(o).is_ok_and(|k| k == key))
            {
                return Ok(false);
            }
            let keep = beacon_pool_keep(&st.beacon_op_pool, rank, op_bytes)?;
            st.beacon_op_pool.truncate(keep);
            let height = st.canonical_chain.height;
            let at = st
                .beacon_op_pool
                .partition_point(|(_, o)| beacon_op_rank(o).unwrap_or(u8::MAX) <= rank);
            st.beacon_op_pool.insert(at, (height, Arc::new(op)));
            st.beacon_op_revision = st.beacon_op_revision.wrapping_add(1);
            st.wake_proposer();
            return Ok(true);
        }
        Err("head advanced, retry against new state".into())
    }

    /// Snapshot the `rta-signer --driver` beacon scheduler polls (`GET /rpc/beacon/status`).
    pub fn beacon_status_summary(&self) -> serde_json::Value {
        let c = &self.canonical_chain;
        let next_round = c.latest_strong_beacon_round.saturating_add(1);
        let frozen = c.frozen_ephemeral_beacon();
        let seeds = c
            .beacon_buffer
            .range((next_round, AccountId::MIN)..=(next_round, AccountId::MAX))
            .count();
        let batch = c.active_beacon_batch_id.and_then(|id| {
            match c
                .beacon_entries
                .get(&rta_core::state_delta::beacon_batch_state_key(id))
            {
                Some(rta_core::state_delta::BeaconNamespaceEntry::EphemeralBatch { batch }) => {
                    let m = &batch.manifest;
                    Some(serde_json::json!({
                        "batch_id": m.batch_id, "epoch": m.epoch, "start_round": m.start_round,
                        "end_round": m.end_round, "threshold": m.threshold,
                        "members": m.member_share_roots.keys().collect::<Vec<_>>(),
                    }))
                }
                _ => None,
            }
        });
        let vetkd = c
            .committee_epochs
            .get(&rta_core::committee::ThresholdKeySlot::VetKd);
        serde_json::json!({
            "chain_id": c.chain_id,
            "height": c.height,
            "strong_beacon_enabled": c.strong_beacon_enabled(),
            "latest_round": c.latest_strong_beacon_round,
            "next_round": next_round,
            "mp12_master_key_id": (!c.active_beacon_batch_covers_base(next_round)).then(|| {
                hex::encode(*c.beacon_master_for_round(next_round)
                    .map_or(c.threshold_accounting.master.master_key_id, |r| r.master_key_id))
            }),
            "next_round_frozen": frozen.is_some() || c.beacon_round_frozen_at_tip(next_round),
            "frozen_seed_root": frozen.map(|(_, _, root)| hex::encode(*root)),
            "next_round_seeds": seeds,
            "vetkd_epoch": vetkd.map(|st| st.epoch),
            "vetkd_threshold": vetkd.map(|st| st.threshold),
            "committee": vetkd.map(|st| st.members.keys().copied().collect::<Vec<_>>()).unwrap_or_default(),
            "eligible_signers": c.l2_committee_auth_pks().keys().copied().collect::<Vec<_>>(),
            "active_batch": batch,
            "pending_ops": self.beacon_op_pool.len(),
        })
    }
}
