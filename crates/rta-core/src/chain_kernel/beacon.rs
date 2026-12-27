//! Validator randomness, beacon windows and staged settlement.

use super::*;

/// Default periodic `StrongBeacon` collection & threshold extraction window (`30` blocks ≈ `60 s`
/// on block-indexed test chains).
pub const DEFAULT_STRONG_BEACON_WINDOW_BLOCKS: u64 = 30;
/// Default wall-clock `StrongBeacon` collection & extraction cadence (`30` 2s wall slots = `60 s`),
/// preventing burst-block amplification (`R2-TB-08`).
pub const DEFAULT_STRONG_BEACON_WINDOW_SLOTS: u64 = 30;
/// Minimum self-bonded stake (`10.0 QTN`) required to submit a `StrongBeacon` seed pre-commitment
/// on top of certified L1 validator roster membership (`R2-TB-02`).
pub const MIN_BEACON_CONTRIBUTOR_BOND_UQTN: u64 = ACCOUNT_STAKE_BOND_UQTN;
/// Slashing rate (`1%` = `100 bps`) applied to a validator that pre-commits a structurally valid
/// `NS_BEACON_BUF` ciphertext whose FO-IBE payload fails decryption or 32-byte length check.
pub const SLASH_BPS_BEACON_GARBAGE: u64 = 100;

/// Computes the canonical `SHA3-256` root over the frozen `NS_BEACON_BUF` seed commitment set
/// for `StrongBeacon` round `round` (`R2-TB-01`, `V07`). Sorted by `AccountId`.
pub fn compute_beacon_seed_set_root(
    round: u64,
    commits: &[(&AccountId, &BeaconSeedCommitmentRecord)],
) -> Hash256 {
    use sha3::Digest;
    let mut sorted: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> = commits.to_vec();
    sorted.sort_by_key(|(acct, _)| **acct);
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-SEED-SET-ROOT-V1|");
    h.update(round.to_be_bytes());
    h.update((sorted.len() as u32).to_be_bytes());
    for (acct, rec) in sorted {
        h.update(acct.as_bytes());
        h.update(rec.committed_height.to_be_bytes());
        h.update(*rec.ciphertext_digest);
    }
    h.finalize().into()
}

/// Derives a validator's zeroized 32-byte static `randao_master_seed` from its secret key seed.
pub fn derive_validator_randao_master_seed(
    validator_sk_seed: &[u8; 32],
) -> zeroize::Zeroizing<[u8; 32]> {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-MASTER-SEED-V1|");
    h.update(validator_sk_seed);
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

/// Stateless-seed RANDAO secret preimage `r_k` for `validator` at on-chain sequence `nonce`:
/// `SHA3-256("QTN-RANDAO-SECRET-V1|" || randao_master_seed || len(chain_id) || chain_id || validator || nonce_be64)`.
pub fn derive_randao_reveal(
    randao_master_seed: &[u8; 32],
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-SECRET-V1|");
    h.update(randao_master_seed);
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(validator.as_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

/// Stateless-seed RANDAO public commitment `C_k` binding `(chain_id, validator, nonce, randao_reveal)`:
/// `SHA3-256("QTN-RANDAO-COMMIT-V1|" || len(chain_id) || chain_id || validator || nonce_be64 || randao_reveal)`.
pub fn compute_randao_commit(
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
    randao_reveal: &Hash256,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-COMMIT-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(validator.as_bytes());
    h.update(nonce.to_be_bytes());
    h.update(randao_reveal);
    h.finalize().into()
}

/// Computes `(randao_reveal_k, next_randao_commit_{k+1})` idempotently from on-chain `nonce = k`,
/// zeroizing the future preimage `r_{k+1}` before returning.
pub fn derive_randao_step(
    randao_master_seed: &[u8; 32],
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
) -> (Hash256, Hash256) {
    use zeroize::Zeroize;
    let r_k = derive_randao_reveal(randao_master_seed, chain_id, validator, nonce);
    let next_nonce = nonce.saturating_add(1);
    let mut r_next = derive_randao_reveal(randao_master_seed, chain_id, validator, next_nonce);
    let c_next = compute_randao_commit(chain_id, validator, next_nonce, &r_next);
    r_next.zeroize();
    (r_k, c_next)
}

/// Updates the per-block `FastBeacon` mixing the previous `fast_beacon`, the latest finalized
/// zero-bias `StrongBeacon`, the block `height`, `proposer`, and verified `randao_reveal`.
pub fn compute_fast_beacon(
    prev_fast_beacon: &Hash256,
    latest_strong_beacon: &Hash256,
    height: u64,
    proposer: AccountId,
    randao_reveal: &Hash256,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-FAST-BEACON-V1|");
    h.update(prev_fast_beacon);
    h.update(latest_strong_beacon);
    h.update(height.to_be_bytes());
    h.update(proposer.as_bytes());
    h.update(randao_reveal);
    h.finalize().into()
}

/// Context-separated deterministic `RandomTape` PRF (post-quantum `raw_rand` analogue):
/// `SHA3-256("QTN-RANDOM-TAPE-V1|" || chain_id || height || strong_beacon || fast_beacon || purpose_domain || context)`.
pub fn derive_onchain_randomness(
    chain_id: &str,
    height: u64,
    fast_beacon: &Hash256,
    strong_beacon: &Hash256,
    purpose_domain: &str,
    context: &[u8],
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDOM-TAPE-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(height.to_be_bytes());
    h.update(strong_beacon);
    h.update(fast_beacon);
    h.update((purpose_domain.len() as u32).to_be_bytes());
    h.update(purpose_domain.as_bytes());
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.finalize().into()
}

/// Immutable per-round `StrongBeacon` application PRF independent of query tip `fast_beacon`
/// (`B03`, `R2-TB-04`):
/// `SHA3-256("QTN-STRONG-BEACON-DERIVE-V1|" || chain_id || round || resolved_height || strong_beacon || purpose_domain || context)`.
pub fn derive_strong_beacon_round_randomness(
    chain_id: &str,
    round: u64,
    resolved_height: u64,
    strong_beacon: &Hash256,
    purpose_domain: &str,
    context: &[u8],
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-STRONG-BEACON-DERIVE-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(round.to_be_bytes());
    h.update(resolved_height.to_be_bytes());
    h.update(strong_beacon);
    h.update((purpose_domain.len() as u32).to_be_bytes());
    h.update(purpose_domain.as_bytes());
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.finalize().into()
}

/// Unbiased deterministic Fisher-Yates subset selection of `k` distinct `dACME` attestor `NodeId`s
/// driven by `derive_onchain_randomness` (`RFC §4.2`, zero modulo bias).
pub fn select_dacme_attestor_subset(
    candidates: &[NodeId],
    k: usize,
    chain_id: &str,
    height: u64,
    fast_beacon: &Hash256,
    strong_beacon: &Hash256,
    context: &[u8],
) -> Vec<NodeId> {
    if candidates.is_empty() || k == 0 {
        return Vec::new();
    }
    let mut pool = candidates.to_vec();
    pool.sort_unstable();
    pool.dedup();
    let take = k.min(pool.len());
    let mut seed = derive_onchain_randomness(
        chain_id,
        height,
        fast_beacon,
        strong_beacon,
        "dacme-attestor-select-v1",
        context,
    );
    let mut ctr: u64 = 0;
    let mut next_u64 = |seed_ref: &mut Hash256| -> u64 {
        use sha3::Digest;
        let mut h = Sha3_256::new();
        h.update(b"QTN-FISHER-YATES-PRF-V1|");
        h.update(*seed_ref);
        h.update(ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let out: Hash256 = h.finalize().into();
        if ctr & 3 == 0 {
            *seed_ref = out;
        }
        u64::from_be_bytes(out[..8].try_into().unwrap())
    };
    for i in 0..take {
        let rem = (pool.len() - i) as u64;
        let zone = u64::MAX - (u64::MAX % rem);
        let draw = loop {
            let v = next_u64(&mut seed);
            if v < zone {
                break (v % rem) as usize;
            }
        };
        pool.swap(i, i + draw);
    }
    pool.truncate(take);
    pool
}

pub(super) fn spent_scheduled_pulse(
    call: &QueuedThresholdSyscall,
    e: &crate::threshold::PendingSyscallEntry,
) -> Option<BeaconNamespaceEntry> {
    use crate::threshold::RegisteredHold::{Pooled, Scheduled};
    if e.next_attempt == 0 || !matches!(e.registered_hold, Some(Pooled | Scheduled)) {
        return None;
    }
    let QueuedThresholdSyscall::TkdDerive { enforced_scope, .. } = call else {
        return None;
    };
    Some(BeaconNamespaceEntry::SpentPublicPulse {
        master_key_id: e.context.key_id,
        unlock_unix_secs: parse_chain_timelock_utc_scope(&e.context.chain_id, enforced_scope)?,
    })
}

impl Chain {
    /// Synchronizes the four in-memory derived `PQ-TKD` limit/expiry indices with a single
    /// `beacon_entries` key mutation (`apply_state_delta_reversible`, `SimplexStateUndo`, `LedgerUndo`).
    pub(crate) fn sync_tkd_limit_entry(
        &mut self,
        old: Option<&BeaconNamespaceEntry>,
        new: Option<&BeaconNamespaceEntry>,
    ) {
        match old {
            Some(BeaconNamespaceEntry::RegisteredTransportKey {
                tpk_id,
                owner,
                expires_at_unix_ms,
                ..
            }) => {
                self.tpk_expiries.remove(&(*expires_at_unix_ms, **tpk_id));
                self.account_tpks.remove(&(*owner, **tpk_id));
            }
            Some(BeaconNamespaceEntry::TkdUseReservation {
                master_key_id,
                owner,
                slots,
            }) => {
                self.tkd_master_reservations
                    .remove(&(**master_key_id, *owner));
                for s in slots {
                    if !s.in_use {
                        self.tkd_slot_expiries.remove(&(
                            s.expires_at_unix_ms,
                            **master_key_id,
                            *owner,
                            s.slot_id,
                        ));
                    }
                }
            }
            _ => {}
        }
        match new {
            Some(BeaconNamespaceEntry::RegisteredTransportKey {
                tpk_id,
                owner,
                expires_at_unix_ms,
                ..
            }) => {
                self.tpk_expiries.insert((*expires_at_unix_ms, **tpk_id));
                self.account_tpks.insert((*owner, **tpk_id));
            }
            Some(BeaconNamespaceEntry::TkdUseReservation {
                master_key_id,
                owner,
                slots,
            }) if !slots.is_empty() => {
                self.tkd_master_reservations
                    .insert((**master_key_id, *owner));
                for s in slots {
                    if !s.in_use {
                        self.tkd_slot_expiries.insert((
                            s.expires_at_unix_ms,
                            **master_key_id,
                            *owner,
                            s.slot_id,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

pub fn parse_chain_timelock_utc_scope(chain_id: &str, enforced_scope: &str) -> Option<u64> {
    let rest = enforced_scope.strip_prefix("chain:")?;
    let (embedded_chain, inner) = rest.split_once('|')?;
    if embedded_chain != chain_id {
        return None;
    }
    inner.strip_prefix("timelock-utc:")?.parse::<u64>().ok()
}

pub(crate) fn parse_chain_beacon_round_scope(chain_id: &str, enforced_scope: &str) -> Option<u64> {
    let rest = enforced_scope.strip_prefix("chain:")?;
    let (embedded_chain, inner) = rest.split_once('|')?;
    if embedded_chain != chain_id {
        return None;
    }
    inner.strip_prefix("beacon-round:")?.parse::<u64>().ok()
}

impl Chain {
    /// Configures a deterministic single-host proposer RANDAO master seed from a 32-byte genesis
    /// secret seed so single-host `rta-core --serve` blocks carry verified RANDAO seals and advance
    /// `fast_beacon` across restarts.
    pub fn set_local_randao_seed_from_genesis(&mut self, genesis_seed: &[u8; 32]) {
        self.local_randao_seed = derive_validator_randao_master_seed(genesis_seed);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_or_derive_randao_on_staged(
        &self,
        staged_accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
        mut dirty_accounts: Option<&mut BTreeSet<AccountId>>,
        proposer_account: AccountId,
        new_height: u64,
        block_entropy: &mut Hash256,
        latest_strong_beacon: Hash256,
        provided_randao: Option<(Hash256, Hash256)>,
        is_replay: bool,
        require_randao: bool,
        is_simplex: bool,
    ) -> Result<(Hash256, Hash256, Hash256), String> {
        let ensure_system_proposer =
            |accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
             dirty: &mut Option<&mut BTreeSet<AccountId>>| {
                if !accounts.contains_key(&proposer_account)
                    && proposer_account.is_system_reserved()
                    && !require_randao
                {
                    accounts.insert(
                        proposer_account,
                        PasskeyAccountState {
                            account_id: proposer_account,
                            credentials: BTreeMap::new(),
                            pq_lock: true,
                            key_epoch: 0,
                            tx_nonce: 0,
                            locked_bond_uqtn: 0,
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: 0,
                            minted_gas: 0,
                            received_gas: 0,
                            guardian_account: None,
                            guardian_policy_ref: None,
                            pending_recovery: None,
                            recovery_frozen_until_unix_ms: 0,
                            is_l2_signer: false,
                            randao_nonce: 0,
                            randao_commit: ByteArray::new([0u8; 32]),
                            unbond_unlock_unix_ms: 0,
                            stake_sheet: None,
                            locked_governance_gas: 0,
                            locked_storage_gas: 0,
                            inline_pq_auth_anchor: None,
                        },
                    );
                    if let Some(d) = dirty.as_deref_mut() {
                        d.insert(proposer_account);
                    }
                }
            };

        if let Some((reveal, next_commit)) = provided_randao {
            if next_commit == [0u8; 32] {
                return Err("INVALID_RANDAO_REVEAL: next_randao_commit cannot be all-zero".into());
            }
            ensure_system_proposer(staged_accounts, &mut dirty_accounts);
            let acct = staged_accounts
                .get_mut(&proposer_account)
                .ok_or_else(|| "INVALID_RANDAO_REVEAL: unknown proposer account".to_string())?;
            let expected_commit = *acct.randao_commit;
            if require_randao && expected_commit == [0u8; 32] {
                return Err(
                    "INVALID_RANDAO_REVEAL: proposer has no genesis RANDAO commitment".into(),
                );
            }
            if expected_commit != [0u8; 32] {
                let actual = compute_randao_commit(
                    &self.chain_id,
                    proposer_account,
                    acct.randao_nonce,
                    &reveal,
                );
                if actual != expected_commit {
                    return Err(format!(
                        "INVALID_RANDAO_REVEAL: SHA3-256 commitment mismatch for proposer {} at randao_nonce={}",
                        proposer_account, acct.randao_nonce
                    ));
                }
            }
            acct.randao_nonce = acct
                .randao_nonce
                .checked_add(1)
                .ok_or("proposer randao_nonce overflow")?;
            acct.randao_commit = ByteArray::new(next_commit);
            if let Some(d) = dirty_accounts {
                d.insert(proposer_account);
            }
            let next_fast = compute_fast_beacon(
                &self.fast_beacon,
                &latest_strong_beacon,
                new_height,
                proposer_account,
                &reveal,
            );
            if is_replay {
                if *block_entropy != next_fast {
                    return Err(
                        "INVALID_FAST_BEACON: recorded block_entropy != recomputed fast_beacon"
                            .into(),
                    );
                }
            } else {
                *block_entropy = next_fast;
            }
            return Ok((reveal, next_commit, next_fast));
        }

        if require_randao {
            return Err(
                "INVALID_RANDAO_REVEAL: signed genesis requires non-zero RANDAO reveal and next commitment"
                    .into(),
            );
        }
        if !is_simplex && !is_replay && *self.local_randao_seed != [0u8; 32] {
            ensure_system_proposer(staged_accounts, &mut dirty_accounts);
            if let Some(acct) = staged_accounts.get_mut(&proposer_account) {
                let nonce = acct.randao_nonce;
                let (reveal, next_commit) = derive_randao_step(
                    &self.local_randao_seed,
                    &self.chain_id,
                    proposer_account,
                    nonce,
                );
                if *acct.randao_commit != [0u8; 32] {
                    let actual =
                        compute_randao_commit(&self.chain_id, proposer_account, nonce, &reveal);
                    if actual != *acct.randao_commit {
                        return Err(
                            "INVALID_RANDAO_REVEAL: local_randao_seed does not match on-chain randao_commit"
                                .into(),
                        );
                    }
                }
                acct.randao_nonce = nonce
                    .checked_add(1)
                    .ok_or("proposer randao_nonce overflow")?;
                acct.randao_commit = ByteArray::new(next_commit);
                if let Some(d) = dirty_accounts {
                    d.insert(proposer_account);
                }
                let next_fast = compute_fast_beacon(
                    &self.fast_beacon,
                    &latest_strong_beacon,
                    new_height,
                    proposer_account,
                    &reveal,
                );
                *block_entropy = next_fast;
                return Ok((reveal, next_commit, next_fast));
            }
        }
        if staged_accounts
            .get(&proposer_account)
            .is_some_and(|a| *a.randao_commit != [0u8; 32])
        {
            return Err(
                "INVALID_RANDAO_REVEAL: proposer has an active RANDAO commitment and cannot omit reveal"
                    .into(),
            );
        }

        // `R2-TB-10`: Non-RANDAO fallback deterministically mixes the zero reveal `[0u8; 32]`
        // and enforces `block_entropy == next_fast` on both live and replay so unsigned proposers
        // cannot inject arbitrary self-chosen `block_entropy` or break `block_entropy == fast_beacon`.
        let next_fast = compute_fast_beacon(
            &self.fast_beacon,
            &latest_strong_beacon,
            new_height,
            proposer_account,
            &[0u8; 32],
        );
        if is_replay {
            if *block_entropy != next_fast {
                // Accept legacy pre-existing test blocks whose non-RANDAO `block_entropy` was
                // explicitly injected before this rule only when `genesis_unix_ms == 0` and
                // `!is_simplex`; enforce strictly on all wall-clock / Simplex chains!
                if is_simplex || self.genesis_unix_ms > 0 {
                    return Err(
                        "INVALID_FAST_BEACON: recorded block_entropy != recomputed fast_beacon"
                            .into(),
                    );
                }
            }
        } else {
            *block_entropy = next_fast;
        }
        Ok(([0u8; 32], [0u8; 32], next_fast))
    }

    /// Configures the certified L1 validator roster eligible to submit `StrongBeacon` seeds (`R2-TB-02`, `B05`).
    pub fn set_beacon_l1_validators(&mut self, validators: impl IntoIterator<Item = AccountId>) {
        self.beacon_l1_validators = validators
            .into_iter()
            .filter(|id| !id.is_system_reserved())
            .collect();
    }

    pub(super) fn beacon_settlement_at(&self, height: u64) -> Option<&StrongBeaconRecord> {
        if self.latest_strong_beacon_round == 0 {
            return None;
        }
        match self.beacon_entries.get(&beacon_round_state_key(self.latest_strong_beacon_round)) {
            Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon })
                if strong_beacon.resolved_height == height => Some(strong_beacon),
            _ => None,
        }
    }

    /// Select the registered MP12 publisher for a Simplex round. An active
    /// ephemeral batch takes precedence. A gap uses the genesis MPK.
    pub fn beacon_master_for_round(&self, round: u64) -> Option<&TkdMasterRecord> {
        if !self.threshold_accounting.uses_registered_beacon()
            || self.active_beacon_batch_covers_base(round)
        {
            return None;
        }
        let scope = TkdIdentityScope::BeaconRound { round };
        self.tkd_directory
            .as_ref()?
            .entries
            .iter()
            .find_map(|entry| {
                if entry.status != crate::pq_tkd::lifecycle::MasterLifecycleStatus::Active
                    || entry.purpose.check_scope(&scope).is_err()
                {
                    return None;
                }
                self.tkd_masters.get(&*entry.master_key_id)
            })
    }

    pub(super) fn check_beacon_route_change(
        &self,
        purpose: crate::pq_tkd::lifecycle::Purpose,
    ) -> Result<(), String> {
        if !self.threshold_accounting.uses_registered_beacon()
            || !matches!(purpose, crate::pq_tkd::lifecycle::Purpose::Beacon { .. })
        {
            return Ok(());
        }
        let round = self.latest_strong_beacon_round.saturating_add(1);
        if !self.active_beacon_batch_covers_base(round)
            && purpose
                .check_scope(&TkdIdentityScope::BeaconRound { round })
                .is_ok()
            && (self
                .beacon_buffer
                .range((round, AccountId::MIN)..=(round, AccountId::MAX))
                .next()
                .is_some()
                || self
                    .pending_syscalls
                    .iter()
                    .any(|q| q.execution().is_some_and(|e| e.beacon_round == Some(round))))
        {
            return Err("BEACON_MASTER_ROUND_IN_PROGRESS".into());
        }
        Ok(())
    }

    /// Returns whether periodic `StrongBeacon` collection/extraction is enabled.
    pub fn strong_beacon_enabled(&self) -> bool {
        (self.genesis_unix_ms > 0 && self.beacon_window_slots > 0) || self.beacon_window_blocks > 0
    }

    /// Returns `(uses_wall_slots, target_slot_or_height)` for triggering `StrongBeacon` round `round`.
    pub fn active_beacon_window_target_from(
        &self,
        round: u64,
        start_height: u64,
        start_slot: u64,
    ) -> (bool, u64) {
        self.beacon_target(round, start_height, start_slot, self.beacon_window_slots)
    }

    pub(super) fn beacon_target(
        &self,
        round: u64,
        start_height: u64,
        start_slot: u64,
        slots: u64,
    ) -> (bool, u64) {
        if self.genesis_unix_ms > 0 && slots > 0 {
            let target = if start_slot > 0 {
                start_slot.saturating_add(slots)
            } else {
                round.saturating_mul(slots)
            };
            (true, target)
        } else {
            let target = if start_height > 0 {
                start_height.saturating_add(self.beacon_window_blocks)
            } else {
                round.saturating_mul(self.beacon_window_blocks)
            };
            (false, target)
        }
    }

    /// Returns `true` if `StrongBeacon` round `round` has already frozen its `NS_BEACON_BUF` seed
    /// collection window at `(next_height, next_slot)` or has a pending derivation queued (`R2-TB-01`).
    pub fn is_beacon_round_frozen_at(&self, round: u64, next_height: u64, next_slot: u64) -> bool {
        self.beacon_frozen(round, next_height, next_slot, self.beacon_window_slots)
    }

    fn beacon_frozen(&self, round: u64, next_height: u64, next_slot: u64, slots: u64) -> bool {
        let already_queued = self.pending_syscalls.iter().any(|q| {
            q.execution().is_some_and(|e| e.beacon_round == Some(round))
                || matches!(
                    q,
                    QueuedThresholdSyscall::TkdDerive {
                        enforced_scope,
                        identity,
                        ..
                    } if identity == crate::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY
                        && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
                            == Some(round)
                )
        });
        if already_queued {
            return true;
        }
        if (self.genesis_unix_ms == 0 || slots == 0) && self.beacon_window_blocks == 0 {
            return true;
        }
        let (use_slots, target) = self.beacon_target(
            round,
            self.active_beacon_round_start_height,
            self.active_beacon_round_start_slot,
            slots,
        );
        if use_slots {
            next_slot >= target
        } else {
            next_height >= target
        }
    }

    /// O(1) certified L1 validator roster size when `beacon_l1_validators` is populated (`R2-TB-09`, `B16`).
    fn beacon_roster_size_on<A: MapRead<AccountId, PasskeyAccountState>>(&self, accounts: &A) -> usize {
        if !self.beacon_l1_validators.is_empty() {
            return self.beacon_l1_validators.len();
        }
        self.accounts
            .keys()
            .filter(|id| {
                !id.is_system_reserved()
                    && accounts.map_get(id).is_some_and(|a| {
                        (!a.is_l2_signer || a.stake_sheet.is_some())
                            && a.validator_bond() >= MIN_BEACON_CONTRIBUTOR_BOND_UQTN
                    })
            })
            .count()
    }

    /// Maximum number of pre-committed encrypted validator seeds accepted for one `StrongBeacon`
    /// round: `K = min(f_1 + 1, n)` clamped to `1..=64` (`R2-TB-02`, `R2-TB-09`, `B05`, `B16`).
    pub fn max_beacon_seed_contributors(&self) -> usize {
        self.max_beacon_seed_contributors_on(&self.accounts)
    }

    /// Minimum distinct certified L1 seed committers required for a non-weak `StrongBeacon` round
    /// (`f_1 + 1`, guaranteeing `>= 1` honest seed under `< 1/3` Byzantine faults — `R2-TB-03`).
    pub fn min_beacon_seed_contributors(&self) -> usize {
        self.max_beacon_seed_contributors()
    }

    pub(super) fn max_beacon_seed_contributors_on<A: MapRead<AccountId, PasskeyAccountState>>(
        &self,
        accounts: &A,
    ) -> usize {
        Self::beacon_cap(self.beacon_roster_size_on(accounts))
    }

    fn beacon_cap(n: usize) -> usize {
        if n == 0 {
            return 1;
        }
        let f = (n - 1) / 3;
        (f + 1).min(n).clamp(1, 64)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn validate_beacon_seed_commitment_on<
        A: MapRead<AccountId, PasskeyAccountState>,
        B: MapRead<(u64, AccountId), BeaconSeedCommitmentRecord>,
    >(
        &self,
        accounts: &A,
        roster: &BTreeSet<AccountId>,
        slots: u64,
        buffer: &B,
        round_count: usize,
        latest_round: u64,
        round: u64,
        next_height: u64,
        next_slot: u64,
        contributor: AccountId,
        ciphertext: &PqTkdCiphertext,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        if (self.genesis_unix_ms == 0 || slots == 0) && self.beacon_window_blocks == 0 {
            return Err("STRONG_BEACON_DISABLED: beacon window is 0".into());
        }
        let expected_round = latest_round.saturating_add(1);
        if round != expected_round {
            return Err(format!(
                "BEACON_ROUND_MISMATCH: expected active round {}, got {}",
                expected_round, round
            ));
        }
        if self.active_beacon_batch_covers_base(round) {
            return Err("USE_EPHEMERAL_BEACON_SEED_FOR_ACTIVE_BATCH".into());
        }
        if self.beacon_frozen(round, next_height, next_slot, slots) {
            return Err(format!(
                "BEACON_ROUND_COLLECTION_FROZEN: round {} seed collection window has closed before height {} / slot {}",
                round, next_height, next_slot
            ));
        }
        if contributor.is_system_reserved() {
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: system accounts cannot commit beacon seeds".into());
        }
        if !roster.is_empty() && !roster.contains(&contributor)
        {
            return Err(format!(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: account {} is not in the certified L1 validator roster",
                contributor
            ));
        }
        let acct = accounts
            .map_get(&contributor)
            .ok_or("UNKNOWN_BEACON_CONTRIBUTOR")?;
        if roster.is_empty() && acct.is_l2_signer && acct.stake_sheet.is_none() {
            return Err(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: L2-only signer account cannot commit L1 StrongBeacon seeds"
                    .into(),
            );
        }
        if acct.validator_bond() < MIN_BEACON_CONTRIBUTOR_BOND_UQTN {
            return Err(format!(
                "INSUFFICIENT_VALIDATOR_BOND: beacon seed contributor needs >= {} uQTN bond, has {}",
                MIN_BEACON_CONTRIBUTOR_BOND_UQTN, acct.validator_bond()
            ));
        }
        if buffer.map_contains_key(&(round, contributor)) {
            return Err("DUPLICATE_BEACON_SEED_COMMITMENT: validator already committed for round".into());
        }
        let cap = if roster.is_empty() {
            self.max_beacon_seed_contributors_on(accounts)
        } else {
            Self::beacon_cap(roster.len())
        };
        if round_count >= cap {
            return Err(format!(
                "BEACON_ROUND_BUFFER_FULL: round {} already has {}/{} seed commitments",
                round, round_count, cap
            ));
        }
        if witness_free_replay && ciphertext.is_pruned_seed() {
            return Ok(());
        }
        if ciphertext.beacon_master_key_id
            != self.beacon_master_for_round(round).map(|r| r.master_key_id)
        {
            return Err("BEACON_SEED_MASTER_MISMATCH".into());
        }
        if ciphertext.encrypted_payload.len() != 32 {
            return Err(format!(
                "INVALID_BEACON_SEED_LEN: expected 32-byte encrypted seed, got {} B",
                ciphertext.encrypted_payload.len()
            ));
        }
        let enforced_scope = TkdIdentityScope::BeaconRound { round }
            .canonical_scope_for_chain(&self.chain_id);
        ciphertext.validate_structure(
            &enforced_scope,
            crate::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY,
        )?;
        Ok(())
    }

    pub(crate) fn record_beacon_seed_commitment(
        &mut self,
        round: u64,
        contributor: AccountId,
        committed_height: u64,
        ciphertext: PqTkdCiphertext,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        let round_count = self
            .beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .count();
        let approx_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            committed_height
        };
        self.validate_beacon_seed_commitment_on(
            &self.accounts,
            &self.beacon_l1_validators,
            self.beacon_window_slots,
            &self.beacon_buffer,
            round_count,
            self.latest_strong_beacon_round,
            round,
            committed_height,
            approx_slot,
            contributor,
            &ciphertext,
            witness_free_replay,
        )?;
        self.beacon_buffer.insert(
            (round, contributor),
            BeaconSeedCommitmentRecord::new(round, contributor, committed_height, ciphertext),
        );
        Ok(())
    }

    /// Collects active L2 committee members' `ML-DSA-65` authentication public keys (`NodeId -> PK`).
    pub fn l2_committee_auth_pks(&self) -> BTreeMap<NodeId, [u8; PK_BYTES]> {
        let mut pks = BTreeMap::new();
        if let Some(st) = self.committee_epochs.get(&ThresholdKeySlot::Tkd) {
            for (&node_id, acct) in &st.members {
                if let Some(reg) = self.l2_signers.get(acct) {
                    if reg.active
                        && self
                            .accounts
                            .get(acct)
                            .is_some_and(|a| a.signer_bond() >= MIN_L2_SIGNER_BOND_UQTN)
                    {
                        pks.insert(node_id, *reg.auth_pk);
                    }
                }
            }
        }
        pks
    }

    /// Returns `true` if the active ephemeral RLWE-PKE `BeaconPkBatchRecord` in committed
    /// `self.beacon_entries` covers `round`.
    pub fn active_beacon_batch_covers_base(&self, round: u64) -> bool {
        let Some(batch_id) = self.active_beacon_batch_id else {
            return false;
        };
        matches!(
            self.beacon_entries.get(&beacon_batch_state_key(batch_id)),
            Some(BeaconNamespaceEntry::EphemeralBatch { batch })
                if batch.manifest.contains_round(round)
        )
    }

    /// Returns `true` if an active ephemeral RLWE-PKE `BeaconPkBatchRecord` covers `round`.
    pub fn active_beacon_batch_covers(
        &self,
        entries: &OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        round: u64,
    ) -> bool {
        let Some(batch_id) = self.active_beacon_batch_id else {
            return false;
        };
        matches!(
            entries.map_get(&beacon_batch_state_key(batch_id)),
            Some(BeaconNamespaceEntry::EphemeralBatch { batch })
                if batch.manifest.contains_round(round)
        )
    }

    pub(super) fn ensure_no_legacy_beacon_pending(&self) -> Result<(), String> {
        if self.pending_syscalls.iter().any(|q| {
            q.execution().is_some_and(|e| e.beacon_round.is_some())
                || matches!(q, QueuedThresholdSyscall::TkdDerive { enforced_scope, identity, .. }
                    if identity == crate::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY
                        && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope).is_some())
        }) {
            return Err("LEGACY_BEACON_PENDING".into());
        }
        Ok(())
    }

    /// Registers a committee-signed ephemeral RLWE-PKE `StrongBeacon` batch (`Phase 4A`).
    pub(crate) fn register_beacon_pk_batch(
        &mut self,
        batch: crate::beacon_pke::BeaconPkBatchRecord,
        dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        let _ = batch.manifest.round_count()?;
        let batch_id = batch.manifest.batch_id;
        if let Some(prev_id) = self.active_beacon_batch_id {
            if batch_id <= prev_id {
                return Err(format!(
                    "NON_MONOTONIC_BEACON_PK_BATCH_ID: new={batch_id} <= active={prev_id}"
                ));
            }
        }
        let key = beacon_batch_state_key(batch_id);
        if self.beacon_entries.contains_key(&key) {
            return Err(format!("DUPLICATE_BEACON_PK_BATCH: batch_id={batch_id}"));
        }
        let next_round = self.latest_strong_beacon_round.saturating_add(1);
        if batch.manifest.end_round <= next_round {
            return Err("STALE_BEACON_PK_BATCH".into());
        }
        self.ensure_no_legacy_beacon_pending()?;
        if batch.manifest.start_round > next_round {
            return Err("BEACON_BATCH_SWITCH_TOO_EARLY".into());
        }
        // Prevent mid-round transition (legacy MP12 -> ephemeral or old batch -> new batch) while
        // commitments for `next_round` are already buffered, which would cause false slashing.
        if self
            .beacon_buffer
            .range((next_round, AccountId::MIN)..=(next_round, AccountId::MAX))
            .next()
            .is_some()
        {
            return Err(format!(
                "BEACON_BATCH_SWITCH_MID_ROUND_FORBIDDEN: round {next_round} already has buffered commitments"
            ));
        }
        let auth_pks = self.l2_committee_auth_pks();
        if let Some(st) = self.committee_epochs.get(&ThresholdKeySlot::Tkd) {
            if batch.manifest.epoch != st.epoch {
                return Err(format!(
                    "BEACON_BATCH_EPOCH_MISMATCH: manifest={} active={}",
                    batch.manifest.epoch, st.epoch
                ));
            }
            if (batch.manifest.threshold as usize) != st.threshold.max(2) {
                return Err(format!(
                    "BEACON_BATCH_THRESHOLD_MISMATCH: manifest={} committee={}",
                    batch.manifest.threshold, st.threshold
                ));
            }
            if !batch.manifest.has_complete_images()
                || batch.manifest.dealer_transcript_root.is_none()
                || !batch
                    .manifest
                    .member_share_roots
                    .keys()
                    .eq(st.members.keys())
            {
                return Err("BEACON_BATCH_MEMBER_NOT_IN_COMMITTEE".into());
            }
        }
        crate::beacon_pke::verify_beacon_batch_record(&self.chain_id, &batch, &auth_pks)?;
        let prev_key = self.active_beacon_batch_id.map(beacon_batch_state_key);
        self.beacon_entries
            .insert(key, BeaconNamespaceEntry::EphemeralBatch { batch });
        if let Some(pk) = prev_key {
            self.beacon_entries.remove(&pk);
        }
        self.active_beacon_batch_id = Some(batch_id);
        if let Some(d) = dirty {
            d.beacon_entries.insert(key);
            if let Some(pk) = prev_key {
                d.beacon_entries.insert(pk);
            }
        }
        Ok(())
    }

    /// Records a compact `4.7 KiB` ephemeral RLWE-PKE encrypted validator `StrongBeacon` seed (`Phase 4A`).
    pub(crate) fn record_ephemeral_beacon_seed_commitment(
        &mut self,
        round: u64,
        contributor: AccountId,
        committed_height: u64,
        ciphertext: crate::beacon_pke::BeaconPkeCiphertext,
    ) -> Result<(), String> {
        if !self.strong_beacon_enabled() {
            return Err("STRONG_BEACON_DISABLED: beacon window is 0".into());
        }
        let expected_round = self.latest_strong_beacon_round.saturating_add(1);
        if round != expected_round {
            return Err(format!(
                "BEACON_ROUND_MISMATCH: expected active round {expected_round}, got {round}"
            ));
        }
        let batch_id = self
            .active_beacon_batch_id
            .ok_or("NO_ACTIVE_EPHEMERAL_BEACON_BATCH")?;
        let Some(BeaconNamespaceEntry::EphemeralBatch { batch }) =
            self.beacon_entries.get(&beacon_batch_state_key(batch_id))
        else {
            return Err("MISSING_ACTIVE_EPHEMERAL_BEACON_BATCH".into());
        };
        if !batch.manifest.contains_round(round) {
            return Err("EPHEMERAL_BEACON_BATCH_ROUND_OUT_OF_RANGE".into());
        }
        let round_count = self
            .beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .count();
        // `P1-3` / `P1-5`: Allow continuing an already-seeded round (`round_count > 0`) under an
        // outgoing-epoch batch so it reaches full seed security and settles cleanly, but forbid
        // opening a brand-new round (`round_count == 0`) under a stale-epoch batch so epoch
        // rotation and new-batch registration are never starved for remaining old-batch rounds.
        if round_count == 0 {
            if let Some(st) = self.committee_epochs.get(&ThresholdKeySlot::Tkd) {
                if batch.manifest.epoch != st.epoch {
                    return Err(format!(
                        "STALE_EPOCH_BEACON_BATCH_NEW_ROUND_FORBIDDEN: batch_epoch={} active_epoch={}",
                        batch.manifest.epoch, st.epoch
                    ));
                }
            }
        }
        ciphertext.validate_structure(batch_id, round)?;

        let approx_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            committed_height
        };
        if self.is_beacon_round_frozen_at(round, committed_height, approx_slot) {
            return Err(format!(
                "BEACON_ROUND_COLLECTION_FROZEN: round {round} collection window closed"
            ));
        }
        if contributor.is_system_reserved() {
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: system accounts cannot commit beacon seeds".into());
        }
        if !self.beacon_l1_validators.is_empty() && !self.beacon_l1_validators.contains(&contributor)
        {
            return Err(format!(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: account {contributor} is not in certified L1 roster"
            ));
        }
        let acct = self
            .accounts
            .get(&contributor)
            .ok_or("UNKNOWN_BEACON_CONTRIBUTOR")?;
        if self.beacon_l1_validators.is_empty() && acct.is_l2_signer && acct.stake_sheet.is_none() {
            return Err(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: L2-only signer cannot commit L1 beacon seeds"
                    .into(),
            );
        }
        if acct.validator_bond() < MIN_BEACON_CONTRIBUTOR_BOND_UQTN {
            return Err(format!(
                "INSUFFICIENT_VALIDATOR_BOND: needs >= {MIN_BEACON_CONTRIBUTOR_BOND_UQTN}, has {}",
                acct.validator_bond()
            ));
        }
        if self.beacon_buffer.contains_key(&(round, contributor)) {
            return Err("DUPLICATE_BEACON_SEED_COMMITMENT: validator already committed for round".into());
        }
        let cap = self.max_beacon_seed_contributors();
        if round_count >= cap {
            return Err(format!(
                "BEACON_ROUND_BUFFER_FULL: round {round} already has {round_count}/{cap} commitments"
            ));
        }
        self.beacon_buffer.insert(
            (round, contributor),
            BeaconSeedCommitmentRecord::new_ephemeral(round, contributor, committed_height, ciphertext),
        );
        Ok(())
    }

    /// 1-round on-chain settlement of a frozen `StrongBeacon` round using the linearly verified
    /// opened RLWE keypair `(s_r, e_r)` (`A s_r + e_r == pk_r`, 0 STARK, 0 MP12 derivations).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn settle_ephemeral_beacon_round(
        &mut self,
        round: u64,
        height: u64,
        timestamp_unix_ms: u64,
        pk: &crate::beacon_pke::BeaconRoundPublicKey,
        pk_proof: &crate::beacon_pke::BeaconMerkleProof,
        sk_s_packed: &[u8],
        sk_e_packed: &[u8],
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(), String> {
        self.ensure_no_legacy_beacon_pending()?;
        if !self.strong_beacon_enabled() {
            return Err("STRONG_BEACON_DISABLED: beacon window is 0".into());
        }
        let expected_round = self.latest_strong_beacon_round.saturating_add(1);
        if round != expected_round {
            return Err(format!(
                "BEACON_ROUND_MISMATCH: expected round {expected_round}, got {round}"
            ));
        }
        let effective_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, timestamp_unix_ms)
        } else {
            height
        };
        if !self.is_beacon_round_frozen_at(round, height, effective_slot) {
            return Err(format!(
                "BEACON_ROUND_WINDOW_NOT_MATURED: round {round} cannot settle yet at height {height} / slot {effective_slot}"
            ));
        }
        if pk.round != round {
            return Err("BEACON_PK_ROUND_MISMATCH".into());
        }
        if self.active_beacon_batch_id != Some(pk.batch_id) {
            return Err(format!(
                "INACTIVE_EPHEMERAL_BEACON_BATCH: pk.batch_id={} active={:?}",
                pk.batch_id, self.active_beacon_batch_id
            ));
        }
        let batch_key = beacon_batch_state_key(pk.batch_id);
        let manifest = match self.beacon_entries.get(&batch_key) {
            Some(BeaconNamespaceEntry::EphemeralBatch { batch }) => batch.manifest.clone(),
            _ => return Err(format!("UNKNOWN_EPHEMERAL_BEACON_BATCH: {}", pk.batch_id)),
        };
        let sk = crate::beacon_pke::verify_opened_beacon_round_secret(
            &self.chain_id,
            &manifest,
            pk,
            pk_proof,
            sk_s_packed,
            sk_e_packed,
        )?;
        let sk_digest = sk.sk_digest();

        let round_commits: Vec<BeaconSeedCommitmentRecord> = self
            .beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .map(|(_, rec)| rec.clone())
            .collect();
        if round_commits.iter().any(|rec| rec.committed_height >= height) {
            return Err(format!(
                "BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN: round {round} seed committed at or after settlement height {height}"
            ));
        }
        // Missing local witnesses are a storage error, never evidence to slash.
        for rec in &round_commits {
            let ct = rec
                .ephemeral_ciphertext
                .as_deref()
                .ok_or("BEACON_SEED_WITNESS_MISSING")?;
            if rec.ciphertext.is_some()
                || ct.beacon_digest() != rec.ciphertext_digest
                || ct.batch_id != pk.batch_id
                || ct.round != round
            {
                return Err("BEACON_EPHEMERAL_SEED_WITNESS_MISMATCH".into());
            }
        }
        let commit_refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
            round_commits.iter().map(|r| (&r.contributor, r)).collect();
        let seed_set_root = compute_beacon_seed_set_root(round, &commit_refs);
        if !round_commits.is_empty()
            && self.frozen_ephemeral_beacon() != Some((pk.batch_id, round, seed_set_root.into()))
        {
            return Err("BEACON_FREEZE_NOT_FINALIZED".into());
        }
        let total_distinct_committers = round_commits.len() as u32;

        let decryptor =
            crate::beacon_pke::PreparedBeaconRoundDecryptor::new(&self.chain_id, pk, &sk)?;
        let decrypt_one = |rec: &BeaconSeedCommitmentRecord| -> Option<zeroize::Zeroizing<[u8; 32]>> {
            let ect = rec.ephemeral_ciphertext.as_deref()?;
            decryptor.decrypt(ect).ok().map(zeroize::Zeroizing::new)
        };
        let decoded: Vec<_> = if round_commits.len() >= 4 {
            round_commits.par_iter().map(decrypt_one).collect()
        } else {
            round_commits.iter().map(decrypt_one).collect()
        };

        let mut slashed_contributors = Vec::new();
        let mut slashed_total = 0u64;
        let mut burned_total = 0u64;
        for (i, rec) in round_commits.iter().enumerate() {
            let bkey = (round, rec.contributor);
            self.beacon_buffer.remove(&bkey);
            if let Some(d) = dirty.as_deref_mut() {
                d.beacon_buffer.insert(bkey);
            }
            if decoded[i].is_none() {
                if let Some((from_bond, from_unbonding, slash_amt, burned, to_insurance)) = self
                    .accounts
                    .get(&rec.contributor)
                    .map(|acct| stake_slash_split(acct, SLASH_BPS_BEACON_GARBAGE, false))
                    .transpose()?
                {
                    if slash_amt > 0 {
                        let new_ins = self
                            .accounts
                            .get(&self.insurance_pool_account)
                            .ok_or("insurance pool account missing")?
                            .liquid_uqtn
                            .checked_add(to_insurance)
                            .ok_or("insurance pool overflow")?;
                        slashed_total = slashed_total
                            .checked_add(slash_amt)
                            .ok_or("block slash sum overflow")?;
                        burned_total = burned_total
                            .checked_add(burned)
                            .ok_or("block slash burn overflow")?;
                        if self.staking_rewards.g0.is_some() {
                            self.system_stake_change(
                                rec.contributor,
                                0,
                                slash_amt,
                                dirty.as_deref_mut(),
                            )?;
                        } else if let Some(mut a) = self.accounts.get_mut(&rec.contributor) {
                            a.locked_bond_uqtn -= from_bond;
                            a.unbonding_uqtn -= from_unbonding;
                        }
                        self.accounts
                            .get_mut(&self.insurance_pool_account)
                            .unwrap()
                            .liquid_uqtn = new_ins;
                        if let Some(d) = dirty.as_deref_mut() {
                            d.accounts.insert(rec.contributor);
                            d.accounts.insert(self.insurance_pool_account);
                        }
                    }
                }
                slashed_contributors.push(rec.contributor);
            }
        }
        if slashed_total > 0 {
            self.cumulative_slashed_uqtn = self
                .cumulative_slashed_uqtn
                .checked_add(slashed_total)
                .ok_or("cumulative slashed overflow")?;
            self.cumulative_burned_uqtn = self
                .cumulative_burned_uqtn
                .checked_add(burned_total)
                .ok_or("cumulative burned overflow")?;
            self.total_liquid_and_locked_supply_uqtn = self
                .total_liquid_and_locked_supply_uqtn
                .checked_sub(burned_total)
                .ok_or("supply underflow on beacon slash")?;
        }

        let contributor_count = total_distinct_committers - slashed_contributors.len() as u32;
        let min_contributors = self.min_beacon_seed_contributors() as u32;
        let weak = contributor_count == 0 || total_distinct_committers < min_contributors;
        let beacon_output: Hash256 = {
            use sha3::Digest;
            let mut bh = Sha3_256::new();
            bh.update(b"QTN-STRONG-BEACON-V1|");
            bh.update((self.chain_id.len() as u32).to_be_bytes());
            bh.update(self.chain_id.as_bytes());
            bh.update(round.to_be_bytes());
            bh.update(self.latest_strong_beacon);
            bh.update(contributor_count.to_be_bytes());
            for (rec, seed) in round_commits.iter().zip(decoded) {
                if let Some(seed) = seed {
                    bh.update(rec.contributor.as_bytes());
                    bh.update(seed.as_slice());
                }
            }
            bh.finalize().into()
        };

        let entry_key = beacon_round_state_key(round);
        self.beacon_entries.insert(
            entry_key,
            BeaconNamespaceEntry::StrongBeacon {
                strong_beacon: StrongBeaconRecord {
                    round,
                    target_height: height,
                    resolved_height: height,
                    resolved_timestamp_unix_ms: timestamp_unix_ms,
                    contributor_count,
                    beacon_output: ByteArray::new(beacon_output),
                    sk_digest: ByteArray::new(sk_digest),
                    slashed_contributors,
                    weak,
                    min_contributors,
                    seed_set_root: ByteArray::new(seed_set_root),
                    master_key_id: None,
                },
            },
        );
        if let Some(d) = dirty.as_deref_mut() {
            d.beacon_entries.insert(entry_key);
        }
        self.latest_strong_beacon_round = round;
        if !weak {
            self.latest_strong_beacon = beacon_output;
        }
        self.active_beacon_round_start_height = height;
        self.active_beacon_round_start_slot = effective_slot;
        Ok(())
    }

    pub fn beacon_round_frozen_at_tip(&self, round: u64) -> bool {
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            self.height
        };
        self.is_beacon_round_frozen_at(round, self.height, slot)
    }

    /// Compute solely from the committed tip. No wall-clock prediction or pending proposal.
    pub fn frozen_ephemeral_beacon(&self) -> Option<(u64, u64, ByteArray<32>)> {
        let batch = self.active_beacon_batch_id?;
        let round = self.latest_strong_beacon_round.checked_add(1)?;
        if !self.strong_beacon_enabled()
            || !self.active_beacon_batch_covers_base(round)
            || !self.beacon_round_frozen_at_tip(round)
        {
            return None;
        }
        let commits: Vec<_> = self
            .beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .map(|((_, account), rec)| (account, rec))
            .collect();
        (!commits.is_empty()).then(|| {
            (
                batch,
                round,
                compute_beacon_seed_set_root(round, &commits).into(),
            )
        })
    }

    /// Returns `Some((batch_id, round))` whenever the active ephemeral batch already has `>= 1`
    /// committed seed in `beacon_buffer` for `latest_strong_beacon_round + 1` (open or frozen).
    pub fn seeded_ephemeral_beacon_round(&self) -> Option<(u64, u64)> {
        let batch = self.active_beacon_batch_id?;
        let round = self.latest_strong_beacon_round.checked_add(1)?;
        if !self.strong_beacon_enabled() || !self.active_beacon_batch_covers_base(round) {
            return None;
        }
        self.beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .next()
            .is_some()
            .then_some((batch, round))
    }
}
