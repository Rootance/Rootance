//! Atomic gateway operations, fee settlement and development funding.

use super::*;

/// Credential + mandatory Proof-of-Possession required to OPEN a new account via the devnet faucet.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FaucetAccountOpening {
    #[cbor(key = 1)]
    pub credential: PasskeyCredential,
    #[cbor(key = 2)]
    #[serde(with = "serde_u128_nonce")]
    pub derivation_nonce: u128,
    #[cbor(key = 3)]
    pub pq_lock: bool,
    /// `COSE_Sign1` PoP over `account_registration_pop_digest(...)` (same as `RegisterAccount`).
    #[cbor(key = 4)]
    pub pop_cose_sign1: ByteBuf,
}

/// Result returned when the unified HTTP ACME / PKI gateway settles a pure-BME `Gas` fee against `Chain`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayFeeReceipt {
    #[cbor(key = 1)]
    pub payer_account: AccountId,
    #[cbor(key = 2)]
    pub sponsored: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
    /// Fixed signing-capacity `Gas` units consumed (`0` only on protocol-subsidized emergency revoke).
    #[cbor(key = 4)]
    pub gas_consumed: u64,
    /// `Gas` atomically minted on demand by an EAB sponsor (`0` when paid from prepaid `Gas`).
    #[cbor(key = 5)]
    pub gas_minted: u64,
    /// Active `RTA -> Gas` burn rate (`uRTA` per `1 Gas`) at `block_height`.
    #[cbor(key = 6)]
    pub gas_mint_rate_urta: u64,
    /// `uRTA` permanently burned during this settlement (`gas_minted * gas_mint_rate_urta`).
    #[cbor(key = 7)]
    pub total_burned_urta: u64,
    #[cbor(key = 8)]
    pub block_height: u64,
}

/// A gateway service call settled in its own block (see
/// [`Chain::settle_gateway_operation`]).
#[derive(Clone, Debug, Default)]
pub struct GatewayOperation {
    pub payer_account: AccountId,
    pub sponsor: Option<(AccountId, String)>,
    pub gas_cost: u64,
    pub note: String,
    /// System operations applied atomically with the fee (sealed into the same block).
    pub ops: Vec<SystemOp>,
    /// Seal at exactly this height (certificates embed SMT proofs built for it).
    pub at_height: Option<u64>,
}

impl GatewayOperation {
    fn into_fee(self) -> (GatewayFeeRecord, Vec<SystemOp>, Option<u64>) {
        let (sponsor_account, sponsor_id) = self.sponsor.unzip();
        let fee = GatewayFeeRecord {
            payer_account: self.payer_account,
            sponsor_account,
            sponsor_id,
            gas_cost: self.gas_cost,
            note: self.note,
        };
        (fee, self.ops, self.at_height)
    }
}

/// Most fees one gateway-operation block may carry.
pub const MAX_GATEWAY_FEES_PER_BLOCK: usize = 128;

pub(super) struct FeeBlockUndo {
    global: GlobalEconomicsState,
    accounts: account::AccountDelta,
    stake: crate::mtc_plants::OverlayMapDelta<StakeKey, StakeRow>,
    beacon: crate::mtc_plants::OverlayMapDelta<Hash256, BeaconNamespaceEntry>,
    rewards: crate::mtc_plants::RewardLedgerUndo,
    expired_dacme: Vec<(Hash256, u64)>,
}

impl FeeBlockUndo {
    pub(super) fn rollback(self, chain: &mut Chain) {
        chain.accounts.apply(self.accounts);
        self.stake.apply(&mut chain.stake_rows);
        self.beacon.apply(&mut chain.beacon_entries);
        self.rewards.rollback(&mut chain.staking_rewards);
        for (id, height) in self.expired_dacme {
            chain.used_dacme_attestations.insert(id, height);
        }
        let g = self.global;
        chain.records = g.records;
        chain.gas_rate = g.gas_rate;
        chain.emission_ema = g.emission_ema;
        chain.total_gas_supply = g.total_gas_supply;
        chain.cumulative_gas_minted = g.cumulative_gas_minted;
        chain.cumulative_gas_consumed = g.cumulative_gas_consumed;
        chain.total_liquid_and_locked_supply_urta = g.total_liquid_and_locked_supply_urta;
        chain.cumulative_burned_urta = g.cumulative_burned_urta;
        chain.fast_beacon = *g.fast_beacon;
        chain.active_beacon_round_start_height = g.active_beacon_round_start_height;
        chain.active_beacon_round_start_slot = g.active_beacon_round_start_slot;
    }
}

impl Chain {
    /// Direct kernel helper performing a strict 100%-burn pure-BME `RTA -> Gas` conversion
    /// (`payer` permanently burns `gas_amount * mint_rate_urta` `uRTA` to credit `recipient.minted_gas`).
    /// Enforces non-reserved recipient, per-window mint cap, slippage limit, and supply conservation.
    pub(crate) fn mint_gas_by_burning_rta(
        &mut self,
        payer: AccountId,
        recipient: AccountId,
        gas_amount: u64,
        max_burn_urta: u64,
    ) -> Result<u64, String> {
        if gas_amount == 0 {
            return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
        }
        if payer.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot burn RTA from a system reserved pool account"
                    .into(),
            );
        }
        if recipient.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account".into(),
            );
        }
        if self
            .accounts
            .get(&recipient)
            .is_none_or(|a| a.is_unactivated_counterfactual())
        {
            return Err("recipient account must be registered first".into());
        }
        let mut next_rate = self.gas_rate;
        let effective_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            self.height
        };
        let shards = self.active_tkd_shard_count();
        next_rate.advance_to_slot_at_height_with_reserve_for_shards(
            effective_slot,
            self.height,
            self.liquid_gas_supply(),
            self.current_reserve_vote_median_urta(),
            shards,
        );
        let new_window_minted = next_rate
            .window_gas_minted
            .checked_add(gas_amount)
            .ok_or("window gas mint overflow")?;
        if new_window_minted > next_rate.max_mint_per_window_for_shards(shards) {
            return Err(format!(
                "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas, remaining window capacity {} Gas",
                gas_amount,
                next_rate.remaining_mint_capacity_for_shards(shards)
            ));
        }
        let burn_urta = next_rate.quote_burn_urta(gas_amount)?;
        if burn_urta > max_burn_urta {
            return Err(format!(
                "GAS_SLIPPAGE_EXCEEDED: required {} uRTA > max_burn_urta {} uRTA",
                burn_urta, max_burn_urta
            ));
        }
        let payer_acct = self.accounts.get(&payer).ok_or("unknown payer account")?;
        if payer_acct.liquid_urta < burn_urta {
            return Err(format!(
                "INSUFFICIENT_LIQUID_RTA: need {} uRTA to mint {} Gas (rate {} uRTA/Gas), have {}",
                burn_urta, gas_amount, next_rate.mint_rate_urta, payer_acct.liquid_urta
            ));
        }
        payer_acct.ensure_unlocked_liquid(burn_urta, self.last_block_timestamp_ms)?;
        let new_recipient_minted = self.accounts[&recipient]
            .minted_gas
            .checked_add(gas_amount)
            .ok_or("recipient minted_gas overflow")?;
        new_recipient_minted
            .checked_add(self.accounts[&recipient].received_gas)
            .ok_or("recipient total gas overflow")?;
        let new_total_gas = self
            .total_gas_supply
            .checked_add(gas_amount)
            .ok_or("total gas supply overflow")?;
        check_refund_headroom(
            &self.pending_syscalls,
            new_total_gas,
            |id| self.accounts.get(&id).map(|a| a.total_gas()),
            Some((recipient, gas_amount)),
        )?;
        let new_cum_minted = self
            .cumulative_gas_minted
            .checked_add(gas_amount)
            .ok_or("cumulative gas minted overflow")?;
        let new_total_supply = self
            .total_liquid_and_locked_supply_urta
            .checked_sub(burn_urta)
            .ok_or("supply conservation error")?;
        let new_cum_burned = self
            .cumulative_burned_urta
            .checked_add(burn_urta)
            .ok_or("cumulative burn overflow")?;

        let mut next_ema = self.emission_ema.clone();
        next_ema.advance_to_height(effective_slot);
        next_ema.epoch_burned_urta = next_ema
            .epoch_burned_urta
            .checked_add(burn_urta)
            .ok_or("epoch burn accumulator overflow")?;

        self.accounts
            .get_mut(&payer)
            .unwrap()
            .debit_unlocked_liquid(burn_urta, self.last_block_timestamp_ms)?;
        self.accounts.get_mut(&recipient).unwrap().minted_gas = new_recipient_minted;
        next_rate.window_gas_minted = new_window_minted;
        self.gas_rate = next_rate;
        self.emission_ema = next_ema;
        self.total_gas_supply = new_total_gas;
        self.cumulative_gas_minted = new_cum_minted;
        self.total_liquid_and_locked_supply_urta = new_total_supply;
        self.cumulative_burned_urta = new_cum_burned;
        Ok(burn_urta)
    }

    /// **Devnet Faucet helper** (unauthenticated HTTP route, disabled by default):
    /// - An EXISTING account is only ever topped up (`liquid_urta`, `l1_self_bond_urta`, optional
    ///   devnet `minted_gas`). Its credentials, `pq_lock`, guardian and nonce are NEVER touched —
    ///   the faucet can not be used to inject keys into (i.e. take over) somebody else's account.
    /// - A NEW account requires `opening`: a canonical credential whose `derive_account_id(...)`
    ///   matches `account_id` AND a mandatory `COSE_Sign1` Proof-of-Possession signed by that key
    ///   (identical to `RegisterAccount::initial_pop`).
    ///
    /// Reserved `0..=u32::MAX` IDs are rejected and strict supply accounting is maintained.
    /// (Mainnet `Gas` is minted exclusively via permanent `RTA` burns.)
    ///
    /// Gateway code must not call this directly: use [`SystemOp::FaucetCredit`] (journaled and
    /// sealed into a block); direct calls are crate-internal (unit tests).
    #[cfg(test)]
    pub(crate) fn faucet_credit_devnet(
        &mut self,
        account_id: AccountId,
        opening: Option<FaucetAccountOpening>,
        add_bond_urta: u64,
        add_liquid_urta: u64,
        add_gas: u64,
    ) -> Result<&AccountState, String> {
        self.faucet_credit_devnet_inner(
            account_id,
            opening,
            add_bond_urta,
            add_liquid_urta,
            add_gas,
            false,
            None,
        )
    }

    pub(crate) fn faucet_credit_devnet_inner(
        &mut self,
        account_id: AccountId,
        opening: Option<FaucetAccountOpening>,
        add_bond_urta: u64,
        add_liquid_urta: u64,
        add_gas: u64,
        journaled: bool,
        dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<&AccountState, String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        let added = add_bond_urta
            .checked_add(add_liquid_urta)
            .ok_or("faucet supply overflow")?;
        let new_total_gas = self
            .total_gas_supply
            .checked_add(add_gas)
            .ok_or("faucet gas supply overflow")?;
        check_refund_headroom(
            &self.pending_syscalls,
            new_total_gas,
            |id| self.accounts.get(&id).map(|a| a.total_gas()),
            Some((account_id, add_gas)),
        )?;
        let new_cum_gas_minted = self
            .cumulative_gas_minted
            .checked_add(add_gas)
            .ok_or("faucet cumulative gas overflow")?;
        if self
            .accounts
            .get(&account_id)
            .is_some_and(|a| !a.is_unactivated_counterfactual())
        {
            let (new_liquid, new_minted_gas, new_supply) = {
                let acct = &self.accounts[&account_id];
                acct.validator_bond()
                    .checked_add(add_bond_urta)
                    .ok_or("bond overflow")?;
                let new_liquid = acct
                    .liquid_urta
                    .checked_add(add_liquid_urta)
                    .ok_or("liquid overflow")?;
                let new_minted_gas = acct
                    .minted_gas
                    .checked_add(add_gas)
                    .ok_or("minted_gas overflow")?;
                new_minted_gas
                    .checked_add(acct.received_gas)
                    .ok_or("total gas overflow")?;
                let new_supply = self
                    .total_liquid_and_locked_supply_urta
                    .checked_add(added)
                    .ok_or("total supply overflow")?;
                (new_liquid, new_minted_gas, new_supply)
            };
            // NOTE: `opening` (if any) is deliberately ignored for existing accounts.
            self.system_stake_change(account_id, add_bond_urta, 0, journaled, dirty)?;
            let acct = self.accounts.get_mut(&account_id).unwrap();
            acct.liquid_urta = new_liquid;
            acct.minted_gas = new_minted_gas;
            self.total_liquid_and_locked_supply_urta = new_supply;
            self.total_gas_supply = new_total_gas;
            self.cumulative_gas_minted = new_cum_gas_minted;
        } else {
            let opening = opening.ok_or(
                "FAUCET_POP_REQUIRED: opening a new account requires a credential plus a COSE_Sign1 Proof-of-Possession",
            )?;
            validate_passkey_credential(&opening.credential)?;
            verify_user_account_derivation(
                account_id,
                opening.credential.alg,
                &opening.credential.public_key_bytes,
                opening.derivation_nonce,
            )
            .map_err(|e| e.to_string())?;
            verify_account_registration_pop(
                &self.chain_id,
                account_id,
                opening.derivation_nonce,
                &opening.credential,
                opening.pq_lock,
                &opening.pop_cose_sign1,
            )?;
            self.register_derived_account_inner(
                account_id,
                opening.credential,
                opening.derivation_nonce,
                opening.pq_lock,
                add_bond_urta,
                add_liquid_urta,
                journaled,
                dirty,
            )?;
            if add_gas > 0 {
                self.accounts.get_mut(&account_id).unwrap().minted_gas = add_gas;
                self.total_gas_supply = new_total_gas;
                self.cumulative_gas_minted = new_cum_gas_minted;
            }
        }
        Ok(&self.accounts[&account_id])
    }

    /// Read-only affordability check for a gateway operation (`payer` prepaid `Gas`, or an EAB
    /// sponsor's `Gas` + on-demand `RTA -> Gas` burn capacity). Run it BEFORE asking replicas to do
    /// expensive work so unfunded callers can not consume threshold resources for free.
    pub fn preflight_gateway_fee(
        &self,
        payer_account: AccountId,
        sponsor: Option<(AccountId, String)>,
        gas_cost: u64,
    ) -> Result<(), String> {
        if gas_cost == 0 {
            return Ok(());
        }
        match sponsor {
            Some((sponsor_acct, sid)) => {
                if sponsor_acct.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: sponsor account cannot be a system pool".into(),
                    );
                }
                let sa = self
                    .accounts
                    .get(&sponsor_acct)
                    .ok_or("unknown EAB sponsor account")?;
                let shortfall = gas_cost.saturating_sub(sa.total_gas());
                if shortfall == 0 {
                    return Ok(());
                }
                let rate = self.next_block_gas_mint_rate_urta();
                let need = shortfall
                    .checked_mul(rate)
                    .ok_or("sponsor burn quote overflow")?;
                if sa.liquid_urta < need {
                    return Err(format!(
                        "INSUFFICIENT_SPONSOR_RTA: sponsor '{}' needs {} uRTA to mint {} Gas, has {}",
                        sid, need, shortfall, sa.liquid_urta
                    ));
                }
                sa.ensure_unlocked_liquid(need, self.last_block_timestamp_ms)?;
                Ok(())
            }
            None => {
                if payer_account.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: payer account cannot be a system pool".into(),
                    );
                }
                let pa = self
                    .accounts
                    .get(&payer_account)
                    .ok_or("unknown payer account (fund via burn-gas, faucet, or attach an EAB sponsor)")?;
                if pa.total_gas() < gas_cost {
                    return Err(format!(
                        "INSUFFICIENT_GAS: need {} Gas, have {} Gas",
                        gas_cost,
                        pa.total_gas()
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn p2p_threshold_sign(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.check_unjournaled_mutation_before_step();
        let _ = Self::provision_one_presig_bundle; // keep method surfaced cleanly without dead_code warnings
        let res = self.presig_coord().threshold_sign(preferred, msg);
        if !self
            .wal_unjournaled_mutation
            .load(std::sync::atomic::Ordering::SeqCst)
            && self.pending_system_ops.is_empty()
        {
            let has_base = self.wal_baseline_state_root.lock().unwrap().is_some();
            if has_base {
                let refreshed = self.v8_state_root();
                *self.wal_baseline_state_root.lock().unwrap() = Some(refreshed);
            }
        }
        res
    }

    /// Settles a unified gateway service call (`ACME`, `PQ-ICCSA`, `PQ-TKD`) under the E-RoT
    /// pure-BME `Gas` model, then seals a finalized PoS-BFT block with a `43-of-64` PQ consensus signature.
    ///
    /// - When `sponsor` is `Some((sponsor_id_acct, label))`, deducts `gas_cost` from the sponsor's
    ///   prepaid `Gas` (`received_gas` first, then `minted_gas`), atomically burning
    ///   `shortfall * mint_rate_urta` `uRTA` on demand if needed (100% permanently burned).
    /// - When `sponsor` is `None`, strictly requires `payer_account.total_gas() >= gas_cost`
    ///   (except `gas_cost == 0` for protocol-subsidized emergency WebPKI revocation).
    ///
    /// `op.ops` (gateway [`SystemOp`]s: certificate records, identity bindings, account opening,
    /// faucet credits, ...) are applied first and sealed into the SAME block as the fee; if any
    /// operation or the fee fails, the ledger is rolled back and nothing is journaled.
    pub fn settle_gateway_operation(
        &mut self,
        proposer_account: AccountId,
        op: GatewayOperation,
    ) -> Result<(FinalizedPublicBlock, GatewayFeeReceipt), String> {
        let (fee, ops, at_height) = op.into_fee();
        let (blk, mut receipts) =
            self.settle_gateway_fees(proposer_account, vec![fee], ops, at_height)?;
        Ok((blk, receipts.remove(0)))
    }

    /// Settles several fees, each with its own payer or sponsor, and their operations in ONE
    /// block. All or nothing: one failing fee or operation rolls the whole batch back. Receipts
    /// follow the order of `fees`, which is also the charging order.
    pub fn settle_gateway_fees(
        &mut self,
        proposer_account: AccountId,
        fees: Vec<GatewayFeeRecord>,
        ops: Vec<SystemOp>,
        at_height: Option<u64>,
    ) -> Result<(FinalizedPublicBlock, Vec<GatewayFeeReceipt>), String> {
        if ops.is_empty() {
            return self.execute_fee_block(proposer_account, fees, at_height, None);
        }
        // Cheap pre-checks before touching the ledger.
        self.check_next_block_slot(at_height)?;
        let undo = LedgerUndo::capture(self, &ops);
        let batch_defer = ops.len() > 1;
        if batch_defer {
            self.cert_registry.mtc_logs.begin_deferred_disk_sync();
        }
        let mut res = Ok(());
        for sys_op in ops {
            res = self.apply_system_op(sys_op);
            if res.is_err() {
                break;
            }
        }
        if batch_defer {
            if res.is_ok() {
                res = self.cert_registry.mtc_logs.flush_deferred_disk_sync();
            } else {
                self.cert_registry.mtc_logs.abort_deferred_disk_sync();
            }
        }
        let out = res.and_then(|_| self.execute_fee_block(proposer_account, fees, at_height, None));
        if out.is_err() {
            undo.restore(self);
        }
        out
    }

    /// Atomically applies protocol/operator [`SystemOp`]s and seals them into a finalized 0-Gas
    /// block, rolling back all ledger mutations if any operation or block seal fails (`C2`).
    pub fn settle_system_ops_block(
        &mut self,
        proposer_account: AccountId,
        ops: Vec<SystemOp>,
        at_height: Option<u64>,
    ) -> Result<FinalizedPublicBlock, String> {
        if ops.is_empty() {
            return self.produce_and_finalize_block(proposer_account, Vec::new());
        }
        self.check_next_block_slot(at_height)?;
        let undo = LedgerUndo::capture(self, &ops);
        let mut res = Ok(());
        for sys_op in ops {
            res = self.apply_system_op(sys_op);
            if res.is_err() {
                break;
            }
        }
        let out = res.and_then(|_| self.produce_and_finalize_block(proposer_account, Vec::new()));
        if out.is_err() {
            undo.restore(self);
        }
        out
    }

    /// Applies a batch of gateway system operations atomically (rolling back ALL mutations and
    /// journal entries on any error) WITHOUT sealing a dedicated block. Used by zero-Gas account
    /// operations during same-slot bursts so unauthenticated traffic cannot advance `height` into
    /// `BLOCK_RATE_LIMITED`; the journaled operations are sealed verbatim into the next block.
    pub fn apply_system_ops_atomic(&mut self, ops: Vec<SystemOp>) -> Result<(), String> {
        if ops.is_empty() {
            return Ok(());
        }
        let undo = LedgerUndo::capture(self, &ops);
        for sys_op in ops {
            if let Err(e) = self.apply_system_op(sys_op) {
                undo.restore(self);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Returns `true` when sealing a block now does not run ahead of the current wall-clock slot
    /// (always `true` in manual-clock mode; in wall-clock mode, `slot(now) > self.height`).
    pub fn can_seal_without_run_ahead(&self) -> bool {
        match self.clock.slot_at(unix_now_ms()) {
            None => true,
            Some(slot) => slot > self.height,
        }
    }

    /// Settles gateway fees in their own block (live: `replay = None`; replay: inputs from the
    /// recorded block).
    pub(super) fn execute_fee_block(
        &mut self,
        proposer_account: AccountId,
        fees: Vec<GatewayFeeRecord>,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<(FinalizedPublicBlock, Vec<GatewayFeeReceipt>), String> {
        let (inputs, receipts) =
            self.stage_fee_block(proposer_account, fees, at_height, replay, None, None, None)?;
        let blk = self.seal_block(inputs, replay)?;
        Ok((blk, receipts))
    }

    /// Shared by live standalone fee settlement and canonical replay. Replay
    /// needs the write set before sealing, including pool credits and expiry.
    pub(super) fn stage_fee_block(
        &mut self,
        proposer_account: AccountId,
        fees: Vec<GatewayFeeRecord>,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
        mut dirty: Option<&mut DirtyStateTracker>,
        prefetch: Option<&paged_cache::BlockPrefetchContext>,
        undo: Option<&mut Option<Box<FeeBlockUndo>>>,
    ) -> Result<(BlockSealInputs, Vec<GatewayFeeReceipt>), String> {
        if replay.is_none() {
            self.check_unjournaled_mutation_before_step();
        }
        if fees.is_empty() || fees.len() > MAX_GATEWAY_FEES_PER_BLOCK {
            return Err(format!(
                "GATEWAY_FEE_COUNT_INVALID: {} fees, a block carries 1 to {}",
                fees.len(),
                MAX_GATEWAY_FEES_PER_BLOCK
            ));
        }
        let total_gas = GatewayFeeRecord::checked_total_gas(&fees)?;
        let (new_height, timestamp_unix_ms, mut block_entropy) =
            self.next_block_slot(at_height, replay)?;
        let (effective_slot, emission_slots) = if self.genesis_unix_ms > 0 {
            let prev_ts = if self.last_block_timestamp_ms == 0 {
                self.genesis_unix_ms
            } else {
                self.last_block_timestamp_ms
            };
            (
                wall_slot(self.genesis_unix_ms, timestamp_unix_ms),
                wall_slot_emission_slots(self.genesis_unix_ms, prev_ts, timestamp_unix_ms),
            )
        } else {
            (new_height, emission_slots(self.height, new_height))
        };
        if total_gas > MAX_BLOCK_GAS {
            return Err(format!(
                "BLOCK_GAS_LIMIT_EXCEEDED: operations cost {} Gas > block cap {} Gas",
                total_gas, MAX_BLOCK_GAS
            ));
        }
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        let mut staged_accounts = match prefetch {
            Some(pf) => OverlayMap::with_resident_and_prefetched(&self.accounts, &pf.accounts),
            None => OverlayMap::new(&self.accounts),
        };
        let mut staged_gas_rate = self.gas_rate;
        let mut staged_ema = self.emission_ema.clone();
        let mut staged_rewards = RewardLedgerOverlay::new(&self.staking_rewards);
        let mut staged_total_gas_supply = self.total_gas_supply;
        let mut staged_stake = match prefetch {
            Some(pf) => OverlayMap::with_prefetched(&pf.stake),
            None => OverlayMap::new(&self.stake_rows),
        };
        let mut fee_records = self.records;
        crate::records::advance_protocol(&mut fee_records, new_height, timestamp_unix_ms)?;
        let mut activation = DirtyStateTracker::default();
        self.stage_system_stake(
            &mut staged_rewards.header,
            &mut staged_accounts,
            &mut activation.accounts,
            timestamp_unix_ms,
        )?;
        if let Some(pf) = prefetch {
            staged_rewards.header.cleanup_prefetched(
                &pf.expired_checkpoints,
                &mut staged_stake,
                timestamp_unix_ms,
            )?;
        } else {
            staged_rewards.header.cleanup(
                &self.stake_rows,
                &mut staged_stake,
                timestamp_unix_ms,
            )?;
        }
        let vote_median = self.current_reserve_vote_median_urta();
        let shards = self.active_tkd_shard_count();
        staged_gas_rate.advance_to_slot_at_height_with_reserve_for_shards(
            effective_slot,
            new_height,
            crate::records::liquid_gas_supply(staged_total_gas_supply, self.records),
            vote_median,
            shards,
        );
        let active_rate = staged_gas_rate.mint_rate_urta;
        let active_reserve = staged_gas_rate.reserve_rate_urta;

        let mut gas_minted = 0u64;
        let mut gas_mint_burned_urta = 0u64;
        let mut receipts = Vec::with_capacity(fees.len());
        for fee in &fees {
            let payer_account = fee.payer_account;
            let gas_cost = fee.gas_cost;
            let sponsor = fee.sponsor();
            let (minted, burned, sponsored, sponsor_id, billed_acct) = if let Some((sponsor_acct_id, sid)) = sponsor {
                if sponsor_acct_id.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: sponsor account cannot be a system pool".into(),
                    );
                }
                let sa = staged_accounts
                    .get_mut(&sponsor_acct_id)
                    .ok_or("unknown EAB sponsor account")?;
                let shortfall = gas_cost.saturating_sub(sa.total_gas());
                let burn_urta = if shortfall > 0 {
                    let new_win_minted = staged_gas_rate
                        .window_gas_minted
                        .checked_add(shortfall)
                        .ok_or("window gas mint overflow")?;
                    if new_win_minted > staged_gas_rate.max_mint_per_window_for_shards(shards) {
                        return Err(format!(
                            "GAS_WINDOW_MINT_CAP_EXCEEDED: sponsor '{}' needs {} Gas, remaining window capacity {} Gas",
                            sid,
                            shortfall,
                            staged_gas_rate.remaining_mint_capacity_for_shards(shards)
                        ));
                    }
                    let q = staged_gas_rate.quote_burn_urta(shortfall)?;
                    if sa.liquid_urta < q {
                        return Err(format!(
                            "INSUFFICIENT_SPONSOR_RTA: sponsor '{}' needs {} uRTA to mint {} Gas (rate {} uRTA/Gas), has {}",
                            sid, q, shortfall, active_rate, sa.liquid_urta
                        ));
                    }
                    sa.debit_unlocked_liquid(q, timestamp_unix_ms)?;
                    let new_minted = sa
                        .minted_gas
                        .checked_add(shortfall)
                        .ok_or("sponsor minted_gas overflow")?;
                    new_minted
                        .checked_add(sa.received_gas)
                        .ok_or("sponsor total gas overflow")?;
                    sa.minted_gas = new_minted;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_add(shortfall)
                        .ok_or("total gas supply overflow")?;
                    staged_gas_rate.window_gas_minted = new_win_minted;
                    q
                } else {
                    0
                };
                if gas_cost > 0 {
                    sa.consume_gas(gas_cost)?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_sub(gas_cost)
                        .ok_or("total gas supply underflow")?;
                    staged_gas_rate.window_gas_consumed = staged_gas_rate
                        .window_gas_consumed
                        .checked_add(gas_cost)
                        .ok_or("window gas consumed overflow")?;
                }
                (shortfall, burn_urta, true, Some(sid), sponsor_acct_id)
            } else {
                if payer_account.is_system_reserved() && gas_cost > 0 {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: payer account cannot be a system pool".into(),
                    );
                }
                let pa = staged_accounts
                    .get_mut(&payer_account)
                    .ok_or("unknown payer account (fund via faucet, burn RTA for Gas, or attach EAB sponsor)")?;
                if gas_cost > 0 {
                    if pa.total_gas() < gas_cost {
                        return Err(format!(
                            "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn RTA via BurnRtaForGas first; current rate {} uRTA/Gas)",
                            gas_cost, pa.total_gas(), active_rate
                        ));
                    }
                    pa.consume_gas(gas_cost)?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_sub(gas_cost)
                        .ok_or("total gas supply underflow")?;
                    staged_gas_rate.window_gas_consumed = staged_gas_rate
                        .window_gas_consumed
                        .checked_add(gas_cost)
                        .ok_or("window gas consumed overflow")?;
                }
                (0, 0, false, None, payer_account)
            };
            gas_minted = gas_minted
                .checked_add(minted)
                .ok_or("block gas minted overflow")?;
            gas_mint_burned_urta = gas_mint_burned_urta
                .checked_add(burned)
                .ok_or("block gas burn overflow")?;
            receipts.push(GatewayFeeReceipt {
                payer_account: billed_acct,
                sponsored,
                sponsor_id,
                gas_consumed: gas_cost,
                gas_minted: minted,
                gas_mint_rate_urta: active_rate,
                total_burned_urta: burned,
                block_height: new_height,
            });
        }

        // E-RoT five-pool PoS split (35 / 40 / 15 / 7 / 3) + 30d EMA burn recycling + 5% insurance
        // cap auto-burn + staking reward distribution.
        check_refund_headroom(
            &self.pending_syscalls,
            staged_total_gas_supply,
            |id| staged_accounts.get(&id).map(|a| a.total_gas()),
            None,
        )?;
        let settlement = self.settle_five_pools_on(
            &mut staged_accounts,
            &mut staged_ema,
            &mut staged_rewards,
            fee_records,
            proposer_account,
            total_gas,
            Some(&mut activation.accounts),
            effective_slot,
            emission_slots,
            gas_mint_burned_urta,
            0,
        )?;
        let RewardLedgerOverlay {
            ref mut header,
            ref mut validator_carry_urta,
            ref mut signer_carry_urta,
            ..
        } = staged_rewards;
        header.finish_block(
            self,
            &mut staged_accounts,
            &activation.accounts,
            validator_carry_urta,
            signer_carry_urta,
        )?;
        let new_cum_gas_minted = self
            .cumulative_gas_minted
            .checked_add(gas_minted)
            .ok_or("cumulative gas minted overflow")?;
        let new_cum_gas_consumed = self
            .cumulative_gas_consumed
            .checked_add(total_gas)
            .ok_or("cumulative gas consumed overflow")?;

        let (randao_reveal, next_randao_commit, next_fast_beacon) =
            self.verify_or_derive_randao_on_staged(
                &mut staged_accounts,
                None,
                proposer_account,
                new_height,
                &mut block_entropy,
                self.latest_strong_beacon,
                replay.and_then(|b| {
                    let r = *b.pos_seal.randao_reveal;
                    let c = *b.pos_seal.next_randao_commit;
                    (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
                }),
                replay.is_some(),
                false,
                false,
            )?;

        // `R2-TB-05`, `R2-TB-06`, `B09`: Bind any pending `AnchorTimestampDigest` and
        // `ArchivePublicTimelockKey` system ops to the executing block's exact `(new_height, timestamp_unix_ms)`
        // and `next_fast_beacon` (live stamps them; replay strictly verifies equality!).
        let mut staged_beacon_entries = OverlayMap::new(&self.beacon_entries);
        let mut round_height = self.active_beacon_round_start_height;
        let mut round_slot = self.active_beacon_round_start_slot;
        Self::reconcile_block_time_system_ops(
            &mut self.pending_system_ops,
            &mut staged_beacon_entries,
            None,
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            self.latest_strong_beacon,
            self.genesis_unix_ms,
            &mut round_height,
            &mut round_slot,
            replay.is_some(),
        )?;

        self.stage_dacme_checkpoints(
            &self.dacme_attestor_pks,
            &mut staged_beacon_entries,
            new_height,
            next_fast_beacon,
            self.latest_strong_beacon,
        );
        let stake_delta = staged_stake.detach();
        let accounts_delta = staged_accounts.detach();
        let rewards_delta = staged_rewards.detach();
        let beacon_entries_delta = staged_beacon_entries.detach();
        if let Some(d) = dirty.as_deref_mut() {
            d.stake_rows
                .extend(stake_delta.changes().map(|(key, _)| *key));
            d.accounts
                .extend(accounts_delta.changes().map(|(id, _)| *id));
            d.beacon_entries
                .extend(beacon_entries_delta.changes().map(|(k, _)| *k));
        }
        if prefetch.is_some_and(|pf| pf.total_miss_count() > 0) {
            return Err("PAGED_PREFETCH_KEY_MISS: gateway fee".into());
        }
        if let Some(slot) = undo {
            *slot = Some(Box::new(FeeBlockUndo {
                global: self.export_global_economics_state(),
                accounts: self.accounts.apply_reversible(accounts_delta),
                stake: stake_delta.apply_reversible(&mut self.stake_rows),
                beacon: beacon_entries_delta.apply_reversible(&mut self.beacon_entries),
                rewards: rewards_delta.apply_reversible(&mut self.staking_rewards),
                expired_dacme: self
                    .used_dacme_attestations
                    .iter()
                    .filter_map(|(&id, &exp)| (exp < new_height).then_some((id, exp)))
                    .collect(),
            }));
        } else {
            stake_delta.apply(&mut self.stake_rows);
            self.accounts.apply(accounts_delta);
            beacon_entries_delta.apply(&mut self.beacon_entries);
            rewards_delta.apply(&mut self.staking_rewards);
        }
        self.active_beacon_round_start_height = round_height;
        self.active_beacon_round_start_slot = round_slot;
        self.records = fee_records;
        self.gas_rate = staged_gas_rate;
        self.emission_ema = staged_ema;
        self.total_gas_supply = staged_total_gas_supply;
        self.cumulative_gas_minted = new_cum_gas_minted;
        self.cumulative_gas_consumed = new_cum_gas_consumed;
        self.total_liquid_and_locked_supply_urta = settlement.new_total_supply;
        self.cumulative_burned_urta = settlement.new_cum_burned;
        self.fast_beacon = next_fast_beacon;
        self.used_dacme_attestations.retain(|key, exp| {
            if *exp >= new_height {
                return true;
            }
            if let Some(d) = dirty.as_deref_mut() {
                d.dacme_attestations.insert(*key);
            }
            false
        });

        let economic_epoch = effective_slot / EPOCH_BLOCKS;
        let note = match fees.as_slice() {
            [fee] => fee.note.clone(),
            _ => format!("gateway-fees:{}", fees.len()),
        };
        let inputs = BlockSealInputs {
            canonical_header_digest: None,
            proposer_account,
            new_height,
            economic_epoch,
            timestamp_unix_ms,
            prev_block_hash,
            txs: Vec::new(),
            gateway_fees: fees,
            block_entropy,
            delivered_receipts: Vec::new(),
            gas_minted,
            gas_consumed: total_gas,
            gas_refunded: 0,
            gas_mint_burned_urta,
            gas_mint_rate_urta: active_rate,
            reserve_rate_urta: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        };
        Ok((inputs, receipts))
    }
}
