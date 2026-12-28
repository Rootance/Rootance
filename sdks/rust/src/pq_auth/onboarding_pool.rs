//! Lock-free `K = 256` sharded onboarding sub-account batch coordinator (`RFC-005` §7.2).
//!
//! Eliminates single-faucet `MAX_MEMPOOL_NONCE_AHEAD = 64` head-of-line blocking without any
//! privileged on-chain `Sponsor` role:
//! - Distributes incoming user registrations across `K` (`1..=256`, default `256`) standard
//!   `pq_lock = true` sub-accounts holding real 100%-burned `minted_gas`;
//! - Packs up to `32` (`MAX_BATCH_REGISTER_ACCOUNTS`) registrations per transaction;
//! - Sustains up to `256 * 64 * 32 = 524,288` concurrent in-flight account openings across all
//!   L1 validators' `CH_MEMPOOL_BATCH` micro-batch pipelines (`primary = hash(sender) % N`).

use fips204::ml_dsa_65;
use rta_core::chain_kernel::{
    sign_passkey_tx_for_chain, AccountId, AccountRegistrationItem, SignedPasskeyTx,
    SystemPrimitivePayload, GAS_COST_LIGHT_STATE, MAX_BATCH_REGISTER_ACCOUNTS,
    MAX_MEMPOOL_NONCE_AHEAD,
};
use serde_bytes::ByteBuf;
use std::collections::VecDeque;

/// Default sharded faucet pool width (`256` sub-accounts, `RFC-005` §7.2).
pub const DEFAULT_ONBOARDING_POOL_SHARDS: usize = 256;

/// Deterministic primary validator index matching `rta-node`'s `primary_backup_validators_for_sender`
/// (`CH_MEMPOOL_BATCH` sender routing: `u64::from_le_bytes(sender[0..8]) % n`).
pub fn micro_batch_primary_validator(sender: &AccountId, validator_count: usize) -> usize {
    if validator_count <= 1 {
        return 0;
    }
    let prefix = u64::from_le_bytes(
        sender.as_bytes()[0..8]
            .try_into()
            .expect("AccountId is 16 bytes"),
    );
    (prefix % (validator_count as u64)) as usize
}

/// Deterministic shard index `0..shard_count` for a prospective `new_account_id`.
#[inline]
pub fn onboarding_shard_for_account(new_account_id: &AccountId, shard_count: usize) -> usize {
    assert!(shard_count > 0);
    let prefix = u16::from_be_bytes([new_account_id.as_bytes()[0], new_account_id.as_bytes()[1]]);
    (prefix as usize) % shard_count
}

/// Exact `Gas` debited from a sub-account's `minted_gas` for a batch of `items`:
/// `(execution_fee_gas, one_hop_seeded_gas)`.
pub fn quote_batch_registration_minted_gas(items: &[AccountRegistrationItem]) -> Result<(u64, u64), String> {
    if items.is_empty() || items.len() > MAX_BATCH_REGISTER_ACCOUNTS {
        return Err("INVALID_BATCH_REGISTER_ACCOUNTS: batch size must be 1..=32".into());
    }
    let anchor_gas = items
        .iter()
        .filter(|i| i.inline_pq_auth_anchor.is_some())
        .count() as u64;
    let exec_gas = GAS_COST_LIGHT_STATE
        .checked_add(items.len() as u64)
        .and_then(|g| g.checked_add(anchor_gas))
        .ok_or("batch execution gas overflow")?;
    let seeded_gas = items
        .iter()
        .try_fold(0u64, |acc, i| acc.checked_add(i.initial_received_gas))
        .ok_or("batch initial_received_gas overflow")?;
    Ok((exec_gas, seeded_gas))
}

/// State of one funded `pq_lock = true` sub-account in [`ShardedOnboardingPool`].
pub struct OnboardingSubAccount {
    pub account_id: AccountId,
    pub cred_id: String,
    pub signing_key: ml_dsa_65::PrivateKey,
    pub confirmed_nonce: u64,
    pub next_nonce: u64,
    pub available_minted_gas: u64,
    pub available_liquid_urta: u64,
    // (nonce, minted Gas debit, liquid RTA debit) for emitted, unconfirmed batches.
    pending_debits: VecDeque<(u64, u64, u64)>,
    queue: VecDeque<(AccountRegistrationItem, ByteBuf)>,
}

impl OnboardingSubAccount {
    pub fn new(
        account_id: AccountId,
        cred_id: impl Into<String>,
        signing_key: ml_dsa_65::PrivateKey,
        confirmed_nonce: u64,
        available_minted_gas: u64,
        available_liquid_urta: u64,
    ) -> Self {
        Self {
            account_id,
            cred_id: cred_id.into(),
            signing_key,
            confirmed_nonce,
            next_nonce: confirmed_nonce.saturating_add(1),
            available_minted_gas,
            available_liquid_urta,
            pending_debits: VecDeque::new(),
            queue: VecDeque::new(),
        }
    }

    #[inline]
    pub fn in_flight_txs(&self) -> u64 {
        self.next_nonce
            .saturating_sub(self.confirmed_nonce.saturating_add(1))
    }

    #[inline]
    pub fn queued_registrations(&self) -> usize {
        self.queue.len()
    }
}

/// `K`-way sharded `BatchRegisterAccounts` dispatcher (`RFC-005` §7.2).
pub struct ShardedOnboardingPool {
    chain_id: String,
    shards: Vec<OnboardingSubAccount>,
}

impl ShardedOnboardingPool {
    pub fn new(
        chain_id: impl Into<String>,
        shards: Vec<OnboardingSubAccount>,
    ) -> Result<Self, String> {
        let chain_id = chain_id.into();
        if chain_id.is_empty() || shards.is_empty() || shards.len() > DEFAULT_ONBOARDING_POOL_SHARDS {
            return Err("INVALID_ONBOARDING_POOL: expected 1..=256 sub-accounts".into());
        }
        if shards.iter().any(|s| s.account_id.is_system_reserved()) {
            return Err("INVALID_ONBOARDING_POOL: sub-account cannot be system reserved".into());
        }
        let mut senders = std::collections::BTreeSet::new();
        if shards.iter().any(|s| !senders.insert(s.account_id)) {
            return Err("INVALID_ONBOARDING_POOL: duplicate sub-account".into());
        }
        Ok(Self { chain_id, shards })
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Maximum concurrent in-flight account registrations across all shards (`K * 64 * 32`).
    pub fn max_concurrent_inflight_registrations(&self) -> usize {
        self.shards.len()
            * (MAX_MEMPOOL_NONCE_AHEAD as usize)
            * MAX_BATCH_REGISTER_ACCOUNTS
    }

    /// Enqueues one pre-verified user registration into its deterministic shard queue.
    pub fn enqueue(
        &mut self,
        item: AccountRegistrationItem,
        pop_signature: Vec<u8>,
    ) -> Result<usize, String> {
        if item.new_account_id.is_system_reserved() || pop_signature.is_empty() {
            return Err("INVALID_REGISTRATION_ITEM".into());
        }
        if let Some(ref anchor) = item.inline_pq_auth_anchor {
            anchor.validate()?;
        }
        let (fee, seed_gas) = quote_batch_registration_minted_gas(std::slice::from_ref(&item))?;
        fee.checked_add(seed_gas)
            .ok_or("registration gas overflow")?;
        item.initial_bond_urta
            .checked_add(item.initial_liquid_urta)
            .ok_or("item rta overflow")?;
        let shard_idx = onboarding_shard_for_account(&item.new_account_id, self.shards.len());
        self.shards[shard_idx]
            .queue
            .push_back((item, ByteBuf::from(pop_signature)));
        Ok(shard_idx)
    }

    /// Updates confirmed on-chain `(confirmed_nonce, available_minted_gas, available_liquid_urta)`
    /// for `shard_idx`, releasing its in-flight nonce window headroom.
    pub fn acknowledge_finalized(
        &mut self,
        shard_idx: usize,
        confirmed_nonce: u64,
        available_minted_gas: u64,
        available_liquid_urta: u64,
    ) -> Result<(), String> {
        let sub = self
            .shards
            .get_mut(shard_idx)
            .ok_or("ONBOARDING_SHARD_OUT_OF_RANGE")?;
        if confirmed_nonce < sub.confirmed_nonce {
            return Ok(());
        }
        sub.confirmed_nonce = confirmed_nonce;
        sub.next_nonce = sub.next_nonce.max(confirmed_nonce.saturating_add(1));
        while sub
            .pending_debits
            .front()
            .is_some_and(|&(n, _, _)| n <= confirmed_nonce)
        {
            sub.pending_debits.pop_front();
        }
        sub.available_minted_gas = available_minted_gas;
        sub.available_liquid_urta = available_liquid_urta;
        for &(_, gas, rta) in &sub.pending_debits {
            sub.available_minted_gas = sub.available_minted_gas.saturating_sub(gas);
            sub.available_liquid_urta = sub.available_liquid_urta.saturating_sub(rta);
        }
        Ok(())
    }

    /// Flushes ready `BatchRegisterAccounts` transactions (`1..=32` accounts each) across all
    /// shards while respecting each shard's `MAX_MEMPOOL_NONCE_AHEAD` (`64`) window and `minted_gas`.
    pub fn flush_ready_batches(&mut self) -> Result<Vec<(usize, SignedPasskeyTx)>, String> {
        let mut emitted = Vec::new();
        for (shard_idx, sub) in self.shards.iter_mut().enumerate() {
            while !sub.queue.is_empty() && sub.in_flight_txs() < MAX_MEMPOOL_NONCE_AHEAD {
                let mut reg_items = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
                let mut reg_pops = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
                let mut running_seeded_gas = 0u64;
                let mut running_anchor_gas = 0u64;
                let mut running_rta = 0u64;

                while let Some((front_item, _)) = sub.queue.front() {
                    if reg_items.len() >= MAX_BATCH_REGISTER_ACCOUNTS {
                        break;
                    }
                    let next_count = (reg_items.len() + 1) as u64;
                    let next_anchors =
                        running_anchor_gas + u64::from(front_item.inline_pq_auth_anchor.is_some());
                    let Some(next_seeded) = running_seeded_gas.checked_add(front_item.initial_received_gas) else {
                        break;
                    };
                    let needed_gas = GAS_COST_LIGHT_STATE
                        .checked_add(next_count)
                        .and_then(|g| g.checked_add(next_anchors))
                        .and_then(|g| g.checked_add(next_seeded));
                    let item_rta = front_item
                        .initial_bond_urta
                        .checked_add(front_item.initial_liquid_urta)
                        .ok_or("item rta overflow")?;
                    let Some(needed_rta) = running_rta.checked_add(item_rta) else {
                        break;
                    };
                    if needed_gas.is_none_or(|gas| gas > sub.available_minted_gas)
                        || needed_rta > sub.available_liquid_urta
                    {
                        break;
                    }
                    running_anchor_gas = next_anchors;
                    running_seeded_gas = next_seeded;
                    running_rta = needed_rta;
                    let (it, pop) = sub.queue.pop_front().unwrap();
                    reg_items.push(it);
                    reg_pops.push(pop);
                }

                if reg_items.is_empty() {
                    break;
                }
                let (exec_gas, seeded_gas) = quote_batch_registration_minted_gas(&reg_items)?;
                let total_gas_debit = exec_gas + seeded_gas;
                sub.available_minted_gas -= total_gas_debit;
                sub.available_liquid_urta -= running_rta;
                let nonce = sub.next_nonce;
                sub.pending_debits.push_back((nonce, total_gas_debit, running_rta));
                sub.next_nonce = sub.next_nonce.saturating_add(1);

                let tx = sign_passkey_tx_for_chain(
                    &self.chain_id,
                    sub.account_id,
                    &sub.cred_id,
                    nonce,
                    SystemPrimitivePayload::BatchRegisterAccounts {
                        reg_items,
                        reg_initial_pops: reg_pops,
                    },
                    Some(&sub.signing_key),
                    None,
                );
                emitted.push((shard_idx, tx));
            }
        }
        Ok(emitted)
    }
}
