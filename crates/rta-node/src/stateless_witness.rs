//! Zero-Index Stateless Witness Block Verification Mode (`RFC-005` §4.5 & §9.1).
//!
//! The caller supplies a trusted checkpoint and an already certified block header. The prover
//! supplies inclusion and exclusion proofs under the parent root. Replay verifies the required
//! input rows and records the resulting writes alongside the certified post-state commitment.
//! The local compact journal stores transition records without maintaining a StateDb key index.

use crate::storage_engine::{StorageEngine, VerifiableStateProof, RTA_STATE_MAX_VALUE_BYTES};
use cbor2::Cbor;
use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{buffer::paged::CacheRef, Spawner, Supervisor};
use commonware_storage::{
    journal::contiguous::variable::Config as VariableJournalConfig,
    merkle::Location as MerkleLocation,
    mmb,
    qmdb::keyless::variable::{CompactConfig, CompactDb},
    Context as StorageContext,
};
use commonware_utils::{NZU64, NZUsize};
use rta_core::{
    account_id::AccountId,
    block::{FinalizedPublicBlock, StoredCanonicalBlock},
    chain_kernel::{
        paged_cache::{
            collect_block_prefetch_round1, collect_block_prefetch_round2,
            collect_recovery_execution_round2_keys, BlockPrefetchContext,
        },
        Chain,
    },
    mtc_plants::PrefetchedBacking,
    records::AppValue,
    stake::{StakeKey, StakeRow},
    state_delta::{
        acct_state_key, decode_acct_value, decode_state_db_entry, global_state_key,
        DecodedStateEntry, ExternalBlockCommitments, StateDelta,
    },
};
use serde_bytes::ByteArray;
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};

/// Canonical CBOR wire representation of [`StakeKey`] for [`StatelessBlockWitness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Cbor)]
pub enum StatelessStakeKeyWire {
    Delegation {
        #[cbor(key = 1)]
        delegator: AccountId,
        #[cbor(key = 2)]
        validator: AccountId,
    },
    Checkpoint {
        #[cbor(key = 3)]
        window: rta_core::stake::WindowId,
        #[cbor(key = 4)]
        object: rta_core::stake::StakeObject,
    },
}

impl From<StakeKey> for StatelessStakeKeyWire {
    fn from(k: StakeKey) -> Self {
        match k {
            StakeKey::Delegation(delegator, validator) => Self::Delegation {
                delegator,
                validator,
            },
            StakeKey::Checkpoint(window, object) => Self::Checkpoint { window, object },
        }
    }
}

impl From<StatelessStakeKeyWire> for StakeKey {
    fn from(w: StatelessStakeKeyWire) -> Self {
        match w {
            StatelessStakeKeyWire::Delegation {
                delegator,
                validator,
            } => Self::Delegation(delegator, validator),
            StatelessStakeKeyWire::Checkpoint { window, object } => Self::Checkpoint(window, object),
        }
    }
}

/// Self-contained pre-state witness bundle authenticating every `StateDb` key read or written by a
/// [`StoredCanonicalBlock`] against `parent_state_root` (`RFC-005` §4.5 & §9.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StatelessBlockWitness {
    #[cbor(key = 1)]
    pub parent_height: u64,
    #[cbor(key = 2)]
    pub parent_state_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub total_paged_accounts: u64,
    #[cbor(key = 4)]
    pub total_app_rows: u64,
    #[cbor(key = 5)]
    pub total_stake_rows: u64,
    #[cbor(key = 6)]
    pub global_proof: VerifiableStateProof,
    #[cbor(key = 7)]
    pub account_proofs: Vec<(AccountId, VerifiableStateProof)>,
    #[cbor(key = 8)]
    pub app_proofs: Vec<(ByteArray<32>, VerifiableStateProof)>,
    #[cbor(key = 9)]
    pub stake_proofs: Vec<(StatelessStakeKeyWire, VerifiableStateProof)>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_proofs: Vec<(ByteArray<32>, VerifiableStateProof)>,
    #[cbor(key = 11)]
    #[serde(default)]
    pub total_paged_beacon_entries: u64,
}

/// Compact transition commitment appended into [`StatelessWitnessValidator`]'s peak-only
/// `qmdb::keyless::variable::CompactDb` journal (`~180 B` per block, `0` key index).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StatelessTransitionRecord {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub parent_state_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub post_state_root: ByteArray<32>,
    #[cbor(key = 4)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 5)]
    pub delta_kv_sha256: ByteArray<32>,
    #[cbor(key = 6)]
    pub total_paged_accounts: u64,
    #[cbor(key = 7)]
    pub total_app_rows: u64,
    #[cbor(key = 8)]
    pub total_stake_rows: u64,
    #[cbor(key = 9)]
    #[serde(default)]
    pub total_paged_beacon_entries: u64,
}

fn hash_state_delta_kv_writes(delta: &StateDelta) -> Result<[u8; 32], String> {
    let writes = delta.to_kv_writes()?;
    let mut h = sha2::Sha256::new();
    h.update(b"RTA-STATELESS-DELTA-KV-V1|");
    h.update((writes.len() as u32).to_be_bytes());
    for (k, opt_v) in &writes {
        h.update(k);
        match opt_v {
            Some(v) => {
                h.update([1u8]);
                h.update((v.len() as u32).to_be_bytes());
                h.update(v);
            }
            None => h.update([0u8]),
        }
    }
    Ok(h.finalize().into())
}

fn gateway_orders(block: &FinalizedPublicBlock) -> Vec<rta_core::threshold::GatewayOrder> {
    block
        .system_ops
        .iter()
        .filter_map(|op| match op {
            rta_core::system_ops::SystemOp::EnqueueGatewayOrder { order } => Some(order.clone()),
            _ => None,
        })
        .collect()
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Produces a complete, cryptographically verifiable [`StatelessBlockWitness`] against this
    /// engine's currently committed `StateDb::root()` for `canonical` (`RFC-005` §4.5 & §9.1).
    pub async fn build_stateless_block_witness(
        &self,
        parent_chain: &Chain,
        canonical: &StoredCanonicalBlock,
    ) -> Result<StatelessBlockWitness, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor()
            .ok_or("cannot build StatelessBlockWitness on unseeded StorageEngine")?;
        if anchor.height != parent_chain.height {
            return Err(format!(
                "StatelessBlockWitness parent height mismatch: store={} vs chain={}",
                anchor.height, parent_chain.height
            ));
        }
        let recorded = canonical.to_witness_free_ledger_block()?;
        let orders = gateway_orders(&recorded);
        let checkpoint_keys = parent_chain.paged_cache_ref().map(|pc| &pc.checkpoint_keys);

        let mut plan = collect_block_prefetch_round1(
            recorded.pos_seal.proposer_account,
            recorded.timestamp_unix_ms,
            Some(&parent_chain.staking_rewards.header),
            checkpoint_keys,
            parent_chain.unpaged_stake_rows_ref(),
            &recorded.txs,
            &orders,
        );
        parent_chain.collect_ambient_prefetch_accounts(&recorded.system_ops, &mut plan.account_ids);
        parent_chain.collect_ambient_prefetch_beacon_keys(
            &recorded.system_ops,
            &recorded.txs,
            &orders,
            &mut plan.beacon_keys,
        );
        for fee in &recorded.gateway_fees {
            plan.account_ids.insert(fee.payer_account);
            plan.account_ids.extend(fee.sponsor_account);
        }

        let parent_root = self.try_state_root()?;
        if <[u8; 32]>::from(parent_root) != *anchor.state_root {
            return Err("StateDb::root() diverged from CommitAnchor".into());
        }

        let (_, global_proof) = self.prove_state_key(&global_state_key()).await?;

        // Resolve Round-1 app and account keys first so up to 2 Round-2 indirect discovery
        // iterations cover governance member rosters, proposal targets, Q2 guards, and
        // `ExecuteAccountRecovery` guardian/policy references.
        let mut app_decoded: BTreeMap<[u8; 32], Option<AppValue>> = BTreeMap::new();
        let mut app_proof_map: BTreeMap<[u8; 32], VerifiableStateProof> = BTreeMap::new();
        for &ak in &plan.app_keys {
            let (r, p) = self.prove_state_key(&ak).await?;
            if r != parent_root {
                return Err("concurrent StateDb mutation during witness build".into());
            }
            let val_opt = match p.verify(&ak, &parent_root)? {
                Some(raw) => match decode_state_db_entry(&ak, raw)? {
                    DecodedStateEntry::App(v) => Some(v),
                    _ => return Err("non-App entry under app key".into()),
                },
                None => None,
            };
            app_decoded.insert(ak, val_opt);
            app_proof_map.insert(ak, p);
        }

        let mut acct_decoded: BTreeMap<AccountId, Option<rta_core::chain_kernel::PasskeyAccountState>> =
            BTreeMap::new();
        let mut acct_proof_map: BTreeMap<AccountId, VerifiableStateProof> = BTreeMap::new();
        for &aid in &plan.account_ids {
            // Resident staker/validator/signer/pool accounts are permanently part of core
            // consensus state; every non-resident user account MUST be authenticated via `StateDb`
            // inclusion/exclusion proofs even when the prover itself runs unpaged!
            if parent_chain
                .accounts
                .get(&aid)
                .is_some_and(|a| parent_chain.keep_account_resident(a))
            {
                continue;
            }
            let k = acct_state_key(&aid);
            let (r, p) = self.prove_state_key(&k).await?;
            if r != parent_root {
                return Err("concurrent StateDb mutation during account witness build".into());
            }
            let acct_opt = match p.verify(&k, &parent_root)? {
                Some(raw) => Some(decode_acct_value(&aid, raw)?),
                None => None,
            };
            acct_decoded.insert(aid, acct_opt);
            acct_proof_map.insert(aid, p);
        }

        for _ in 0..2 {
            let (mut extra_apps, mut raw_extra_accts) = collect_block_prefetch_round2(
                app_decoded
                    .iter()
                    .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
                &recorded.txs,
                &orders,
                &plan.app_keys,
            );
            let (rec_apps, rec_accts) = collect_recovery_execution_round2_keys(
                parent_chain
                    .accounts
                    .iter()
                    .filter(|(_, a)| parent_chain.keep_account_resident(a))
                    .chain(
                        acct_decoded
                            .iter()
                            .filter_map(|(id, opt)| opt.as_ref().map(|a| (id, a))),
                    ),
                &recorded.txs,
                &plan.app_keys,
                &plan.account_ids,
            );
            extra_apps.extend(rec_apps);
            raw_extra_accts.extend(rec_accts);
            let new_accts: Vec<AccountId> = raw_extra_accts
                .into_iter()
                .filter(|id| !plan.account_ids.contains(id))
                .collect();
            if extra_apps.is_empty() && new_accts.is_empty() {
                break;
            }
            for aid in new_accts {
                plan.account_ids.insert(aid);
                if parent_chain
                    .accounts
                    .get(&aid)
                    .is_some_and(|a| parent_chain.keep_account_resident(a))
                {
                    continue;
                }
                let k = acct_state_key(&aid);
                let (r, p) = self.prove_state_key(&k).await?;
                if r != parent_root {
                    return Err("concurrent StateDb mutation during Round-2 account witness build".into());
                }
                let acct_opt = match p.verify(&k, &parent_root)? {
                    Some(raw) => Some(decode_acct_value(&aid, raw)?),
                    None => None,
                };
                acct_decoded.insert(aid, acct_opt);
                acct_proof_map.insert(aid, p);
            }
            for ak in extra_apps {
                plan.app_keys.insert(ak);
                let (r, p) = self.prove_state_key(&ak).await?;
                if r != parent_root {
                    return Err("concurrent StateDb mutation during Round-2 witness build".into());
                }
                let val_opt = match p.verify(&ak, &parent_root)? {
                    Some(raw) => match decode_state_db_entry(&ak, raw)? {
                        DecodedStateEntry::App(v) => Some(v),
                        _ => return Err("non-App entry under Round-2 app key".into()),
                    },
                    None => None,
                };
                app_decoded.insert(ak, val_opt);
                app_proof_map.insert(ak, p);
            }
        }

        let account_proofs: Vec<(AccountId, VerifiableStateProof)> =
            acct_proof_map.into_iter().collect();

        let mut stake_proofs = Vec::new();
        for sk in &plan.stake_keys {
            let k = sk.state_key();
            let (r, p) = self.prove_state_key(&k).await?;
            if r != parent_root {
                return Err("concurrent StateDb mutation during stake witness build".into());
            }
            stake_proofs.push((StatelessStakeKeyWire::from(*sk), p));
        }

        let mut beacon_proofs = Vec::new();
        for &bk in &plan.beacon_keys {
            if parent_chain.beacon_entries.get(&bk).is_some_and(|e| {
                rta_core::chain_kernel::paged_cache::is_resident_core_beacon_entry(
                    e,
                    parent_chain.latest_strong_beacon_round,
                )
            }) {
                continue;
            }
            let (r, p) = self.prove_state_key(&bk).await?;
            if r != parent_root {
                return Err("concurrent StateDb mutation during beacon witness build".into());
            }
            beacon_proofs.push((ByteArray::new(bk), p));
        }

        let (
            total_paged_accounts,
            total_app_rows,
            total_stake_rows,
            total_paged_beacon_entries,
        ) = if let Some(pc) = parent_chain.paged_cache_ref() {
            (
                pc.total_paged_accounts as u64,
                pc.total_app_rows as u64,
                pc.total_stake_rows as u64,
                pc.total_paged_beacon_entries as u64,
            )
        } else {
            let paged_accts = parent_chain
                .accounts
                .values()
                .filter(|a| !parent_chain.keep_account_resident(a))
                .count() as u64;
            let paged_beacons = parent_chain
                .beacon_entries
                .values()
                .filter(|e| {
                    !rta_core::chain_kernel::paged_cache::is_resident_core_beacon_entry(
                        e,
                        parent_chain.latest_strong_beacon_round,
                    )
                })
                .count() as u64;
            let (unpaged_apps, unpaged_stakes) = parent_chain.resident_unpaged_row_counts();
            (
                paged_accts,
                unpaged_apps as u64,
                unpaged_stakes as u64,
                paged_beacons,
            )
        };

        let app_proofs = app_proof_map
            .into_iter()
            .map(|(k, p)| (ByteArray::new(k), p))
            .collect();

        Ok(StatelessBlockWitness {
            parent_height: anchor.height,
            parent_state_root: anchor.state_root,
            total_paged_accounts,
            total_app_rows,
            total_stake_rows,
            global_proof,
            account_proofs,
            app_proofs,
            stake_proofs,
            beacon_proofs,
            total_paged_beacon_entries,
        })
    }

    /// Builds a [`StatelessBlockWitness`] against the parent `StateDb::root()` and embeds its
    /// canonical CBOR directly into [`rta_core::block::DetachedWitnessBundle::stateless_state_witness`]
    /// (`Phase 4A`) so `PrunableAuthArchive` prunes it automatically after 24h (`AUTH_HOT_RETENTION_BLOCKS`)
    /// with zero permanent `ColdCanonicalArchive` bloat.
    pub async fn attach_stateless_witness_to_bundle(
        &self,
        parent_chain: &Chain,
        canonical: &StoredCanonicalBlock,
        bundle: &mut rta_core::block::DetachedWitnessBundle,
    ) -> Result<StatelessBlockWitness, String> {
        let witness = self
            .build_stateless_block_witness(parent_chain, canonical)
            .await?;
        let raw = cbor2::to_canonical_vec(&witness)
            .map_err(|e| format!("encode StatelessBlockWitness: {e}"))?;
        bundle.stateless_state_witness = Some(serde_bytes::ByteBuf::from(raw));
        Ok(witness)
    }
}

/// Portable CBOR envelope for offline/CLI stateless block transition verification
/// (`rta-validator --verify-stateless-bundle`, `Phase 4A`).
#[derive(Clone, Debug, Cbor)]
pub struct StatelessVerificationEnvelope {
    #[cbor(key = 1)]
    pub checkpoint_snapshot: rta_core::chain_kernel::ChainLedgerSnapshot,
    #[cbor(key = 2)]
    pub initial_state_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub canonical_block: StoredCanonicalBlock,
    #[cbor(key = 4)]
    pub detached_witnesses: rta_core::block::DetachedWitnessBundle,
}

/// Zero-index stateless validator backed by Commonware's peak-only
/// `qmdb::keyless::variable::CompactDb` (`RFC-005` §4.5 & §9.1).
pub struct StatelessWitnessValidator<E: StorageContext + Spawner, S: Strategy = Sequential> {
    chain: Box<Chain>,
    head_state_root: [u8; 32],
    compact_db: Option<CompactDb<mmb::Family, E, Vec<u8>, Sha256, S>>,
}

impl<E: StorageContext + Spawner> StatelessWitnessValidator<E, Sequential> {
    pub async fn open_simulation(
        context: E,
        partition_prefix: &str,
        genesis_or_checkpoint_chain: Box<Chain>,
        initial_state_root: [u8; 32],
    ) -> Result<Self, String> {
        Self::open(
            context,
            partition_prefix,
            Sequential,
            genesis_or_checkpoint_chain,
            initial_state_root,
        )
        .await
    }
}

impl<E: StorageContext + Spawner, S: Strategy> StatelessWitnessValidator<E, S> {
    /// Initializes (or reopens) a zero-index stateless validator with **`0` resident ordinary
    /// accounts, `0` resident app rows, `0` resident stake rows, and `0` `StateDb` partitions**.
    pub async fn open(
        context: E,
        partition_prefix: &str,
        strategy: S,
        mut chain: Box<Chain>,
        initial_state_root: [u8; 32],
    ) -> Result<Self, String> {
        chain.strip_to_stateless_core();
        let compact_cfg = CompactConfig {
            strategy,
            witness: VariableJournalConfig {
                partition: format!("{partition_prefix}-compact-witness"),
                items_per_section: NZU64!(64),
                write_buffer: NZUsize!(64 * 1024),
                replay_buffer: NZUsize!(64 * 1024),
                compression: None,
                codec_config: ((0..=RTA_STATE_MAX_VALUE_BYTES).into(), ()),
                page_cache: CacheRef::new(
                    commonware_runtime::buffer::paged::page_size(4_096),
                    NZUsize!(64),
                ),
            },
        };
        let compact_db = CompactDb::<mmb::Family, E, Vec<u8>, Sha256, S>::init(
            context.child("stateless_compact_db"),
            compact_cfg,
            None,
        )
        .await
        .map_err(|e| format!("StatelessWitnessValidator CompactDb init failed: {e}"))?;

        let head_state_root = if let Some(meta_bytes) = compact_db.get_metadata() {
            let last_rec: StatelessTransitionRecord = cbor2::from_slice(&meta_bytes)
                .map_err(|e| format!("decode CompactDb StatelessTransitionRecord: {e}"))?;
            if last_rec.height != chain.height {
                return Err(format!(
                    "STATELESS_REOPEN_HEIGHT_MISMATCH: CompactDb height {} != chain checkpoint height {}",
                    last_rec.height, chain.height
                ));
            }
            if *last_rec.header_hash != chain.last_block_header_hash {
                return Err("STATELESS_REOPEN_HEADER_MISMATCH".into());
            }
            if let Some(pc) = chain.paged_cache_ref() {
                if last_rec.total_paged_accounts != pc.total_paged_accounts as u64
                    || last_rec.total_app_rows != pc.total_app_rows as u64
                    || last_rec.total_stake_rows != pc.total_stake_rows as u64
                    || last_rec.total_paged_beacon_entries != pc.total_paged_beacon_entries as u64
                {
                    return Err("STATELESS_REOPEN_CARDINALITY_MISMATCH".into());
                }
            }
            *last_rec.post_state_root
        } else {
            initial_state_root
        };

        Ok(Self {
            chain,
            head_state_root,
            compact_db: Some(compact_db),
        })
    }

    #[inline]
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    #[inline]
    pub fn head_state_root(&self) -> [u8; 32] {
        self.head_state_root
    }

    /// Current authenticated peak root of the underlying `qmdb::keyless::variable::CompactDb`.
    pub fn compact_witness_root(&self) -> Result<Sha256Digest, String> {
        Ok(self
            .compact_db
            .as_ref()
            .ok_or("StatelessWitnessValidator poisoned")?
            .root())
    }

    /// Current operation count and inactivity floor of `CompactDb` (proving `O(1)` pruned witness storage).
    pub fn compact_witness_bounds(&self) -> Result<(u64, u64), String> {
        let db = self
            .compact_db
            .as_ref()
            .ok_or("StatelessWitnessValidator poisoned")?;
        Ok((*db.inactivity_floor(), *db.size()))
    }

    /// Replays a finalized block after the caller authenticates its header. The witness proves
    /// parent rows. The externally certified commitments supply the post-state QMDB root.
    pub async fn verify_and_apply_block(
        &mut self,
        witness: &StatelessBlockWitness,
        canonical: &StoredCanonicalBlock,
        external_commitments: ExternalBlockCommitments,
    ) -> Result<(FinalizedPublicBlock, StatelessTransitionRecord), String> {
        if self.compact_db.is_none() {
            return Err("StatelessWitnessValidator poisoned".into());
        }
        if external_commitments.state_root != *canonical.header.state_root
            || external_commitments.block_mmb_root != *canonical.header.parent_header_log_root
            || external_commitments.ct_mmb_root != *canonical.header.ct_mmb_root
        {
            return Err("STATELESS_COMMITMENT_MISMATCH".into());
        }
        if witness.parent_height != self.chain.height {
            return Err(format!(
                "STATELESS_WITNESS_HEIGHT_MISMATCH: witness parent {} != validator height {}",
                witness.parent_height, self.chain.height
            ));
        }
        if *witness.parent_state_root != self.head_state_root {
            return Err("STATELESS_WITNESS_PARENT_ROOT_MISMATCH".into());
        }
        let parent_root_digest = Sha256Digest::from(self.head_state_root);

        // 1. Authenticate `GLOBAL` economics header directly against `parent_state_root`!
        let gk = global_state_key();
        let raw_global = witness
            .global_proof
            .verify(&gk, &parent_root_digest)?
            .ok_or("STATELESS_WITNESS_MISSING_GLOBAL")?;
        let DecodedStateEntry::Global(proven_global) = decode_state_db_entry(&gk, raw_global)?
        else {
            return Err("STATELESS_WITNESS_INVALID_GLOBAL".into());
        };
        if proven_global != self.chain.export_global_economics_state() {
            return Err("STATELESS_WITNESS_GLOBAL_DIVERGENCE".into());
        }

        if let Some(pc) = self.chain.paged_cache_ref() {
            if witness.total_paged_accounts != pc.total_paged_accounts as u64
                || witness.total_app_rows != pc.total_app_rows as u64
                || witness.total_stake_rows != pc.total_stake_rows as u64
                || witness.total_paged_beacon_entries != pc.total_paged_beacon_entries as u64
            {
                return Err("STATELESS_WITNESS_PARTITION_CARDINALITY_MISMATCH".into());
            }
        }

        // 2. Cryptographically verify every pre-state account, app, and stake proof against
        //    `parent_state_root`, rejecting duplicate keys or tampered proofs/values!
        let mut verified_accts = BTreeMap::new();
        for (aid, proof) in &witness.account_proofs {
            if self.chain.accounts.contains_key(aid) {
                return Err("STATELESS_WITNESS_DUPLICATE_RESIDENT_ACCOUNT".into());
            }
            let k = acct_state_key(aid);
            let opt_raw = proof.verify(&k, &parent_root_digest)?;
            let decoded = match opt_raw {
                Some(raw) => Some(decode_acct_value(aid, raw)?),
                None => None,
            };
            if verified_accts.insert(*aid, decoded).is_some() {
                return Err("STATELESS_WITNESS_DUPLICATE_ACCOUNT_PROOF".into());
            }
        }

        let mut verified_apps = BTreeMap::new();
        for (kb, proof) in &witness.app_proofs {
            let opt_raw = proof.verify(kb, &parent_root_digest)?;
            let decoded = match opt_raw {
                Some(raw) => match decode_state_db_entry(kb, raw)? {
                    DecodedStateEntry::App(v) => Some(v),
                    _ => return Err("STATELESS_WITNESS_NON_APP_ENTRY".into()),
                },
                None => None,
            };
            if verified_apps.insert(**kb, decoded).is_some() {
                return Err("STATELESS_WITNESS_DUPLICATE_APP_PROOF".into());
            }
        }

        let mut verified_stakes: BTreeMap<StakeKey, Option<StakeRow>> = BTreeMap::new();
        for (sk_wire, proof) in &witness.stake_proofs {
            let sk = StakeKey::from(*sk_wire);
            let k = sk.state_key();
            let opt_raw = proof.verify(&k, &parent_root_digest)?;
            let decoded = match opt_raw {
                Some(raw) => match decode_state_db_entry(&k, raw)? {
                    DecodedStateEntry::Stake(r) => Some(r),
                    _ => return Err("STATELESS_WITNESS_NON_STAKE_ENTRY".into()),
                },
                None => None,
            };
            if verified_stakes.insert(sk, decoded).is_some() {
                return Err("STATELESS_WITNESS_DUPLICATE_STAKE_PROOF".into());
            }
        }

        let mut verified_beacons = BTreeMap::new();
        for (kb, proof) in &witness.beacon_proofs {
            if self.chain.beacon_entries.contains_key(kb.as_ref()) {
                return Err("STATELESS_WITNESS_DUPLICATE_RESIDENT_BEACON".into());
            }
            let opt_raw = proof.verify(kb, &parent_root_digest)?;
            let decoded = match opt_raw {
                Some(raw) => match decode_state_db_entry(kb, raw)? {
                    DecodedStateEntry::BeaconEntry(e) => Some(e),
                    _ => return Err("STATELESS_WITNESS_NON_BEACON_ENTRY".into()),
                },
                None => None,
            };
            if verified_beacons.insert(**kb, decoded).is_some() {
                return Err("STATELESS_WITNESS_DUPLICATE_BEACON_PROOF".into());
            }
        }

        // 3. Independently recompute the 2-round prefetch keyset and ensure the witness covers
        //    100% of required keys (so a malicious prover can never omit an existing key!).
        let recorded = canonical.to_witness_free_ledger_block()?;
        let orders = gateway_orders(&recorded);
        let mut required = collect_block_prefetch_round1(
            recorded.pos_seal.proposer_account,
            recorded.timestamp_unix_ms,
            Some(&self.chain.staking_rewards.header),
            self.chain.paged_cache_ref().map(|pc| &pc.checkpoint_keys),
            None,
            &recorded.txs,
            &orders,
        );
        self.chain
            .collect_ambient_prefetch_accounts(&recorded.system_ops, &mut required.account_ids);
        self.chain.collect_ambient_prefetch_beacon_keys(
            &recorded.system_ops,
            &recorded.txs,
            &orders,
            &mut required.beacon_keys,
        );
        for fee in &recorded.gateway_fees {
            required.account_ids.insert(fee.payer_account);
            required.account_ids.extend(fee.sponsor_account);
        }
        for _ in 0..2 {
            let (mut extra_apps, mut raw_extra_accts) = collect_block_prefetch_round2(
                verified_apps
                    .iter()
                    .filter_map(|(k, opt)| opt.as_ref().map(|v| (k, v))),
                &recorded.txs,
                &orders,
                &required.app_keys,
            );
            let (rec_apps, rec_accts) = collect_recovery_execution_round2_keys(
                self.chain.accounts.iter().chain(
                    verified_accts
                        .iter()
                        .filter_map(|(id, opt)| opt.as_ref().map(|a| (id, a))),
                ),
                &recorded.txs,
                &required.app_keys,
                &required.account_ids,
            );
            extra_apps.extend(rec_apps);
            raw_extra_accts.extend(rec_accts);
            let new_accts: BTreeSet<AccountId> = raw_extra_accts
                .into_iter()
                .filter(|id| !required.account_ids.contains(id))
                .collect();
            if extra_apps.is_empty() && new_accts.is_empty() {
                break;
            }
            for ek in extra_apps {
                required.app_keys.insert(ek);
            }
            for aid in new_accts {
                required.account_ids.insert(aid);
            }
        }
        for aid in &required.account_ids {
            if !self.chain.accounts.contains_key(aid) && !verified_accts.contains_key(aid) {
                return Err("STATELESS_WITNESS_INCOMPLETE_ACCOUNT_SET".into());
            }
        }
        for ak in &required.app_keys {
            if !verified_apps.contains_key(ak) {
                return Err("STATELESS_WITNESS_INCOMPLETE_APP_SET".into());
            }
        }
        for sk in &required.stake_keys {
            if !verified_stakes.contains_key(sk) {
                return Err("STATELESS_WITNESS_INCOMPLETE_STAKE_SET".into());
            }
        }
        for bk in &required.beacon_keys {
            if !self.chain.beacon_entries.contains_key(bk) && !verified_beacons.contains_key(bk) {
                return Err("STATELESS_WITNESS_INCOMPLETE_BEACON_SET".into());
            }
        }

        // 4. Execute witness-free canonical replay strictly over the verified `BlockPrefetchContext`!
        let prefetch = BlockPrefetchContext {
            accounts: PrefetchedBacking::new(
                verified_accts,
                witness.total_paged_accounts as usize,
                true,
                false,
            ),
            apps: PrefetchedBacking::new(
                verified_apps,
                witness.total_app_rows as usize,
                true,
                false,
            ),
            stake: PrefetchedBacking::new(
                verified_stakes,
                witness.total_stake_rows as usize,
                true,
                false,
            ),
            beacon: PrefetchedBacking::new_explicit_paged_audit(
                verified_beacons,
                witness.total_paged_beacon_entries as usize,
                true,
                false,
            ),
            expired_checkpoints: required.expired_checkpoints,
        };

        let (blk, delta) = self.chain.replay_canonical_block_with_prefetch(
            canonical,
            Some(&prefetch),
            Some(external_commitments),
        )?;

        // Keep stateless validator hot row cache strictly at 0 bytes across blocks (`0 GB` index)!
        let (post_accts, post_apps, post_stakes, post_beacons) =
            if let Some(pc) = self.chain.paged_cache_mut() {
                pc.clear_hot_rows();
                (
                    pc.total_paged_accounts as u64,
                    pc.total_app_rows as u64,
                    pc.total_stake_rows as u64,
                    pc.total_paged_beacon_entries as u64,
                )
            } else {
                (0, 0, 0, 0)
            };

        let rec = StatelessTransitionRecord {
            height: blk.height,
            parent_state_root: ByteArray::new(self.head_state_root),
            post_state_root: ByteArray::new(external_commitments.state_root),
            header_hash: ByteArray::new(blk.header_hash()),
            delta_kv_sha256: ByteArray::new(hash_state_delta_kv_writes(&delta)?),
            total_paged_accounts: post_accts,
            total_app_rows: post_apps,
            total_stake_rows: post_stakes,
            total_paged_beacon_entries: post_beacons,
        };
        let rec_bytes = cbor2::to_canonical_vec(&rec)
            .map_err(|e| format!("encode StatelessTransitionRecord: {e}"))?;

        // 5. Commit transition into peak-only `qmdb::keyless::variable::CompactDb` and advance its
        //    inactivity floor so historical operations are discarded automatically!
        let db = self
            .compact_db
            .take()
            .ok_or("StatelessWitnessValidator poisoned")?;
        let new_floor = db.size();
        let batch = db
            .new_batch()
            .append(rec_bytes.clone())
            .with_metadata(Some(rec_bytes))
            .with_inactivity_floor(new_floor);
        let merkleized = batch
            .merkleize(&db)
            .await
            .map_err(|e| format!("CompactDb merkleize failed: {e}"))?;
        let mut db = db
            .apply_batch(merkleized)
            .await
            .map_err(|e| format!("CompactDb apply_batch failed: {e}"))?;
        db = db
            .commit()
            .await
            .map_err(|e| format!("CompactDb commit failed: {e}"))?;
        if blk.height.is_multiple_of(4) {
            let floor = db.inactivity_floor();
            db = db
                .prune(floor)
                .await
                .map_err(|e| format!("CompactDb prune failed: {e}"))?;
            db = db
                .sync()
                .await
                .map_err(|e| format!("CompactDb sync failed: {e}"))?;
        }
        self.compact_db = Some(db);
        self.head_state_root = external_commitments.state_root;

        Ok((blk, rec))
    }

    /// Verifies and applies `canonical` using the [`StatelessBlockWitness`] embedded inside
    /// `bundle.stateless_state_witness` (`Phase 4A`), committing the compact transition record
    /// into peak-only `CompactDb` with `0` `StateDb` partitions.
    pub async fn verify_and_apply_canonical_with_detached_bundle(
        &mut self,
        canonical: &StoredCanonicalBlock,
        bundle: &rta_core::block::DetachedWitnessBundle,
    ) -> Result<(FinalizedPublicBlock, StatelessTransitionRecord), String> {
        let raw = bundle
            .stateless_state_witness
            .as_ref()
            .ok_or_else(|| "STATELESS_BUNDLE_MISSING_STATE_WITNESS".to_string())?;
        // Replay uses a witness-free body, so it cannot detect a detached bundle
        // from a different block. The state witness is checked separately below.
        if bundle.tx_witnesses.len() != canonical.canonical_txs.len()
            || bundle.sysop_witnesses.len() != canonical.canonical_sys_ops.len()
            || bundle.subtree_root() != *canonical.header.witness_subtree_root
        {
            return Err("STATELESS_BUNDLE_WITNESS_MISMATCH".into());
        }
        let witness: StatelessBlockWitness = cbor2::from_slice(raw)
            .map_err(|e| format!("STATELESS_BUNDLE_INVALID_CBOR: {e}"))?;
        let external_commitments = ExternalBlockCommitments {
            state_root: *canonical.header.state_root,
            block_mmb_root: *canonical.header.parent_header_log_root,
            ct_mmb_root: *canonical.header.ct_mmb_root,
        };
        self.verify_and_apply_block(&witness, canonical, external_commitments)
            .await
    }

    pub async fn sync(&mut self) -> Result<(), String> {
        let db = self
            .compact_db
            .take()
            .ok_or("StatelessWitnessValidator poisoned")?;
        let floor = db.inactivity_floor();
        let db = db
            .prune(floor)
            .await
            .map_err(|e| format!("CompactDb prune failed: {e}"))?;
        let db = db
            .sync()
            .await
            .map_err(|e| format!("CompactDb sync failed: {e}"))?;
        self.compact_db = Some(db);
        let _ = MerkleLocation::<mmb::Family>::new(0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_engine::{FinalizedBlockArchive, StorageProfile};
    use commonware_runtime::{deterministic, Runner as _};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _};
    use rta_core::chain_kernel::{
        derive_account_id, sign_account_registration_item_pop, sign_passkey_tx_for_chain,
        AccountRegistrationItem, CosePasskeyAlg, PasskeyCredential, SystemPrimitivePayload,
        MAX_BATCH_REGISTER_ACCOUNTS, MICRO_RTA,
    };
    use rta_core::pq_tkd::{ENVELOPE_FORMAT, EXACT_SUITE};
    use rta_core::records::InlinePqAuthAnchor;
    use rta_core::system_ops::SystemOp;
    use serde_bytes::ByteBuf;

    #[test]
    fn rfc005_wave_s4_zero_index_stateless_witness_validator_compact_db_and_tamper_rejection() {
        std::thread::Builder::new()
            .name("stateless-s4".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                deterministic::Runner::seeded(20261229).start(|context| async move {
                    let proposer = AccountId::GATEWAY_PROPOSER;
                    let (op_pk, op_sk) = ml_dsa_65::KG::keygen_from_seed(&[0xE4; 32]);
                    let op_pk_b = op_pk.into_bytes();
                    let op_acct =
                        derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &op_pk_b, 0);

                    let mut prover_chain =
                        crate::storage_engine::tests::make_small_chain_for_stateless_test(404);
                    prover_chain
                        .apply_system_op(SystemOp::RegisterAccount {
                            account: op_acct,
                            credential: PasskeyCredential {
                                webauthn_rp_id_sha256: None,
                                cred_id: "op".into(),
                                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                                public_key_bytes: ByteBuf::from(op_pk_b.to_vec()),
                            },
                            derivation_nonce: 0,
                            pq_lock: true,
                            add_bond_urta: 100 * MICRO_RTA,
                            add_liquid_urta: 500_000 * MICRO_RTA,
                        })
                        .unwrap();
                    prover_chain.clear_genesis_system_ops();
                    prover_chain.beacon_window_blocks = 0;
                    prover_chain.beacon_window_slots = 0;
                    prover_chain.genesis_unix_ms = 1_000;
                    prover_chain.last_block_timestamp_ms = 1_000;

                    let genesis_digest = [0xF0; 32];
                    let mut prover_store = Box::new(
                        StorageEngine::open(
                            context.child("prover_store"),
                            "prover-s4",
                            Sequential,
                            StorageProfile::simulation_default(),
                        )
                        .await
                        .unwrap(),
                    );
                    let gen_anchor = prover_store
                        .seed_genesis_if_empty(&prover_chain, genesis_digest)
                        .await
                        .unwrap();

                    // Open `StatelessWitnessValidator` with `0` StateDb partitions & `0` resident ordinary accounts!
                    let mut stateless_boot =
                        crate::storage_engine::tests::make_small_chain_for_stateless_test(404);
                    stateless_boot
                        .restore_ledger_snapshot(prover_chain.export_ledger_snapshot())
                        .unwrap();
                    let mut stateless = Box::new(
                        StatelessWitnessValidator::open_simulation(
                            context.child("stateless_run1"),
                            "stateless-s4",
                            stateless_boot,
                            *gen_anchor.state_root,
                        )
                        .await
                        .unwrap(),
                    );
            assert_eq!(stateless.chain().resident_non_staker_account_count(), 0);
            assert_eq!(stateless.chain().paged_cache_used_bytes(), 0);

            // Execute 4 blocks (`BatchRegisterAccounts` x2 = 64 users, then `SetInlinePqAuthAnchor` + `TransferGas`):
            let mut created_users = Vec::new();
            let mut prev_sd = genesis_digest;
            for h in 1..=4u64 {
                let ts = prover_chain.last_block_timestamp_ms + 2_000;
                let txs = match h {
                    1 => vec![sign_passkey_tx_for_chain(
                        &prover_chain.chain_id,
                        op_acct,
                        "op",
                        1,
                        SystemPrimitivePayload::BurnRtaForGas {
                            recipient: op_acct,
                            gas_amount: 2_000,
                            max_burn_urta: 100_000 * MICRO_RTA,
                        },
                        Some(&op_sk),
                        None,
                    )],
                    2 | 3 => {
                        let base_idx = ((h - 2) as usize) * MAX_BATCH_REGISTER_ACCOUNTS;
                        let mut reg_items = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
                        let mut reg_pops = Vec::with_capacity(MAX_BATCH_REGISTER_ACCOUNTS);
                        for slot in 0..MAX_BATCH_REGISTER_ACCOUNTS {
                            let idx = base_idx + slot;
                            let (upk, usk) =
                                ml_dsa_65::KG::keygen_from_seed(&[0x31u8.wrapping_add(idx as u8); 32]);
                            let upk_b = upk.into_bytes();
                            let uid = derive_account_id(
                                CosePasskeyAlg::MlDsa65PostQuantum,
                                &upk_b,
                                idx as u128,
                            );
                            let item = AccountRegistrationItem {
                                new_account_id: uid,
                                initial_cred: PasskeyCredential {
                                    webauthn_rp_id_sha256: None,
                                    cred_id: "u".into(),
                                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                                    public_key_bytes: ByteBuf::from(upk_b.to_vec()),
                                },
                                derivation_nonce: idx as u128,
                                pq_lock: true,
                                initial_bond_urta: 0,
                                initial_liquid_urta: 0,
                                initial_received_gas: 3,
                                inline_pq_auth_anchor: Some(
                                    InlinePqAuthAnchor::new(
                                        1,
                                        [0x40u8.wrapping_add(idx as u8); 32],
                                        [0x88; 32],
                                        ENVELOPE_FORMAT,
                                        EXACT_SUITE,
                                        vec!["m0".into()],
                                    )
                                    .unwrap(),
                                ),
                            };
                            let pop = sign_account_registration_item_pop(
                                &prover_chain.chain_id,
                                &item,
                                Some(&usk),
                                None,
                            );
                            reg_items.push(item);
                            reg_pops.push(pop.into());
                            created_users.push((uid, usk));
                        }
                        vec![sign_passkey_tx_for_chain(
                            &prover_chain.chain_id,
                            op_acct,
                            "op",
                            h,
                            SystemPrimitivePayload::BatchRegisterAccounts {
                                reg_items,
                                reg_initial_pops: reg_pops,
                            },
                            Some(&op_sk),
                            None,
                        )]
                    }
                    4 => vec![
                        sign_passkey_tx_for_chain(
                            &prover_chain.chain_id,
                            created_users[0].0,
                            "u",
                            1,
                            SystemPrimitivePayload::SetInlinePqAuthAnchor {
                                inline_anchor: InlinePqAuthAnchor::new(
                                    2,
                                    [0xAB; 32],
                                    [0x99; 32],
                                    ENVELOPE_FORMAT,
                                    EXACT_SUITE,
                                    vec!["m1".into()],
                                )
                                .unwrap(),
                            },
                            Some(&created_users[0].1),
                            None,
                        ),
                        sign_passkey_tx_for_chain(
                            &prover_chain.chain_id,
                            op_acct,
                            "op",
                            4,
                            SystemPrimitivePayload::TransferGas {
                                to: created_users[15].0,
                                amount: 5,
                            },
                            Some(&op_sk),
                            None,
                        ),
                    ],
                    _ => unreachable!(),
                };

                let out = prover_chain
                    .prepare_simplex_block_filtered_with_randao(
                        proposer,
                        h,
                        ts,
                        h,
                        [h as u8; 32],
                        None,
                        if h == 4 {
                            vec![SystemOp::FaucetCredit {
                                account: created_users[15].0,
                                opening: None,
                                add_bond_urta: 0,
                                add_liquid_urta: 0,
                                add_gas: 1,
                            }]
                        } else { vec![] },
                        vec![],
                        vec![],
                        txs,
                        false,
                    )
                    .unwrap();
                let (tok, comm) = prover_store
                    .prepare_speculative_block(prev_sd, h, out.prepared.state_delta())
                    .await
                    .unwrap();
                let (blk, delta) = out
                    .prepared
                    .seal_standalone(&prover_chain.chain_id, Some(comm))
                    .unwrap();
                let mut header = blk.to_standalone_simplex_header(
                    prover_chain.latest_strong_beacon,
                    prover_chain.latest_strong_beacon_round,
                    None,
                );
                header.parent_header_log_root = ByteArray::new(prover_store.header_log().root_hash());
                let sd = header.simplex_digest();
                let canonical = StoredCanonicalBlock::from_finalized(header, &blk, "s4");

                // Build `StatelessBlockWitness` against `prover_store`'s parent `StateDb::root()` BEFORE committing `blk`!
                let witness = prover_store
                    .build_stateless_block_witness(&prover_chain, &canonical)
                    .await
                    .unwrap();

                // On block 4, test tamper & omission rejection on `StatelessWitnessValidator` BEFORE applying the valid witness!
                if h == 4 {
                    let mut omitted = witness.clone();
                    omitted.account_proofs.pop();
                    assert!(stateless
                        .verify_and_apply_block(&omitted, &canonical, comm)
                        .await
                        .unwrap_err()
                        .contains("STATELESS_WITNESS_INCOMPLETE_ACCOUNT_SET"));

                    let mut tampered = witness.clone();
                    let inc_val = tampered
                        .account_proofs
                        .iter_mut()
                        .find_map(|(_, p)| match p {
                            VerifiableStateProof::Inclusion { encoded_value, .. } => {
                                Some(encoded_value)
                            }
                            _ => None,
                        })
                        .expect("witness must carry Inclusion proof for registered user");
                    inc_val[0] ^= 0xFF;
                    assert!(stateless
                        .verify_and_apply_block(&tampered, &canonical, comm)
                        .await
                        .is_err());

                    // Tampered post-state commitment MUST fail AND roll back `self.chain` cleanly!
                    let mut bad_comm = comm;
                    bad_comm.state_root[0] ^= 0xAA;
                    assert!(stateless
                        .verify_and_apply_block(&witness, &canonical, bad_comm)
                        .await
                        .is_err());
                    assert_eq!(stateless.chain().height, 3);
                    assert_eq!(stateless.chain().resident_non_staker_account_count(), 0);
                }

                // Stateless validator verifies & commits with `0` resident ordinary accounts and `0` cached bytes!
                let (verified_blk, rec) = stateless
                    .verify_and_apply_block(&witness, &canonical, comm)
                    .await
                    .unwrap();
                assert_eq!(verified_blk.header_hash(), blk.header_hash());
                assert_eq!(*rec.post_state_root, comm.state_root);
                assert_eq!(stateless.chain().resident_non_staker_account_count(), 0);
                assert_eq!(stateless.chain().paged_cache_used_bytes(), 0);

                // Advance prover store & prover chain to `h`:
                prover_store
                    .register_speculative_block(tok, sd, blk.header_hash())
                    .unwrap();
                prover_store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk,
                            simplex_digest: sd,
                            simplex_block: b"s4",
                            certificate: b"cert",
                            certified_digest: sd,
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                prover_chain
                    .commit_finalized_state_delta(&delta, blk.header_hash(), blk.to_summary("s4"))
                    .unwrap();
                prev_sd = sd;
            }

            assert_eq!(stateless.head_state_root(), <[u8; 32]>::from(prover_store.state_root()));
            assert_eq!(
                stateless.chain().paged_cache_ref().unwrap().total_paged_accounts,
                64
            );
            let (floor, size) = stateless.compact_witness_bounds().unwrap();
            assert!(floor > 0 && floor < size, "CompactDb inactivity floor must advance");
            let root_before_reopen = stateless.compact_witness_root().unwrap();
            stateless.sync().await.unwrap();
            let checkpoint_snap = prover_chain.export_ledger_snapshot();
            drop(stateless);

            // Reopening against a mismatched checkpoint height MUST fail closed!
            let wrong_height_chain =
                crate::storage_engine::tests::make_small_chain_for_stateless_test(404);
            let reopen_err = StatelessWitnessValidator::open_simulation(
                context.child("stateless_bad_reopen"),
                "stateless-s4",
                wrong_height_chain,
                [0u8; 32],
            )
            .await
            .err()
            .expect("mismatched checkpoint height must fail reopen");
            assert!(
                reopen_err.contains("STATELESS_REOPEN_HEIGHT_MISMATCH"),
                "unexpected reopen error: {reopen_err}"
            );

            // Reopen `StatelessWitnessValidator` from durable `CompactDb` witness journal!
            let mut wrong_fork =
                crate::storage_engine::tests::make_small_chain_for_stateless_test(404);
            wrong_fork.restore_ledger_snapshot(checkpoint_snap.clone()).unwrap();
            wrong_fork.last_block_header_hash[0] ^= 1;
            let err = StatelessWitnessValidator::open_simulation(
                context.child("stateless_wrong_fork"),
                "stateless-s4",
                wrong_fork,
                [0u8; 32],
            )
            .await
            .err()
            .expect("a checkpoint at the same height must match the journal header");
            assert!(err.contains("STATELESS_REOPEN_HEADER_MISMATCH"));
            let mut reopen_chain =
                crate::storage_engine::tests::make_small_chain_for_stateless_test(404);
            reopen_chain.restore_ledger_snapshot(checkpoint_snap).unwrap();
            let reopened = StatelessWitnessValidator::open_simulation(
                context.child("stateless_run2"),
                "stateless-s4",
                reopen_chain,
                [0u8; 32],
            )
            .await
            .unwrap();
            assert_eq!(reopened.compact_witness_root().unwrap(), root_before_reopen);
            assert_eq!(
                reopened.head_state_root(),
                <[u8; 32]>::from(prover_store.state_root())
            );
            assert_eq!(reopened.chain().resident_non_staker_account_count(), 0);
                });
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
