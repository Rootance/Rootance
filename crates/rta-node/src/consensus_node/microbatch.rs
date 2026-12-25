use super::*;

/// Pre-disseminated transaction micro-batch broadcast on `CH_MEMPOOL_BATCH = 9` (`RFC-004` §6.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MicroBatch {
    #[cbor(key = 1)]
    pub origin_validator_idx: u16,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub batch_seq: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tx_entries: Vec<CanonicalTxEntry>,
    #[cbor(key = 6)]
    pub witnesses: DetachedWitnessBundle,
}

impl MicroBatch {
    /// Splits `sys_ops` (`<= 32`) and `txs` (`<= 64`) into a canonical [`MicroBatch`].
    pub fn from_txs_and_sysops(
        origin_validator_idx: u16,
        epoch: u64,
        batch_seq: u64,
        sys_ops: &[SystemOp],
        txs: &[SignedPasskeyTx],
    ) -> Result<Self, String> {
        if txs.is_empty() && sys_ops.is_empty() {
            return Err("MICRO_BATCH_EMPTY".into());
        }
        if txs.len() > MAX_MICRO_BATCH_TXS {
            return Err("MICRO_BATCH_TOO_MANY_TXS".into());
        }
        if sys_ops.len() > MAX_MICRO_BATCH_SYSOPS {
            return Err("MICRO_BATCH_TOO_MANY_SYSOPS".into());
        }
        let mut c_sys = Vec::with_capacity(sys_ops.len());
        let mut w_sys = Vec::with_capacity(sys_ops.len());
        for op in sys_ops {
            let (c, w) = op.split_witness();
            c_sys.push(c);
            w_sys.push(w);
        }
        let mut c_txs = Vec::with_capacity(txs.len());
        let mut w_txs = Vec::with_capacity(txs.len());
        for tx in txs {
            let (c, w) = tx.split_witness();
            c_txs.push(c);
            w_txs.push(w);
        }
        Ok(Self {
            origin_validator_idx,
            epoch,
            batch_seq,
            sys_ops: c_sys,
            tx_entries: c_txs,
            witnesses: DetachedWitnessBundle {
                sysop_witnesses: w_sys,
                tx_witnesses: w_txs,
            },
        })
    }

    /// Deterministic SHA-256 digest committing the full `MicroBatch` (including witnesses).
    pub fn batch_digest(&self) -> [u8; 32] {
        let raw = cbor2::to_canonical_vec(self).expect("MicroBatch canonical CBOR");
        digest_bytes(&Sha256::hash(&[b"QTN-MICRO-BATCH-V1|", &raw]))
    }

    pub fn reconstruct_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if self.tx_entries.len() > MAX_MICRO_BATCH_TXS
            || self.tx_entries.len() != self.witnesses.tx_witnesses.len()
        {
            return Err("MICRO_BATCH_TX_WITNESS_COUNT_MISMATCH".into());
        }
        self.tx_entries
            .iter()
            .zip(self.witnesses.tx_witnesses.iter())
            .map(|(c, w)| c.reattach_witness(w))
            .collect()
    }

    /// Only the authenticated proposer may announce its own seed. Transaction
    /// batches can still be relayed in response to a digest-specific request.
    pub(super) fn admissible_origin(
        &self,
        peer: &MlDsa65PublicKey,
        origin: &MlDsa65PublicKey,
        template: &GenesisTemplate,
        requested: bool,
    ) -> bool {
        if self.sys_ops.is_empty() {
            return !self.tx_entries.is_empty()
                && self.witnesses.sysop_witnesses.is_empty()
                && (peer == origin || requested);
        }
        if !self.tx_entries.is_empty() || !self.witnesses.tx_witnesses.is_empty() {
            return false;
        }
        let [op @ CanonicalSysOpEntry::SubmitBeaconSeed { round, account, .. }] =
            self.sys_ops.as_slice()
        else {
            return false;
        };
        let [witness @ rta_core::block::SysOpWitnessEntry::BeaconSeed { ciphertext }] =
            self.witnesses.sysop_witnesses.as_slice()
        else {
            return false;
        };
        if peer != origin
            || *round == 0
            || account.is_system_reserved()
            || template.validator_accounts.get(origin) != Some(account)
            || ciphertext.encrypted_payload.len() != 32
        {
            return false;
        }
        let scope = rta_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: *round }
            .canonical_scope_for_chain(&template.chain_id);
        ciphertext
            .validate_structure(&scope, rta_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
            .is_ok()
            && op.reattach_witness(witness).is_ok()
    }

    pub(super) fn seed_round(&self) -> Option<u64> {
        if !self.tx_entries.is_empty() {
            return None;
        }
        match self.sys_ops.as_slice() {
            [CanonicalSysOpEntry::SubmitBeaconSeed { round, .. }] => Some(*round),
            _ => None,
        }
    }

    pub fn reconstruct_sys_ops(&self) -> Result<Vec<SystemOp>, String> {
        if self.sys_ops.len() > MAX_MICRO_BATCH_SYSOPS
            || self.sys_ops.len() != self.witnesses.sysop_witnesses.len()
        {
            return Err("MICRO_BATCH_SYSOP_WITNESS_COUNT_MISMATCH".into());
        }
        self.sys_ops
            .iter()
            .zip(self.witnesses.sysop_witnesses.iter())
            .map(|(c, w)| c.reattach_witness(w))
            .collect()
    }
}

/// Wire protocol messages carried on `CH_MEMPOOL_BATCH = 9` (`RFC-004` §6.1–§6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum MicroBatchWireMessage {
    AnnounceMicroBatch {
        #[cbor(key = 1)]
        batch: MicroBatch,
    },
    RequestMicroBatch {
        #[cbor(key = 2)]
        origin_validator_idx: u16,
        #[cbor(key = 3)]
        batch_digest: ByteArray<32>,
    },
}

/// `54 B` logical micro-batch slice reference inside a [`CompactProposal`] (`RFC-004` §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct MicroBatchSliceRef {
    #[cbor(key = 1)]
    pub origin_validator_idx: u16,
    #[cbor(key = 2)]
    pub batch_seq: u64,
    #[cbor(key = 3)]
    pub batch_digest: ByteArray<32>,
    /// Bit `i == 1` selects `batch.tx_entries[i]` (`<= 64` txs).
    #[cbor(key = 4)]
    pub tx_accept_mask: u64,
    /// Bit `j == 1` selects `batch.sys_ops[j]` (`<= 32` ops).
    #[cbor(key = 5)]
    pub sysop_accept_mask: u32,
}

/// Compact micro-batch-referenced Simplex block proposal (`~1.35 KB` for 1,000 txs, `RFC-004` §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CompactProposal {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub header: SimplexHeader,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_slices: Vec<MicroBatchSliceRef>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_txs: Vec<CanonicalTxEntry>,
    #[cbor(key = 6)]
    pub inline_witnesses: DetachedWitnessBundle,
    /// Optional sorted block indices (`0..tx_count`) of `inline_txs` when priority scheduling
    /// hoists an unbatched emergency/reveal ahead of batched transactions. Omitted (`0 B`) whenever
    /// all inline transactions sit at the contiguous tail.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_tx_positions: Vec<u16>,
}

#[derive(Clone)]
struct StoredMicroBatch {
    batch: MicroBatch,
    encoded_bytes: usize,
    tx_pos: BTreeMap<[u8; 32], usize>,
}

pub(super) type BatchFetchRequest = (Vec<MlDsa65PublicKey>, MicroBatchWireMessage);

/// Dual-capped (`<= 32 MiB`, `<= 16` batches/validator) verified micro-batch cache (`RFC-004` §6.1–§6.2).
#[derive(Default)]
pub struct VerifiedBatchStore {
    batches: BTreeMap<[u8; 32], StoredMicroBatch>,
    global_fifo: VecDeque<[u8; 32]>,
    per_validator_fifo: BTreeMap<u16, VecDeque<[u8; 32]>>,
    tx_to_batch: BTreeMap<[u8; 32], ([u8; 32], usize)>,
    observed_tx_ids: BTreeSet<[u8; 32]>,
    observed_tx_fifo: VecDeque<[u8; 32]>,
    preverified_tx_cache: BTreeMap<[u8; 32], rta_core::chain_kernel::PreverifiedTxAuth>,
    preverified_tx_fifo: VecDeque<[u8; 32]>,
    total_bytes: usize,
    pub(super) validator_count: usize,
    pub(super) micro_batch_enabled: bool,
    pub(super) settled_beacon_round: u64,
    pub(super) requester: Option<futures::channel::mpsc::UnboundedSender<BatchFetchRequest>>,
    broadcast_count: u64,
    backup_failover_broadcast_count: u64,
    backup_silent_dedup_count: u64,
}

impl VerifiedBatchStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn batch_count(&self) -> usize {
        self.batches.len()
    }

    pub fn validator_batch_count(&self, validator_idx: u16) -> usize {
        self.per_validator_fifo
            .get(&validator_idx)
            .map_or(0, VecDeque::len)
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.broadcast_count,
            self.backup_failover_broadcast_count,
            self.backup_silent_dedup_count,
        )
    }

    #[cfg(test)]
    pub(super) fn snapshot_batches(&self) -> Vec<MicroBatch> {
        self.batches.values().map(|stored| stored.batch.clone()).collect()
    }

    pub fn contains_batch(&self, digest: &[u8; 32]) -> bool {
        self.batches.contains_key(digest)
    }

    pub fn get_batch(&self, digest: &[u8; 32]) -> Option<&MicroBatch> {
        self.batches.get(digest).map(|s| &s.batch)
    }

    pub fn has_observed_tx(&self, tx_id: &[u8; 32]) -> bool {
        self.observed_tx_ids.contains(tx_id)
    }

    /// Records a pre-verified transaction signature token so subsequent `Automaton::verify`
    /// executions skip re-verifying already-authenticated `ML-DSA-65` signatures.
    pub fn record_preverified_auth(&mut self, auth: rta_core::chain_kernel::PreverifiedTxAuth) {
        if let std::collections::btree_map::Entry::Vacant(e) =
            self.preverified_tx_cache.entry(auth.tx_digest())
        {
            e.insert(auth);
            self.preverified_tx_fifo.push_back(auth.tx_digest());
            while self.preverified_tx_fifo.len() > MAX_MEMPOOL_TXS * 2 {
                if let Some(old_id) = self.preverified_tx_fifo.pop_front() {
                    self.preverified_tx_cache.remove(&old_id);
                }
            }
        } else {
            self.preverified_tx_cache.insert(auth.tx_digest(), auth);
        }
    }

    /// Looks up cached [`PreverifiedTxAuth`] tokens for a slice of canonical block transactions.
    pub(super) fn lookup_preverified_auths(
        &self,
        entries: &[CanonicalTxEntry],
    ) -> Vec<Option<rta_core::chain_kernel::PreverifiedTxAuth>> {
        if self.preverified_tx_cache.is_empty() || entries.is_empty() {
            return Vec::new();
        }
        entries
            .iter()
            .map(|c| {
                let id = c.tx_id();
                self.preverified_tx_cache.get(&id).copied()
            })
            .collect()
    }

    #[inline]
    fn is_primary_origin(&self, origin_idx: u16, sender: &AccountId) -> bool {
        self.validator_count > 0
            && primary_backup_validators_for_sender(sender, self.validator_count).0
                == origin_idx as usize
    }

    /// Returns `true` when an unrequested transaction batch only repackages `tx_id`s already
    /// mapped to live batches in `self` without upgrading any entry to its `primary(sender)`
    /// origin (blocking single-validator repackage/withholding poisoning of `VerifiedBatchStore`).
    pub(super) fn is_redundant_repackaged_tx_batch(
        &self,
        batch: &MicroBatch,
        ids: &[[u8; 32]],
    ) -> bool {
        if batch.tx_entries.is_empty() || batch.tx_entries.len() != ids.len() {
            return false;
        }
        batch
            .tx_entries
            .iter()
            .zip(ids.iter())
            .all(|(entry, tx_id)| {
                let Some(&(existing_bd, _)) = self.tx_to_batch.get(tx_id) else {
                    return false;
                };
                let Some(existing) = self.batches.get(&existing_bd) else {
                    return false;
                };
                let incoming_primary =
                    self.is_primary_origin(batch.origin_validator_idx, &entry.sender);
                let existing_primary =
                    self.is_primary_origin(existing.batch.origin_validator_idx, &entry.sender);
                !incoming_primary || existing_primary
            })
    }

    // Keep at most one seed per origin for the active round within both
    // budgets. If only protected seeds remain, the hard byte cap still wins.
    fn eviction_candidate(&self, fifo: &VecDeque<[u8; 32]>) -> Option<[u8; 32]> {
        let active = self.settled_beacon_round.saturating_add(1);
        fifo.iter()
            .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) != Some(active))
            .or_else(|| fifo.front())
            .copied()
    }

    fn evict_digest(&mut self, digest: &[u8; 32]) {
        if let Some(removed) = self.batches.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.encoded_bytes);
            if let Some(vf) = self
                .per_validator_fifo
                .get_mut(&removed.batch.origin_validator_idx)
            {
                vf.retain(|d| d != digest);
            }
            for tx_id in removed.tx_pos.keys() {
                if self
                    .tx_to_batch
                    .get(tx_id)
                    .is_some_and(|(bd, _)| bd == digest)
                {
                    self.tx_to_batch.remove(tx_id);
                }
            }
        }
        self.global_fifo.retain(|d| d != digest);
    }

    /// Inserts an already-verified [`MicroBatch`] while enforcing `<= 16` batches/validator and `<= 32 MiB` total.
    pub fn insert_verified_batch(&mut self, batch: MicroBatch) -> [u8; 32] {
        let digest = batch.batch_digest();
        let ids: Vec<_> = batch
            .tx_entries
            .iter()
            .map(CanonicalTxEntry::tx_id)
            .collect();
        self.insert_indexed(batch, digest, &ids)
    }

    fn insert_indexed(
        &mut self,
        batch: MicroBatch,
        digest: [u8; 32],
        ids: &[[u8; 32]],
    ) -> [u8; 32] {
        debug_assert_eq!(batch.tx_entries.len(), ids.len());
        if self.batches.contains_key(&digest) {
            return digest;
        }
        let encoded_bytes = cbor2::serialized_size(&batch)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1024);
        if encoded_bytes > MAX_VERIFIED_BATCH_STORE_BYTES {
            return digest;
        }
        if let Some(round) = batch.seed_round() {
            // A restarted origin may use a different sequence number. Never
            // let multiple announcements for one draw occupy multiple slots.
            if let Some(old) = self
                .per_validator_fifo
                .get(&batch.origin_validator_idx)
                .and_then(|fifo| {
                    fifo.iter()
                        .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) == Some(round))
                })
                .copied()
            {
                self.evict_digest(&old);
            }
        }
        while self.validator_batch_count(batch.origin_validator_idx) >= MAX_BATCHES_PER_VALIDATOR {
            let fifo = &self.per_validator_fifo[&batch.origin_validator_idx];
            let oldest = self
                .eviction_candidate(fifo)
                .expect("nonempty validator FIFO");
            self.evict_digest(&oldest);
        }
        while self.total_bytes.saturating_add(encoded_bytes) > MAX_VERIFIED_BATCH_STORE_BYTES {
            let oldest = self
                .eviction_candidate(&self.global_fifo)
                .expect("nonempty batch FIFO");
            self.evict_digest(&oldest);
        }
        let mut tx_pos = BTreeMap::new();
        for (idx, &tx_id) in ids.iter().enumerate() {
            tx_pos.insert(tx_id, idx);
            let can_bind = match self
                .tx_to_batch
                .get(&tx_id)
                .and_then(|(existing_bd, _)| self.batches.get(existing_bd))
            {
                None => true,
                Some(existing) => {
                    let sender = &batch.tx_entries[idx].sender;
                    self.is_primary_origin(batch.origin_validator_idx, sender)
                        && !self.is_primary_origin(existing.batch.origin_validator_idx, sender)
                }
            };
            if can_bind {
                self.tx_to_batch.insert(tx_id, (digest, idx));
            }
            if self.observed_tx_ids.insert(tx_id) {
                self.observed_tx_fifo.push_back(tx_id);
                while self.observed_tx_fifo.len() > MAX_MEMPOOL_TXS * 2 {
                    if let Some(old_tx) = self.observed_tx_fifo.pop_front() {
                        self.observed_tx_ids.remove(&old_tx);
                    }
                }
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(encoded_bytes);
        self.global_fifo.push_back(digest);
        self.per_validator_fifo
            .entry(batch.origin_validator_idx)
            .or_default()
            .push_back(digest);
        self.batches.insert(
            digest,
            StoredMicroBatch {
                batch,
                encoded_bytes,
                tx_pos,
            },
        );
        digest
    }
}

impl CompactProposal {
    pub(super) fn for_announcement(block: &SimplexBlock, store: &VerifiedBatchStore) -> Option<Self> {
        if !store.micro_batch_enabled {
            return None;
        }
        Self::from_block_and_store(block, store).filter(|cp| {
            !cp.batch_slices.is_empty()
                || cp
                    .inline_sys_ops
                    .iter()
                    .any(|op| matches!(op, CanonicalSysOpEntry::SubmitBeaconSeed { .. }))
        })
    }

    /// Compresses a sealed [`SimplexBlock`] into a `~1.35 KB` [`CompactProposal`] referencing
    /// known [`MicroBatch`]es in `store` (`RFC-004` §6.2). Returns `None` if more than `16`
    /// transactions (`> 64 KiB`) are unbatched so the caller can fall back to `AnnounceBlock`.
    pub fn from_block_and_store(
        block: &SimplexBlock,
        store: &VerifiedBatchStore,
    ) -> Option<Self> {
        let header = block.header.clone()?;
        let witnesses = block.detached_witnesses.as_ref()?;
        if block.canonical_txs.len() != witnesses.tx_witnesses.len()
            || block.canonical_sys_ops.len() != witnesses.sysop_witnesses.len()
        {
            return None;
        }
        let mut batch_slices: Vec<MicroBatchSliceRef> = Vec::new();
        // The proposer seed is a prefix, before threshold commands and gateway orders.
        // Match the exact witness as well as the canonical commitment.
        let mut op_cursor = 0;
        if let Some(fifo) = store.per_validator_fifo.get(&header.proposer_validator_idx) {
            while matches!(
                block.canonical_sys_ops.get(op_cursor),
                Some(CanonicalSysOpEntry::SubmitBeaconSeed { .. })
            ) && batch_slices.len() < MAX_COMPACT_PROPOSAL_BATCH_SLICES
            {
                let Some(slice) = fifo.iter().rev().find_map(|digest| {
                    let batch = store.get_batch(digest)?;
                    let i = batch
                        .sys_ops
                        .iter()
                        .position(|op| op == &block.canonical_sys_ops[op_cursor])?;
                    if i >= MAX_MICRO_BATCH_SYSOPS
                        || batch.witnesses.sysop_witnesses.get(i)
                            != Some(&witnesses.sysop_witnesses[op_cursor])
                    {
                        return None;
                    }
                    Some(MicroBatchSliceRef {
                        origin_validator_idx: batch.origin_validator_idx,
                        batch_seq: batch.batch_seq,
                        batch_digest: ByteArray::new(*digest),
                        tx_accept_mask: 0,
                        sysop_accept_mask: 1 << i,
                    })
                }) else {
                    break;
                };
                batch_slices.push(slice);
                op_cursor += 1;
            }
        }
        let mut inline_indices: Vec<usize> = Vec::new();
        let mut cursor = 0usize;
        while cursor < block.canonical_txs.len() {
            let first_id = block.canonical_txs[cursor].tx_id();
            let valid_batched = store
                .tx_to_batch
                .get(&first_id)
                .and_then(|&(bd, first_pos)| {
                    let stored = store.batches.get(&bd)?;
                    (first_pos < 64
                        && stored.batch.tx_entries.get(first_pos)
                            == Some(&block.canonical_txs[cursor])
                        && stored.batch.witnesses.tx_witnesses.get(first_pos)
                            == Some(&witnesses.tx_witnesses[cursor]))
                    .then_some((bd, first_pos, stored))
                });
            let Some((bd, first_pos, stored)) = valid_batched else {
                if inline_indices.len() >= MAX_COMPACT_PROPOSAL_INLINE_TXS {
                    return None;
                }
                inline_indices.push(cursor);
                cursor += 1;
                continue;
            };
            if batch_slices.len() >= MAX_COMPACT_PROPOSAL_BATCH_SLICES {
                break;
            }
            let mut mask = 1u64 << first_pos;
            let mut last_pos = first_pos;
            cursor += 1;
            while cursor < block.canonical_txs.len() {
                let next_id = block.canonical_txs[cursor].tx_id();
                let Some(&(nbd, npos)) = store.tx_to_batch.get(&next_id) else {
                    break;
                };
                if nbd != bd
                    || npos <= last_pos
                    || npos >= 64
                    || stored.batch.tx_entries.get(npos) != Some(&block.canonical_txs[cursor])
                    || stored.batch.witnesses.tx_witnesses.get(npos)
                        != Some(&witnesses.tx_witnesses[cursor])
                {
                    break;
                }
                mask |= 1u64 << npos;
                last_pos = npos;
                cursor += 1;
            }
            batch_slices.push(MicroBatchSliceRef {
                origin_validator_idx: stored.batch.origin_validator_idx,
                batch_seq: stored.batch.batch_seq,
                batch_digest: ByteArray::new(bd),
                tx_accept_mask: mask,
                sysop_accept_mask: 0,
            });
        }
        while cursor < block.canonical_txs.len() {
            if inline_indices.len() >= MAX_COMPACT_PROPOSAL_INLINE_TXS {
                return None;
            }
            inline_indices.push(cursor);
            cursor += 1;
        }

        if inline_indices.len() > MAX_COMPACT_PROPOSAL_INLINE_TXS
            || header.system_op_count as usize
                > MAX_PROPOSAL_THRESHOLD_CMDS
                    + MAX_PROPOSAL_GATEWAY_ORDERS
                    + MAX_BEACON_OP_POOL
                    + 1
        {
            return None;
        }
        let total_txs = block.canonical_txs.len();
        let is_contiguous_tail = inline_indices
            .iter()
            .enumerate()
            .all(|(k, &pos)| pos == total_txs - inline_indices.len() + k);
        let inline_tx_positions = if is_contiguous_tail {
            Vec::new()
        } else {
            let mut pos_u16 = Vec::with_capacity(inline_indices.len());
            for &idx in &inline_indices {
                pos_u16.push(u16::try_from(idx).ok()?);
            }
            pos_u16
        };
        let inline_sys_ops = block.canonical_sys_ops[op_cursor..].to_vec();
        let inline_txs: Vec<CanonicalTxEntry> = inline_indices
            .iter()
            .map(|&idx| block.canonical_txs[idx].clone())
            .collect();
        let inline_witnesses = DetachedWitnessBundle {
            sysop_witnesses: witnesses.sysop_witnesses[op_cursor..].to_vec(),
            tx_witnesses: inline_indices
                .iter()
                .map(|&idx| witnesses.tx_witnesses[idx].clone())
                .collect(),
        };
        let inline_bytes = cbor2::serialized_size(&(&inline_sys_ops, &inline_txs, &inline_witnesses))
            .ok()
            .and_then(|n| usize::try_from(n).ok())?;
        if inline_bytes > MAX_COMPACT_PROPOSAL_INLINE_BYTES {
            return None;
        }
        Some(Self {
            version: 1,
            header,
            batch_slices,
            inline_sys_ops,
            inline_txs,
            inline_witnesses,
            inline_tx_positions,
        })
    }

    /// Attempts to assemble the full [`SimplexBlock`] from `store`.
    /// - Returns `Ok(Ok(block))` when all referenced micro-batches are present and match all header roots.
    /// - Returns `Ok(Err(missing))` (`Vec<(origin_validator_idx, batch_digest)>`) when batches are missing.
    /// - Returns `Err(reason)` if the proposal violates structural bounds or header subtree roots.
    pub fn try_assemble_block(
        &self,
        store: &VerifiedBatchStore,
        participants: &[MlDsa65PublicKey],
    ) -> Result<Result<SimplexBlock, Vec<(u16, [u8; 32])>>, String> {
        if self.version != 1 || self.header.version != SIMPLEX_HEADER_VERSION {
            return Err("COMPACT_PROPOSAL_UNSUPPORTED_VERSION".into());
        }
        if self.batch_slices.len() > MAX_COMPACT_PROPOSAL_BATCH_SLICES {
            return Err("COMPACT_PROPOSAL_TOO_MANY_BATCH_SLICES".into());
        }
        if self.header.tx_count as usize > MAX_PROPOSAL_USER_TXS
            || self.header.system_op_count as usize
                > MAX_PROPOSAL_THRESHOLD_CMDS
                    + MAX_PROPOSAL_GATEWAY_ORDERS
                    + MAX_BEACON_OP_POOL
                    + 1
        {
            return Err("COMPACT_PROPOSAL_TOO_MANY_ENTRIES".into());
        }
        for tx in &self.inline_txs {
            tx.payload.validate_canonical()?;
        }
        if !self.inline_tx_positions.is_empty() {
            if self.inline_tx_positions.len() != self.inline_txs.len() {
                return Err("COMPACT_PROPOSAL_INLINE_POSITIONS_LEN_MISMATCH".into());
            }
            for (k, &pos) in self.inline_tx_positions.iter().enumerate() {
                if u32::from(pos) >= self.header.tx_count
                    || (k > 0 && pos <= self.inline_tx_positions[k - 1])
                {
                    return Err("COMPACT_PROPOSAL_INVALID_INLINE_POSITIONS".into());
                }
            }
        }
        if self.inline_txs.len() > MAX_COMPACT_PROPOSAL_INLINE_TXS {
            return Err("COMPACT_PROPOSAL_TOO_MANY_INLINE_TXS".into());
        }
        if self.inline_txs.len() != self.inline_witnesses.tx_witnesses.len()
            || self.inline_sys_ops.len() != self.inline_witnesses.sysop_witnesses.len()
        {
            return Err("COMPACT_PROPOSAL_INLINE_WITNESS_COUNT_MISMATCH".into());
        }
        let inline_sz = cbor2::serialized_size(&(
            &self.inline_sys_ops,
            &self.inline_txs,
            &self.inline_witnesses,
        ))
        .map_err(|e| e.to_string())?;
        if inline_sz > MAX_COMPACT_PROPOSAL_INLINE_BYTES as u64 {
            return Err("COMPACT_PROPOSAL_INLINE_PAYLOAD_TOO_LARGE".into());
        }
        let prop_idx = self.header.proposer_validator_idx as usize;
        let proposer_pk = participants
            .get(prop_idx)
            .ok_or("COMPACT_PROPOSAL_PROPOSER_OUT_OF_RANGE")?;

        let mut missing = Vec::new();
        for s in &self.batch_slices {
            if (s.origin_validator_idx as usize) >= participants.len() {
                return Err("COMPACT_PROPOSAL_SLICE_ORIGIN_OUT_OF_RANGE".into());
            }
            if !store.contains_batch(&s.batch_digest) {
                if !missing.iter().any(|(_, d)| d == &*s.batch_digest) {
                    missing.push((s.origin_validator_idx, *s.batch_digest));
                }
            }
        }
        if !missing.is_empty() {
            return Ok(Err(missing));
        }

        let mut canonical_sys_ops = Vec::with_capacity(self.header.system_op_count as usize);
        let mut sysop_witnesses = Vec::with_capacity(self.header.system_op_count as usize);
        let mut batched_txs = Vec::with_capacity(self.header.tx_count as usize);
        let mut batched_tx_witnesses = Vec::with_capacity(self.header.tx_count as usize);

        for s in &self.batch_slices {
            let batch = store
                .get_batch(&s.batch_digest)
                .ok_or("COMPACT_PROPOSAL_MISSING_BATCH")?;
            if batch.origin_validator_idx != s.origin_validator_idx
                || batch.batch_seq != s.batch_seq
            {
                return Err("COMPACT_PROPOSAL_SLICE_META_MISMATCH".into());
            }
            if s.sysop_accept_mask != 0 {
                if batch.sys_ops.len() < 32
                    && (s.sysop_accept_mask >> batch.sys_ops.len()) != 0
                {
                    return Err("COMPACT_PROPOSAL_SYSOP_MASK_OUT_OF_BOUNDS".into());
                }
                for j in 0..batch.sys_ops.len() {
                    if ((s.sysop_accept_mask >> j) & 1) == 1 {
                        canonical_sys_ops.push(batch.sys_ops[j].clone());
                        sysop_witnesses.push(batch.witnesses.sysop_witnesses[j].clone());
                    }
                }
            }
            if s.tx_accept_mask != 0 {
                if batch.tx_entries.len() < 64
                    && (s.tx_accept_mask >> batch.tx_entries.len()) != 0
                {
                    return Err("COMPACT_PROPOSAL_TX_MASK_OUT_OF_BOUNDS".into());
                }
                for i in 0..batch.tx_entries.len() {
                    if ((s.tx_accept_mask >> i) & 1) == 1 {
                        batched_txs.push(batch.tx_entries[i].clone());
                        batched_tx_witnesses.push(batch.witnesses.tx_witnesses[i].clone());
                    }
                }
            }
        }
        canonical_sys_ops.extend_from_slice(&self.inline_sys_ops);
        sysop_witnesses.extend_from_slice(&self.inline_witnesses.sysop_witnesses);

        let (canonical_txs, tx_witnesses) = if self.inline_tx_positions.is_empty() {
            batched_txs.extend_from_slice(&self.inline_txs);
            batched_tx_witnesses.extend_from_slice(&self.inline_witnesses.tx_witnesses);
            (batched_txs, batched_tx_witnesses)
        } else {
            let expected_total = self.header.tx_count as usize;
            if batched_txs.len().saturating_add(self.inline_txs.len()) != expected_total {
                return Err("COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH".into());
            }
            let mut merged_txs = Vec::with_capacity(expected_total);
            let mut merged_wits = Vec::with_capacity(expected_total);
            let mut b_iter = batched_txs
                .into_iter()
                .zip(batched_tx_witnesses);
            let mut inline_cursor = 0usize;
            for slot in 0..expected_total {
                if self
                    .inline_tx_positions
                    .get(inline_cursor)
                    .is_some_and(|&p| usize::from(p) == slot)
                {
                    merged_txs.push(self.inline_txs[inline_cursor].clone());
                    merged_wits.push(self.inline_witnesses.tx_witnesses[inline_cursor].clone());
                    inline_cursor += 1;
                } else {
                    let (t, w) = b_iter
                        .next()
                        .ok_or("COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH")?;
                    merged_txs.push(t);
                    merged_wits.push(w);
                }
            }
            (merged_txs, merged_wits)
        };

        if canonical_txs.len() != self.header.tx_count as usize
            || canonical_sys_ops.len() != self.header.system_op_count as usize
        {
            return Err("COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH".into());
        }
        let tx_ids: Vec<[u8; 32]> = canonical_txs.iter().map(CanonicalTxEntry::tx_id).collect();
        if compute_tx_subtree_root(&tx_ids) != *self.header.tx_subtree_root {
            return Err("COMPACT_PROPOSAL_TX_SUBTREE_ROOT_MISMATCH".into());
        }
        if !verify_canonical_sysops_root(&canonical_sys_ops, &self.header.system_ops_subtree_root) {
            return Err("COMPACT_PROPOSAL_SYSOPS_SUBTREE_ROOT_MISMATCH".into());
        }
        let detached = DetachedWitnessBundle {
            sysop_witnesses,
            tx_witnesses,
        };
        if detached.subtree_root() != *self.header.witness_subtree_root {
            return Err("COMPACT_PROPOSAL_WITNESS_SUBTREE_ROOT_MISMATCH".into());
        }

        Ok(Ok(SimplexBlock {
            epoch: self.header.epoch,
            view: self.header.view,
            parent_view: self.header.parent_view,
            parent_digest: self.header.parent_digest,
            proposer_pk: ByteArray::new(*proposer_pk.as_array()),
            proposer_account: self.header.proposer_account,
            height: self.header.height,
            timestamp_unix_ms: self.header.timestamp_unix_ms,
            block_entropy: self.header.block_entropy,
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: self.header.block_state_root,
            expected_header_hash: self.header.header_hash,
            randao_reveal: self.header.randao_reveal,
            next_randao_commit: self.header.next_randao_commit,
            latest_strong_beacon: self.header.latest_strong_beacon,
            latest_strong_beacon_round: self.header.latest_strong_beacon_round,
            settled_strong_beacon: self.header.settled_strong_beacon.clone(),
            chain_id: self.header.chain_id.clone(),
            header: Some(self.header.clone()),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(detached),
        }))
    }
}

/// Admission rule for each transaction of a received [`MicroBatch`] (`RFC-004` §6.1).
///
/// A transaction whose nonce recently finalized on-chain is a primary/backup duplicate: no block
/// can include it again and proposers mask it out, so it must not discard the rest of the batch —
/// **provided** it carries a genuine cryptographic Passkey signature (never bypassing signature
/// checks on forged stale-nonce spam).
pub(super) fn micro_batch_tx_admissible(auth: &ChainAuthSnapshot, tx: &SignedPasskeyTx) -> bool {
    if auth.verify_mempool_tx_admission(tx).is_ok() {
        return true;
    }
    auth.get_account(&tx.sender).is_some_and(|acct| {
        tx.nonce > 0
            && tx.nonce <= acct.tx_nonce
            && tx.nonce
                >= acct
                    .tx_nonce
                    .saturating_sub(rta_core::chain_kernel::MAX_MEMPOOL_NONCE_AHEAD)
    }) && auth.verify_tx_signature_only(tx).is_ok()
}

/// Spawns the `CH_MEMPOOL_BATCH = 9` deterministic Primary (`50 ms` batch broadcast) + Backup
/// (`250 ms` silent deduplication watch queue) micro-batch dissemination actor (`RFC-004` §6.1).
///
/// - Primary (`hash(tx.sender) % N == local_validator_idx`): flushes up to `64` txs (`<= 256 KiB`)
///   every `50 ms` into a [`MicroBatch`] broadcast once to all peers.
/// - Backup (`(primary + 1) % N == local_validator_idx` or direct RPC submission): watches for
///   `250 ms`; if `primary` broadcasts a [`MicroBatch`] containing `tx_id` within `250 ms`, drops
///   `tx` silently (**0 duplicate network broadcasts**); only broadcasts a failover [`MicroBatch`]
///   if `primary` stays silent past `250 ms`!
/// - Incoming [`MicroBatch`] signatures are verified **outside `Mutex<ConsensusState>`** using
///   Rayon + `Arc<ChainAuthSnapshot>`.
pub fn spawn_micro_batch_actor<E, S, R>(
    context: E,
    state: Arc<Mutex<ConsensusState>>,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock + Supervisor,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let (fetch_tx, mut fetch_rx) = futures::channel::mpsc::unbounded::<BatchFetchRequest>();
    let (batch_store, auth_handle, template, participants, my_idx_opt) = {
        let st = state.lock().unwrap();
        let bs = Arc::clone(&st.batch_store);
        let parts: Vec<MlDsa65PublicKey> = st.scheme.participants().iter().cloned().collect();
        {
            let mut g = bs.lock().unwrap();
            g.validator_count = parts.len();
            g.micro_batch_enabled = true;
            g.settled_beacon_round = st.canonical_chain.latest_strong_beacon_round;
            g.requester = Some(fetch_tx);
        }
        (
            bs,
            st.auth_snapshot_handle(),
            Arc::clone(&st.template),
            parts,
            st.local_validator_index(),
        )
    };
    context.spawn(move |ctx| async move {
        let n_vals = participants.len().max(1);
        let mut announced_round = None;
        let mut next_batch_seq: u64 = 1;
        let mut primary_queue: VecDeque<SignedPasskeyTx> = VecDeque::new();
        let mut backup_watch_queue: VecDeque<(Duration, [u8; 32], SignedPasskeyTx)> =
            VecDeque::new();
        let start_now = ctx.current();
        let flush_interval = Duration::from_millis(MICRO_BATCH_PRIMARY_WINDOW_MS);
        let mut next_flush = start_now + flush_interval;
        let mut requested_batches = VecDeque::new();

        let flush_chunks =
            |queue: &mut VecDeque<SignedPasskeyTx>,
             is_failover: bool,
             my_idx: u16,
             epoch: u64,
             seq: &mut u64,
             bs_arc: &Arc<Mutex<VerifiedBatchStore>>,
             sender: &mut S| {
                while !queue.is_empty() {
                    let mut chunk = Vec::with_capacity(MAX_MICRO_BATCH_TXS);
                    let mut chunk_bytes = 0usize;
                    while let Some(front) = queue.front() {
                        if chunk.len() >= MAX_MICRO_BATCH_TXS {
                            break;
                        }
                        let sz = cbor2::serialized_size(front)
                            .ok()
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(4096);
                        if !chunk.is_empty() && chunk_bytes.saturating_add(sz) > MAX_MICRO_BATCH_BYTES
                        {
                            break;
                        }
                        chunk_bytes = chunk_bytes.saturating_add(sz);
                        chunk.push(queue.pop_front().unwrap());
                    }
                    if let Ok(batch) =
                        MicroBatch::from_txs_and_sysops(my_idx, epoch, *seq, &[], &chunk)
                    {
                        *seq = seq.saturating_add(1);
                        if let Ok(wire) = cbor2::to_canonical_vec(
                            &MicroBatchWireMessage::AnnounceMicroBatch { batch: batch.clone() },
                        ) {
                            // Larger individual transactions use the full-block path. Never
                            // reference a batch the receiving actor would discard.
                            if wire.len() > MAX_MICRO_BATCH_BYTES + 16 * 1024 {
                                continue;
                            }
                            let mut bs = bs_arc.lock().unwrap();
                            bs.insert_verified_batch(batch);
                            bs.broadcast_count = bs.broadcast_count.saturating_add(1);
                            if is_failover {
                                bs.backup_failover_broadcast_count =
                                    bs.backup_failover_broadcast_count.saturating_add(1);
                            }
                            drop(bs);
                            let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                        }
                    }
                }
            };

        loop {
            enum MbEvent<B> {
                Tick,
                Fetch(BatchFetchRequest),
                Net((MlDsa65PublicKey, B)),
                Closed,
            }
            let ev = {
                // Receiving a batch or a fetch request must not postpone the next flush.
                let mut tick_fut = std::pin::pin!(ctx.sleep_until(next_flush));
                let mut fetch_fut = std::pin::pin!(fetch_rx.next());
                let mut net_fut = std::pin::pin!(receiver.recv());
                match futures::future::select(
                    futures::future::select(tick_fut.as_mut(), fetch_fut.as_mut()),
                    net_fut.as_mut(),
                )
                .await
                {
                    futures::future::Either::Left((futures::future::Either::Left(_), _)) => {
                        MbEvent::Tick
                    }
                    futures::future::Either::Left((
                        futures::future::Either::Right((Some(req), _)),
                        _,
                    )) => MbEvent::Fetch(req),
                    futures::future::Either::Left((
                        futures::future::Either::Right((None, _)),
                        _,
                    )) => MbEvent::Closed,
                    futures::future::Either::Right((Ok(pair), _)) => MbEvent::Net(pair),
                    futures::future::Either::Right((Err(_), _)) => MbEvent::Closed,
                }
            };

            match ev {
                MbEvent::Closed => break,
                MbEvent::Fetch((targets, msg)) => {
                    if !targets.is_empty() {
                        if let MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } = &msg
                        {
                            if requested_batches.len()
                                >= (MAX_PENDING_BATCH_ASSEMBLIES
                                    * MAX_COMPACT_PROPOSAL_BATCH_SLICES)
                                    .min(1024)
                            {
                                requested_batches.pop_front();
                            }
                            requested_batches.push_back(**batch_digest);
                        }
                        if let Ok(wire) = cbor2::to_canonical_vec(&msg) {
                            let _ = sender.send(Recipients::Some(targets), IoBuf::from(wire), true);
                        }
                    }
                }
                MbEvent::Tick => {
                    next_flush = ctx.current() + flush_interval;
                    let Some(my_idx) = my_idx_opt else {
                        continue;
                    };
                    let now_elapsed = ctx
                        .current()
                        .duration_since(start_now)
                        .unwrap_or(Duration::ZERO);
                    let (epoch, newly_submitted, seed) = {
                        let mut st = state.lock().unwrap();
                        let round = st
                            .canonical_chain
                            .latest_strong_beacon_round
                            .saturating_add(1);
                        let seed = if announced_round != Some(round) {
                            let account = st.proposer_account_for(&participants[my_idx as usize]);
                            let ts = st.next_proposal_timestamp_ms(
                                st.canonical_chain.last_block_timestamp_ms,
                            );
                            let st = &mut *st;
                            ConsensusState::maybe_build_beacon_seed_sysop(
                                &st.randao_master_seed,
                                st.beacon_mpk.as_deref(),
                                &mut st.cached_local_beacon_seed,
                                &st.canonical_chain,
                                account,
                                st.canonical_chain.height.saturating_add(1),
                                ts,
                            )
                            // Peers only accept legacy seeds as micro-batches; an ephemeral seed
                            // (`4.7 KiB`) simply travels inline in the proposal.
                            .filter(|op| matches!(op.as_ref(), SystemOp::SubmitBeaconSeed { .. }))
                            .map(|op| (round, op))
                        } else {
                            None
                        };
                        (
                            st.tip_epoch,
                            st.drain_micro_batch_outbox(MAX_PROPOSAL_USER_TXS),
                            seed,
                        )
                    };
                    if let Some((round, op)) = seed {
                        if let Ok(batch) = MicroBatch::from_txs_and_sysops(
                            my_idx,
                            epoch,
                            next_batch_seq,
                            std::slice::from_ref(op.as_ref()),
                            &[],
                        ) {
                            next_batch_seq = next_batch_seq.saturating_add(1);
                            let msg = MicroBatchWireMessage::AnnounceMicroBatch {
                                batch: batch.clone(),
                            };
                            if let Ok(wire) = cbor2::to_canonical_vec(&msg) {
                                // Until the transport accepts a broadcast, the proposal must
                                // carry the seed inline. Retry on the next tick under backpressure.
                                if !sender
                                    .send(Recipients::All, IoBuf::from(wire), true)
                                    .is_empty()
                                {
                                    batch_store.lock().unwrap().insert_verified_batch(batch);
                                    announced_round = Some(round);
                                }
                            }
                        }
                    }
                    for tx in newly_submitted {
                        let (primary, _backup) =
                            primary_backup_validators_for_sender(&tx.sender, n_vals);
                        if primary == my_idx as usize {
                            primary_queue.push_back(tx);
                        } else if backup_watch_queue.len() < MAX_MEMPOOL_TXS {
                            backup_watch_queue.push_back((now_elapsed, tx.signing_digest(), tx));
                        }
                    }
                    if !primary_queue.is_empty() {
                        flush_chunks(
                            &mut primary_queue,
                            false,
                            my_idx,
                            epoch,
                            &mut next_batch_seq,
                            &batch_store,
                            &mut sender,
                        );
                    }
                    if !backup_watch_queue.is_empty() {
                        let mut expired_failover = VecDeque::new();
                        let mut retained = VecDeque::new();
                        let mut deduped = 0u64;
                        {
                            let bs = batch_store.lock().unwrap();
                            while let Some((enq_at, tx_id, tx)) = backup_watch_queue.pop_front() {
                                if bs.has_observed_tx(&tx_id) {
                                    deduped += 1;
                                    continue;
                                }
                                if now_elapsed.saturating_sub(enq_at)
                                    >= Duration::from_millis(MICRO_BATCH_BACKUP_DEDUP_WINDOW_MS)
                                {
                                    expired_failover.push_back((tx_id, tx));
                                } else {
                                    retained.push_back((enq_at, tx_id, tx));
                                }
                            }
                        }
                        backup_watch_queue = retained;
                        if deduped > 0 {
                            batch_store.lock().unwrap().backup_silent_dedup_count += deduped;
                        }
                        if !expired_failover.is_empty() {
                            // Confirm tx hasn't already been finalized on-chain before failover broadcast:
                            let still_pending: VecDeque<SignedPasskeyTx> = {
                                let st = state.lock().unwrap();
                                expired_failover
                                    .into_iter()
                                    .filter_map(|(id, tx)| {
                                        st.mempool_seen.contains(&id).then_some(tx)
                                    })
                                    .collect()
                            };
                            let mut to_flush = still_pending;
                            if !to_flush.is_empty() {
                                flush_chunks(
                                    &mut to_flush,
                                    true,
                                    my_idx,
                                    epoch,
                                    &mut next_batch_seq,
                                    &batch_store,
                                    &mut sender,
                                );
                            }
                        }
                    }
                }
                MbEvent::Net((peer_pk, raw)) => {
                    if raw.len() > MAX_MICRO_BATCH_BYTES + 16 * 1024 {
                        continue;
                    }
                    let Ok(msg) = cbor2::from_slice::<MicroBatchWireMessage>(raw.as_ref()) else {
                        continue;
                    };
                    match msg {
                        MicroBatchWireMessage::AnnounceMicroBatch { batch } => {
                            let orig = batch.origin_validator_idx as usize;
                            if orig >= participants.len() {
                                continue;
                            }
                            let digest = batch.batch_digest();
                            let was_requested = requested_batches.contains(&digest);
                            if !batch.admissible_origin(
                                &peer_pk,
                                &participants[orig],
                                &template,
                                was_requested,
                            ) {
                                continue;
                            }
                            requested_batches.retain(|d| *d != digest);
                            if batch_store.lock().unwrap().contains_batch(&digest) {
                                continue;
                            }
                            let ids: Vec<_> = batch
                                .tx_entries
                                .iter()
                                .map(CanonicalTxEntry::tx_id)
                                .collect();
                            if !was_requested
                                && !batch.tx_entries.is_empty()
                                && batch_store
                                    .lock()
                                    .unwrap()
                                    .is_redundant_repackaged_tx_batch(&batch, &ids)
                            {
                                continue;
                            }
                            let Ok(txs) = batch.reconstruct_txs() else {
                                continue;
                            };
                            // Verify ALL Passkey + PoP + dACME signatures + wire costs in parallel OUTSIDE `Mutex<ConsensusState>`!
                            let auth_snap = auth_handle.read().unwrap().clone();
                            let verified_entries: Option<Vec<MempoolTxEntry>> = {
                                use rayon::prelude::*;
                                txs.into_par_iter()
                                    .zip(ids.par_iter().copied())
                                    .map(|(tx, tx_id)| {
                                        if let Ok(token) =
                                            auth_snap.verify_mempool_tx_admission_with_token(&tx)
                                        {
                                            Some(MempoolTxEntry::new(tx, tx_id, Some(token)))
                                        } else if micro_batch_tx_admissible(&auth_snap, &tx) {
                                            Some(MempoolTxEntry::new(tx, tx_id, None))
                                        } else {
                                            None
                                        }
                                    })
                                    .collect()
                            };
                            let Some(entries) = verified_entries else {
                                continue;
                            };
                            let batch_tx_ids: BTreeSet<_> = ids.iter().copied().collect();
                            let before_watch = backup_watch_queue.len();
                            backup_watch_queue.retain(|(_, id, _)| !batch_tx_ids.contains(id));
                            let removed_watch = (before_watch - backup_watch_queue.len()) as u64;
                            {
                                let mut bs = batch_store.lock().unwrap();
                                for e in &entries {
                                    if let Some(tok) = e.preverified_sig {
                                        bs.record_preverified_auth(tok);
                                    }
                                }
                                bs.insert_indexed(batch, digest, &ids);
                                bs.backup_silent_dedup_count += removed_watch;
                            }
                            state
                                .lock()
                                .unwrap()
                                .ingest_verified_micro_batch_entries(entries);
                        }
                        MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } => {
                            let found = batch_store
                                .lock()
                                .unwrap()
                                .get_batch(&batch_digest)
                                .cloned();
                            if let Some(batch) = found {
                                if let Ok(wire) = cbor2::to_canonical_vec(
                                    &MicroBatchWireMessage::AnnounceMicroBatch { batch },
                                ) {
                                    let _ = sender.send(
                                        Recipients::One(peer_pk),
                                        IoBuf::from(wire),
                                        true,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}
