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
        let scope = rta_core::pq_tkd::TkdIdentityScope::BeaconRound { round: *round }
            .canonical_scope_for_chain(&template.chain_id);
        ciphertext
            .validate_structure(&scope, rta_core::pq_tkd::DEFAULT_STRONG_BEACON_IDENTITY)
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
        /// Present when the elected leader of `(batch.epoch, view)` sends a leftover batch
        /// directly ahead of its [`CompactProposal`] so followers admit and retain it for assembly.
        #[cbor(key = 4)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposal_view: Option<u64>,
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

/// A message for [`spawn_micro_batch_actor`] to send.
pub(super) type BatchMessage = (Recipients<MlDsa65PublicKey>, MicroBatchWireMessage);

/// Batches of one origin, oldest first, and their total size.
#[derive(Default)]
struct OriginBatches {
    fifo: VecDeque<[u8; 32]>,
    bytes: usize,
}

/// Verified micro-batch cache (`RFC-004` §6.1–§6.2), limited in bytes in total and per validator,
/// so that no validator can push out the batches of others.
#[derive(Default)]
pub struct VerifiedBatchStore {
    batches: BTreeMap<[u8; 32], StoredMicroBatch>,
    origins: BTreeMap<u16, OriginBatches>,
    last_batch_seq: u64,
    tx_to_batch: BTreeMap<[u8; 32], ([u8; 32], usize)>,
    observed_tx_ids: BTreeSet<[u8; 32]>,
    observed_tx_fifo: VecDeque<[u8; 32]>,
    preverified_tx_cache: BTreeMap<[u8; 32], rta_core::chain_kernel::PreverifiedTxAuth>,
    preverified_tx_fifo: VecDeque<[u8; 32]>,
    total_bytes: usize,
    pub(super) validator_count: usize,
    pub(super) micro_batch_enabled: bool,
    pub(super) settled_beacon_round: u64,
    pub(super) outbox: Option<futures::channel::mpsc::UnboundedSender<BatchMessage>>,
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
        self.origins.get(&validator_idx).map_or(0, |o| o.fifo.len())
    }

    /// Most bytes kept for one validator.
    pub(super) fn max_bytes_per_validator(&self) -> usize {
        (MAX_VERIFIED_BATCH_STORE_BYTES / self.validator_count.max(1))
            .max(MIN_BATCH_STORE_BYTES_PER_VALIDATOR)
    }

    /// Sequence number for the next batch of our own.
    pub(super) fn next_batch_seq(&mut self) -> u64 {
        self.last_batch_seq = self.last_batch_seq.saturating_add(1);
        self.last_batch_seq
    }

    /// The batch that carries `tx_id`.
    pub(super) fn batch_of(&self, tx_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.tx_to_batch.get(tx_id).map(|(digest, _)| *digest)
    }

    fn sent_in_batch_by(&self, origin: u16, tx_id: &[u8; 32]) -> bool {
        self.batch_of(tx_id)
            .and_then(|digest| self.get_batch(&digest))
            .is_some_and(|batch| batch.origin_validator_idx == origin)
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
        let id = auth.tx_digest();
        if let std::collections::btree_map::Entry::Vacant(e) = self.preverified_tx_cache.entry(id) {
            e.insert(auth);
            self.preverified_tx_fifo.push_back(id);
            while self.preverified_tx_fifo.len() > MAX_MEMPOOL_TXS * 2 {
                if let Some(old_id) = self.preverified_tx_fifo.pop_front() {
                    self.preverified_tx_cache.remove(&old_id);
                }
            }
        } else {
            self.preverified_tx_cache.insert(id, auth);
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
                self.preverified_tx_cache.get(&id).cloned()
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
    // budgets. Also prefer evicting batches outside `protected` first so
    // `CompactProposal::with_leftovers` never evicts batches referenced by
    // the block being compressed unless the hard byte cap forces it.
    fn evict_oldest_except(&mut self, origin: u16, protected: &BTreeSet<[u8; 32]>) {
        let active = self.settled_beacon_round.saturating_add(1);
        let fifo = &self.origins[&origin].fifo;
        let oldest = fifo
            .iter()
            .find(|d| {
                self.get_batch(d).and_then(MicroBatch::seed_round) != Some(active)
                    && !protected.contains(*d)
            })
            .or_else(|| {
                fifo.iter()
                    .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) != Some(active))
            })
            .or_else(|| fifo.front())
            .copied()
            .expect("validator with batches");
        self.evict_digest(&oldest);
    }

    fn evict_digest(&mut self, digest: &[u8; 32]) {
        if let Some(removed) = self.batches.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.encoded_bytes);
            if let Some(origin) = self.origins.get_mut(&removed.batch.origin_validator_idx) {
                origin.bytes = origin.bytes.saturating_sub(removed.encoded_bytes);
                if let Some(at) = origin.fifo.iter().position(|d| d == digest) {
                    origin.fifo.remove(at);
                }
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
    }

    /// Remembers transactions of a batch that is not kept, so that a backup does not send them.
    fn note_observed(&mut self, tx_id: [u8; 32]) {
        if self.observed_tx_ids.insert(tx_id) {
            self.observed_tx_fifo.push_back(tx_id);
            while self.observed_tx_fifo.len() > MAX_MEMPOOL_TXS * 2 {
                if let Some(old_tx) = self.observed_tx_fifo.pop_front() {
                    self.observed_tx_ids.remove(&old_tx);
                }
            }
        }
    }

    /// Treats transactions that left the mempool as never sent. Batches that carry them stay, since
    /// proposals may refer to those.
    pub(super) fn forget_txs(&mut self, tx_ids: &BTreeSet<[u8; 32]>) {
        for tx_id in tx_ids {
            self.tx_to_batch.remove(tx_id);
            self.observed_tx_ids.remove(tx_id);
        }
        self.observed_tx_fifo.retain(|id| !tx_ids.contains(id));
    }

    /// Inserts an already-verified [`MicroBatch`] within the total and per-validator byte limits.
    pub fn insert_verified_batch(&mut self, batch: MicroBatch) -> [u8; 32] {
        self.insert_verified_batch_protecting(batch, &BTreeSet::new())
    }

    fn insert_verified_batch_protecting(
        &mut self,
        batch: MicroBatch,
        protected: &BTreeSet<[u8; 32]>,
    ) -> [u8; 32] {
        let digest = batch.batch_digest();
        let ids: Vec<_> = batch
            .tx_entries
            .iter()
            .map(|entry| Some(entry.tx_id()))
            .collect();
        self.insert_indexed_protecting(batch, digest, &ids, protected)
    }

    /// Whether an incoming verified `MicroBatch` should enter `VerifiedBatchStore`.
    ///
    /// Requested batches, leader-tagged proposal batches, and seed batches are always kept. When
    /// the local mempool is full, normal announcements still enter whenever doing so requires no
    /// eviction or keeps `origin` within its fair `1/N` share of [`MAX_VERIFIED_BATCH_STORE_BYTES`].
    fn should_store_announced_batch(
        &self,
        must_keep: bool,
        mempool_full: bool,
        batch: &MicroBatch,
    ) -> bool {
        if must_keep || batch.tx_entries.is_empty() || !mempool_full {
            return true;
        }
        let encoded_bytes = cbor2::serialized_size(batch)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1024);
        let origin_bytes = self
            .origins
            .get(&batch.origin_validator_idx)
            .map_or(0, |o| o.bytes);
        let next_origin_bytes = origin_bytes.saturating_add(encoded_bytes);
        let no_eviction = self.total_bytes.saturating_add(encoded_bytes)
            <= MAX_VERIFIED_BATCH_STORE_BYTES
            && next_origin_bytes <= self.max_bytes_per_validator();
        let fair_share = MAX_VERIFIED_BATCH_STORE_BYTES / self.validator_count.max(1);
        no_eviction || next_origin_bytes <= fair_share
    }

    /// `ids` has no id for a transaction that we could not verify. We never look those up in this
    /// batch: a forged copy must not take the place of the real transaction.
    fn insert_indexed(
        &mut self,
        batch: MicroBatch,
        digest: [u8; 32],
        ids: &[Option<[u8; 32]>],
    ) -> [u8; 32] {
        self.insert_indexed_protecting(batch, digest, ids, &BTreeSet::new())
    }

    fn insert_indexed_protecting(
        &mut self,
        batch: MicroBatch,
        digest: [u8; 32],
        ids: &[Option<[u8; 32]>],
        protected: &BTreeSet<[u8; 32]>,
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
                .origins
                .get(&batch.origin_validator_idx)
                .and_then(|origin| {
                    origin
                        .fifo
                        .iter()
                        .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) == Some(round))
                })
                .copied()
            {
                self.evict_digest(&old);
            }
        }
        let origin = batch.origin_validator_idx;
        let limit = self.max_bytes_per_validator();
        while self
            .origins
            .get(&origin)
            .is_some_and(|o| !o.fifo.is_empty() && o.bytes.saturating_add(encoded_bytes) > limit)
        {
            self.evict_oldest_except(origin, protected);
        }
        while self.total_bytes.saturating_add(encoded_bytes) > MAX_VERIFIED_BATCH_STORE_BYTES {
            // Make room at the expense of whoever uses the most, preferring origins with
            // unprotected batches first when `protected` is non-empty.
            let largest = self
                .origins
                .iter()
                .filter(|(_, o)| !o.fifo.is_empty())
                .max_by_key(|(_, o)| (o.fifo.iter().any(|d| !protected.contains(d)), o.bytes))
                .map(|(origin, _)| *origin)
                .expect("nonempty batch store");
            self.evict_oldest_except(largest, protected);
        }
        let mut tx_pos = BTreeMap::new();
        for (idx, tx_id) in ids.iter().enumerate() {
            let Some(tx_id) = *tx_id else { continue };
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
            self.note_observed(tx_id);
        }
        self.total_bytes = self.total_bytes.saturating_add(encoded_bytes);
        let entry = self.origins.entry(origin).or_default();
        entry.bytes = entry.bytes.saturating_add(encoded_bytes);
        entry.fifo.push_back(digest);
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

    /// Where the store has exactly transaction `i` of `block`, signatures included.
    fn locate(
        &self,
        block: &SimplexBlock,
        witnesses: &DetachedWitnessBundle,
        i: usize,
    ) -> Option<([u8; 32], usize, &StoredMicroBatch)> {
        let &(digest, pos) = self.tx_to_batch.get(&block.canonical_txs[i].tx_id())?;
        let stored = self.batches.get(&digest)?;
        (pos < 64
            && stored.batch.tx_entries.get(pos) == Some(&block.canonical_txs[i])
            && stored.batch.witnesses.tx_witnesses.get(pos) == Some(&witnesses.tx_witnesses[i]))
        .then_some((digest, pos, stored))
    }

    /// Digests of all micro-batches currently in `self` that `block` would reference.
    fn referenced_batches(&self, block: &SimplexBlock) -> BTreeSet<[u8; 32]> {
        let mut refs = BTreeSet::new();
        let (Some(header), Some(witnesses)) = (&block.header, &block.detached_witnesses) else {
            return refs;
        };
        if let Some(own) = self.origins.get(&header.proposer_validator_idx) {
            let mut op_cursor = 0;
            while matches!(
                block.canonical_sys_ops.get(op_cursor),
                Some(CanonicalSysOpEntry::SubmitBeaconSeed { .. })
            ) {
                let Some(digest) = own.fifo.iter().rev().find(|digest| {
                    let Some(batch) = self.get_batch(digest) else {
                        return false;
                    };
                    batch
                        .sys_ops
                        .iter()
                        .position(|op| op == &block.canonical_sys_ops[op_cursor])
                        .is_some_and(|i| {
                            i < MAX_MICRO_BATCH_SYSOPS
                                && batch.witnesses.sysop_witnesses.get(i)
                                    == Some(&witnesses.sysop_witnesses[op_cursor])
                        })
                }) else {
                    break;
                };
                refs.insert(*digest);
                op_cursor += 1;
            }
        }
        for i in 0..block.canonical_txs.len() {
            if let Some((digest, _, _)) = self.locate(block, witnesses, i) {
                refs.insert(digest);
            }
        }
        refs
    }

    /// Puts the transactions of our own `block` that no batch carries yet into new batches and
    /// returns those, protecting batches already referenced by `block` from FIFO eviction.
    /// Empty if a transaction is too large for a batch.
    fn batch_leftovers_pass(&mut self, block: &SimplexBlock) -> Vec<MicroBatch> {
        let (Some(header), Some(witnesses)) = (&block.header, &block.detached_witnesses) else {
            return Vec::new();
        };
        if block.canonical_txs.len() != witnesses.tx_witnesses.len() {
            return Vec::new();
        }
        let mut protected = self.referenced_batches(block);
        let mut batches: Vec<MicroBatch> = Vec::new();
        let mut last_bytes = 0;
        for i in 0..block.canonical_txs.len() {
            if self.locate(block, witnesses, i).is_some() {
                continue;
            }
            let (entry, witness) = (&block.canonical_txs[i], &witnesses.tx_witnesses[i]);
            let size = cbor2::serialized_size(&(entry, witness))
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|n| *n <= MAX_MICRO_BATCH_BYTES);
            let Some(size) = size else {
                return Vec::new();
            };
            if last_bytes + size > MAX_MICRO_BATCH_BYTES
                || batches
                    .last()
                    .is_none_or(|b| b.tx_entries.len() >= MAX_MICRO_BATCH_TXS)
            {
                batches.push(MicroBatch {
                    origin_validator_idx: header.proposer_validator_idx,
                    epoch: header.epoch,
                    batch_seq: self.next_batch_seq(),
                    sys_ops: Vec::new(),
                    tx_entries: Vec::new(),
                    witnesses: DetachedWitnessBundle::default(),
                });
                last_bytes = 0;
            }
            let batch = batches.last_mut().expect("batch just added");
            batch.tx_entries.push(entry.clone());
            batch.witnesses.tx_witnesses.push(witness.clone());
            last_bytes += size;
        }
        for batch in &batches {
            let digest = self.insert_verified_batch_protecting(batch.clone(), &protected);
            protected.insert(digest);
        }
        batches
    }
}

impl CompactProposal {
    fn sys_ops_fit_inline(block: &SimplexBlock, store: &VerifiedBatchStore) -> bool {
        let (Some(header), Some(witnesses)) = (&block.header, &block.detached_witnesses) else {
            return false;
        };
        if block.canonical_txs.len() != witnesses.tx_witnesses.len()
            || block.canonical_sys_ops.len() != witnesses.sysop_witnesses.len()
            || header.system_op_count as usize
                > MAX_PROPOSAL_THRESHOLD_CMDS
                    + MAX_PROPOSAL_GATEWAY_ORDERS
                    + MAX_BEACON_OP_POOL
                    + 1
        {
            return false;
        }
        let mut op_cursor = 0;
        if let Some(own) = store.origins.get(&header.proposer_validator_idx) {
            while matches!(
                block.canonical_sys_ops.get(op_cursor),
                Some(CanonicalSysOpEntry::SubmitBeaconSeed { .. })
            ) && op_cursor < MAX_COMPACT_PROPOSAL_BATCH_SLICES
            {
                let found = own.fifo.iter().rev().any(|digest| {
                    let Some(batch) = store.get_batch(digest) else {
                        return false;
                    };
                    batch
                        .sys_ops
                        .iter()
                        .position(|op| op == &block.canonical_sys_ops[op_cursor])
                        .is_some_and(|i| {
                            i < MAX_MICRO_BATCH_SYSOPS
                                && batch.witnesses.sysop_witnesses.get(i)
                                    == Some(&witnesses.sysop_witnesses[op_cursor])
                        })
                });
                if !found {
                    break;
                }
                op_cursor += 1;
            }
        }
        let empty_txs: &[CanonicalTxEntry] = &[];
        let inline_sys_ops = &block.canonical_sys_ops[op_cursor..];
        let inline_witnesses = DetachedWitnessBundle {
            sysop_witnesses: witnesses.sysop_witnesses[op_cursor..].to_vec(),
            tx_witnesses: Vec::new(),
        };
        cbor2::serialized_size(&(inline_sys_ops, empty_txs, &inline_witnesses))
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .is_some_and(|sz| sz <= MAX_COMPACT_PROPOSAL_INLINE_BYTES)
    }

    /// The compact form of our own `block`, and the batches to send along with it.
    ///
    /// Only a few transactions fit inline. If more of them are in no batch yet, sending these in
    /// batches first costs their size, while the whole block would repeat what peers have.
    pub(super) fn with_leftovers(
        block: &SimplexBlock,
        store: &mut VerifiedBatchStore,
    ) -> Option<(Self, Vec<MicroBatch>)> {
        if !store.micro_batch_enabled {
            return None;
        }
        if let Some(proposal) = Self::from_block_and_store(block, store) {
            return proposal.beats_whole_block().then(|| (proposal, Vec::new()));
        }
        if !Self::sys_ops_fit_inline(block, store) {
            return None;
        }
        let mut leftovers = Vec::new();
        for _ in 0..2 {
            let added = store.batch_leftovers_pass(block);
            if added.is_empty() {
                break;
            }
            leftovers.extend(added);
            if let Some(proposal) = Self::from_block_and_store(block, store) {
                let referenced: BTreeSet<[u8; 32]> = proposal
                    .batch_slices
                    .iter()
                    .map(|s| *s.batch_digest)
                    .collect();
                leftovers.retain(|batch| {
                    let digest = batch.batch_digest();
                    if referenced.contains(&digest) {
                        true
                    } else {
                        store.evict_digest(&digest);
                        false
                    }
                });
                return Some((proposal, leftovers));
            }
        }
        // Peers get the whole block, so they must not be referred to batches never sent.
        for batch in &leftovers {
            store.evict_digest(&batch.batch_digest());
        }
        None
    }

    #[cfg(test)]
    pub(super) fn for_announcement(block: &SimplexBlock, store: &VerifiedBatchStore) -> Option<Self> {
        if !store.micro_batch_enabled {
            return None;
        }
        Self::from_block_and_store(block, store).filter(Self::beats_whole_block)
    }

    /// Whether anything is left out compared to the whole block.
    fn beats_whole_block(&self) -> bool {
        !self.batch_slices.is_empty()
            || self
                .inline_sys_ops
                .iter()
                .any(|op| matches!(op, CanonicalSysOpEntry::SubmitBeaconSeed { .. }))
    }

    /// Compresses a sealed [`SimplexBlock`] into a `~1.35 KB` [`CompactProposal`] referencing
    /// known [`MicroBatch`]es in `store` (`RFC-004` §6.2). Returns `None` if more than `16`
    /// transactions (`> 64 KiB`) are unbatched.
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
        if let Some(own) = store.origins.get(&header.proposer_validator_idx) {
            while matches!(
                block.canonical_sys_ops.get(op_cursor),
                Some(CanonicalSysOpEntry::SubmitBeaconSeed { .. })
            ) && batch_slices.len() < MAX_COMPACT_PROPOSAL_BATCH_SLICES
            {
                let Some(slice) = own.fifo.iter().rev().find_map(|digest| {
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
            let Some((bd, first_pos, stored)) = store.locate(block, witnesses, cursor) else {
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
                let Some((_, npos, _)) = store
                    .locate(block, witnesses, cursor)
                    .filter(|(nbd, npos, _)| *nbd == bd && *npos > last_pos)
                else {
                    break;
                };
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

        // Count before copying anything: many slices could name the same large batch.
        let mut taken: BTreeMap<&[u8; 32], (u64, u32)> = BTreeMap::new();
        let mut missing = Vec::new();
        for s in &self.batch_slices {
            if (s.origin_validator_idx as usize) >= participants.len() {
                return Err("COMPACT_PROPOSAL_SLICE_ORIGIN_OUT_OF_RANGE".into());
            }
            let first = !taken.contains_key(&*s.batch_digest);
            let (txs, sys_ops) = taken.entry(&s.batch_digest).or_default();
            if *txs & s.tx_accept_mask != 0 || *sys_ops & s.sysop_accept_mask != 0 {
                return Err("COMPACT_PROPOSAL_REPEATED_ENTRY".into());
            }
            *txs |= s.tx_accept_mask;
            *sys_ops |= s.sysop_accept_mask;
            if first && !store.contains_batch(&s.batch_digest) {
                missing.push((s.origin_validator_idx, *s.batch_digest));
            }
        }
        let mut tx_count = self.inline_txs.len();
        let mut op_count = self.inline_sys_ops.len();
        for (txs, ops) in taken.values() {
            tx_count += txs.count_ones() as usize;
            op_count += ops.count_ones() as usize;
        }
        if tx_count != self.header.tx_count as usize
            || op_count != self.header.system_op_count as usize
        {
            return Err("COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH".into());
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
    S: P2pSender<Name = MlDsa65PublicKey>,
    R: P2pReceiver<Name = MlDsa65PublicKey>,
{
    let (outbox_tx, mut outbox_rx) = futures::channel::mpsc::unbounded::<BatchMessage>();
    let (
        batch_store,
        auth_handle,
        archive_sender,
        template,
        scheme,
        view_cursor,
        participants,
        my_idx_opt,
    ) = {
        let st = state.lock().unwrap();
        let bs = Arc::clone(&st.batch_store);
        let parts: Vec<MlDsa65PublicKey> = st.scheme.participants().iter().cloned().collect();
        {
            let mut g = bs.lock().unwrap();
            g.validator_count = parts.len();
            g.micro_batch_enabled = true;
            g.settled_beacon_round = st.canonical_chain.latest_strong_beacon_round;
            g.outbox = Some(outbox_tx);
        }
        (
            bs,
            st.auth_snapshot_handle(),
            st.archive_sender.clone(),
            Arc::clone(&st.template),
            st.scheme.clone(),
            Arc::clone(&st.view_cursor),
            parts,
            st.local_validator_index(),
        )
    };
    context.spawn(move |ctx| async move {
        let n_vals = participants.len().max(1);
        let mut announced_round = None;
        let mut primary_queue: VecDeque<SignedPasskeyTx> = VecDeque::new();
        let mut backup_watch_queue: VecDeque<(Duration, [u8; 32], SignedPasskeyTx)> =
            VecDeque::new();
        let start_now = ctx.current();
        let flush_interval = Duration::from_millis(MICRO_BATCH_PRIMARY_WINDOW_MS);
        let mut next_flush = start_now + flush_interval;
        let mut requested_batches = VecDeque::new();
        let mut proposal_view_bytes: BTreeMap<(u64, u64), usize> = BTreeMap::new();
        // As of the last time that we held the consensus state. Storing a batch must not wait for
        // that lock: a proposal may need the batch while a block executes under it.
        let mut mempool_full = false;

        let flush_chunks =
            |queue: &mut VecDeque<SignedPasskeyTx>,
             is_failover: bool,
             my_idx: u16,
             epoch: u64,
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
                    let seq = bs_arc.lock().unwrap().next_batch_seq();
                    if let Ok(batch) =
                        MicroBatch::from_txs_and_sysops(my_idx, epoch, seq, &[], &chunk)
                    {
                        if let Ok(wire) = cbor2::to_canonical_vec(
                            &MicroBatchWireMessage::AnnounceMicroBatch {
                                batch: batch.clone(),
                                proposal_view: None,
                            },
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
                Send(BatchMessage),
                Net((MlDsa65PublicKey, B)),
                Closed,
            }
            let ev = {
                // Receiving a batch or a message to send must not postpone the next flush.
                let mut tick_fut = std::pin::pin!(ctx.sleep_until(next_flush));
                let mut send_fut = std::pin::pin!(outbox_rx.next());
                let mut net_fut = std::pin::pin!(receiver.recv());
                match futures::future::select(
                    futures::future::select(tick_fut.as_mut(), send_fut.as_mut()),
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
                    )) => MbEvent::Send(req),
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
                MbEvent::Send((recipients, msg)) => {
                    if let MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } = &msg {
                        if requested_batches.len()
                            >= MAX_PENDING_BATCH_ASSEMBLIES * MAX_PULLED_BATCHES
                        {
                            requested_batches.pop_front();
                        }
                        requested_batches.push_back(**batch_digest);
                    }
                    if let Ok(wire) = cbor2::to_canonical_vec(&msg) {
                        let _ = sender.send(recipients, IoBuf::from(wire), true);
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
                        mempool_full = st.mempool.is_full();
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
                        let seq = batch_store.lock().unwrap().next_batch_seq();
                        if let Ok(batch) = MicroBatch::from_txs_and_sysops(
                            my_idx,
                            epoch,
                            seq,
                            std::slice::from_ref(op.as_ref()),
                            &[],
                        ) {
                            let msg = MicroBatchWireMessage::AnnounceMicroBatch {
                                batch: batch.clone(),
                                proposal_view: None,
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
                            // A proposal of ours may have sent it in a batch already.
                            let sent = batch_store
                                .lock()
                                .unwrap()
                                .sent_in_batch_by(my_idx, &tx.signing_digest());
                            if !sent {
                                primary_queue.push_back(tx);
                            }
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
                        MicroBatchWireMessage::AnnounceMicroBatch {
                            batch,
                            proposal_view,
                        } => {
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
                            let (active_epoch, cur_view) = view_cursor.get();
                            let oldest_view = cur_view.saturating_sub(1);
                            proposal_view_bytes =
                                proposal_view_bytes.split_off(&(active_epoch, oldest_view));
                            let for_proposal = proposal_view.is_some_and(|view| {
                                let within_views = (oldest_view
                                    ..=cur_view
                                        .saturating_add(admission::MAX_ANNOUNCED_VIEWS_AHEAD))
                                    .contains(&view);
                                if !(batch.epoch == active_epoch
                                    && within_views
                                    && admission::round_robin_leader(&scheme, batch.epoch, view)
                                        .as_ref()
                                        == Some(&peer_pk))
                                {
                                    return false;
                                }
                                let max_bytes = admission::MAX_ANNOUNCED_BLOCKS_PER_VIEW
                                    * MAX_BACKFILL_MSG_BYTES;
                                let used =
                                    proposal_view_bytes.entry((batch.epoch, view)).or_insert(0);
                                if used.saturating_add(raw.len()) > max_bytes {
                                    return false;
                                }
                                *used = used.saturating_add(raw.len());
                                true
                            });
                            let ids: Vec<_> = batch
                                .tx_entries
                                .iter()
                                .map(CanonicalTxEntry::tx_id)
                                .collect();
                            if !was_requested
                                && !for_proposal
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
                            let cold_ids = auth_snap.missing_cold_accounts_for_txs(&txs);
                            if !cold_ids.is_empty() {
                                if let Some(ref arch_tx) = archive_sender {
                                    let keys: Vec<[u8; 32]> = cold_ids
                                        .iter()
                                        .map(rta_core::state_delta::acct_state_key)
                                        .collect();
                                    if let Some(fetched) =
                                        committer::query_archive(Some(arch_tx), |reply| {
                                            ArchiveRequest::PrefetchRawStates(keys, reply)
                                        })
                                        .await
                                    {
                                        let decoded: Vec<_> = cold_ids
                                            .into_iter()
                                            .zip(fetched)
                                            .map(|(aid, (k, raw_opt))| {
                                                let acct = raw_opt.and_then(|raw| {
                                                    match rta_core::state_delta::decode_state_db_entry(&k, &raw).ok()? {
                                                        rta_core::state_delta::DecodedStateEntry::Account(a) => Some(a),
                                                        _ => None,
                                                    }
                                                });
                                                (aid, acct)
                                            })
                                            .collect();
                                        auth_snap.seed_cold_accounts(&decoded);
                                    }
                                }
                            }
                            let verified: Vec<Option<MempoolTxEntry>> = {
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
                            // A proposal refers to a requested or leader-tagged batch by its
                            // digest, and the block is verified as a whole. Our view of an account
                            // must not keep us from assembling it.
                            if !was_requested && !for_proposal && verified.iter().any(Option::is_none)
                            {
                                continue;
                            }
                            let ids: Vec<Option<[u8; 32]>> = verified
                                .iter()
                                .map(|entry| entry.as_ref().map(|e| e.digest))
                                .collect();
                            let entries: Vec<_> = verified.into_iter().flatten().collect();
                            let batch_tx_ids: BTreeSet<_> = ids.iter().flatten().copied().collect();
                            let before_watch = backup_watch_queue.len();
                            backup_watch_queue.retain(|(_, id, _)| !batch_tx_ids.contains(id));
                            let removed_watch = (before_watch - backup_watch_queue.len()) as u64;
                            {
                                let mut bs = batch_store.lock().unwrap();
                                for e in &entries {
                                    if let Some(ref tok) = e.preverified_sig {
                                        bs.record_preverified_auth(tok.clone());
                                    }
                                }
                                if bs.should_store_announced_batch(
                                    was_requested || for_proposal,
                                    mempool_full,
                                    &batch,
                                ) {
                                    bs.insert_indexed(batch, digest, &ids);
                                } else {
                                    batch_tx_ids.iter().for_each(|id| bs.note_observed(*id));
                                }
                                bs.backup_silent_dedup_count += removed_watch;
                            }
                            let mut st = state.lock().unwrap();
                            st.ingest_verified_micro_batch_entries(entries);
                            mempool_full = st.mempool.is_full();
                        }
                        MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } => {
                            let found = batch_store
                                .lock()
                                .unwrap()
                                .get_batch(&batch_digest)
                                .cloned();
                            if let Some(batch) = found {
                                if let Ok(wire) = cbor2::to_canonical_vec(
                                    &MicroBatchWireMessage::AnnounceMicroBatch {
                                        batch,
                                        proposal_view: None,
                                    },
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
