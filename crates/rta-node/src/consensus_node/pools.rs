//! What consensus keeps in memory of pending transactions and finalized blocks, limited in
//! number and in bytes.

use super::*;

/// Most bytes of pending transactions: about [`MAX_MEMPOOL_TXS`] ordinary transactions with their
/// post-quantum signatures.
pub const MAX_MEMPOOL_BYTES: usize = 64 * 1024 * 1024;

/// One sender's share of [`MAX_MEMPOOL_BYTES`]. A transaction of the largest size that the RPC
/// server takes fits into it.
pub const MAX_MEMPOOL_BYTES_PER_SENDER: usize = crate::validator_rpc::MAX_TX_CBOR_BYTES + 64 * 1024;

/// Most bytes of finalized blocks kept in memory: at least the 32 newest, even if all are full.
pub const MAX_FINALIZED_LOG_BYTES: usize = 256 * 1024 * 1024;

/// Pending transactions in arrival order.
#[derive(Default)]
pub(crate) struct Mempool {
    entries: VecDeque<MempoolTxEntry>,
    bytes: usize,
    bytes_by_sender: BTreeMap<AccountId, usize>,
}

impl std::ops::Deref for Mempool {
    type Target = VecDeque<MempoolTxEntry>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl Mempool {
    /// Appends `entry` unless a limit is reached.
    pub fn push(&mut self, entry: MempoolTxEntry) -> Result<(), &'static str> {
        let sender_bytes = self.bytes_by_sender.get(&entry.tx.sender).unwrap_or(&0);
        let sender_bytes = sender_bytes.saturating_add(entry.wire_cost);
        let bytes = self.bytes.saturating_add(entry.wire_cost);
        if sender_bytes > MAX_MEMPOOL_BYTES_PER_SENDER {
            return Err("MEMPOOL_SENDER_FULL");
        }
        if self.entries.len() >= MAX_MEMPOOL_TXS || bytes > MAX_MEMPOOL_BYTES {
            return Err("MEMPOOL_FULL");
        }
        self.bytes = bytes;
        self.bytes_by_sender.insert(entry.tx.sender, sender_bytes);
        self.entries.push_back(entry);
        Ok(())
    }

    /// Whether there is no room for the transactions of another micro-batch.
    pub fn is_full(&self) -> bool {
        self.entries.len() >= MAX_MEMPOOL_TXS
            || self.bytes + MAX_MICRO_BATCH_BYTES > MAX_MEMPOOL_BYTES
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&MempoolTxEntry) -> bool) {
        let Self {
            entries,
            bytes,
            bytes_by_sender,
        } = self;
        entries.retain(|entry| {
            let kept = keep(entry);
            if !kept {
                *bytes -= entry.wire_cost;
                if let Some(used) = bytes_by_sender.get_mut(&entry.tx.sender) {
                    *used -= entry.wire_cost;
                    if *used == 0 {
                        bytes_by_sender.remove(&entry.tx.sender);
                    }
                }
            }
            kept
        });
    }

    /// Moves the transactions in `digests` behind all others.
    pub fn defer(&mut self, digests: &BTreeSet<[u8; 32]>) {
        let entries = std::mem::take(&mut self.entries);
        let (deferred, mut entries): (VecDeque<_>, VecDeque<_>) = entries
            .into_iter()
            .partition(|e| digests.contains(&e.digest));
        entries.extend(deferred);
        self.entries = entries;
    }
}

/// The newest finalized blocks at consecutive heights. The archive has all of them.
pub(super) struct FinalizedLog {
    entries: Vec<FinalizedSimplexEntry>,
    /// Approximate memory use of each entry.
    sizes: VecDeque<usize>,
    bytes: usize,
    pub max_entries: usize,
    pub max_bytes: usize,
}

impl Default for FinalizedLog {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            sizes: VecDeque::new(),
            bytes: 0,
            max_entries: MAX_FINALIZED_LOG_ENTRIES,
            max_bytes: MAX_FINALIZED_LOG_BYTES,
        }
    }
}

impl std::ops::Deref for FinalizedLog {
    type Target = [FinalizedSimplexEntry];

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl FinalizedLog {
    pub fn push(&mut self, entry: FinalizedSimplexEntry) {
        let block = cbor2::serialized_size(&entry.simplex_block)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(MAX_BACKFILL_MSG_BYTES);
        // `ledger_block` repeats the transactions, and `certificate` the encoded signatures.
        let size = 2 * (block + entry.encoded_certificate.len());
        self.sizes.push_back(size);
        self.bytes += size;
        self.entries.push(entry);
    }

    /// Drops the oldest entries beyond the limits, but never the newest one.
    pub fn trim(&mut self) {
        let mut excess = 0;
        while self.entries.len() - excess > self.max_entries.max(1)
            || (self.entries.len() - excess > 1 && self.bytes > self.max_bytes)
        {
            self.bytes -= self.sizes.pop_front().expect("one size per entry");
            excess += 1;
        }
        self.entries.drain(..excess);
    }
}
