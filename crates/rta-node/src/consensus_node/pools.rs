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

/// Bounded per-account 0-Gas rejection cooldown entries (`S-03`).
pub(super) const MAX_ZERO_GAS_COOLDOWN_ACCOUNTS: usize = 4_096;
/// Blocks during which a sender whose 0-Gas tx permanently failed on finalized tip is barred from
/// submitting new 0-Gas transactions (`S-03`; paid transactions remain unaffected).
pub(super) const ZERO_GAS_REJECT_COOLDOWN_BLOCKS: u64 = 5;

/// Whether the 0-Gas cooldown concerns this transaction. Admission already checks that a revoked
/// certificate is live and that a reveal opens a pending ballot, so these only fail after losing a
/// race. Besides, the revocation of a certificate must never be blocked.
pub(super) fn cools_down(payload: &rta_core::chain_kernel::SystemPrimitivePayload) -> bool {
    use rta_core::chain_kernel::SystemPrimitivePayload::RevokeCert;
    payload.is_zero_gas()
        && !payload.is_governance_reveal()
        && !matches!(payload, RevokeCert { .. })
}

/// A sender and the ballot that it reveals.
type RevealKey = (AccountId, ([u8; 32], u64));

/// Each sender may have one pending reveal per ballot. After the timelock anyone can open any
/// ballot, so without the sender one stuck transaction would keep everyone else's reveal out.
fn reveal_key(tx: &SignedPasskeyTx) -> Option<RevealKey> {
    Some((tx.sender, tx.payload.governance_reveal_ballot_id()?))
}

/// Pending transactions in arrival order.
#[derive(Default)]
pub(crate) struct Mempool {
    entries: VecDeque<MempoolTxEntry>,
    bytes: usize,
    bytes_by_sender: BTreeMap<AccountId, usize>,
    reveal_ballots: BTreeMap<RevealKey, [u8; 32]>,
    pub(super) zero_gas_cooldown_until: BTreeMap<AccountId, u64>,
}

impl std::ops::Deref for Mempool {
    type Target = VecDeque<MempoolTxEntry>;

    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl ConsensusState {
    /// RPC and micro-batches share the same byte limits and nonce ordering.
    pub(super) fn push_pending_tx(
        &mut self,
        entry: MempoolTxEntry,
        broadcast: bool,
    ) -> Result<(), &'static str> {
        let cur_height = self.canonical_chain.height;
        let pool = &mut self.mempool;
        let sender = entry.tx.sender;
        if cools_down(&entry.tx.payload)
            && pool
                .zero_gas_cooldown_until
                .get(&sender)
                .is_some_and(|&until| cur_height < until)
        {
            return Err("MEMPOOL_ZERO_GAS_COOLDOWN");
        }
        let reveal = reveal_key(&entry.tx);
        if entry.wire_cost > MAX_MEMPOOL_BYTES_PER_SENDER {
            return Err("MEMPOOL_SENDER_FULL");
        }
        let mut sender_bytes =
            pool.bytes_by_sender.get(&sender).copied().unwrap_or(0) + entry.wire_cost;
        let mut bytes = pool.bytes + entry.wire_cost;
        let mut evicted = BTreeSet::new();
        if sender_bytes > MAX_MEMPOOL_BYTES_PER_SENDER {
            // Future nonces cannot finalize until the missing next nonce gets in.
            // Only that nonce may displace later entries of the same sender.
            let next = self
                .canonical_chain
                .accounts
                .get(&sender)
                .and_then(|a| a.tx_nonce.checked_add(1))
                .or_else(|| self.auth_snapshot.read().ok()?.get_account_arc(&sender)?.tx_nonce.checked_add(1));
            if next != Some(entry.tx.nonce) {
                return Err("MEMPOOL_SENDER_FULL");
            }
            let mut later = Vec::new();
            for queued in pool.iter().filter(|e| e.tx.sender == sender) {
                if queued.tx.nonce <= entry.tx.nonce {
                    return Err("MEMPOOL_SENDER_FULL");
                }
                later.push(queued);
            }
            later.sort_unstable_by_key(|e| std::cmp::Reverse(e.tx.nonce));
            for queued in later {
                evicted.insert(queued.digest);
                sender_bytes -= queued.wire_cost;
                bytes -= queued.wire_cost;
                if sender_bytes <= MAX_MEMPOOL_BYTES_PER_SENDER && bytes <= MAX_MEMPOOL_BYTES {
                    break;
                }
            }
        }
        if reveal
            .and_then(|key| pool.reveal_ballots.get(&key))
            .is_some_and(|existing| !evicted.contains(existing))
        {
            return Err("MEMPOOL_DUPLICATE_REVEAL");
        }
        if pool.len() - evicted.len() >= MAX_MEMPOOL_TXS || bytes > MAX_MEMPOOL_BYTES {
            return Err("MEMPOOL_FULL");
        }
        if !evicted.is_empty() {
            pool.reveal_ballots.retain(|_, d| !evicted.contains(d));
            pool.entries.retain(|e| !evicted.contains(&e.digest));
            self.micro_batch_outbox
                .retain(|tx| tx.sender != sender || !evicted.contains(&tx.signing_digest()));
            // Its sender may submit it again, and by then no mempool has it: send it once more.
            self.batch_store.lock().unwrap().forget_txs(&evicted);
            for digest in evicted {
                self.mempool_seen.remove(&digest);
            }
        }
        if broadcast {
            if self.micro_batch_outbox.len() >= MAX_MEMPOOL_TXS {
                self.micro_batch_outbox.pop_front();
            }
            self.micro_batch_outbox.push_back(entry.tx.clone());
        }
        if let Some(key) = reveal {
            pool.reveal_ballots.insert(key, entry.digest);
        }
        pool.bytes = bytes;
        pool.bytes_by_sender.insert(sender, sender_bytes);
        self.mempool_seen.insert(entry.digest);
        pool.entries.push_back(entry);
        Ok(())
    }
}

impl Mempool {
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
            reveal_ballots,
            ..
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
                if let Some(key) = reveal_key(&entry.tx) {
                    if reveal_ballots.get(&key) == Some(&entry.digest) {
                        reveal_ballots.remove(&key);
                    }
                }
            }
            kept
        });
    }

    /// Pending reveals of the ballots that the finalized `txs` revealed. They can only fail now.
    pub(super) fn superseded_reveals(&self, txs: &[SignedPasskeyTx]) -> Vec<[u8; 32]> {
        let revealed: BTreeSet<_> = txs
            .iter()
            .filter_map(|tx| tx.payload.governance_reveal_ballot_id())
            .collect();
        self.reveal_ballots
            .iter()
            .filter(|((_, ballot), _)| revealed.contains(ballot))
            .map(|(_, digest)| *digest)
            .collect()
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
