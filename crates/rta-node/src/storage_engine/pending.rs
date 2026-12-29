//! Verified blocks that are not final yet.
//!
//! Simplex journals its votes and certificates, but it knows blocks only by their digests. After a
//! restart it continues from its last certified block without asking for that block again. Each
//! validator therefore stores a block before voting for it. Otherwise, once all validators have
//! stopped at the same time, nobody could extend the certified block and the network would halt.

use super::*;
use crate::consensus_node::{digest_bytes, SimplexBlock};

/// Heights per journal section. A section is deleted once all of its heights are final.
const SECTION_HEIGHTS: u64 = 16;

pub(super) struct PendingBlocks<E: StorageContext + Spawner + Supervisor> {
    journal: Option<SegmentedJournal<E, Vec<u8>>>,
    /// Height of every stored block by Simplex digest.
    heights: BTreeMap<[u8; 32], u64>,
    /// Blocks read back when the store was opened.
    recovered: Vec<SimplexBlock>,
    unsynced: bool,
}

impl<E: StorageContext + Spawner + Supervisor> PendingBlocks<E> {
    pub(super) async fn open(
        context: E,
        cfg: SegmentedJournalConfig<<Vec<u8> as Read>::Cfg>,
        committed_height: u64,
    ) -> Result<Self, String> {
        let mut replay = SegmentedJournal::<E, Vec<u8>>::init(context, cfg, ReadOptions::default())
            .await
            .map_err(|e| format!("pending block journal init failed: {e}"))?;
        let mut heights = BTreeMap::new();
        let mut recovered = Vec::new();
        while let Some(item) = replay.next().await {
            let (_, _, _, raw) =
                item.map_err(|e| format!("corrupt frame in pending block journal: {e}"))?;
            let block: SimplexBlock =
                cbor2::from_slice(&raw).map_err(|e| format!("decode pending block: {e}"))?;
            if block.height > committed_height {
                heights.insert(digest_bytes(&block.digest()), block.height);
                recovered.push(block);
            }
        }
        recovered.sort_by_key(|b| b.height);
        let journal = replay
            .finish()
            .map_err(|e| format!("pending block journal replay failed: {e}"))?;
        Ok(Self {
            journal: Some(journal),
            heights,
            recovered,
            unsynced: false,
        })
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    fn take_pending_journal(&mut self) -> Result<SegmentedJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.pending
            .journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: pending block journal handle missing".into())
    }

    /// Stores a verified block whose height is not final. It survives a crash only after the next
    /// [`Self::sync_pending_blocks`].
    pub async fn append_pending_block(
        &mut self,
        height: u64,
        simplex_digest: [u8; 32],
        encoded_block: Vec<u8>,
    ) -> Result<(), String> {
        if height <= self.committed_height() || self.pending.heights.contains_key(&simplex_digest) {
            return Ok(());
        }
        if encoded_block.len() > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(format!(
                "pending block #{height} encoded size ({} B) exceeds MAX_STORED_BLOCK_RECORD_BYTES ({MAX_STORED_BLOCK_RECORD_BYTES} B)",
                encoded_block.len()
            ));
        }
        let journal = self.take_pending_journal()?;
        match journal
            .append(height / SECTION_HEIGHTS, &encoded_block)
            .await
        {
            Ok((journal, _, _)) => self.pending.journal = Some(journal),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("pending block append #{height} failed: {e}"));
            }
        }
        self.pending.heights.insert(simplex_digest, height);
        self.pending.unsynced = true;
        Ok(())
    }

    /// Makes every block appended so far durable.
    pub async fn sync_pending_blocks(&mut self) -> Result<(), String> {
        self.check_not_poisoned()?;
        if !self.pending.unsynced {
            return Ok(());
        }
        match self.take_pending_journal()?.sync_all().await {
            Ok(journal) => self.pending.journal = Some(journal),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("pending block sync failed: {e}"));
            }
        }
        self.pending.unsynced = false;
        Ok(())
    }

    /// Deletes the sections whose heights are all committed.
    pub(super) async fn prune_pending_blocks(&mut self, committed: u64) -> Result<(), String> {
        self.pending.heights.retain(|_, h| *h > committed);
        let first_open_section = (committed + 1) / SECTION_HEIGHTS;
        match self.take_pending_journal()?.prune(first_open_section).await {
            Ok((journal, _)) => self.pending.journal = Some(journal),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("pending block prune #{committed} failed: {e}"));
            }
        }
        Ok(())
    }

    /// Hands over the uncommitted blocks found when the store was opened, parents first.
    pub fn take_pending_blocks(&mut self) -> Vec<SimplexBlock> {
        std::mem::take(&mut self.pending.recovered)
    }
}
