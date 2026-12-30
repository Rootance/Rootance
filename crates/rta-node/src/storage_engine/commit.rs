use super::*;

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Phase 1 of the speculative consensus pipeline (`RFC-002 §4.1`):
    /// builds a speculative `MerkleizedBatch` on top of either the committed `StateDb` head or
    /// an uncommitted `parent_simplex_digest` fork batch, returning `(prep_token, ExternalBlockCommitments)`
    /// containing the exact `StateDb::root()`, `BlockMmb::root()`, and `CtMmb::root()`.
    pub async fn prepare_speculative_block(
        &mut self,
        parent_simplex_digest: [u8; 32],
        height: u64,
        delta: &StateDelta,
    ) -> Result<(u64, ExternalBlockCommitments), String> {
        self.check_not_poisoned()?;
        let committed_height = self.committed_height();
        let committed_digest = self
            .commit_anchor
            .as_ref()
            .map_or([0u8; 32], |a| *a.simplex_digest);

        let (
            mut qmdb_unmerkleized,
            mut mtc_frontier,
            parent_ct_journal_ordinals,
            parent_header_log_frontier,
            parent_block_mmb_leaves,
            block_mmb_root_arr,
        ) = if height == committed_height + 1 && parent_simplex_digest == committed_digest {
            let f = self.header_log.frontier();
            (
                self.try_db_ref()?.new_batch(),
                self.mtc_store.inner().frontier(),
                self.mtc_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else if let Some(parent) = self.speculative_batches.get(&parent_simplex_digest) {
            if parent.height + 1 != height {
                return Err(format!(
                    "speculative parent height mismatch: parent {} vs child {}",
                    parent.height, height
                ));
            }
            let f = parent.post_header_log_frontier;
            (
                parent.qmdb_batch.new_batch(),
                parent.post_mtc_frontier,
                parent.post_ct_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else if committed_height == 0 && height == 1 {
            // Genesis-only fallback when height == 1 on an unseeded or freshly opened store.
            let f = self.header_log.frontier();
            (
                self.try_db_ref()?.new_batch(),
                self.mtc_store.inner().frontier(),
                self.mtc_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else {
            return Err(format!(
                "missing speculative or committed parent {} for height #{} (committed #{})",
                hex::encode(parent_simplex_digest),
                height,
                committed_height
            ));
        };

        for op in &delta.mtc_lifecycle_ops {
            mtc_frontier.apply_lifecycle_op(op)?;
        }
        for (track, entry) in &delta.appended_mtc_entries {
            mtc_frontier.append_entry(*track, entry)?;
        }
        let ct_mmb_leaves = mtc_frontier.total_leaves();
        let ct_mmb_root_arr: [u8; 32] = mtc_frontier.ct_commitment_root();
        let post_ct_journal_ordinals = parent_ct_journal_ordinals
            .checked_add(delta.appended_mtc_entries.len() as u64)
            .ok_or_else(|| "MtcTiledLogStore journal ordinal overflow".to_string())?;

        let next_block_mmb_leaves = parent_block_mmb_leaves
            .checked_add(1)
            .ok_or_else(|| "BlockMmb leaf count overflow".to_string())?;
        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves: next_block_mmb_leaves,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: post_ct_journal_ordinals,
        };
        let wal_meta_fb = wal_meta.to_fixed_bytes();

        let kv_writes = delta.to_kv_writes()?;
        let fixed_writes =
            value_store::ExternalValueStore::<E>::encode_kv_writes_to_fixed_leaves(&kv_writes);
        if !fixed_writes.is_empty() {
            let prefetch_keys: Vec<FixedBytes<32>> =
                fixed_writes.iter().map(|(k, _)| k.clone()).collect();
            let _ = self.try_db_ref()?.prefetch(&prefetch_keys).await;
        }
        for (k, opt_leaf) in fixed_writes {
            qmdb_unmerkleized = qmdb_unmerkleized.write(k, opt_leaf);
        }
        let qmdb_batch = match self
            .try_db_ref()?
            .merkleize_batch(qmdb_unmerkleized.with_metadata(Some(wal_meta_fb)))
            .await
        {
            Ok(batch) => batch,
            Err(e) => {
                // Expected on top of a fork that lost to a committed block. Otherwise the disk or
                // the data on it is bad.
                if !matches!(e, QmdbError::StaleBatch | QmdbError::StaleRead) {
                    self.poisoned = true;
                }
                return Err(format!("speculative StateDb merkleize failed: {e}"));
            }
        };
        let state_root_arr: [u8; 32] = qmdb_batch.root().into();

        let token = self.next_prep_token;
        self.next_prep_token = self.next_prep_token.saturating_add(1);
        if self.prepared_batches.len() >= 128 {
            if let Some(&oldest) = self.prepared_batches.keys().next() {
                self.prepared_batches.remove(&oldest);
            }
        }
        self.prepared_batches.insert(
            token,
            PreparedSpeculativeBatch {
                height,
                parent_simplex_digest,
                qmdb_batch,
                post_mtc_frontier: mtc_frontier,
                post_ct_journal_ordinals,
                parent_header_log_frontier,
            },
        );

        Ok((
            token,
            ExternalBlockCommitments {
                state_root: state_root_arr,
                block_mmb_root: block_mmb_root_arr,
                ct_mmb_root: ct_mmb_root_arr,
            },
        ))
    }

    /// Discards an unsealed speculative batch created by [`Self::prepare_speculative_block`] when
    /// block verification or proposal sealing fails, avoiding bounded-cache churn.
    pub fn discard_prepared_batch(&mut self, prep_token: u64) -> bool {
        self.prepared_batches.remove(&prep_token).is_some()
    }

    /// Phase 2 of the speculative consensus pipeline (`RFC-002 §4.1`):
    /// binds the sealed `(simplex_digest, header_hash)` to `prep_token` so descendant proposals
    /// can chain onto it and `commit_block` can commit it directly without re-hashing.
    pub fn register_speculative_block(
        &mut self,
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let Some(prep) = self.prepared_batches.remove(&prep_token) else {
            return Err(format!("unknown speculative prep_token {prep_token}"));
        };
        let _ = prep.parent_simplex_digest;
        let mut post_header_log_frontier = prep.parent_header_log_frontier;
        post_header_log_frontier.append_leaf_hash(l1_header_leaf_hash(&simplex_digest))?;

        self.speculative_batches.insert(
            simplex_digest,
            RegisteredSpeculativeBatch {
                height: prep.height,
                header_hash,
                qmdb_batch: prep.qmdb_batch,
                post_mtc_frontier: prep.post_mtc_frontier,
                post_ct_journal_ordinals: prep.post_ct_journal_ordinals,
                post_header_log_frontier,
            },
        );
        Ok(())
    }

    /// Executes the 5-step atomic commit across `BlockMmb`, `CtMmb`, `BlockArchive`, `StateDb`
    /// (the authoritative WAL Commit Point), and `HeadMeta`, plus periodic `sync_boundary` pruning
    /// and recovery-watermark `sync()` (`RFC-002 §5.2`).
    ///
    /// Reuses the cached speculative `MerkleizedBatch` when available (zero re-merkleization!).
    pub async fn commit_block(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<StorageCommitSummary, String> {
        // Split transient `(MlDsa65Certificate, DetachedWitnessBundle)` into `PrunableAuthArchive`
        // while keeping `BlockArchive` witness-free and cert-free (`RFC-004` §4.3).
        let (cold_block_bytes, hot_auth_rec) = match cbor2::from_slice::<
            crate::consensus_node::SimplexBlock,
        >(finalized.simplex_block)
        {
            Ok(mut parsed_blk) => {
                let detached_witnesses = parsed_blk.detached_witnesses.take();
                let cold_bytes = cbor2::to_canonical_vec(&parsed_blk)
                    .map_err(|e| format!("encode witness-stripped SimplexBlock: {e}"))?;
                (
                    cold_bytes,
                    StoredHotAuthRecord {
                        simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
                        detached_witnesses,
                        certified_digest: Some(ByteArray::new(finalized.certified_digest)),
                    },
                )
            }
            Err(_) => (
                finalized.simplex_block.to_vec(),
                StoredHotAuthRecord {
                    simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
                    detached_witnesses: None,
                    certified_digest: Some(ByteArray::new(finalized.certified_digest)),
                },
            ),
        };
        self.commit_pre_split(
            finalized.ledger_block,
            finalized.simplex_digest,
            finalized.certified_digest,
            delta,
            cold_block_bytes,
            hot_auth_rec,
        )
        .await
    }

    /// The live committer owns the block and can detach its witnesses before
    /// the only serialization. The original block header remains available.
    pub(crate) async fn commit_entry(
        &mut self,
        entry: &mut crate::consensus_node::FinalizedSimplexEntry,
        delta: &StateDelta,
    ) -> Result<StorageCommitSummary, String> {
        let witnesses = entry.simplex_block.detached_witnesses.take();
        let cold = cbor2::to_canonical_vec(&entry.simplex_block)
            .map_err(|e| format!("encode cold Simplex block: {e}"))?;
        let certified_digest = crate::consensus_node::digest_bytes(&entry.certified_digest);
        let hot = StoredHotAuthRecord {
            simplex_finality_cert: std::mem::take(&mut entry.encoded_certificate).into(),
            detached_witnesses: witnesses,
            certified_digest: Some(ByteArray::new(certified_digest)),
        };
        self.commit_pre_split(
            &entry.ledger_block,
            crate::consensus_node::digest_bytes(&entry.digest),
            certified_digest,
            delta,
            cold,
            hot,
        )
        .await
    }

    pub(super) async fn commit_pre_split(
        &mut self,
        blk: &FinalizedPublicBlock,
        simplex_digest: [u8; 32],
        certified_digest: [u8; 32],
        delta: &StateDelta,
        cold_block_bytes: Vec<u8>,
        hot_auth_rec: StoredHotAuthRecord,
    ) -> Result<StorageCommitSummary, String> {
        self.check_not_poisoned()?;
        let height = blk.height;
        let hdr = blk.header_hash();

        // Idempotent guard if an already-committed block is re-delivered.
        if let Some(anchor) = &self.commit_anchor {
            if height <= anchor.height {
                return Ok(StorageCommitSummary {
                    height: anchor.height,
                    state_root: self.try_state_root()?,
                    block_mmb_root: self.block_mmb_root()?,
                    block_mmb_leaves: self.try_block_mmb_leaves()?,
                    ct_mmb_root: self.ct_mmb_root()?,
                    ct_mmb_leaves: self.try_ct_mmb_leaves()?,
                });
            }
            if height != anchor.height + 1 {
                return Err(format!(
                    "non-contiguous commit_block: store at #{}, got #{}",
                    anchor.height, height
                ));
            }
        } else if height != 1 {
            return Err(format!(
                "commit_block on unseeded store expected height #1, got #{height}"
            ));
        }

        // Pre-validate `StoredBlockRecord` size AND verify any leftover uncommitted Window-A
        // archive entry BEFORE mutating any pillar! Because Commonware's `Archive::put` is a
        // silent no-op when `height` already exists, a conflicting Window-A entry MUST fail
        // loudly here instead of silently persisting the wrong block.
        let expected_block_leaf_idx = self.try_block_mmb_leaves()?;
        let rec = StoredBlockRecord {
            summary: blk.to_summary(format!("simplex-h{height}")),
            simplex_finality_cert: ByteBuf::new(),
            block_mmb_leaf_index: expected_block_leaf_idx,
            simplex_digest: ByteArray::new(simplex_digest),
            simplex_block: ByteBuf::from(cold_block_bytes),
            certified_digest: ByteArray::new(certified_digest),
        };
        rec.validate_encoded_size()?;
        hot_auth_rec.validate_encoded_size()?;
        // Check every value before staging even the first header or MTC entry.
        let kv_writes = delta.to_kv_writes()?;

        let archive_already_present = match self
            .try_archive_ref()?
            .get_by_index(height)
            .await
            .map_err(|e| format!("BlockArchive Window-A pre-check #{height} failed: {e}"))?
        {
            Some(existing) => {
                let hdr_hex = hex::encode(hdr);
                // `certified_digest` is a non-unique finality witness (a post-crash backfill batch
                // may authenticate the exact same block via a descendant certificate or different
                // quorum subset), whereas digest, header_hash, cold block body, and leaf index are
                // intrinsic deterministic properties of finalized block `#height`.
                if *existing.simplex_digest != simplex_digest
                    || existing.summary.header_hash_hex != hdr_hex
                    || existing.simplex_block != rec.simplex_block
                    || existing.block_mmb_leaf_index != expected_block_leaf_idx
                {
                    return Err(format!(
                        "WINDOW_A_ARCHIVE_MISMATCH: BlockArchive already holds a different uncommitted record at height #{height} (existing digest={}, incoming digest={})",
                        hex::encode(*existing.simplex_digest),
                        hex::encode(simplex_digest),
                    ));
                }
                true
            }
            None => false,
        };

        // Window A can leave either archive ahead independently. Check before
        // touching any journal, including an incoming block with no hot data.
        // Note: `simplex_finality_cert` is non-unique across quorum subsets / descendant batches,
        // so a leftover hot record keeps its own certificate and the digest it finalizes.
        // `detached_witnesses` MUST match whenever the incoming replay carries witnesses.
        let hot_already_present = if let Some(old) = self
            .try_auth_archive_ref()?
            .get(ArchiveIdentifier::Index(height))
            .await
            .map_err(|e| format!("PrunableAuthArchive Window-A pre-check #{height} failed: {e}"))?
        {
            if hot_auth_rec.detached_witnesses.is_some()
                && old.detached_witnesses != hot_auth_rec.detached_witnesses
            {
                return Err(format!("WINDOW_A_HOT_AUTH_MISMATCH at height #{height}"));
            }
            true
        } else {
            false
        };

        let cached = self
            .speculative_batches
            .remove(&simplex_digest)
            .filter(|c| {
                c.height == height
                    && c.header_hash == hdr
                    && self
                        .db
                        .as_ref()
                        .is_some_and(|db| db.validate_batch(&c.qmdb_batch).is_ok())
            });

        // Pre-verify `blk.ct_mmb_root` unconditionally in release builds BEFORE mutating
        // `BlockMmb` or `MtcTiledLogStore` (`S07`):
        let expected_post_ct_root = if let Some(ref c) = cached {
            c.post_mtc_frontier.ct_commitment_root()
        } else {
            let mut frontier = self.mtc_store.inner().frontier();
            for op in &delta.mtc_lifecycle_ops {
                frontier.apply_lifecycle_op(op)?;
            }
            for (track, entry) in &delta.appended_mtc_entries {
                frontier.append_entry(*track, entry)?;
            }
            frontier.ct_commitment_root()
        };
        if expected_post_ct_root != blk.ct_mmb_root {
            return Err(format!(
                "CT_MMB_ROOT_MISMATCH: finalized block #{} carries ct_mmb_root={}, computed frontier={}",
                height,
                hex::encode(blk.ct_mmb_root),
                hex::encode(expected_post_ct_root),
            ));
        }

        struct CommitAbortGuard<'a, E: StorageContext + Spawner + Supervisor, S: Strategy> {
            engine: &'a mut StorageEngine<E, S>,
            completed: bool,
        }
        impl<E: StorageContext + Spawner + Supervisor, S: Strategy> Drop
            for CommitAbortGuard<'_, E, S>
        {
            fn drop(&mut self) {
                if !self.completed {
                    self.engine.poisoned = true;
                }
            }
        }

        let mut guard = CommitAbortGuard {
            engine: self,
            completed: false,
        };
        let summary = guard
            .engine
            .commit_block_mutating_steps(
                height,
                hdr,
                simplex_digest,
                blk,
                delta,
                &kv_writes,
                cached,
                rec,
                hot_auth_rec,
                archive_already_present,
                hot_already_present,
            )
            .await?;
        guard.completed = true;
        Ok(summary)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_block_mutating_steps(
        &mut self,
        height: u64,
        hdr: [u8; 32],
        simplex_digest: [u8; 32],
        blk: &FinalizedPublicBlock,
        delta: &StateDelta,
        kv_writes: &[([u8; 32], Option<Vec<u8>>)],
        cached: Option<RegisteredSpeculativeBatch<S>>,
        rec: StoredBlockRecord,
        hot_auth_rec: StoredHotAuthRecord,
        archive_already_present: bool,
        hot_already_present: bool,
    ) -> Result<StorageCommitSummary, String> {
        // =====================================================================
        // Step 1: Stage the finalized Simplex digest at leaf H - 1.
        // =====================================================================
        self.append_header_digest(&simplex_digest, false).await?;
        if let Some(ref c) = cached {
            if self.header_log.root_hash() != c.post_header_log_frontier.root_hash() {
                self.poisoned = true;
                return Err("HEADER_LOG_SPECULATIVE_FRONTIER_MISMATCH".into());
            }
        }

        // =====================================================================
        // Step 2: Stage the ordered MTC journal frames and update both tiled logs.
        // =====================================================================
        let sealed_counts = |store: &MtcTiledLogStore| {
            [
                MtcCaTrack::TrackAPublicWebPki,
                MtcCaTrack::TrackBSovereignAgent,
            ]
            .map(|track| store.current_log(track).tree_size() / 256)
        };
        let old_seals = sealed_counts(&self.mtc_store);
        if !delta.mtc_lifecycle_ops.is_empty() {
            // The entry journal alone cannot describe a prune or an empty rotation.
            // Save the parent anchor and the transitions together before touching the index.
            let pending = cbor2::to_canonical_vec(&(height, &delta.mtc_lifecycle_ops))
                .map_err(|e| format!("encode pending MTC transitions: {e}"))?;
            self.persist_mtc_aux_metadata_with_pending(Some(pending))
                .await?;
            self.mtc_store
                .inner_mut()
                .apply_lifecycle_ops(&delta.mtc_lifecycle_ops)
                .inspect_err(|_| self.poisoned = true)?;
        }
        self.append_mtc_entries(&delta.appended_mtc_entries, false)
            .await?;
        let actual_post_ct_root = self.mtc_store.ct_mmb_root();
        if actual_post_ct_root != blk.ct_mmb_root {
            self.poisoned = true;
            return Err(format!(
                "CT_MMB_ROOT_POST_APPEND_MISMATCH: store ct_mmb_root={} != block #{} ct_mmb_root={}",
                hex::encode(actual_post_ct_root),
                height,
                hex::encode(blk.ct_mmb_root),
            ));
        }
        if let Some(ref c) = cached {
            if actual_post_ct_root != c.post_mtc_frontier.ct_commitment_root() {
                self.poisoned = true;
                return Err("CT_MMB_ROOT_SPECULATIVE_FRONTIER_MISMATCH".into());
            }
        }

        let block_mmb_leaves = self.try_block_mmb_leaves()?;
        let block_mmb_root = self.block_mmb_root()?;
        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root = self.ct_mmb_root()?;
        let ct_mmb_root_arr: [u8; 32] = ct_mmb_root.into();

        // =====================================================================
        // Step 3: Write cold witness-free `StoredBlockRecord` to `BlockArchive`, hot
        //         `(MlDsa65Certificate, DetachedWitnessBundle)` to `PrunableAuthArchive`, and
        //         content-addressed external values (`>= 64 B`) to `ExternalValueStore` & sync.
        // =====================================================================
        if !archive_already_present {
            let arch = self.take_archive()?;
            let arch = match arch
                .put(height, FixedBytes::new(simplex_digest), &rec)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("BlockArchive put #{height} failed: {e}"));
                }
            };
            self.archive = Some(arch);
        }
        let write_hot = !hot_already_present
            && (!hot_auth_rec.simplex_finality_cert.is_empty()
                || hot_auth_rec.detached_witnesses.is_some());
        if write_hot {
            let arch = self.take_auth_archive()?;
            self.auth_archive = Some(
                arch.put(height, FixedBytes::new(simplex_digest), &hot_auth_rec)
                    .await
                    .map_err(|e| {
                        self.poisoned = true;
                        format!("PrunableAuthArchive put #{height} failed: {e}")
                    })?,
            );
        }
        // All five pre-WAL writes (including ExternalValueStore) must be durable before QMDB can
        // advance. A failed or cancelled barrier leaves the engine unusable until reopen.
        let header = self.take_header_journal()?;
        let mtc = self.take_mtc_journal()?;
        let cold = self.take_archive()?;
        let hot = self.take_auth_archive()?;
        let mut val_store = self.take_value_store()?;
        self.poisoned = true;
        let (header, mtc, cold, hot, val_store) = futures::try_join!(
            async { header.sync().await.map_err(|e| format!("header sync: {e}")) },
            async {
                if delta.appended_mtc_entries.is_empty() {
                    Ok(mtc)
                } else {
                    mtc.sync().await.map_err(|e| format!("MTC sync: {e}"))
                }
            },
            async {
                if archive_already_present {
                    Ok(cold)
                } else {
                    cold.sync()
                        .await
                        .map_err(|e| format!("BlockArchive sync: {e}"))
                }
            },
            async {
                if write_hot {
                    hot.sync().await.map_err(|e| format!("hot auth sync: {e}"))
                } else {
                    Ok(hot)
                }
            },
            async {
                val_store
                    .persist_external_writes_and_sync(kv_writes)
                    .await?;
                Ok(val_store)
            },
        )?;
        self.header_journal = Some(header);
        self.mtc_journal = Some(mtc);
        self.archive = Some(cold);
        self.auth_archive = Some(hot);
        self.value_store = Some(val_store);
        self.poisoned = false;

        // =====================================================================
        // Step 4 (Authoritative WAL Commit Point): Apply `StateDb` batch + `commit().await`.
        // =====================================================================
        let qmdb_batch = match cached {
            Some(c) => c.qmdb_batch,
            None => {
                let wal_meta = WalCommitMeta {
                    height,
                    block_mmb_leaves,
                    ct_mmb_leaves,
                    ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
                    ct_journal_ordinals: self.mtc_journal_ordinals,
                };
                let wal_meta_fb = wal_meta.to_fixed_bytes();
                let mut batch = self.try_db_ref()?.new_batch();
                let fixed_writes =
                    value_store::ExternalValueStore::<E>::encode_kv_writes_to_fixed_leaves(
                        kv_writes,
                    );
                if !fixed_writes.is_empty() {
                    let prefetch_keys: Vec<FixedBytes<32>> =
                        fixed_writes.iter().map(|(k, _)| k.clone()).collect();
                    let _ = self.try_db_ref()?.prefetch(&prefetch_keys).await;
                }
                for (k, opt_leaf) in fixed_writes {
                    batch = batch.write(k, opt_leaf);
                }
                self.try_db_ref()?
                    .merkleize_batch(batch.with_metadata(Some(wal_meta_fb)))
                    .await
                    .map_err(|e| format!("StateDb merkleize failed: {e}"))?
            }
        };

        let mut paged_app_rows_delta = 0i64;
        let mut paged_stake_rows_delta = 0i64;
        let mut paged_beacon_delta = 0i64;
        if let Some(ref idx) = self.paged_core_index {
            if let Some(ref hints) = delta.pre_commit_hints {
                paged_app_rows_delta = hints.app_rows_delta;
                paged_stake_rows_delta = hints.stake_rows_delta;
                paged_beacon_delta = hints.paged_beacon_rows_delta;
            } else {
                use rta_core::chain_kernel::paged_cache::{
                    is_resident_core_beacon_entry, RESIDENT_STRONG_BEACON_ROUNDS,
                };
                let next_strong_round = delta.global_economics.latest_strong_beacon_round;
                let non_res_beacon_checks: Vec<([u8; 32], bool)> = delta
                    .beacon_entries
                    .iter()
                    .filter(|(k, _)| !idx.core_keys.contains(&ByteArray::new(**k)))
                    .map(|(k, opt)| {
                        let now_res = opt
                            .as_ref()
                            .is_some_and(|e| is_resident_core_beacon_entry(e, next_strong_round));
                        (*k, opt.is_some() && !now_res)
                    })
                    .collect();
                for (&k, opt) in &delta.beacon_entries {
                    if idx.core_keys.contains(&ByteArray::new(k)) {
                        let now_res = opt
                            .as_ref()
                            .is_some_and(|e| is_resident_core_beacon_entry(e, next_strong_round));
                        if opt.is_some() && !now_res {
                            paged_beacon_delta += 1;
                        }
                    }
                }
                let prev_strong_round = idx.latest_strong_beacon_round;
                if next_strong_round > prev_strong_round {
                    let old_min = prev_strong_round.saturating_sub(RESIDENT_STRONG_BEACON_ROUNDS);
                    let new_min = next_strong_round.saturating_sub(RESIDENT_STRONG_BEACON_ROUNDS);
                    for r in old_min.max(1)..new_min {
                        let rk = ByteArray::new(rta_core::state_delta::beacon_round_state_key(r));
                        if !delta.beacon_entries.contains_key(rk.as_ref())
                            && idx.core_keys.contains(&rk)
                        {
                            paged_beacon_delta += 1;
                        }
                    }
                }
                let total_queries = delta.app_rows.len()
                    + delta.stake_rows.len()
                    + non_res_beacon_checks.len();
                if total_queries > 0 {
                    let mut batch_keys = Vec::with_capacity(total_queries);
                    batch_keys.extend(delta.app_rows.keys().map(|k| FixedBytes::new(*k)));
                    batch_keys
                        .extend(delta.stake_rows.keys().map(|sk| FixedBytes::new(sk.state_key())));
                    batch_keys.extend(
                        non_res_beacon_checks
                            .iter()
                            .map(|(k, _)| FixedBytes::new(*k)),
                    );
                    let existing = self
                        .try_db_ref()?
                        .get_many(&batch_keys)
                        .await
                        .map_err(|e| format!("StateDb pre-commit cardinality get_many failed: {e}"))?;
                    let (app_ex, rest) = existing.split_at(delta.app_rows.len());
                    let (stake_ex, beacon_ex) = rest.split_at(delta.stake_rows.len());
                    for (opt, ex) in delta.app_rows.values().zip(app_ex) {
                        let existed = ex.is_some();
                        if !existed && opt.is_some() {
                            paged_app_rows_delta += 1;
                        } else if existed && opt.is_none() {
                            paged_app_rows_delta -= 1;
                        }
                    }
                    for (opt, ex) in delta.stake_rows.values().zip(stake_ex) {
                        let existed = ex.is_some();
                        if !existed && opt.is_some() {
                            paged_stake_rows_delta += 1;
                        } else if existed && opt.is_none() {
                            paged_stake_rows_delta -= 1;
                        }
                    }
                    for ((_, now_paged), ex) in non_res_beacon_checks.iter().zip(beacon_ex) {
                        let was_paged = ex.is_some();
                        if !was_paged && *now_paged {
                            paged_beacon_delta += 1;
                        } else if was_paged && !*now_paged {
                            paged_beacon_delta -= 1;
                        }
                    }
                }
            }
        }

        let _ = self.try_db_ref()?.prefetch_child_floor(&qmdb_batch).await;

        let db = self.take_db()?;
        let db = match db.apply_batch(qmdb_batch).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("StateDb apply_batch #{height} failed: {e}"));
            }
        };
        let mut db = match db.commit().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("StateDb commit #{height} failed: {e}"));
            }
        };
        let state_root = db.root();
        let state_root_arr: [u8; 32] = state_root.into();

        // =====================================================================
        // Step 5: Periodic `sync_boundary` pruning + `db.sync()` recovery-watermark advancement,
        //         then mirror `CommitAnchor` into `HeadMeta`.
        // =====================================================================
        let prune_interval = self.profile.prune_interval_blocks();
        let do_periodic_maintenance = height.is_multiple_of(prune_interval);
        if do_periodic_maintenance {
            let boundary = db.sync_boundary();
            if *boundary > 0 {
                db = match db.prune(boundary).await {
                    Ok(d) => d,
                    Err(e) => {
                        self.poisoned = true;
                        return Err(format!("StateDb prune({boundary:?}) failed: {e}"));
                    }
                };
            }
            // Advance `variable::Journal` recovery watermark and persist grafted bitmap metadata
            // so cold restarts never replay an unbounded commit tail.
            db = match db.sync().await {
                Ok(d) => d,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("StateDb periodic sync #{height} failed: {e}"));
                }
            };
        }
        self.db = Some(db);

        let mut pruned_hot_auth = false;
        self.maybe_maintain_external_value_store(do_periodic_maintenance)
            .await?;
        if do_periodic_maintenance {
            self.prune_block_archive(height).await?;
            if height > AUTH_HOT_RETENTION_BLOCKS && self.max_landmark_covered_height() > 0 {
                let prev_cutoff = self.hot_pruned_below_height;
                let target_cutoff = height - AUTH_HOT_RETENTION_BLOCKS;
                let new_cutoff = self.prune_hot_auth_up_to_nosync(target_cutoff).await?;
                pruned_hot_auth = new_cutoff > prev_cutoff;
            }
        }

        // Evict stale speculative sibling batches at or below `height`.
        self.speculative_batches.retain(|_, b| b.height > height);
        self.prepared_batches.retain(|_, b| b.height > height);
        self.prune_pending_blocks(height).await?;

        if let Some(mut col_idx) = self.collection_index.take() {
            let res = col_idx
                .apply_finalized_delta(height, state_root_arr, delta, do_periodic_maintenance)
                .await;
            self.collection_index = Some(col_idx);
            if let Err(e) = res {
                self.poisoned = true;
                return Err(e);
            }
        }

        let block_mmb_root_arr: [u8; 32] = block_mmb_root.into();
        let anchor = CommitAnchor {
            height,
            header_hash: ByteArray::new(hdr),
            simplex_digest: ByteArray::new(simplex_digest),
            state_root: ByteArray::new(state_root_arr),
            block_mmb_leaves,
            block_mmb_root: ByteArray::new(block_mmb_root_arr),
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let anchor_bytes =
            cbor2::to_canonical_vec(&anchor).map_err(|e| format!("encode CommitAnchor: {e}"))?;
        let mut compacted_paged_pos: Option<u64> = None;
        if let Some(mut idx) = self.paged_core_index.take() {
            let delta_entry = Self::update_paged_core_index(
                &mut idx,
                height,
                state_root_arr,
                delta,
                kv_writes,
                paged_app_rows_delta,
                paged_stake_rows_delta,
                paged_beacon_delta,
            );
            if do_periodic_maintenance {
                let snap_pos = self
                    .append_and_compact_paged_index_snapshot(&idx, true)
                    .await?;
                self.paged_index_dirty = false;
                compacted_paged_pos = Some(snap_pos);
            } else {
                let frame = PagedIndexJournalFrame::Delta { delta: delta_entry };
                let frame_bytes = cbor2::to_canonical_vec(&frame)
                    .map_err(|e| format!("encode PagedIndex Delta: {e}"))?;
                if frame_bytes.len() > MAX_MTC_AUX_BYTES {
                    return Err(format!(
                        "PagedIndex Delta frame ({} B) exceeds MAX_MTC_AUX_BYTES ({MAX_MTC_AUX_BYTES} B)",
                        frame_bytes.len()
                    ));
                }
                let journal = self.take_paged_index_journal()?;
                let (journal, _) = journal.append(&frame_bytes).await.map_err(|e| {
                    self.poisoned = true;
                    format!("PagedIndex journal delta append failed: {e}")
                })?;
                self.paged_index_journal = Some(journal);
                self.paged_index_dirty = true;
            }
            self.paged_core_index = Some(idx);
        }
        if height.is_multiple_of(256) {
            let _ = self.header_log.save_sealed_frontier();
            let _ = self.mirror_sealed_header_tiles_to_blobs().await;
        }
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            if let Some(snap_pos) = compacted_paged_pos {
                meta.put(meta_paged_index_key(), snap_pos.to_be_bytes().to_vec());
            }
            self.head_meta = Some(meta);
            self.head_dirty = true;
            if height.is_multiple_of(16) || pruned_hot_auth || compacted_paged_pos.is_some() {
                self.flush_head().await?;
            }
        }
        self.commit_anchor = Some(anchor);
        self.checkpoint_bodies = Default::default();
        if !delta.mtc_lifecycle_ops.is_empty()
            || (self.mtc_store.inner().is_disk_backed()
                && old_seals != sealed_counts(&self.mtc_store))
        {
            self.persist_mtc_aux_metadata().await?;
        }
        if !delta.mtc_lifecycle_ops.is_empty() {
            self.mtc_store.inner().sweep_retired_directories();
        }

        Ok(StorageCommitSummary {
            height,
            state_root,
            block_mmb_root,
            block_mmb_leaves,
            ct_mmb_root,
            ct_mmb_leaves,
        })
    }

    // =========================================================================
    // Single-Hop BlockArchive & Direct Typed StateDb Queries + Proofs
    // =========================================================================
}
