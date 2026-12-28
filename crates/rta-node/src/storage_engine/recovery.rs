use super::*;

fn reset_mtc_only_tile_entries(tile_dir: &std::path::Path) -> Result<(), String> {
    if !tile_dir.exists() {
        return Ok(());
    }
    let entries = std::fs::read_dir(tile_dir)
        .map_err(|e| format!("READ_MTC_TILE_DIR_FOR_RESET_FAILED: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("ITER_MTC_TILE_DIR_FOR_RESET_FAILED: {e}"))?;
        if entry.file_name() == "l1_headers" {
            // Preserve `tile_dir/l1_headers` sealed tiles and frontier hints (`R1`)!
            continue;
        }
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("STAT_MTC_TILE_ENTRY_FAILED: {e}"))?;
        if ft.is_dir() {
            std::fs::remove_dir_all(&path)
                .map_err(|e| format!("REMOVE_MTC_TILE_SUBDIR_FAILED: {e}"))?;
        } else {
            std::fs::remove_file(&path)
                .map_err(|e| format!("REMOVE_MTC_TILE_FILE_FAILED: {e}"))?;
        }
    }
    Ok(())
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> StorageEngine<E, S> {
    /// Opens all four storage pillars and executes `RFC-002 §5.2–§5.3` Window A / B / C crash
    /// alignment against `StateDb`'s authoritative WAL commit metadata (in-memory MTC tiles).
    pub async fn open(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
    ) -> Result<Self, String> {
        Self::open_with_mtc_dir(context, partition_prefix, strategy, profile, None).await
    }

    /// Opens all four storage pillars with an optional filesystem directory for the disk-backed
    /// bounded-LRU height-8 `C2SP mtc-tlog` tile store (`R2-MT-02`, `M08`).
    pub async fn open_with_mtc_dir(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
        mtc_tile_dir: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let (
            page_cache,
            resident_height,
            qmdb_items_per_section,
            archive_items_per_section,
            mmb_items_per_blob,
            write_buf,
            replay_buf,
            init_buf,
            init_concurrency,
        ): (
            CacheRef,
            ResidentHeight,
            NonZeroU64,
            NonZeroU64,
            NonZeroU64,
            NonZeroUsize,
            NonZeroUsize,
            NonZeroUsize,
            NonZeroUsize,
        ) = match profile {
            StorageProfile::Production {
                page_cache_mb,
                init_concurrency,
                ..
            } => {
                // 16 KiB pages: 64 pages per MiB (256 MiB => 16,384 pages).
                let pages = NonZeroUsize::new((page_cache_mb.max(16)) * 64).unwrap();
                let init_conc = NonZeroUsize::new(init_concurrency.clamp(1, 32)).unwrap();
                (
                    CacheRef::new(NZU16!(16_384), pages),
                    ResidentHeight::new(3).expect("valid resident height 3"),
                    NZU64!(65_536),
                    NZU64!(16_384),
                    NZU64!(65_536),
                    NZUsize!(1024 * 1024),
                    NZUsize!(1024 * 1024),
                    NZUsize!(4 * 1024 * 1024),
                    init_conc,
                )
            }
            StorageProfile::Simulation { .. }
            | StorageProfile::SimulationTenBillionIndex { .. } => (
                CacheRef::new(NZU16!(4_096), NZUsize!(256)),
                ResidentHeight::new(5).expect("valid resident height 5"),
                NZU64!(256),
                NZU64!(128),
                NZU64!(256),
                NZUsize!(64 * 1024),
                NZUsize!(64 * 1024),
                NZUsize!(256 * 1024),
                NZUsize!(1),
            ),
        };

        // 1. Open Pillar 4 (`HeadMeta` ping-pong dual-blob + CRC32).
        let mut head_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("head_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-head-meta"),
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("HeadMeta init failed: {e}"))?;

        // 2. Open Pillar 3 (`StateDb`: authoritative WAL Commit Point).
        let qmdb_cfg = StateDbConfig {
            merkle: AuthenticatedJournalConfig {
                partition: format!("{partition_prefix}-state-merkle"),
                resident_height,
                replay_buffer: replay_buf,
                strategy: strategy.clone(),
            },
            log: VariableJournalConfig {
                partition: format!("{partition_prefix}-state-log"),
                items_per_section: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((), ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ())),
                page_cache: page_cache.clone(),
            },
            grafted_metadata_partition: format!("{partition_prefix}-state-grafted-meta"),
            translator: FourCap,
            init_buffer: init_buf,
            init_concurrency,
        };
        let db = StateDb::<E, S>::init(
            profile.uses_p16m_index(),
            context.child("state_db"),
            qmdb_cfg,
            None,
        )
        .await
        .map_err(|e| format!("StateDb init failed: {e}"))?;

        let wal_meta: Option<WalCommitMeta> = match db
            .get_metadata()
            .await
            .map_err(|e| format!("StateDb get_metadata failed: {e}"))?
        {
            Some(bytes) => Some(
                cbor2::from_slice(&bytes)
                    .map_err(|e| format!("decode StateDb WalCommitMeta failed: {e}"))?,
            ),
            None => None,
        };

        let target_block_leaves = wal_meta.as_ref().map_or(0, |m| m.block_mmb_leaves);
        let target_ct_leaves = wal_meta.as_ref().map_or(0, |m| m.ct_mmb_leaves);

        // 3. Open Pillar 1 (`L1HeaderTiledLog` & `CtMmb`) with Ahead truncation (`init_at_most`) to
        //    discard any uncommitted Window-A leaves beyond `WalCommitMeta` (`RFC-004` §3.1).
        let header_journal = FixedJournal::<E, FixedBytes<32>>::init_at_most(
            context.child("l1_hdr_tlog"),
            FixedJournalConfig {
                partition: format!("{partition_prefix}-l1-hdr-tlog"),
                items_per_blob: mmb_items_per_blob,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                page_cache: page_cache.clone(),
            },
            target_block_leaves,
        )
        .await
        .map_err(|e| format!("L1HeaderTiledLog journal init_at_most({target_block_leaves}) failed: {e}"))?;

        let hj_bounds = header_journal.bounds();
        if hj_bounds.start != 0 || header_journal.size() != target_block_leaves {
            return Err(format!(
                "4-pillar invariant violation: L1HeaderTiledLog journal size {} != WalCommitMeta {}",
                header_journal.size(),
                target_block_leaves
            ));
        }

        let header_tile_dir = mtc_tile_dir.as_ref().map(|d| d.join("l1_headers"));
        // WalCommitMeta carries the leaf count, not the post-header root
        // (the header itself commits QMDB). Authenticate the hint against
        // HeadMeta at its exact height, then replay any Window-B suffix.
        let anchor = head_meta
            .get(&meta_commit_anchor_key())
            .and_then(|raw| cbor2::from_slice::<CommitAnchor>(raw).ok())
            .filter(|a| a.height == a.block_mmb_leaves && a.height <= target_block_leaves);
        let mut use_hint = true;
        let header_log = 'restore: loop {
            let mut header_log = L1HeaderTiledLog::with_tile_dir(header_tile_dir.clone())?;
            let start = if use_hint {
                anchor
                    .as_ref()
                    .and_then(|a| header_log.load_sealed_frontier(a.height))
                    .unwrap_or(0)
            } else {
                0
            };
            if start != 0
                && anchor.as_ref().is_some_and(|a| {
                    a.height == start && *a.block_mmb_root != header_log.root_hash()
                })
            {
                use_hint = false;
                continue;
            }
            if start == target_block_leaves {
                break header_log;
            }
            let stream = header_journal
                .replay(
                    start..target_block_leaves,
                    NZUsize!(64 * 1024),
                    ReadOptions::default(),
                )
                .await
                .map_err(|e| format!("L1HeaderTiledLog journal replay failed: {e}"))?;
            pin_mut!(stream);
            let mut replayed = start;
            'hdr_replay: while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in L1HeaderTiledLog journal: {e}"))?;
                for fb in batch.items {
                    if replayed >= target_block_leaves {
                        break 'hdr_replay;
                    }
                    let d_arr: [u8; 32] = fb
                        .as_ref()
                        .try_into()
                        .map_err(|_| "L1HeaderTiledLog journal entry not 32B".to_string())?;
                    header_log.append_header_digest(&d_arr)?;
                    replayed += 1;
                    if let Some(a) = &anchor {
                        if replayed == a.height && header_log.root_hash() != *a.block_mmb_root {
                            if start != 0 {
                                use_hint = false;
                                continue 'restore;
                            }
                            return Err("L1_HEADER_JOURNAL_ANCHOR_MISMATCH".into());
                        }
                    }
                    if replayed.is_multiple_of(256) && target_block_leaves - replayed < 256 {
                        let _ = header_log.save_sealed_frontier();
                    }
                }
            }
            if replayed != target_block_leaves {
                return Err(format!(
                    "4-pillar invariant violation: L1HeaderTiledLog replayed {replayed} != {target_block_leaves}"
                ));
            }
            break header_log;
        };

        let target_journal_ordinals = wal_meta
            .as_ref()
            .map(|wm| {
                if wm.ct_journal_ordinals > 0 {
                    wm.ct_journal_ordinals
                } else {
                    wm.ct_mmb_leaves
                }
            })
            .unwrap_or(0);
        let mtc_journal = VariableJournal::<E, Vec<u8>>::init_at_most(
            context.child("mtc_tlog_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-mtc-tlog-journal"),
                items_per_section: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ()),
                page_cache: page_cache.clone(),
            },
            target_journal_ordinals,
        )
        .await
        .map_err(|e| format!("MtcTiledLogStore journal init failed: {e}"))?;

        let j_bounds = mtc_journal.bounds();
        if j_bounds.start != 0 || mtc_journal.size() != target_journal_ordinals {
            return Err(format!(
                "4-pillar invariant violation: MtcTiledLogStore journal size {} != WalCommitMeta {}",
                mtc_journal.size(),
                target_journal_ordinals
            ));
        }

        let persisted_mtc_aux = read_mtc_aux(&head_meta)?.filter(|aux: &PersistedEngineMtcAux| {
            match wal_meta.as_ref() {
                Some(wm) => {
                    aux.committed_height <= wm.height
                        && aux.journal_ordinals <= target_journal_ordinals
                }
                None => aux.committed_height == 0 && aux.journal_ordinals == 0,
            }
        });
        // The parent anchor and pending transitions were synced together. StateDb decides
        // whether to roll back to the parent or replay the transitions before the new leaves.
        let pending_mtc = head_meta.get(&meta_pending_mtc_key());
        let repair_mtc = pending_mtc.is_some();
        let mut transitions = Vec::new();
        if let Some(raw) = pending_mtc {
            let (height, ops): (u64, Vec<rta_core::mtc_plants::tiled_log::MtcLifecycleOp>) =
                cbor2::from_slice(raw)
                    .map_err(|e| format!("decode pending MTC transitions: {e}"))?;
            let parent = persisted_mtc_aux
                .as_ref()
                .ok_or("missing MTC parent anchor")?;
            if parent.committed_height.checked_add(1) != Some(height) {
                return Err("pending MTC transitions do not follow the parent anchor".into());
            }
            if wal_meta.as_ref().is_some_and(|wm| wm.height == height) {
                transitions = ops;
            }
        }

        let disk_mtc_pubs = mtc_tile_dir
            .as_deref()
            .map(rta_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::read_disk_publications)
            .unwrap_or_default();

        let (
            mut mtc_store,
            replay_from_ord,
            expected_recovered_ct_leaves,
            expected_recovered_ct_root,
            deferred_inmem_anchor,
        ) = if let Some(ref tile_dir) = mtc_tile_dir {
            // Production disk-backed bounded-LRU height-8 tile store (`R2-MT-02`, `M08`):
            if let Some(ref aux) = persisted_mtc_aux {
                let inner = if let Some(disk_inner) =
                    rta_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(
                        tile_dir.clone(),
                        &aux.portable_store_bytes,
                    )? {
                    disk_inner
                } else {
                    rta_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::from_portable_snapshot_bytes(
                        &aux.portable_store_bytes,
                    )?
                };
                if inner.ct_commitment_root() != *aux.post_ct_mmb_root
                    || inner.total_active_entries() != aux.post_ct_mmb_leaves
                {
                    return Err(
                        "4-pillar invariant violation: PersistedEngineMtcAux snapshot root/leaves mismatch"
                            .into(),
                    );
                }
                let (exp_leaves, exp_root) = match wal_meta.as_ref() {
                    Some(wm)
                        if !(aux.committed_height == wm.height
                            && aux.journal_ordinals == target_journal_ordinals) =>
                    {
                        (wm.ct_mmb_leaves, *wm.ct_mmb_root)
                    }
                    _ => (aux.post_ct_mmb_leaves, *aux.post_ct_mmb_root),
                };
                (
                    MtcTiledLogStore::from_inner(inner),
                    aux.journal_ordinals,
                    exp_leaves,
                    Some(exp_root),
                    None,
                )
            } else {
                let mut disk_store = MtcTiledLogStore::open_or_init(tile_dir, QTN_DEFAULT_PEN)?;
                let disk_entries = disk_store.inner().total_active_entries();
                let disk_root = disk_store.ct_mmb_root();
                let aligned_already = disk_entries == target_ct_leaves
                    && wal_meta
                        .as_ref()
                        .is_none_or(|wm| disk_root == *wm.ct_mmb_root);
                let start_ord = if aligned_already {
                    target_journal_ordinals
                } else if disk_entries <= target_ct_leaves
                    && disk_store.inner().track_a_retired_ranges.is_empty()
                    && disk_store.inner().track_b_retired_ranges.is_empty()
                {
                    disk_entries
                } else {
                    // Torn crash wrote MTC tiles ahead of StateDb WAL: reset only MTC tile
                    // subdirectories/files (preserving `tile_dir/l1_headers`, `R1`) and
                    // stream-replay the exact committed prefix from `mtc_journal`.
                    reset_mtc_only_tile_entries(tile_dir)?;
                    disk_store = MtcTiledLogStore::open_or_init(tile_dir, QTN_DEFAULT_PEN)?;
                    0
                };
                (
                    disk_store,
                    start_ord,
                    target_ct_leaves,
                    wal_meta.as_ref().map(|wm| *wm.ct_mmb_root),
                    None,
                )
            }
        } else if let Some(ref aux) = persisted_mtc_aux {
            let (exp_leaves, exp_root) = match wal_meta.as_ref() {
                Some(wm)
                    if !(aux.committed_height == wm.height
                        && aux.journal_ordinals == target_journal_ordinals) =>
                {
                    (wm.ct_mmb_leaves, *wm.ct_mmb_root)
                }
                _ => (aux.post_ct_mmb_leaves, *aux.post_ct_mmb_root),
            };
            if aux.portable_store_bytes.starts_with(b"MTDA") {
                // Compact `b"MTDA"` anchor without tile dir (Simulation): stream `mtc_journal`
                // without buffering in RAM, skipping retired generations, and apply metadata at
                // `aux.journal_ordinals` (`M08`).
                (
                    MtcTiledLogStore::new_in_memory(QTN_DEFAULT_PEN),
                    0,
                    exp_leaves,
                    Some(exp_root),
                    Some((aux.journal_ordinals, aux.portable_store_bytes.to_vec())),
                )
            } else {
                let inner = rta_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::from_portable_snapshot_bytes(
                    &aux.portable_store_bytes,
                )?;
                if inner.ct_commitment_root() != *aux.post_ct_mmb_root
                    || inner.total_active_entries() != aux.post_ct_mmb_leaves
                {
                    return Err(
                        "4-pillar invariant violation: PersistedEngineMtcAux snapshot root/leaves mismatch"
                            .into(),
                    );
                }
                (
                    MtcTiledLogStore::from_inner(inner),
                    aux.journal_ordinals,
                    exp_leaves,
                    Some(exp_root),
                    None,
                )
            }
        } else {
            (
                MtcTiledLogStore::new_in_memory(QTN_DEFAULT_PEN),
                0,
                target_ct_leaves,
                wal_meta.as_ref().map(|wm| *wm.ct_mmb_root),
                None,
            )
        };

        // Parse layout from `deferred_inmem_anchor` (if present) so streaming replay skips retired
        // generations and aligns rotations cleanly without O(N) buffering (`M08`).
        let inmem_anchor_layout = match deferred_inmem_anchor {
            Some((anchor_ord, ref anchor_bytes)) => {
                let layout = rta_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::inspect_disk_anchor_layout(
                    anchor_bytes,
                )?
                .ok_or("CORRUPT_MTDA_ANCHOR_LAYOUT")?;
                Some((anchor_ord, anchor_bytes.as_slice(), layout))
            }
            None => None,
        };
        let is_retired_log = |track: MtcCaTrack, log_no: u16| -> bool {
            let Some((_, _, (_, _, ref ret_a, ref ret_b))) = inmem_anchor_layout else {
                return false;
            };
            let ranges = match track {
                MtcCaTrack::TrackAPublicWebPki => ret_a,
                MtcCaTrack::TrackBSovereignAgent => ret_b,
            };
            let start_s = (log_no as u64) << 48;
            ranges
                .iter()
                .any(|r| start_s >= r.start_inclusive && start_s <= r.end_inclusive)
        };

        let apply_anchor_boundary = |store: &mut MtcTiledLogStore| -> Result<(), String> {
            let Some((_, anchor_bytes, (cur_a, cur_b, ref ret_a, ref ret_b))) = inmem_anchor_layout
            else {
                return Ok(());
            };
            while store.current_log_number(MtcCaTrack::TrackAPublicWebPki) < cur_a {
                store.rotate_to_next_log(MtcCaTrack::TrackAPublicWebPki)?;
            }
            while store.current_log_number(MtcCaTrack::TrackBSovereignAgent) < cur_b {
                store.rotate_to_next_log(MtcCaTrack::TrackBSovereignAgent)?;
            }
            for r in ret_a {
                let no = (r.start_inclusive >> 48) as u16;
                store
                    .inner_mut()
                    .drop_retired_generation_in_memory(MtcCaTrack::TrackAPublicWebPki, no, *r);
            }
            for r in ret_b {
                let no = (r.start_inclusive >> 48) as u16;
                store
                    .inner_mut()
                    .drop_retired_generation_in_memory(MtcCaTrack::TrackBSovereignAgent, no, *r);
            }
            store.inner_mut().apply_disk_anchor_meta(anchor_bytes)?;
            store.inner_mut().apply_lifecycle_ops(&transitions)
        };

        let mut anchor_applied = false;
        if inmem_anchor_layout.is_none() {
            mtc_store.inner_mut().apply_lifecycle_ops(&transitions)?;
        } else if let Some((0, _, _)) = inmem_anchor_layout {
            apply_anchor_boundary(&mut mtc_store)?;
            anchor_applied = true;
        }

        if replay_from_ord < target_journal_ordinals && j_bounds.start < j_bounds.end {
            // Stream sequentially in ascending ordinal order (`O(1)` memory, zero `by_ordinal`
            // full-log buffering; `M08`).
            let mut expected_ord = replay_from_ord;
            let mut batch_key: Option<(MtcCaTrack, u16)> = None;
            let mut batch_entries: Vec<MtcLogEntry> = Vec::with_capacity(256);
            let flush_batch = |store: &mut MtcTiledLogStore,
                               key_opt: &mut Option<(MtcCaTrack, u16)>,
                               entries: &mut Vec<MtcLogEntry>|
             -> Result<(), String> {
                if let Some((track, log_no)) = key_opt.take() {
                    if !entries.is_empty() {
                        while store.current_log_number(track) < log_no {
                            store.rotate_to_next_log(track)?;
                        }
                        if store.current_log_number(track) == log_no {
                            let (a, b): (&[MtcLogEntry], &[MtcLogEntry]) = match track {
                                MtcCaTrack::TrackAPublicWebPki => (entries, &[]),
                                MtcCaTrack::TrackBSovereignAgent => (&[], entries),
                            };
                            store.inner_mut().append_journaled(a, b)?;
                        } else {
                            store.log_mut(track, log_no).ok_or_else(|| {
                                format!("MtcTiledLogStore journal references missing generation {log_no}")
                            })?.append_entries(entries)?;
                        }
                        entries.clear();
                    }
                }
                Ok(())
            };

            let stream = mtc_journal
                .replay(
                    replay_from_ord..target_journal_ordinals,
                    NZUsize!(64 * 1024),
                    ReadOptions::default(),
                )
                .await
                .map_err(|e| format!("MtcTiledLogStore journal replay failed: {e}"))?;
            pin_mut!(stream);
            'replay_loop: while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in MtcTiledLogStore journal: {e}"))?;
                for raw in batch.items {
                    if expected_ord >= target_journal_ordinals {
                        break 'replay_loop;
                    }
                    let (ord, track, log_no, entry) = decode_mtc_journal_frame(&raw)?;
                    if ord != expected_ord {
                        return Err(format!(
                            "4-pillar invariant violation: MtcTiledLogStore journal expected ordinal {expected_ord}, got {ord}"
                        ));
                    }
                    if !is_retired_log(track, log_no) {
                        let key = (track, log_no);
                        if batch_key != Some(key) || batch_entries.len() >= 256 {
                            flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
                            batch_key = Some(key);
                        }
                        batch_entries.push(entry);
                    }
                    expected_ord += 1;
                    if !anchor_applied
                        && inmem_anchor_layout.as_ref().is_some_and(|(ao, _, _)| expected_ord == *ao)
                    {
                        flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
                        apply_anchor_boundary(&mut mtc_store)?;
                        anchor_applied = true;
                    }
                }
            }
            flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
            if expected_ord < target_journal_ordinals {
                return Err(format!(
                    "4-pillar invariant violation: MtcTiledLogStore journal missing committed leaf_ordinal {expected_ord}"
                ));
            }
        }
        if !anchor_applied && inmem_anchor_layout.is_some() {
            apply_anchor_boundary(&mut mtc_store)?;
        }
        if !disk_mtc_pubs.is_empty() {
            mtc_store
                .inner_mut()
                .salvage_valid_publications(disk_mtc_pubs)?;
        }

        if header_log.tree_size() != target_block_leaves {
            return Err(format!(
                "4-pillar invariant violation: L1HeaderTiledLog leaves {} != WalCommitMeta {}",
                header_log.tree_size(),
                target_block_leaves
            ));
        }
        if mtc_store.inner().total_active_entries() != expected_recovered_ct_leaves {
            return Err(format!(
                "4-pillar invariant violation: MtcTiledLogStore leaves {} != expected {}",
                mtc_store.inner().total_active_entries(),
                expected_recovered_ct_leaves
            ));
        }

        // 4. Open Pillar 2 (`BlockArchive`: `Prunable` or `Immutable` with zstd level-3).
        let archive = match profile.archive_mode() {
            ArchiveMode::ValidatorPrunable { .. } => {
                let arch = PrunableArchive::init(
                    context.child("block_archive"),
                    PrunableArchiveConfig {
                        translator: EightCap,
                        metadata_partition: format!("{partition_prefix}-archive-meta"),
                        key_partition: format!("{partition_prefix}-archive-key"),
                        key_page_cache: page_cache.clone(),
                        value_partition: format!("{partition_prefix}-archive-val"),
                        compression: Some(3),
                        codec_config: (),
                        items_per_section: archive_items_per_section,
                        key_write_buffer: write_buf,
                        value_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                    },
                )
                .await
                .map_err(|e| format!("Prunable BlockArchive init failed: {e}"))?;
                BlockArchiveBackend::Prunable(arch)
            }
            ArchiveMode::FullImmutable => {
                let (freezer_table_initial_size, freezer_table_resize_chunk_size, freezer_value_target_size) =
                    match profile {
                        StorageProfile::Production { .. } => {
                            (65_536, NZU32!(8_192), 64 * 1024 * 1024)
                        }
                        StorageProfile::Simulation { .. }
                        | StorageProfile::SimulationTenBillionIndex { .. } => {
                            (1_024, NZU32!(256), 1024 * 1024)
                        }
                    };
                let arch = ImmutableArchive::init(
                    context.child("block_archive"),
                    ImmutableArchiveConfig {
                        metadata_partition: format!("{partition_prefix}-imm-archive-meta"),
                        freezer_table_partition: format!("{partition_prefix}-imm-freezer-table"),
                        freezer_table_initial_size,
                        freezer_table_resize_frequency: NZU8!(4),
                        freezer_table_resize_chunk_size,
                        freezer_key_partition: format!("{partition_prefix}-imm-freezer-key"),
                        freezer_key_page_cache: page_cache.clone(),
                        freezer_value_partition: format!("{partition_prefix}-imm-freezer-val"),
                        freezer_value_target_size,
                        freezer_value_compression: Some(3),
                        ordinal_partition: format!("{partition_prefix}-imm-ordinal"),
                        items_per_section: archive_items_per_section,
                        freezer_key_write_buffer: write_buf,
                        freezer_value_write_buffer: write_buf,
                        ordinal_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                        codec_config: (),
                    },
                )
                .await
                .map_err(|e| format!("Immutable BlockArchive init failed: {e}"))?;
                BlockArchiveBackend::Immutable(arch)
            }
        };

        // 4b. Open `PrunableAuthArchive` (`RFC-004` §4.3 hot 24h window for per-block
        //     `MlDsa65Certificate` & `DetachedWitnessBundle`, prunable even under `--archive-mode`).
        let auth_archive = PrunableArchive::init(
            context.child("hot_auth_archive"),
            PrunableArchiveConfig {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-hot-auth-meta"),
                key_partition: format!("{partition_prefix}-hot-auth-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-hot-auth-val"),
                compression: Some(3),
                codec_config: (),
                items_per_section: archive_items_per_section,
                key_write_buffer: write_buf,
                value_write_buffer: write_buf,
                replay_buffer: replay_buf,
            },
        )
        .await
        .map_err(|e| format!("PrunableAuthArchive init failed: {e}"))?;

        let replayed_disk_tails =
            mtc_store.inner().is_disk_backed() && replay_from_ord < target_journal_ordinals;

        // 5. Reconcile `CommitAnchor` & roll `HeadMeta` forward if a Window-B crash interrupted
        //    execution between Step 4 (`StateDb::commit`) and Step 5 (`HeadMeta::sync`).
        let commit_anchor = if let Some(wm) = wal_meta {
            let state_root_arr: [u8; 32] = db.root().into();
            let block_mmb_root_arr: [u8; 32] = header_log.root_hash();
            let ct_mmb_root_arr: [u8; 32] = mtc_store.ct_mmb_root();
            let expected_wm_ct_root = expected_recovered_ct_root.unwrap_or(*wm.ct_mmb_root);
            if ct_mmb_root_arr != expected_wm_ct_root {
                return Err(
                    "4-pillar invariant violation: MtcTiledLogStore root disagrees with WalCommitMeta / PersistedEngineMtcAux"
                        .into(),
                );
            }

            // For replayed tails the dual marker must follow the two generation
            // snapshots. Publish those together with the repaired ordinal below.
            if !replayed_disk_tails {
                mtc_store.inner().persist_dual_commit_marker()?;
            }
            let existing_head: Option<CommitAnchor> = head_meta
                .get(&meta_commit_anchor_key())
                .and_then(|raw| cbor2::from_slice(raw).ok());

            let aligned = match existing_head {
                Some(a)
                    if a.height == wm.height
                        && *a.state_root == state_root_arr
                        && a.block_mmb_leaves == wm.block_mmb_leaves
                        && *a.block_mmb_root == block_mmb_root_arr
                        && a.ct_mmb_leaves == expected_recovered_ct_leaves
                        && *a.ct_mmb_root == ct_mmb_root_arr =>
                {
                    a
                }
                maybe_prev => {
                    let (header_hash, simplex_digest) = if wm.height == 0 {
                        let sd = head_meta
                            .get(&meta_genesis_digest_key())
                            .and_then(|raw| <[u8; 32]>::try_from(raw.as_slice()).ok())
                            .or_else(|| {
                                maybe_prev
                                    .filter(|p| p.height == 0)
                                    .map(|p| *p.simplex_digest)
                            })
                            .unwrap_or([0u8; 32]);
                        ([0u8; 32], sd)
                    } else {
                        let rec = archive
                            .get_by_index(wm.height)
                            .await
                            .map_err(|e| format!("Window-B recovery archive read #{}: {e}", wm.height))?
                            .ok_or_else(|| {
                                format!(
                                    "Window-B recovery failed: missing BlockArchive record at committed height #{}",
                                    wm.height
                                )
                            })?;
                        let hdr: [u8; 32] = hex::decode(&rec.summary.header_hash_hex)
                            .map_err(|e| format!("decode archived header_hash_hex: {e}"))?
                            .try_into()
                            .map_err(|_| "archived header_hash_hex is not 32 bytes".to_string())?;
                        (hdr, *rec.simplex_digest)
                    };
                    let rebuilt = CommitAnchor {
                        height: wm.height,
                        header_hash: ByteArray::new(header_hash),
                        simplex_digest: ByteArray::new(simplex_digest),
                        state_root: ByteArray::new(state_root_arr),
                        block_mmb_leaves: wm.block_mmb_leaves,
                        block_mmb_root: ByteArray::new(block_mmb_root_arr),
                        ct_mmb_leaves: expected_recovered_ct_leaves,
                        ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
                    };
                    let encoded = cbor2::to_canonical_vec(&rebuilt)
                        .map_err(|e| format!("encode rebuilt CommitAnchor: {e}"))?;
                    head_meta.put(meta_commit_anchor_key(), encoded);
                    head_meta = head_meta
                        .sync()
                        .await
                        .map_err(|e| format!("HeadMeta Window-B roll-forward sync failed: {e}"))?;
                    rebuilt
                }
            };
            Some(aligned)
        } else {
            None
        };

        // Load the permanent `LandmarkAnchorStore` gated by `committed_height`. Records live in an
        // append-only journal (a later entry for the same `landmark_id`, e.g. a STARK upgrade,
        // supersedes earlier ones) so the periodic HeadMeta mirror stays small.
        let committed_h = commit_anchor.as_ref().map_or(0, |a| a.height);
        let mut lm_meta: PersistedLandmarkStoreMeta = head_meta
            .get(&meta_landmark_index_key())
            .and_then(|raw| cbor2::from_slice(raw).ok())
            .unwrap_or_default();
        let mut landmark_journal = VariableJournal::<E, Vec<u8>>::init(
            context.child("landmark_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-landmark-journal"),
                items_per_section: archive_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
                page_cache: page_cache.clone(),
            },
        )
        .await
        .map_err(|e| format!("LandmarkAnchorStore journal init failed: {e}"))?;
        let pending = pending::PendingBlocks::open(
            context.child("pending_blocks"),
            SegmentedJournalConfig {
                partition: format!("{partition_prefix}-pending-blocks"),
                compression: None,
                codec_config: ((..).into(), ()),
                page_cache: page_cache.clone(),
                write_buffer: write_buf,
                replay_buffer: replay_buf,
            },
            committed_h,
        )
        .await?;
        let paged_index_journal = VariableJournal::<E, Vec<u8>>::init(
            context.child("paged_index_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-paged-index-journal"),
                items_per_section: archive_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
                page_cache,
            },
        )
        .await
        .map_err(|e| format!("PagedIndex journal init failed: {e}"))?;
        let mut landmarks: BTreeMap<u64, landmarks::LandmarkIndex> = BTreeMap::new();
        let lm_bounds = landmark_journal.bounds();
        if lm_bounds.start < lm_bounds.end {
            let mut cur_pos = lm_bounds.start;
            let stream = landmark_journal
                .replay(lm_bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
                .map_err(|e| format!("LandmarkAnchorStore journal replay failed: {e}"))?;
            pin_mut!(stream);
            while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in LandmarkAnchorStore journal: {e}"))?;
                for raw in batch.items {
                    let rec = cbor2::from_slice::<L1LandmarkRecord>(&raw)
                        .map_err(|e| format!("decode journaled L1LandmarkRecord: {e}"))?;
                    landmarks.insert(
                        rec.landmark_id,
                        landmarks::LandmarkIndex::new(&rec, cur_pos),
                    );
                    cur_pos = cur_pos.saturating_add(1);
                }
            }
        }
        // Earlier layouts kept every record in `HeadMeta`: move them into the journal once.
        if lm_meta.latest_landmark_id > 0 {
            let legacy: Vec<(u64, Vec<u8>)> = (1..=lm_meta.latest_landmark_id)
                .filter_map(|id| Some((id, head_meta.get(&meta_landmark_record_key(id))?.clone())))
                .collect();
            for (lm_id, raw) in &legacy {
                let Some(rec) = cbor2::from_slice::<L1LandmarkRecord>(raw)
                    .ok()
                    .filter(|rec| rec.landmark_id == *lm_id)
                else {
                    continue;
                };
                if landmarks.contains_key(lm_id) {
                    continue;
                }
                let (next_journal, pos) = landmark_journal
                    .append(raw)
                    .await
                    .map_err(|e| format!("LandmarkAnchorStore migration append failed: {e}"))?;
                landmark_journal = next_journal;
                landmarks.insert(*lm_id, landmarks::LandmarkIndex::new(&rec, pos));
            }
            landmark_journal = landmark_journal
                .sync()
                .await
                .map_err(|e| format!("LandmarkAnchorStore migration sync failed: {e}"))?;
            for (lm_id, _) in &legacy {
                head_meta.remove(&meta_landmark_record_key(*lm_id));
            }
            lm_meta.latest_landmark_id = 0;
            let encoded = cbor2::to_canonical_vec(&lm_meta)
                .map_err(|e| format!("encode PersistedLandmarkStoreMeta: {e}"))?;
            head_meta.put(meta_landmark_index_key(), encoded);
            head_meta = head_meta
                .sync()
                .await
                .map_err(|e| format!("HeadMeta landmark migration sync failed: {e}"))?;
        }
        landmarks.retain(|_, r| r.tree_size <= committed_h);
        let max_covered = landmarks.values().map(|r| r.tree_size).max().unwrap_or(0);
        let hot_pruned_below_height = lm_meta.hot_pruned_below_height.min(max_covered + 1);

        let mut engine = Self {
            db: Some(db),
            header_log,
            checkpoint_bodies: Default::default(),
            landmark_bodies: Default::default(),
            header_journal: Some(header_journal),
            mtc_store,
            mtc_trust: BTreeMap::new(),
            mtc_landmark_policies: BTreeMap::new(),
            mtc_last_external_landmark_unix: BTreeMap::new(),
            mtc_aux_dirty: false,
            mtc_journal: Some(mtc_journal),
            mtc_journal_ordinals: target_journal_ordinals,
            archive: Some(archive),
            auth_archive: Some(auth_archive),
            landmarks,
            landmark_journal: Some(landmark_journal),
            hot_pruned_below_height,
            head_meta: Some(head_meta),
            head_dirty: false,
            pending,
            profile,
            commit_anchor,
            poisoned: false,
            next_prep_token: 1,
            prepared_batches: BTreeMap::new(),
            speculative_batches: BTreeMap::new(),
            paged_core_index: None,
            paged_index_journal: Some(paged_index_journal),
            paged_index_dirty: false,
        };
        engine.prune_block_archive(committed_h).await?;
        if repair_mtc {
            engine
                .head_meta
                .as_mut()
                .ok_or("missing HeadMeta")?
                .remove(&meta_pending_mtc_key());
        }
        if replayed_disk_tails || repair_mtc {
            engine.persist_mtc_aux_metadata().await?;
        }
        if repair_mtc {
            engine.mtc_store.inner().sweep_retired_directories();
        }
        Ok(engine)
    }

    /// Reconstructs full `Chain` ledger state on cold boot by streaming all active
    /// records from `StateDb::stream_range(..)` + `GenesisStaticAnchor` (`RFC-002 §5.3`).
    pub async fn restore_chain_state(
        &self,
        chain: &mut Chain,
    ) -> Result<Option<CommitAnchor>, String> {
        if self
            .try_head_meta_ref()?
            .get(&U64::new(META_PREFIX_G0, 0))
            .is_some()
        {
            return Err("validator keys required to restore a G0 approval".into());
        }
        self.restore_with_plan(chain, None).await
    }

    /// Keep the signed genesis immutable. A separate, atomically synced
    /// authorization is rechecked against the pinned voters on every boot.
    pub async fn restore_validator_state(
        &mut self,
        chain: &mut Chain,
        genesis: [u8; 32],
        validators: &[[u8; rta_core::ring::PK_BYTES]],
        import: Option<&[u8]>,
        withdraw: Option<[u8; 32]>,
    ) -> Result<Option<CommitAnchor>, String> {
        use rta_core::stake::G0Approval;
        let key = U64::new(META_PREFIX_G0, 0);
        let saved = self.try_head_meta_ref()?.get(&key).cloned();
        if import.is_some() && withdraw.is_some() {
            return Err("choose one G0 operation".into());
        }
        let Some(bytes) = saved.as_deref().or(import) else {
            if withdraw.is_some() {
                return Err("no G0 approval to withdraw".into());
            }
            return self.restore_chain_state(chain).await;
        };
        if self
            .try_head_meta_ref()?
            .get(&meta_genesis_digest_key())
            .map(Vec::as_slice)
            != Some(genesis.as_slice())
        {
            return Err("G0 genesis differs from durable genesis".into());
        }
        let approval = G0Approval::verify(bytes, genesis, validators)?;
        let digest = approval.digest()?;
        if let Some(other) = import.filter(|_| saved.is_some()) {
            if G0Approval::verify(other, genesis, validators)?.digest()? != digest {
                return Err("conflicting G0 approval".into());
            }
        }
        let head = self
            .commit_anchor
            .as_ref()
            .ok_or("G0 import requires durable H-1")?;
        let at_parent = head.height.checked_add(1) == Some(approval.plan.height)
            && head.header_hash == approval.plan.parent;
        if (saved.is_none() && !at_parent)
            || (withdraw.is_some() && (!at_parent || withdraw != Some(digest)))
        {
            return Err("G0 import or withdrawal requires the exact approved H-1 parent".into());
        }
        if at_parent && withdraw.is_none() {
            use rta_core::chain_kernel::{derive_account_id, CosePasskeyAlg};
            for key in validators {
                let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, key, 0);
                if approval
                    .plan
                    .mapping
                    .accounts
                    .get(&id)
                    .is_none_or(|s| s.l1_self == 0)
                {
                    return Err("G0 plan missing validator L1 bond".into());
                }
            }
        }
        let plan = if withdraw.is_some() {
            None
        } else {
            Some(&approval.plan)
        };
        // Restore validates the mapping on H-1 and the committed plan digest
        // from H onward. Never publish metadata on a failed reconciliation.
        let restored = self.restore_with_plan(chain, plan).await?;
        if at_parent && withdraw.is_none() {
            let mapping = &approval.plan.mapping;
            for (&id, reg) in &chain.l2_signers {
                if reg.active
                    && mapping
                        .accounts
                        .get(&id)
                        .is_none_or(|s| s.l2_self < rta_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN)
                {
                    return Err("G0 plan missing active signer L2 bond".into());
                }
            }
        }
        if saved.is_none() || withdraw.is_some() {
            let meta = self.head_meta.as_mut().ok_or("missing G0 metadata")?;
            if withdraw.is_some() {
                meta.remove(&key);
            } else {
                meta.put(key, bytes.to_vec());
            }
            self.head_dirty = true;
            self.flush_head().await?;
        }
        Ok(restored)
    }

    async fn restore_with_plan(
        &self,
        chain: &mut Chain,
        plan: Option<&rta_core::stake::StakeCutover>,
    ) -> Result<Option<CommitAnchor>, String> {
        let db = self.try_db_ref()?;
        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok(None);
        };
        if anchor.height == 0 && db.is_empty() {
            return Ok(None);
        }
        let mut static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;
        if let Some(plan) = plan {
            if static_anchor.g0_cutover.is_some() {
                return Err("G0 already pinned in genesis".into());
            }
            static_anchor.g0_cutover = Some(Box::new(plan.clone()));
        }

        let mut entries: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        {
            let stream = db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (k, v) = item.map_err(|e| format!("StateDb stream_range failed: {e}"))?;
                let key_arr: [u8; 32] = k
                    .as_ref()
                    .try_into()
                    .map_err(|_| "StateDb key is not 32 bytes".to_string())?;
                entries.push((key_arr, v));
            }
        }
        chain.restore_from_state_entries(&static_anchor, *anchor.header_hash, entries)?;
        // QMDB stores commitments. Restore only this round's outstanding ciphertexts
        // from hot auth, checking each against the committed digest before use.
        let heights: std::collections::BTreeSet<_> = chain
            .beacon_buffer
            .values()
            .map(|r| r.committed_height)
            .collect();
        for h in heights {
            let rec = self
                .get_block_record(h)
                .await?
                .ok_or("missing beacon commitment block")?;
            let block: crate::consensus_node::SimplexBlock =
                cbor2::from_slice(&rec.simplex_block).map_err(|e| e.to_string())?;
            // Ephemeral RLWE-PKE seeds travel inline in their canonical system op
            // (no detached witness), so restore them even from witness-pruned blocks.
            for op in &block.canonical_sys_ops {
                if let rta_core::block::CanonicalSysOpEntry::Standard {
                    op:
                        rta_core::system_ops::SystemOp::SubmitEphemeralBeaconSeed {
                            round,
                            account,
                            ephemeral_ciphertext,
                        },
                } = op
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(*round, *account)) {
                        seed.restore_ephemeral_witness(ephemeral_ciphertext)?;
                    }
                }
            }
            if chain.beacon_buffer.values().any(|r| {
                r.committed_height == h
                    && chain.active_beacon_batch_covers_base(r.round)
                    && r.ephemeral_ciphertext.is_none()
            }) {
                return Err("missing inline ephemeral seed on restore".into());
            }
            let Some(w) = &block.detached_witnesses else {
                // A restart in the middle of cold catch-up continues from the
                // authenticated settlement. Live settlement rejects a missing seed.
                continue;
            };
            for (op, witness) in block.canonical_sys_ops.iter().zip(&w.sysop_witnesses) {
                if let rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed {
                    round,
                    account,
                    ..
                } = op
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(*round, *account)) {
                        let rta_core::block::SysOpWitnessEntry::BeaconSeed { ciphertext } = witness
                        else {
                            return Err("missing system seed witness".into());
                        };
                        seed.restore_witness(ciphertext)?;
                    }
                }
            }
            for (tx, witness) in block.canonical_txs.iter().zip(&w.tx_witnesses) {
                if let rta_core::block::CanonicalTxPayload::SubmitBeaconSeed {
                    beacon_round, ..
                } = tx.payload
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(beacon_round, tx.sender)) {
                        seed.restore_witness(
                            witness
                                .beacon_seed
                                .as_ref()
                                .ok_or("missing tx seed witness")?,
                        )?;
                    }
                }
            }
            if chain.beacon_buffer.values().any(|r| {
                r.committed_height == h
                    && r.ciphertext.is_none()
                    && r.ephemeral_ciphertext.is_none()
            }) {
                return Err("incomplete hot beacon witness bundle".into());
            }
        }
        // Share ONLY the lightweight `O(1)` (`~4 KiB`) frontier-only view with `canonical_chain`
        // so `StorageEngine` remains the single disk-backed tile owner (`R2-MT-02`, `RFC-004` §3.1).
        chain.cert_registry.mtc_logs = self.mtc_store.inner().to_frontier_only_clone();
        chain.header_log_frontier = self.header_log.frontier();
        Ok(Some(anchor))
    }

    pub(super) fn update_paged_core_index(
        idx: &mut PersistedPagedCoreIndex,
        height: u64,
        state_root_arr: [u8; 32],
        delta: &StateDelta,
        app_rows_delta: i64,
        stake_rows_delta: i64,
    ) -> Result<PagedIndexDeltaEntry, String> {
        use rta_core::records::{AppValue, GovernanceProposal, ModuleRole};
        use rta_core::stake::StakeKey;
        let app_keys_in_delta: std::collections::BTreeSet<[u8; 32]> =
            delta.app_rows.keys().copied().collect();
        let stake_keys_in_delta: std::collections::BTreeSet<[u8; 32]> =
            delta.stake_rows.keys().map(|sk| sk.state_key()).collect();
        let acct_keys_in_delta: std::collections::BTreeSet<[u8; 32]> = delta
            .accounts
            .keys()
            .map(rta_core::state_delta::acct_state_key)
            .collect();
        let mut entry = PagedIndexDeltaEntry {
            height,
            state_root: ByteArray::new(state_root_arr),
            app_rows_delta,
            stake_rows_delta,
            ..Default::default()
        };
        for (k, opt_v) in delta.to_kv_writes()? {
            if app_keys_in_delta.contains(&k)
                || stake_keys_in_delta.contains(&k)
                || acct_keys_in_delta.contains(&k)
            {
                continue;
            }
            let kb = ByteArray::new(k);
            if opt_v.is_some() {
                if idx.core_keys.insert(kb) {
                    entry.core_upserts.push(kb);
                }
            } else if idx.core_keys.remove(&kb) {
                entry.core_deletes.push(kb);
            }
        }
        for (id, opt_acct) in &delta.accounts {
            let kb = ByteArray::new(rta_core::state_delta::acct_state_key(id));
            let was_resident = idx.core_keys.contains(&kb);
            let is_created = delta.newly_created_accounts.contains(id);
            let was_paged = !was_resident && !is_created;
            let keep_resident = opt_acct
                .as_ref()
                .is_some_and(rta_core::chain_kernel::is_resident_core_account);
            let now_paged = opt_acct.is_some() && !keep_resident;
            if !was_paged && now_paged {
                entry.paged_accounts_delta += 1;
                idx.total_paged_accounts = idx.total_paged_accounts.saturating_add(1);
            } else if was_paged && !now_paged {
                entry.paged_accounts_delta -= 1;
                idx.total_paged_accounts = idx.total_paged_accounts.saturating_sub(1);
            }
            if keep_resident {
                if idx.core_keys.insert(kb) {
                    entry.core_upserts.push(kb);
                }
            } else if idx.core_keys.remove(&kb) {
                entry.core_deletes.push(kb);
            }
        }
        for (&k, opt) in &delta.app_rows {
            let kb = ByteArray::new(k);
            match opt {
                Some(val) => {
                    let is_sealed = matches!(val, AppValue::Record(r)
                        if r.record.module_role == Some(ModuleRole::Proposals)
                            && GovernanceProposal::decode(&r.record).ok().is_some_and(|p| p.sealed.is_some()));
                    if is_sealed {
                        if idx.active_sealed_proposal_keys.insert(kb) {
                            entry.sealed_upserts.push(kb);
                        }
                    } else if idx.active_sealed_proposal_keys.remove(&kb) {
                        entry.sealed_deletes.push(kb);
                    }
                }
                None => {
                    if idx.active_sealed_proposal_keys.remove(&kb) {
                        entry.sealed_deletes.push(kb);
                    }
                }
            }
        }
        for (&sk, opt) in &delta.stake_rows {
            if let StakeKey::Checkpoint(w, obj) = sk {
                let tup = (w.instance, w.proposal, obj);
                if opt.is_some() {
                    if idx.checkpoint_keys.insert(tup) {
                        entry.checkpoint_upserts.push(tup);
                    }
                } else if idx.checkpoint_keys.remove(&tup) {
                    entry.checkpoint_deletes.push(tup);
                }
            }
        }
        if app_rows_delta >= 0 {
            idx.total_app_rows = idx.total_app_rows.saturating_add(app_rows_delta as u64);
        } else {
            idx.total_app_rows = idx.total_app_rows.saturating_sub(app_rows_delta.unsigned_abs());
        }
        if stake_rows_delta >= 0 {
            idx.total_stake_rows = idx.total_stake_rows.saturating_add(stake_rows_delta as u64);
        } else {
            idx.total_stake_rows = idx
                .total_stake_rows
                .saturating_sub(stake_rows_delta.unsigned_abs());
        }
        idx.height = height;
        idx.state_root = ByteArray::new(state_root_arr);
        Ok(entry)
    }

    fn apply_paged_index_delta(idx: &mut PersistedPagedCoreIndex, d: PagedIndexDeltaEntry) {
        for kb in d.core_upserts {
            idx.core_keys.insert(kb);
        }
        for kb in d.core_deletes {
            idx.core_keys.remove(&kb);
        }
        for tup in d.checkpoint_upserts {
            idx.checkpoint_keys.insert(tup);
        }
        for tup in d.checkpoint_deletes {
            idx.checkpoint_keys.remove(&tup);
        }
        for kb in d.sealed_upserts {
            idx.active_sealed_proposal_keys.insert(kb);
        }
        for kb in d.sealed_deletes {
            idx.active_sealed_proposal_keys.remove(&kb);
        }
        if d.paged_accounts_delta >= 0 {
            idx.total_paged_accounts = idx
                .total_paged_accounts
                .saturating_add(d.paged_accounts_delta as u64);
        } else {
            idx.total_paged_accounts = idx
                .total_paged_accounts
                .saturating_sub(d.paged_accounts_delta.unsigned_abs());
        }
        if d.app_rows_delta >= 0 {
            idx.total_app_rows = idx.total_app_rows.saturating_add(d.app_rows_delta as u64);
        } else {
            idx.total_app_rows = idx
                .total_app_rows
                .saturating_sub(d.app_rows_delta.unsigned_abs());
        }
        if d.stake_rows_delta >= 0 {
            idx.total_stake_rows = idx
                .total_stake_rows
                .saturating_add(d.stake_rows_delta as u64);
        } else {
            idx.total_stake_rows = idx
                .total_stake_rows
                .saturating_sub(d.stake_rows_delta.unsigned_abs());
        }
        idx.height = d.height;
        idx.state_root = d.state_root;
    }

    fn build_paged_core_index_from_full_chain(
        chain: &Chain,
        height: u64,
        state_root: ByteArray<32>,
    ) -> Result<PersistedPagedCoreIndex, String> {
        use rta_core::records::{AppValue, GovernanceProposal, ModuleRole};
        use rta_core::stake::StakeKey;
        let mut built_idx = PersistedPagedCoreIndex {
            height,
            state_root,
            ..Default::default()
        };
        for (key_arr, v) in chain.build_standalone_v8_kv_map()? {
            match decode_state_db_entry(&key_arr, &v)? {
                DecodedStateEntry::App(val) => {
                    let ak = val.key()?;
                    built_idx.total_app_rows += 1;
                    if matches!(&val, AppValue::Record(r)
                        if r.record.module_role == Some(ModuleRole::Proposals)
                            && GovernanceProposal::decode(&r.record).ok().is_some_and(|p| p.sealed.is_some()))
                    {
                        built_idx.active_sealed_proposal_keys.insert(ByteArray::new(ak));
                    }
                }
                DecodedStateEntry::Stake(row) => {
                    let sk = row.key();
                    built_idx.total_stake_rows += 1;
                    if let StakeKey::Checkpoint(w, obj) = sk {
                        built_idx.checkpoint_keys.insert((w.instance, w.proposal, obj));
                    }
                }
                DecodedStateEntry::Account(acct)
                    if !rta_core::chain_kernel::is_resident_core_account(&acct) =>
                {
                    built_idx.total_paged_accounts += 1;
                }
                _ => {
                    built_idx.core_keys.insert(ByteArray::new(key_arr));
                }
            }
        }
        Ok(built_idx)
    }

    /// Restores validator state in QMDB-backed paged mode (`cache_budget_bytes > 0`) while
    /// preserving the exact G0 quorum approval verification rules of [`Self::restore_validator_state`].
    #[allow(clippy::too_many_arguments)]
    pub async fn restore_validator_state_paged(
        &mut self,
        chain: &mut Chain,
        genesis: [u8; 32],
        validators: &[[u8; rta_core::ring::PK_BYTES]],
        import: Option<&[u8]>,
        withdraw: Option<[u8; 32]>,
        cache_budget_bytes: usize,
        strict_audit: bool,
        panic_on_miss: bool,
    ) -> Result<(Option<CommitAnchor>, bool), String> {
        use rta_core::stake::G0Approval;
        let key = U64::new(META_PREFIX_G0, 0);
        let saved = self.try_head_meta_ref()?.get(&key).cloned();
        if import.is_some() && withdraw.is_some() {
            return Err("choose one G0 operation".into());
        }
        let Some(bytes) = saved.as_deref().or(import) else {
            if withdraw.is_some() {
                return Err("no G0 approval to withdraw".into());
            }
            return self
                .restore_with_plan_paged(chain, None, cache_budget_bytes, strict_audit, panic_on_miss)
                .await;
        };
        if self
            .try_head_meta_ref()?
            .get(&meta_genesis_digest_key())
            .map(Vec::as_slice)
            != Some(genesis.as_slice())
        {
            return Err("G0 genesis differs from durable genesis".into());
        }
        let approval = G0Approval::verify(bytes, genesis, validators)?;
        let digest = approval.digest()?;
        if let Some(other) = import.filter(|_| saved.is_some()) {
            if G0Approval::verify(other, genesis, validators)?.digest()? != digest {
                return Err("conflicting G0 approval".into());
            }
        }
        let head = self
            .commit_anchor
            .as_ref()
            .ok_or("G0 import requires durable H-1")?;
        let at_parent = head.height.checked_add(1) == Some(approval.plan.height)
            && head.header_hash == approval.plan.parent;
        if (saved.is_none() && !at_parent)
            || (withdraw.is_some() && (!at_parent || withdraw != Some(digest)))
        {
            return Err("G0 import or withdrawal requires the exact approved H-1 parent".into());
        }
        if at_parent && withdraw.is_none() {
            use rta_core::chain_kernel::{derive_account_id, CosePasskeyAlg};
            for vk in validators {
                let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, vk, 0);
                if approval
                    .plan
                    .mapping
                    .accounts
                    .get(&id)
                    .is_none_or(|s| s.l1_self == 0)
                {
                    return Err("G0 plan missing validator L1 bond".into());
                }
            }
        }
        let plan = if withdraw.is_some() {
            None
        } else {
            Some(&approval.plan)
        };
        let (restored, fast) = self
            .restore_with_plan_paged(chain, plan, cache_budget_bytes, strict_audit, panic_on_miss)
            .await?;
        if at_parent && withdraw.is_none() {
            let mapping = &approval.plan.mapping;
            for (&id, reg) in &chain.l2_signers {
                if reg.active
                    && mapping
                        .accounts
                        .get(&id)
                        .is_none_or(|s| s.l2_self < rta_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN)
                {
                    return Err("G0 plan missing active signer L2 bond".into());
                }
            }
        }
        if saved.is_none() || withdraw.is_some() {
            let meta = self.head_meta.as_mut().ok_or("missing G0 metadata")?;
            if withdraw.is_some() {
                meta.remove(&key);
            } else {
                meta.put(key, bytes.to_vec());
            }
            self.head_dirty = true;
            self.flush_head().await?;
        }
        Ok((restored, fast))
    }

    /// Restores `Chain` in QMDB-backed paged mode (`Task 5.2`) with resident `app_rows` and
    /// `stake_rows` kept at `0` rows and hot memory bounded by `cache_budget_bytes`.
    ///
    /// Returns `(commit_anchor, used_fast_index)`. Replays `PagedIndexJournalFrame`s from
    /// `paged_index_journal` so cold restarts avoid `StateDb::stream_range(..)` without ever
    /// rewriting the core index per block.
    pub async fn restore_chain_paged(
        &mut self,
        chain: &mut Chain,
        cache_budget_bytes: usize,
        strict_audit: bool,
        panic_on_miss: bool,
    ) -> Result<(Option<CommitAnchor>, bool), String> {
        if self
            .try_head_meta_ref()?
            .get(&U64::new(META_PREFIX_G0, 0))
            .is_some()
        {
            return Err("validator keys required to restore a G0 approval".into());
        }
        self.restore_with_plan_paged(chain, None, cache_budget_bytes, strict_audit, panic_on_miss)
            .await
    }

    async fn restore_with_plan_paged(
        &mut self,
        chain: &mut Chain,
        plan: Option<&rta_core::stake::StakeCutover>,
        cache_budget_bytes: usize,
        strict_audit: bool,
        panic_on_miss: bool,
    ) -> Result<(Option<CommitAnchor>, bool), String> {
        use rta_core::chain_kernel::paged_cache::PagedChainCache;
        use rta_core::records::{AppValue, GovernanceProposal, ModuleRole};
        use rta_core::stake::{StakeKey, WindowId};

        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok((None, false));
        };
        if anchor.height == 0 && self.try_db_ref()?.is_empty() {
            return Ok((None, false));
        }
        let mut static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;
        if let Some(plan) = plan {
            if static_anchor.g0_cutover.is_some() {
                return Err("G0 already pinned in genesis".into());
            }
            static_anchor.g0_cutover = Some(Box::new(plan.clone()));
        }

        if static_anchor
            .g0_cutover
            .as_ref()
            .is_some_and(|cutover| anchor.height < cutover.height)
        {
            let restored = self.restore_with_plan(chain, plan).await?;
            let built_idx = Self::build_paged_core_index_from_full_chain(
                chain,
                anchor.height,
                anchor.state_root,
            )?;
            let frame = PagedIndexJournalFrame::Snapshot {
                snapshot: built_idx.clone(),
            };
            let frame_bytes = cbor2::to_canonical_vec(&frame)
                .map_err(|e| format!("encode PagedIndex Snapshot: {e}"))?;
            let journal = self.take_paged_index_journal()?;
            let (journal, snap_pos) = journal.append(&frame_bytes).await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex pre-G0 snapshot append failed: {e}")
            })?;
            let (journal, _) = journal.prune(snap_pos).await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex pre-G0 snapshot prune failed: {e}")
            })?;
            self.paged_index_journal = Some(journal);
            self.paged_index_dirty = true;
            let mut meta = self.take_head_meta()?;
            meta.put(meta_paged_index_key(), snap_pos.to_be_bytes().to_vec());
            self.head_meta = Some(meta);
            self.head_dirty = true;
            self.flush_head().await?;
            self.paged_core_index = Some(built_idx);
            chain.enable_paged_row_cache(cache_budget_bytes, strict_audit, panic_on_miss);
            return Ok((restored, false));
        }

        let start_hint = self
            .try_head_meta_ref()?
            .get(&meta_paged_index_key())
            .and_then(|raw| <[u8; 8]>::try_from(raw.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        let mut replayed_idx: Option<PersistedPagedCoreIndex> = None;
        if let Some(ref journal) = self.paged_index_journal {
            let bounds = journal.bounds();
            let replay_start = start_hint.max(bounds.start);
            if replay_start < bounds.end {
                if let Ok(stream) = journal
                    .replay(replay_start..bounds.end, NZUsize!(64 * 1024), ReadOptions::default())
                    .await
                {
                    pin_mut!(stream);
                    while let Some(Ok(batch)) = stream.next().await {
                        for raw in batch.items {
                            match cbor2::from_slice::<PagedIndexJournalFrame>(&raw) {
                                Ok(PagedIndexJournalFrame::Snapshot { snapshot })
                                    if snapshot.height <= anchor.height =>
                                {
                                    replayed_idx = Some(snapshot);
                                }
                                Ok(PagedIndexJournalFrame::Delta { delta }) => {
                                    if let Some(ref mut cur) = replayed_idx {
                                        if delta.height == cur.height + 1
                                            && delta.height <= anchor.height
                                        {
                                            Self::apply_paged_index_delta(cur, delta);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        let saved_idx = replayed_idx.filter(|idx| {
            idx.height == anchor.height && idx.state_root == anchor.state_root
        });

        let used_fast_index = saved_idx.is_some();
        if let Some(idx) = saved_idx {
            let db = self.try_db_ref()?;
            let mut pc = PagedChainCache::new(cache_budget_bytes, strict_audit, panic_on_miss);
            pc.total_paged_accounts = idx.total_paged_accounts as usize;
            pc.total_app_rows = idx.total_app_rows as usize;
            pc.total_stake_rows = idx.total_stake_rows as usize;
            for &(inst, prop, obj) in &idx.checkpoint_keys {
                let ck = StakeKey::Checkpoint(
                    WindowId {
                        instance: inst,
                        proposal: prop,
                    },
                    obj,
                );
                pc.checkpoint_keys.insert(ck);
            }
            for kb in &idx.active_sealed_proposal_keys {
                let raw = db
                    .get(&FixedBytes::new(**kb))
                    .await
                    .map_err(|e| format!("StateDb fast-index sealed proposal get failed: {e}"))?
                    .ok_or("corrupt PersistedPagedCoreIndex: missing sealed proposal key")?;
                let DecodedStateEntry::App(val) = decode_state_db_entry(kb, &raw)? else {
                    return Err("corrupt PersistedPagedCoreIndex: non-App entry under sealed key".into());
                };
                pc.active_sealed_proposals.insert(**kb, val);
            }
            let mut core_entries = Vec::with_capacity(idx.core_keys.len());
            let mut extra_syscall_acct_keys = std::collections::BTreeSet::new();
            for kb in &idx.core_keys {
                let raw = db
                    .get(&FixedBytes::new(**kb))
                    .await
                    .map_err(|e| format!("StateDb fast-index core get failed: {e}"))?
                    .ok_or("corrupt PersistedPagedCoreIndex: missing core key")?;
                match decode_state_db_entry(kb, &raw) {
                    Ok(DecodedStateEntry::PendingSyscall(call)) => {
                        let ck = ByteArray::new(rta_core::state_delta::acct_state_key(
                            &call.caller_account(),
                        ));
                        if !idx.core_keys.contains(&ck) {
                            extra_syscall_acct_keys.insert(ck);
                        }
                        if let Some(e) = call.execution() {
                            let pk = ByteArray::new(rta_core::state_delta::acct_state_key(
                                &e.debited_account,
                            ));
                            if !idx.core_keys.contains(&pk) {
                                extra_syscall_acct_keys.insert(pk);
                            }
                        }
                    }
                    Ok(DecodedStateEntry::ThresholdHistory(rec)) => {
                        for aid in rec.referenced_accounts().into_iter().flatten() {
                            let ak =
                                ByteArray::new(rta_core::state_delta::acct_state_key(&aid));
                            if !idx.core_keys.contains(&ak) {
                                extra_syscall_acct_keys.insert(ak);
                            }
                        }
                    }
                    _ => {}
                }
                core_entries.push((**kb, raw));
            }
            for kb in extra_syscall_acct_keys {
                if let Some(raw) = db
                    .get(&FixedBytes::new(*kb))
                    .await
                    .map_err(|e| format!("StateDb fast-index pending syscall account get failed: {e}"))?
                {
                    core_entries.push((*kb, raw));
                }
            }
            chain.restore_from_state_entries_paged(
                &static_anchor,
                *anchor.header_hash,
                core_entries,
                pc,
            )?;
            self.paged_core_index = Some(idx);
        } else {
            let mut pc = PagedChainCache::new(cache_budget_bytes, strict_audit, panic_on_miss);
            let mut core_entries = Vec::new();
            let mut syscall_needed_accts = std::collections::BTreeSet::new();
            let mut resident_acct_ids = std::collections::BTreeSet::new();
            let mut account_gas = 0u64;
            let mut built_idx = PersistedPagedCoreIndex {
                height: anchor.height,
                state_root: anchor.state_root,
                ..Default::default()
            };
            {
                let db = self.try_db_ref()?;
                // GLOBAL can occur after ACCT in key order. Read it first so streamed rows
                // are checked against the committed clock and portal schedule.
                let global = self.get_global_economics().await?.ok_or("corrupt StateDb: missing GLOBAL")?;
                let q4 = global.records.and_then(|q| q.q4_at(global.height));
                let stream = db.stream_range(..);
                pin_mut!(stream);
                while let Some(item) = stream.next().await {
                    let (k, v) = item.map_err(|e| format!("StateDb stream_range failed: {e}"))?;
                    let key_arr: [u8; 32] = k
                        .as_ref()
                        .try_into()
                        .map_err(|_| "StateDb key is not 32 bytes".to_string())?;
                    let entry = decode_state_db_entry(&key_arr, &v)?;
                    if let DecodedStateEntry::Account(acct) = &entry {
                        account_gas = account_gas.checked_add(acct.minted_gas)
                            .and_then(|g| g.checked_add(acct.received_gas))
                            .ok_or("corrupt StateDb: total account gas overflow")?;
                    }
                    match entry {
                        DecodedStateEntry::App(val) => {
                            let ak = val.key()?;
                            built_idx.total_app_rows += 1;
                            if matches!(&val, AppValue::Record(r)
                                if r.record.module_role == Some(ModuleRole::Proposals)
                                    && GovernanceProposal::decode(&r.record).ok().is_some_and(|p| p.sealed.is_some()))
                            {
                                built_idx.active_sealed_proposal_keys.insert(ByteArray::new(ak));
                            }
                            pc.seed_app_row(ak, val);
                        }
                        DecodedStateEntry::Stake(row) => {
                            let sk = row.key();
                            built_idx.total_stake_rows += 1;
                            if let StakeKey::Checkpoint(w, obj) = sk {
                                built_idx.checkpoint_keys.insert((w.instance, w.proposal, obj));
                            }
                            pc.seed_stake_row(sk, row);
                        }
                        DecodedStateEntry::Account(acct)
                            if !rta_core::chain_kernel::is_resident_core_account(&acct) =>
                        {
                            acct.validate_restored_credentials(global.last_block_timestamp_ms, q4)
                                .map_err(|e| format!("corrupt StateDb: account {}: {e}", acct.account_id))?;
                            built_idx.total_paged_accounts += 1;
                            let aid = acct.account_id;
                            pc.seed_account_row(aid, acct);
                        }
                        DecodedStateEntry::Account(ref acct) => {
                            resident_acct_ids.insert(acct.account_id);
                            built_idx.core_keys.insert(ByteArray::new(key_arr));
                            core_entries.push((key_arr, v));
                        }
                        DecodedStateEntry::PendingSyscall(ref call) => {
                            syscall_needed_accts.insert(call.caller_account());
                            if let Some(e) = call.execution() {
                                syscall_needed_accts.insert(e.debited_account);
                            }
                            built_idx.core_keys.insert(ByteArray::new(key_arr));
                            core_entries.push((key_arr, v));
                        }
                        DecodedStateEntry::ThresholdHistory(ref rec) => {
                            for aid in rec.referenced_accounts().into_iter().flatten() {
                                syscall_needed_accts.insert(aid);
                            }
                            built_idx.core_keys.insert(ByteArray::new(key_arr));
                            core_entries.push((key_arr, v));
                        }
                        _ => {
                            built_idx.core_keys.insert(ByteArray::new(key_arr));
                            core_entries.push((key_arr, v));
                        }
                    }
                }
                let bonds = global.records.map(|q| q.locked_gas_supply()).transpose()?.unwrap_or(0);
                if account_gas.checked_add(bonds) != Some(global.total_gas_supply) {
                    return Err(format!(
                        "corrupt StateDb: account gas {account_gas} + locked {bonds} != total_gas_supply {}",
                        global.total_gas_supply
                    ));
                }
            }
            if !syscall_needed_accts.is_empty() {
                let db = self.try_db_ref()?;
                for aid in syscall_needed_accts {
                    if resident_acct_ids.contains(&aid) {
                        continue;
                    }
                    let k_arr = rta_core::state_delta::acct_state_key(&aid);
                    if let Some(raw_v) = db
                        .get(&FixedBytes::new(k_arr))
                        .await
                        .map_err(|e| format!("StateDb stream_range pending account get failed: {e}"))?
                    {
                        core_entries.push((k_arr, raw_v));
                    }
                }
            }
            chain.restore_from_state_entries_paged(
                &static_anchor,
                *anchor.header_hash,
                core_entries,
                pc,
            )?;
            let frame = PagedIndexJournalFrame::Snapshot {
                snapshot: built_idx.clone(),
            };
            let frame_bytes = cbor2::to_canonical_vec(&frame)
                .map_err(|e| format!("encode PagedIndex Snapshot: {e}"))?;
            let journal = self.take_paged_index_journal()?;
            let (journal, snap_pos) = journal.append(&frame_bytes).await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex initial snapshot append failed: {e}")
            })?;
            let (journal, _) = journal.prune(snap_pos).await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex initial snapshot prune failed: {e}")
            })?;
            self.paged_index_journal = Some(journal);
            self.paged_index_dirty = true;
            let mut meta = self.take_head_meta()?;
            meta.put(meta_paged_index_key(), snap_pos.to_be_bytes().to_vec());
            self.head_meta = Some(meta);
            self.head_dirty = true;
            self.flush_head().await?;
            self.paged_core_index = Some(built_idx);
        }

        // Restore hot beacon witnesses (same as `restore_with_plan`).
        let heights: std::collections::BTreeSet<_> = chain
            .beacon_buffer
            .values()
            .map(|r| r.committed_height)
            .collect();
        for h in heights {
            let rec = self
                .get_block_record(h)
                .await?
                .ok_or("missing beacon commitment block")?;
            let block: crate::consensus_node::SimplexBlock =
                cbor2::from_slice(&rec.simplex_block).map_err(|e| e.to_string())?;
            for op in &block.canonical_sys_ops {
                if let rta_core::block::CanonicalSysOpEntry::Standard {
                    op:
                        rta_core::system_ops::SystemOp::SubmitEphemeralBeaconSeed {
                            round,
                            account,
                            ephemeral_ciphertext,
                        },
                } = op
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(*round, *account)) {
                        seed.restore_ephemeral_witness(ephemeral_ciphertext)?;
                    }
                }
            }
            if let Some(w) = &block.detached_witnesses {
                for (op, witness) in block.canonical_sys_ops.iter().zip(&w.sysop_witnesses) {
                    if let rta_core::block::CanonicalSysOpEntry::SubmitBeaconSeed {
                        round,
                        account,
                        ..
                    } = op
                    {
                        if let Some(seed) = chain.beacon_buffer.get_mut(&(*round, *account)) {
                            let rta_core::block::SysOpWitnessEntry::BeaconSeed { ciphertext } =
                                witness
                            else {
                                return Err("missing system seed witness".into());
                            };
                            seed.restore_witness(ciphertext)?;
                        }
                    }
                }
                for (tx, witness) in block.canonical_txs.iter().zip(&w.tx_witnesses) {
                    if let rta_core::block::CanonicalTxPayload::SubmitBeaconSeed {
                        beacon_round, ..
                    } = tx.payload
                    {
                        if let Some(seed) =
                            chain.beacon_buffer.get_mut(&(beacon_round, tx.sender))
                        {
                            seed.restore_witness(
                                witness
                                    .beacon_seed
                                    .as_ref()
                                    .ok_or("missing tx seed witness")?,
                            )?;
                        }
                    }
                }
            }
        }
        chain.cert_registry.mtc_logs = self.mtc_store.inner().to_frontier_only_clone();
        chain.header_log_frontier = self.header_log.frontier();
        Ok((Some(anchor), used_fast_index))
    }
}
