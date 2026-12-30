use super::*;

const MTC_TILE_REBUILD_SENTINEL: &str = ".mtc_rebuild_in_progress";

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
    /// A variable journal stores data in a separate `_data` partition. Its absence
    /// from the fixed journal's path must never be interpreted as a fresh database.
    pub(super) async fn check_state_layout(context: &E, prefix: &str) -> Result<(), String> {
        match context.scan(&format!("{prefix}-state-log_data")).await {
            Ok(names) if !names.is_empty() => Err(
                "UNSUPPORTED_STATE_LAYOUT: variable StateDb detected, use a fresh directory for fixed leaves".into(),
            ),
            Ok(_) | Err(commonware_runtime::Error::PartitionMissing(_)) => Ok(()),
            Err(e) => Err(format!("check StateDb journal layout: {e}")),
        }
    }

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
        Self::check_state_layout(&context, partition_prefix).await?;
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
                // 16 KiB physical-aligned pages (`16,384 - 12` logical bytes + `12 B` CRC trailer = `16,384 B`).
                let pages = NonZeroUsize::new((page_cache_mb.max(16)) * 64).unwrap();
                let init_conc = NonZeroUsize::new(init_concurrency.clamp(1, 32)).unwrap();
                (
                    CacheRef::new(aligned_page_size(16_384), pages),
                    ResidentHeight::new(8).expect("valid resident height 8"),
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
                CacheRef::new(aligned_page_size(4_096), NZUsize!(256)),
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

        // 2. Open Pillar 3 (`StateDb`: fixed-leaf authoritative WAL Commit Point) +
        //    content-addressed `ExternalValueStore` (`Freezer`).
        let value_store = value_store::ExternalValueStore::open(
            context.child("value_store"),
            partition_prefix,
            profile,
            page_cache.clone(),
            write_buf,
            replay_buf,
        )
        .await?;

        let qmdb_cfg = StateDbConfig {
            merkle: AuthenticatedJournalConfig {
                partition: format!("{partition_prefix}-state-merkle"),
                resident_height,
                replay_buffer: replay_buf,
                strategy: strategy.clone(),
            },
            log: FixedJournalConfig {
                partition: format!("{partition_prefix}-state-log"),
                items_per_blob: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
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

        let wal_meta: Option<WalCommitMeta> = db
            .get_metadata()
            .await
            .map_err(|e| format!("StateDb get_metadata failed: {e}"))?
            .map(|fb| WalCommitMeta::from_fixed_bytes(&fb));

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
                codec_config: ((0..=RTA_STATE_MAX_VALUE_BYTES).into(), ()),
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

        // A new replica (or an interrupted prior tile rebuild marked by `.mtc_rebuild_in_progress`)
        // has the generation layout in `HeadMeta` (`MTDA`) but incomplete/absent tiles on disk.
        // Stream-replay `mtc_journal` into a clean disk store and clear the sentinel only after
        // root verification and `persist_mtc_aux_metadata` succeed.
        let rebuild_tiles = mtc_tile_dir.as_ref().is_some_and(|dir| {
            (dir.join(MTC_TILE_REBUILD_SENTINEL).exists() || !dir.join("store_index.cbor").exists())
                && persisted_mtc_aux
                    .as_ref()
                    .is_some_and(|aux| aux.portable_store_bytes.starts_with(b"MTDA"))
        });
        let (
            mut mtc_store,
            replay_from_ord,
            expected_recovered_ct_leaves,
            expected_recovered_ct_root,
            replay_anchor,
        ) = if let Some(tile_dir) = mtc_tile_dir.as_ref().filter(|_| !rebuild_tiles) {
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
                let mut disk_store = MtcTiledLogStore::open_or_init(tile_dir, RTA_DEFAULT_PEN)?;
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
                    disk_store = MtcTiledLogStore::open_or_init(tile_dir, RTA_DEFAULT_PEN)?;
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
                // Stream the journal, skipping retired generations, and apply metadata at
                // the exact ordinal covered by the anchor.
                let store = match &mtc_tile_dir {
                    Some(dir) => {
                        std::fs::create_dir_all(dir)
                            .map_err(|e| format!("CREATE_MTC_REBUILD_DIR_FAILED: {e}"))?;
                        reset_mtc_only_tile_entries(dir)?;
                        std::fs::write(dir.join(MTC_TILE_REBUILD_SENTINEL), b"1")
                            .map_err(|e| format!("WRITE_MTC_REBUILD_SENTINEL_FAILED: {e}"))?;
                        MtcTiledLogStore::open_or_init(dir, RTA_DEFAULT_PEN)?
                    }
                    None => MtcTiledLogStore::new_in_memory(RTA_DEFAULT_PEN),
                };
                (
                    store,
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
                MtcTiledLogStore::new_in_memory(RTA_DEFAULT_PEN),
                0,
                target_ct_leaves,
                wal_meta.as_ref().map(|wm| *wm.ct_mmb_root),
                None,
            )
        };

        // Parse layout from `replay_anchor` (if present) so streaming replay skips retired
        // generations and aligns rotations cleanly without O(N) buffering (`M08`).
        let replay_layout = match replay_anchor {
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
            let Some((_, _, (_, _, ref ret_a, ref ret_b))) = replay_layout else {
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
            let Some((_, anchor_bytes, (cur_a, cur_b, ref ret_a, ref ret_b))) = replay_layout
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
        if replay_layout.is_none() {
            mtc_store.inner_mut().apply_lifecycle_ops(&transitions)?;
        } else if let Some((0, _, _)) = replay_layout {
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
                        && replay_layout
                            .as_ref()
                            .is_some_and(|(ao, _, _)| expected_ord == *ao)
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
        if !anchor_applied && replay_layout.is_some() {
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

        let replayed_disk_tails = mtc_store.inner().is_disk_backed()
            && (rebuild_tiles || replay_from_ord < target_journal_ordinals);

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
                codec_config: ((0..=MAX_STORED_BLOCK_RECORD_BYTES).into(), ()),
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
                page_cache: page_cache.clone(),
            },
        )
        .await
        .map_err(|e| format!("PagedIndex journal init failed: {e}"))?;
        let collection_index = if profile.collection_index_enabled() {
            Some(
                collection_index::SecondaryCollectionIndex::open_and_align(
                    context.child("collection_index"),
                    partition_prefix,
                    archive_items_per_section,
                    write_buf,
                    replay_buf,
                    page_cache,
                    commit_anchor.as_ref(),
                    &db,
                    &value_store,
                )
                .await?,
            )
        } else {
            None
        };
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

        // Base the mirror cursor on the durably recorded watermark (stepping back one 256-leaf
        // tile window so a crash before `HeadMeta::sync` re-verifies the last sealed tile, while
        // an unrecorded earlier 256-block crash starts from the last durable watermark instead of
        // skipping unrepaired tiles across multiple restarts).
        let mirrored_header_tree_size = head_meta
            .get(&meta_tile_mirror_key())
            .and_then(|raw| <[u8; 8]>::try_from(raw.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0)
            .min(header_log.tree_size())
            .saturating_sub(256);
        let mut engine = Self {
            storage_ctx: context.child("engine_ext"),
            partition_prefix: partition_prefix.to_string(),
            db: Some(db),
            value_store: Some(value_store),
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
            collection_index,
            mirrored_header_tree_size,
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
        if rebuild_tiles || repair_mtc {
            engine.mtc_store.inner().sweep_retired_directories();
        }
        if rebuild_tiles {
            if let Some(ref dir) = mtc_tile_dir {
                let sentinel = dir.join(MTC_TILE_REBUILD_SENTINEL);
                if sentinel.exists() {
                    std::fs::remove_file(&sentinel)
                        .map_err(|e| format!("REMOVE_MTC_REBUILD_SENTINEL_FAILED: {e}"))?;
                }
            }
        }
        Ok(engine)
    }

    /// Reconstructs full `Chain` ledger state on cold boot by streaming all active
    /// records from `StateDb::stream_range(..)` + `GenesisStaticAnchor` (`RFC-002 §5.3`).
    pub async fn restore_chain_state(
        &self,
        chain: &mut Chain,
    ) -> Result<Option<CommitAnchor>, String> {
        let db = self.try_db_ref()?;
        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok(None);
        };
        if anchor.height == 0 && db.is_empty() {
            return Ok(None);
        }
        let static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;

        let val_store = self.try_value_store_ref()?;
        let mut entries: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        {
            let stream = db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (k, leaf_fb) = item.map_err(|e| format!("StateDb stream_range failed: {e}"))?;
                let key_arr: [u8; 32] = k
                    .as_ref()
                    .try_into()
                    .map_err(|_| "StateDb key is not 32 bytes".to_string())?;
                let v = val_store.resolve_leaf(&leaf_fb).await?;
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn update_paged_core_index(
        idx: &mut PersistedPagedCoreIndex,
        height: u64,
        state_root_arr: [u8; 32],
        delta: &StateDelta,
        kv_writes: &[([u8; 32], Option<Vec<u8>>)],
        app_rows_delta: i64,
        stake_rows_delta: i64,
        paged_beacon_delta: i64,
    ) -> PagedIndexDeltaEntry {
        use rta_core::chain_kernel::paged_cache::{
            is_resident_core_beacon_entry, sealed_archive_key, sealed_ballot_target_proposal,
            RESIDENT_STRONG_BEACON_ROUNDS,
        };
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
        let beacon_keys_in_delta: std::collections::BTreeSet<[u8; 32]> =
            delta.beacon_entries.keys().copied().collect();
        let mut entry = PagedIndexDeltaEntry {
            height,
            state_root: ByteArray::new(state_root_arr),
            app_rows_delta,
            stake_rows_delta,
            paged_beacon_delta,
            ..Default::default()
        };
        for (k, opt_v) in kv_writes {
            if app_keys_in_delta.contains(k)
                || stake_keys_in_delta.contains(k)
                || acct_keys_in_delta.contains(k)
                || beacon_keys_in_delta.contains(k)
            {
                continue;
            }
            let kb = ByteArray::new(*k);
            if opt_v.is_some() {
                if idx.core_keys.insert(kb) {
                    entry.core_upserts.push(kb);
                }
            } else if idx.core_keys.remove(&kb) {
                entry.core_deletes.push(kb);
            }
        }
        let next_strong_round = delta.global_economics.latest_strong_beacon_round;
        for (&k, opt_b) in &delta.beacon_entries {
            let kb = ByteArray::new(k);
            let keep_resident = opt_b
                .as_ref()
                .is_some_and(|e| is_resident_core_beacon_entry(e, next_strong_round));
            if keep_resident {
                if idx.core_keys.insert(kb) {
                    entry.core_upserts.push(kb);
                }
            } else if idx.core_keys.remove(&kb) {
                entry.core_deletes.push(kb);
            }
        }
        let prev_strong_round = idx.latest_strong_beacon_round;
        if next_strong_round > prev_strong_round {
            let old_min_res = prev_strong_round.saturating_sub(RESIDENT_STRONG_BEACON_ROUNDS);
            let new_min_res = next_strong_round.saturating_sub(RESIDENT_STRONG_BEACON_ROUNDS);
            for r in old_min_res.max(1)..new_min_res {
                let rk = ByteArray::new(rta_core::state_delta::beacon_round_state_key(r));
                if !beacon_keys_in_delta.contains(rk.as_ref()) && idx.core_keys.remove(&rk) {
                    entry.core_deletes.push(rk);
                }
            }
        }
        idx.latest_strong_beacon_round = next_strong_round;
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
        let ballot_map = idx
            .active_sealed_ballots_by_proposal
            .get_or_insert_with(BTreeMap::new);
        for (&k, opt) in &delta.app_rows {
            let kb = ByteArray::new(k);
            match opt {
                Some(val) => {
                    if sealed_archive_key(val).is_some() {
                        if idx.active_sealed_proposal_keys.insert(kb) {
                            entry.sealed_upserts.push(kb);
                        }
                    } else if idx.active_sealed_proposal_keys.remove(&kb) {
                        ballot_map.remove(&kb);
                        entry.sealed_deletes.push(kb);
                    }
                }
                None => {
                    if idx.active_sealed_proposal_keys.remove(&kb) {
                        ballot_map.remove(&kb);
                        entry.sealed_deletes.push(kb);
                    }
                }
            }
        }
        for (&k, opt) in &delta.app_rows {
            let kb = ByteArray::new(k);
            match opt {
                Some(val) => {
                    if let Some((p_key, is_unrevealed)) = sealed_ballot_target_proposal(val) {
                        let p_kb = ByteArray::new(p_key);
                        if is_unrevealed && idx.active_sealed_proposal_keys.contains(&p_kb) {
                            if ballot_map.entry(p_kb).or_default().insert(kb) {
                                entry.sealed_ballot_upserts.push((p_kb, kb));
                            }
                        } else {
                            let mut removed = false;
                            if let Some(set) = ballot_map.get_mut(&p_kb) {
                                removed = set.remove(&kb);
                                if set.is_empty() {
                                    ballot_map.remove(&p_kb);
                                }
                            }
                            if removed {
                                entry.sealed_ballot_deletes.push((p_kb, kb));
                            }
                        }
                    }
                }
                None => {
                    let mut hit_prop = None;
                    for (p_kb, set) in ballot_map.iter_mut() {
                        if set.remove(&kb) {
                            hit_prop = Some(*p_kb);
                            break;
                        }
                    }
                    if let Some(p_kb) = hit_prop {
                        if ballot_map.get(&p_kb).is_some_and(BTreeSet::is_empty) {
                            ballot_map.remove(&p_kb);
                        }
                        entry.sealed_ballot_deletes.push((p_kb, kb));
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
        let cur_paged_beacons = idx.total_paged_beacon_entries.unwrap_or(0);
        idx.total_paged_beacon_entries = Some(if paged_beacon_delta >= 0 {
            cur_paged_beacons.saturating_add(paged_beacon_delta as u64)
        } else {
            cur_paged_beacons.saturating_sub(paged_beacon_delta.unsigned_abs())
        });
        idx.height = height;
        idx.state_root = ByteArray::new(state_root_arr);
        entry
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
            if let Some(ref mut bm) = idx.active_sealed_ballots_by_proposal {
                bm.remove(&kb);
            }
        }
        if !d.sealed_ballot_upserts.is_empty() || !d.sealed_ballot_deletes.is_empty() {
            let bm = idx
                .active_sealed_ballots_by_proposal
                .get_or_insert_with(BTreeMap::new);
            for (p_kb, b_kb) in d.sealed_ballot_upserts {
                if idx.active_sealed_proposal_keys.contains(&p_kb) {
                    bm.entry(p_kb).or_default().insert(b_kb);
                }
            }
            for (p_kb, b_kb) in d.sealed_ballot_deletes {
                if let Some(set) = bm.get_mut(&p_kb) {
                    set.remove(&b_kb);
                    if set.is_empty() {
                        bm.remove(&p_kb);
                    }
                }
            }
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
        if let Some(cur) = idx.total_paged_beacon_entries {
            idx.total_paged_beacon_entries = Some(if d.paged_beacon_delta >= 0 {
                cur.saturating_add(d.paged_beacon_delta as u64)
            } else {
                cur.saturating_sub(d.paged_beacon_delta.unsigned_abs())
            });
        }
        idx.height = d.height;
        idx.state_root = d.state_root;
    }

    /// Appends a bounded-frame `PersistedPagedCoreIndex` snapshot (automatically chunking
    /// `core_keys` into `<= PAGED_INDEX_SNAPSHOT_CHUNK_KEYS` frames when large so no single
    /// frame can ever approach `MAX_MTC_AUX_BYTES = 64 MiB`, `F-01`) and prunes older frames
    /// up to the first frame position of the new snapshot.
    pub(super) async fn append_and_compact_paged_index_snapshot(
        &mut self,
        idx: &PersistedPagedCoreIndex,
        sync_journal: bool,
    ) -> Result<u64, String> {
        use super::journal::append_index_frame;
        use PagedIndexJournalFrame::{Snapshot, SnapshotBegin, SnapshotCommit, SnapshotCoreChunk};

        let count = idx.core_keys.len();
        let chunk_count = u32::try_from(count.div_ceil(PAGED_INDEX_SNAPSHOT_CHUNK_KEYS))
            .map_err(|_| "PagedIndex core_keys chunk count overflow".to_string())?;
        let mut journal = self.take_paged_index_journal()?;
        let snap_start_pos = journal.bounds().end;
        self.poisoned = true;
        if chunk_count <= 1 {
            journal = append_index_frame(
                journal,
                Snapshot {
                    snapshot: idx.clone(),
                },
            )
            .await?;
        } else {
            // Copy only the bounded sets into the header. Stream core keys in sort order.
            let header = PersistedPagedCoreIndex {
                core_keys: BTreeSet::new(),
                checkpoint_keys: idx.checkpoint_keys.clone(),
                active_sealed_proposal_keys: idx.active_sealed_proposal_keys.clone(),
                active_sealed_ballots_by_proposal: idx.active_sealed_ballots_by_proposal.clone(),
                ..*idx
            };
            journal = append_index_frame(
                journal,
                SnapshotBegin {
                    header,
                    chunk_count,
                },
            )
            .await?;
            let mut iter = idx.core_keys.iter().copied();
            for chunk_idx in 0..chunk_count {
                let keys = iter
                    .by_ref()
                    .take(PAGED_INDEX_SNAPSHOT_CHUNK_KEYS)
                    .collect();
                journal = append_index_frame(
                    journal,
                    SnapshotCoreChunk {
                        height: idx.height,
                        chunk_idx,
                        keys,
                    },
                )
                .await?;
            }
            journal = append_index_frame(
                journal,
                SnapshotCommit {
                    height: idx.height,
                    state_root: idx.state_root,
                    total_core_keys: count as u64,
                },
            )
            .await?;
        }
        if sync_journal {
            journal = journal.sync().await.map_err(|e| {
                self.poisoned = true;
                format!("PagedIndex journal snapshot sync failed: {e}")
            })?;
        }
        let (journal, _) = journal.prune(snap_start_pos).await.map_err(|e| {
            self.poisoned = true;
            format!("PagedIndex journal prune failed: {e}")
        })?;
        self.paged_index_journal = Some(journal);
        self.poisoned = false;
        Ok(snap_start_pos)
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
        use rta_core::chain_kernel::paged_cache::{sealed_archive_key, PagedChainCache};
        use rta_core::stake::{StakeKey, WindowId};

        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok((None, false));
        };
        if anchor.height == 0 && self.try_db_ref()?.is_empty() {
            return Ok((None, false));
        }
        let static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;

        let start_hint = self
            .try_head_meta_ref()?
            .get(&meta_paged_index_key())
            .and_then(|raw| <[u8; 8]>::try_from(raw.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        let mut replayed_idx: Option<PersistedPagedCoreIndex> = None;
        let mut pending_chunked: Option<(
            PersistedPagedCoreIndex,
            u32,
            u32,
            BTreeSet<ByteArray<32>>,
        )> = None;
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
                                    pending_chunked = None;
                                    replayed_idx = Some(snapshot);
                                }
                                Ok(PagedIndexJournalFrame::SnapshotBegin {
                                    mut header,
                                    chunk_count,
                                }) if header.height <= anchor.height => {
                                    header.core_keys.clear();
                                    pending_chunked =
                                        Some((header, chunk_count, 0, BTreeSet::new()));
                                }
                                Ok(PagedIndexJournalFrame::SnapshotCoreChunk {
                                    height,
                                    chunk_idx,
                                    keys,
                                }) => {
                                    if let Some((ref hdr, total_chunks, ref mut next_idx, ref mut acc)) =
                                        pending_chunked
                                    {
                                        if hdr.height == height
                                            && chunk_idx == *next_idx
                                            && chunk_idx < total_chunks
                                        {
                                            acc.extend(keys);
                                            *next_idx += 1;
                                        } else {
                                            pending_chunked = None;
                                        }
                                    }
                                }
                                Ok(PagedIndexJournalFrame::SnapshotCommit {
                                    height,
                                    state_root,
                                    total_core_keys,
                                }) => {
                                    if let Some((mut hdr, total_chunks, next_idx, acc)) =
                                        pending_chunked.take()
                                    {
                                        if hdr.height == height
                                            && hdr.state_root == state_root
                                            && next_idx == total_chunks
                                            && acc.len() as u64 == total_core_keys
                                        {
                                            hdr.core_keys = acc;
                                            replayed_idx = Some(hdr);
                                        }
                                    }
                                }
                                Ok(PagedIndexJournalFrame::Delta { delta }) => {
                                    pending_chunked = None;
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
            idx.height == anchor.height
                && idx.state_root == anchor.state_root
                && idx.total_paged_beacon_entries.is_some()
                && (idx.active_sealed_proposal_keys.is_empty()
                    || idx.active_sealed_ballots_by_proposal.is_some())
        });

        let used_fast_index = saved_idx.is_some();
        if let Some(mut idx) = saved_idx {
            idx.active_sealed_ballots_by_proposal
                .get_or_insert_with(BTreeMap::new);
            let db = self.try_db_ref()?;
            let val_store = self.try_value_store_ref()?;
            let mut pc = PagedChainCache::new(cache_budget_bytes, strict_audit, panic_on_miss);
            pc.total_paged_accounts = idx.total_paged_accounts as usize;
            pc.total_app_rows = idx.total_app_rows as usize;
            pc.total_stake_rows = idx.total_stake_rows as usize;
            pc.total_paged_beacon_entries = idx.total_paged_beacon_entries.unwrap_or(0) as usize;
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
            if !idx.active_sealed_proposal_keys.is_empty() {
                let sealed_kbs: Vec<ByteArray<32>> =
                    idx.active_sealed_proposal_keys.iter().copied().collect();
                let sealed_fbs: Vec<FixedBytes<32>> =
                    sealed_kbs.iter().map(|kb| FixedBytes::new(**kb)).collect();
                let leaf_list = db
                    .get_many(&sealed_fbs)
                    .await
                    .map_err(|e| format!("StateDb fast-index sealed proposal get_many failed: {e}"))?;
                let raw_list = val_store.resolve_leaves_batch(&leaf_list).await?;
                for (kb, raw_opt) in sealed_kbs.iter().zip(raw_list) {
                    let raw =
                        raw_opt.ok_or("corrupt PersistedPagedCoreIndex: missing sealed proposal key")?;
                    let DecodedStateEntry::App(val) = decode_state_db_entry(kb, &raw)? else {
                        return Err("corrupt PersistedPagedCoreIndex: non-App entry under sealed key".into());
                    };
                    if sealed_archive_key(&val).is_some() {
                        pc.active_sealed_proposals.insert(**kb, val);
                    } else {
                        // Older snapshots included proposals after their reveal window closed.
                        idx.active_sealed_proposal_keys.remove(kb);
                        if let Some(ref mut bm) = idx.active_sealed_ballots_by_proposal {
                            bm.remove(kb);
                        }
                    }
                }
                if let Some(ref mut bm) = idx.active_sealed_ballots_by_proposal {
                    bm.retain(|p_kb, _| pc.active_sealed_proposals.contains_key(p_kb.as_ref()));
                    let ballot_pairs: Vec<(ByteArray<32>, ByteArray<32>)> = bm
                        .iter()
                        .flat_map(|(p_kb, set)| set.iter().map(move |b_kb| (*p_kb, *b_kb)))
                        .collect();
                    if !ballot_pairs.is_empty() {
                        let ballot_fbs: Vec<FixedBytes<32>> = ballot_pairs
                            .iter()
                            .map(|(_, b_kb)| FixedBytes::new(**b_kb))
                            .collect();
                        let b_leaves = db.get_many(&ballot_fbs).await.map_err(|e| {
                            format!("StateDb fast-index sealed ballot get_many failed: {e}")
                        })?;
                        let b_raws = val_store.resolve_leaves_batch(&b_leaves).await?;
                        for ((p_kb, b_kb), raw_opt) in ballot_pairs.iter().zip(b_raws) {
                            let raw = raw_opt.ok_or(
                                "corrupt PersistedPagedCoreIndex: missing sealed ballot key",
                            )?;
                            let DecodedStateEntry::App(val) = decode_state_db_entry(b_kb, &raw)?
                            else {
                                return Err(
                                    "corrupt PersistedPagedCoreIndex: non-App entry under sealed ballot key"
                                        .into(),
                                );
                            };
                            if rta_core::chain_kernel::paged_cache::sealed_ballot_target_proposal(
                                &val,
                            ) == Some((*p_kb.as_ref(), true))
                                && pc.insert_active_sealed_ballot(
                                    *p_kb.as_ref(),
                                    *b_kb.as_ref(),
                                    val,
                                )
                            {
                                // Restored pending unrevealed ballot.
                            } else if let Some(set) = bm.get_mut(p_kb) {
                                set.remove(b_kb);
                                if set.is_empty() {
                                    bm.remove(p_kb);
                                }
                            }
                        }
                    }
                }
                pc.rebuild_active_sealed_timelock_keys();
                if !pc.active_sealed_timelock_keys.is_empty() {
                    let tl_keys: Vec<[u8; 32]> =
                        pc.active_sealed_timelock_keys.iter().copied().collect();
                    let tl_fbs: Vec<FixedBytes<32>> =
                        tl_keys.iter().map(|k| FixedBytes::new(*k)).collect();
                    let tl_leaves = db
                        .get_many(&tl_fbs)
                        .await
                        .map_err(|e| format!("StateDb fast-index sealed timelock get_many failed: {e}"))?;
                    let tl_raws = val_store.resolve_leaves_batch(&tl_leaves).await?;
                    for (tl_k, opt_raw) in tl_keys.into_iter().zip(tl_raws) {
                        if let Some(raw) = opt_raw {
                            if let Ok(DecodedStateEntry::BeaconEntry(entry)) =
                                decode_state_db_entry(&tl_k, &raw)
                            {
                                pc.active_sealed_timelocks.insert_mut(tl_k, entry);
                            }
                        }
                    }
                }
            }
            let mut core_entries = Vec::with_capacity(idx.core_keys.len());
            let mut extra_syscall_acct_keys = std::collections::BTreeSet::new();
            let core_kbs: Vec<ByteArray<32>> = idx.core_keys.iter().copied().collect();
            for chunk in core_kbs.chunks(4096) {
                let chunk_fbs: Vec<FixedBytes<32>> =
                    chunk.iter().map(|kb| FixedBytes::new(**kb)).collect();
                let chunk_leaves = db
                    .get_many(&chunk_fbs)
                    .await
                    .map_err(|e| format!("StateDb fast-index core get_many failed: {e}"))?;
                let chunk_raws = val_store.resolve_leaves_batch(&chunk_leaves).await?;
                for (kb, raw_opt) in chunk.iter().zip(chunk_raws) {
                    let raw =
                        raw_opt.ok_or("corrupt PersistedPagedCoreIndex: missing core key")?;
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
            }
            if !extra_syscall_acct_keys.is_empty() {
                let extra_kbs: Vec<ByteArray<32>> =
                    extra_syscall_acct_keys.into_iter().collect();
                let extra_fbs: Vec<FixedBytes<32>> =
                    extra_kbs.iter().map(|kb| FixedBytes::new(**kb)).collect();
                let extra_leaves = db
                    .get_many(&extra_fbs)
                    .await
                    .map_err(|e| format!("StateDb fast-index pending syscall account get_many failed: {e}"))?;
                let extra_raws = val_store.resolve_leaves_batch(&extra_leaves).await?;
                for (kb, opt_raw) in extra_kbs.into_iter().zip(extra_raws) {
                    if let Some(raw) = opt_raw {
                        core_entries.push((*kb, raw));
                    }
                }
            }
            chain.restore_from_state_entries_paged(
                &static_anchor,
                *anchor.header_hash,
                core_entries,
                pc,
            )?;
            idx.latest_strong_beacon_round = chain.latest_strong_beacon_round;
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
                total_paged_beacon_entries: Some(0),
                active_sealed_ballots_by_proposal: Some(BTreeMap::new()),
                ..Default::default()
            };
            {
                let db = self.try_db_ref()?;
                let val_store = self.try_value_store_ref()?;
                // GLOBAL can occur after ACCT in key order. Read it first so streamed rows
                // are checked against the committed clock and portal schedule.
                let global = self.get_global_economics().await?.ok_or("corrupt StateDb: missing GLOBAL")?;
                built_idx.latest_strong_beacon_round = global.latest_strong_beacon_round;
                let q4 = global.records.and_then(|q| q.q4_at(global.height));
                let stream = db.stream_range(..);
                pin_mut!(stream);
                while let Some(item) = stream.next().await {
                    let (k, leaf_fb) = item.map_err(|e| format!("StateDb stream_range failed: {e}"))?;
                    let key_arr: [u8; 32] = k
                        .as_ref()
                        .try_into()
                        .map_err(|_| "StateDb key is not 32 bytes".to_string())?;
                    let v = val_store.resolve_leaf(&leaf_fb).await?;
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
                            if sealed_archive_key(&val).is_some() {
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
                        DecodedStateEntry::BeaconEntry(b_entry)
                            if !rta_core::chain_kernel::paged_cache::is_resident_core_beacon_entry(
                                &b_entry,
                                global.latest_strong_beacon_round,
                            ) =>
                        {
                            *built_idx.total_paged_beacon_entries.get_or_insert(0) += 1;
                            pc.seed_beacon_row(key_arr, b_entry);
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
            pc.finalize_seeded_sealed_rows();
            if let Some(ref mut bm) = built_idx.active_sealed_ballots_by_proposal {
                for (&p_k, b_set) in pc.sealed_ballots_by_proposal.iter() {
                    let entry_set = bm.entry(ByteArray::new(p_k)).or_default();
                    for &b_k in b_set.iter() {
                        entry_set.insert(ByteArray::new(b_k));
                    }
                }
            }
            if !pc.active_sealed_timelock_keys.is_empty() {
                let missing_tl: Vec<[u8; 32]> = pc
                    .active_sealed_timelock_keys
                    .iter()
                    .copied()
                    .filter(|k| !pc.active_sealed_timelocks.contains_key(k))
                    .collect();
                if !missing_tl.is_empty() {
                    let db = self.try_db_ref()?;
                    let val_store = self.try_value_store_ref()?;
                    let fbs: Vec<FixedBytes<32>> =
                        missing_tl.iter().map(|k| FixedBytes::new(*k)).collect();
                    let leaves = db
                        .get_many(&fbs)
                        .await
                        .map_err(|e| format!("StateDb stream_range sealed timelock get_many failed: {e}"))?;
                    let raws = val_store.resolve_leaves_batch(&leaves).await?;
                    for (tl_k, opt_raw) in missing_tl.into_iter().zip(raws) {
                        if let Some(raw) = opt_raw {
                            if let Ok(DecodedStateEntry::BeaconEntry(entry)) =
                                decode_state_db_entry(&tl_k, &raw)
                            {
                                pc.active_sealed_timelocks.insert_mut(tl_k, entry);
                            }
                        }
                    }
                }
            }
            if !syscall_needed_accts.is_empty() {
                let db = self.try_db_ref()?;
                let val_store = self.try_value_store_ref()?;
                let needed_keys: Vec<[u8; 32]> = syscall_needed_accts
                    .into_iter()
                    .filter(|aid| !resident_acct_ids.contains(aid))
                    .map(|aid| rta_core::state_delta::acct_state_key(&aid))
                    .collect();
                if !needed_keys.is_empty() {
                    let fbs: Vec<FixedBytes<32>> =
                        needed_keys.iter().map(|k| FixedBytes::new(*k)).collect();
                    let leaves = db
                        .get_many(&fbs)
                        .await
                        .map_err(|e| format!("StateDb stream_range pending account get_many failed: {e}"))?;
                    let raws = val_store.resolve_leaves_batch(&leaves).await?;
                    for (k_arr, opt_raw) in needed_keys.into_iter().zip(raws) {
                        if let Some(raw_v) = opt_raw {
                            core_entries.push((k_arr, raw_v));
                        }
                    }
                }
            }
            chain.restore_from_state_entries_paged(
                &static_anchor,
                *anchor.header_hash,
                core_entries,
                pc,
            )?;
            let snap_pos = self
                .append_and_compact_paged_index_snapshot(&built_idx, false)
                .await?;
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
