use super::*;

/// Per-validator WOTS-C two-layer Landmark STARK aggregator configuration (`RFC-004` §4.1).
#[derive(Clone)]
pub struct LandmarkWotsNodeConfig {
    pub local_validator_id: u32,
    pub local_seed: Arc<Zeroizing<[u8; 32]>>,
    pub local_tree: Arc<rta_zk::ValidatorWotsEpochTree>,
    pub validator_wots_epoch_roots: Arc<Vec<[u8; 32]>>,
    /// Raw Poseidon2 Merkle root committed in-circuit by `FinalityAggregateAir`.
    pub wots_validator_merkle_root: [u8; 32],
    /// Light-client 32-byte WOTS trust anchor binding `(wots_validator_merkle_root, validator_count)`.
    pub wots_validator_set_root: [u8; 32],
    pub val_tree_depth: u32,
    pub quorum_threshold: u32,
}

impl LandmarkWotsNodeConfig {
    /// Builds this validator's `2,048`-slot (`WOTS_SLOT_TREE_DEPTH = 11`) epoch tree (`< 15 ms`,
    /// `< 128 KiB` RAM) and binds the committee's 32-byte `validator_wots_epoch_roots` table.
    pub fn build_for_epoch(
        local_validator_id: u32,
        epoch: u64,
        local_seed: [u8; 32],
        validator_wots_epoch_roots: Vec<[u8; 32]>,
        quorum_threshold: u32,
    ) -> Result<Self, String> {
        let local_seed = Zeroizing::new(local_seed);
        if quorum_threshold as usize
            != rta_core::committee::bft_quorum(validator_wots_epoch_roots.len())
        {
            return Err("LANDMARK_WOTS_INVALID_QUORUM".into());
        }
        let local_tree = rta_zk::ValidatorWotsEpochTree::build_from_seed(
            &local_seed,
            local_validator_id,
            epoch,
            rta_zk::WOTS_SLOT_TREE_DEPTH,
        )?;
        if (local_validator_id as usize) >= validator_wots_epoch_roots.len()
            || validator_wots_epoch_roots[local_validator_id as usize] != local_tree.wots_epoch_root
        {
            return Err("LANDMARK_WOTS_LOCAL_ROOT_MISMATCH_WITH_ROSTER".into());
        }
        let (wots_validator_merkle_root, val_tree_depth, _) =
            rta_zk::build_validator_merkle_tree(&validator_wots_epoch_roots)?;
        let wots_validator_set_root = rta_zk::compute_wots_validator_set_anchor(
            &wots_validator_merkle_root,
            validator_wots_epoch_roots.len() as u32,
        );
        Ok(Self {
            local_validator_id,
            local_seed: Arc::new(local_seed),
            local_tree: Arc::new(local_tree),
            validator_wots_epoch_roots: Arc::new(validator_wots_epoch_roots),
            wots_validator_merkle_root,
            wots_validator_set_root,
            val_tree_depth,
            quorum_threshold,
        })
    }
}

const EARLY_LANDMARKS: usize = 32;

/// Before the first local landmark there is no trusted height to filter on.
/// A burst of early IDs must never permanently close the buffer to new IDs.
pub(super) fn early_share_bucket<T: Default>(buffer: &mut BTreeMap<u64, T>, id: u64) -> &mut T {
    if buffer.len() >= EARLY_LANDMARKS && !buffer.contains_key(&id) {
        buffer.pop_first();
    }
    buffer.entry(id).or_default()
}

/// Spawns the `CH_LANDMARK_WOTS = 10` piggybacked WOTS-C share broadcaster + asynchronous
/// 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK aggregator (`RFC-004` §4.1).
pub fn spawn_landmark_wots_actor<E, S, R>(
    context: E,
    cfg: LandmarkWotsNodeConfig,
    state: Arc<Mutex<QtnConsensusState>>,
    archive: ArchiveSender,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let mut lm_rx = {
        let mut st = state.lock().unwrap();
        st.set_wots_validator_set_root(cfg.wots_validator_set_root);
        st.subscribe_landmarks()
    };
    context.shared(true).spawn(move |ctx| async move {
        let mut fallback_timers = futures::stream::FuturesUnordered::new();
        let mut eligible = BTreeSet::new();
        let mut local_landmarks: BTreeMap<u64, (L1LandmarkRecord, [u8; 32], u64)> = BTreeMap::new();
        let mut collected_shares: BTreeMap<u64, BTreeMap<u32, rta_zk::LandmarkWotsShare>> =
            BTreeMap::new();
        let mut buffered_unverified: BTreeMap<u64, BTreeMap<u32, rta_zk::LandmarkWotsShare>> =
            BTreeMap::new();
        let mut proven_landmarks: BTreeSet<u64> = BTreeSet::new();
        let mut latest_local_id = 0u64;

        let try_prove_and_broadcast =
            |lm_id: u64,
             lm_rec: &L1LandmarkRecord,
             ckpt_digest: [u8; 32],
             salt: u64,
             shares_map: &BTreeMap<u32, rta_zk::LandmarkWotsShare>,
             eligible: &BTreeSet<u64>,
             proven_set: &mut BTreeSet<u64>,
             cfg: &LandmarkWotsNodeConfig,
             archive: &ArchiveSender,
             sender: &mut S| {
                if !eligible.contains(&lm_id)
                    || proven_set.contains(&lm_id)
                    || (shares_map.len() as u32) < cfg.quorum_threshold
                {
                    return;
                }
                let selected: Vec<rta_zk::LandmarkWotsShare> = shares_map
                    .values()
                    .take(cfg.quorum_threshold as usize)
                    .cloned()
                    .collect();
                let stmt = rta_zk::FinalityCheckpointStatement {
                    checkpoint_slot: rta_zk::landmark_checkpoint_slot(
                        lm_rec.epoch,
                        lm_rec.epoch_landmark_idx,
                    ),
                    quorum_threshold: cfg.quorum_threshold,
                    tree_depth: cfg.val_tree_depth,
                    checkpoint_digest: ByteArray::new(ckpt_digest),
                    validator_set_root: ByteArray::new(cfg.wots_validator_merkle_root),
                    slot_tree_depth: rta_zk::WOTS_SLOT_TREE_DEPTH,
                    epoch_landmark_idx: lm_rec.epoch_landmark_idx,
                    validator_count: cfg.validator_wots_epoch_roots.len() as u32,
                };
                if let Ok(proof_bytes) = rta_zk::prove_landmark_finality_aggregate(
                    &stmt,
                    &cfg.validator_wots_epoch_roots,
                    &selected,
                    salt,
                ) {
                    proven_set.insert(lm_id);
                    let (tx, _rx) = oneshot::channel();
                    let _ = archive.unbounded_send(ArchiveRequest::UpgradeLandmarkStark {
                        landmark_id: lm_id,
                        statement: stmt.clone(),
                        stark_proof: proof_bytes.clone(),
                        reply: tx,
                    });
                    if let Ok(wire) = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::StarkReady {
                        landmark_id: lm_id,
                        statement: stmt,
                        stark_proof: ByteBuf::from(proof_bytes),
                    }) {
                        let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                    }
                }
            };

        loop {
            let event = {
                let mut next_lm = std::pin::pin!(lm_rx.next());
                let mut recv_p2p = std::pin::pin!(receiver.recv());
                let mut inbound =
                    std::pin::pin!(futures::future::select(next_lm.as_mut(), recv_p2p.as_mut()));
                let inbound = if fallback_timers.is_empty() {
                    inbound.await
                } else {
                    match futures::future::select(fallback_timers.next(), inbound.as_mut()).await {
                        futures::future::Either::Left((Some(id), _)) => {
                            eligible.insert(id);
                            if let (Some((lm, digest, salt)), Some(shares)) =
                                (local_landmarks.get(&id), collected_shares.get(&id))
                            {
                                try_prove_and_broadcast(
                                    id,
                                    lm,
                                    *digest,
                                    *salt,
                                    shares,
                                    &eligible,
                                    &mut proven_landmarks,
                                    &cfg,
                                    &archive,
                                    &mut sender,
                                );
                            }
                            continue;
                        }
                        futures::future::Either::Left((None, _)) => continue,
                        futures::future::Either::Right((msg, _)) => msg,
                    }
                };
                match inbound {
                    futures::future::Either::Left((lm_opt, _)) => {
                        let Some(lm) = lm_opt else {
                            break;
                        };
                        Ok(lm)
                    }
                    futures::future::Either::Right((p2p_res, _)) => match p2p_res {
                        Ok((_peer, raw)) => Err(raw),
                        Err(_) => break,
                    },
                }
            };

            match event {
                Ok(lm) => {
                    // Only local finalized landmarks advance the window.
                    latest_local_id = latest_local_id.max(lm.landmark_id);
                    let floor = latest_local_id.saturating_sub(511);
                    proven_landmarks.retain(|id| *id >= floor);
                    eligible.retain(|id| *id >= floor);
                    buffered_unverified.retain(|id, _| {
                        *id >= latest_local_id.saturating_sub(EARLY_LANDMARKS as u64)
                            && *id <= latest_local_id.saturating_add(EARLY_LANDMARKS as u64)
                    });
                    if lm.landmark_id < floor {
                        continue;
                    }
                    if matches!(lm.auth, L1LandmarkAuthProof::Stark { .. }) {
                        proven_landmarks.insert(lm.landmark_id);
                        continue;
                    }
                    if lm.epoch != cfg.local_tree.epoch
                        || lm.epoch_landmark_idx >= rta_zk::WOTS_SLOTS_PER_EPOCH as u32
                    {
                        continue;
                    }
                    let ckpt_digest = rta_zk::compute_landmark_checkpoint_digest(
                        &lm.header.chain_id,
                        lm.epoch,
                        lm.landmark_id,
                        lm.epoch_landmark_idx,
                        lm.tree_size,
                        &lm.header.simplex_digest(),
                        &lm.post_header_log_root,
                        &lm.header.state_root,
                        &lm.header.ct_mmb_root,
                        &lm.header.latest_strong_beacon,
                        &cfg.wots_validator_merkle_root,
                    );
                    let (salt, _) = rta_zk::find_target_sum_salt(
                        &ckpt_digest,
                        &cfg.wots_validator_merkle_root,
                    );
                    let lm_id = lm.landmark_id;
                    let count = cfg.validator_wots_epoch_roots.len() as u64;
                    let primary = lm_id % count;
                    if primary == u64::from(cfg.local_validator_id) {
                        eligible.insert(lm_id);
                    } else if (primary + 1) % count == u64::from(cfg.local_validator_id) {
                        let timer = ctx.sleep(Duration::from_secs(5));
                        fallback_timers.push(async move {
                            timer.await;
                            lm_id
                        });
                    }
                    if let Ok(my_share) = cfg.local_tree.sign_landmark_share(
                        &cfg.local_seed,
                        lm_id,
                        lm.epoch_landmark_idx,
                        lm.tree_size,
                        &ckpt_digest,
                        &cfg.wots_validator_merkle_root,
                        salt,
                    ) {
                        if let Ok(wire) = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::Share {
                            share: my_share.clone(),
                        }) {
                            let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                        }
                        collected_shares
                            .entry(lm_id)
                            .or_default()
                            .insert(cfg.local_validator_id, my_share);
                    }
                    if let Some(early) = buffered_unverified.remove(&lm_id) {
                        for (vid, sh) in early {
                            if (vid as usize) < cfg.validator_wots_epoch_roots.len()
                                && sh.target_sum_salt == salt
                                && sh.epoch_landmark_idx == lm.epoch_landmark_idx
                                && rta_zk::verify_landmark_wots_share(
                                    &sh,
                                    rta_zk::WOTS_SLOT_TREE_DEPTH,
                                    &ckpt_digest,
                                    &cfg.wots_validator_merkle_root,
                                    &cfg.validator_wots_epoch_roots[vid as usize],
                                )
                                .is_ok()
                            {
                                collected_shares.entry(lm_id).or_default().insert(vid, sh);
                            }
                        }
                    }
                    local_landmarks.insert(lm_id, (lm.clone(), ckpt_digest, salt));
                    if local_landmarks.len() > 32 {
                        if let Some(&oldest) = local_landmarks.keys().next() {
                            local_landmarks.remove(&oldest);
                            collected_shares.remove(&oldest);
                        }
                    }
                    if let Some(map) = collected_shares.get(&lm_id) {
                        try_prove_and_broadcast(
                            lm_id,
                            &lm,
                            ckpt_digest,
                            salt,
                            map,
                            &eligible,
                            &mut proven_landmarks,
                            &cfg,
                            &archive,
                            &mut sender,
                        );
                    }
                }
                Err(raw) => {
                    if raw.len() > MAX_BACKFILL_MSG_BYTES {
                        continue;
                    }
                    let Ok(msg) = cbor2::from_slice::<LandmarkWotsWireMessage>(raw.as_ref()) else {
                        continue;
                    };
                    match msg {
                        LandmarkWotsWireMessage::Share { share } => {
                            let vid = share.validator_id;
                            if (vid as usize) >= cfg.validator_wots_epoch_roots.len() {
                                continue;
                            }
                            let lm_id = share.landmark_id;
                            if lm_id < latest_local_id.saturating_sub(511)
                                || proven_landmarks.contains(&lm_id)
                            {
                                continue;
                            }
                            if let Some((lm, ckpt_digest, salt)) = local_landmarks.get(&lm_id) {
                                if share.target_sum_salt == *salt
                                    && share.epoch_landmark_idx == lm.epoch_landmark_idx
                                    && !collected_shares
                                        .get(&lm_id)
                                        .is_some_and(|m| m.contains_key(&vid))
                                    && rta_zk::verify_landmark_wots_share(
                                        &share,
                                        rta_zk::WOTS_SLOT_TREE_DEPTH,
                                        ckpt_digest,
                                        &cfg.wots_validator_merkle_root,
                                        &cfg.validator_wots_epoch_roots[vid as usize],
                                    )
                                    .is_ok()
                                {
                                    let entry_map = collected_shares.entry(lm_id).or_default();
                                    entry_map.insert(vid, share);
                                    try_prove_and_broadcast(
                                        lm_id,
                                        lm,
                                        *ckpt_digest,
                                        *salt,
                                        entry_map,
                                        &eligible,
                                        &mut proven_landmarks,
                                        &cfg,
                                        &archive,
                                        &mut sender,
                                    );
                                }
                            } else if lm_id
                                >= latest_local_id.saturating_sub(EARLY_LANDMARKS as u64)
                                && (latest_local_id == 0
                                    || lm_id
                                        <= latest_local_id.saturating_add(EARLY_LANDMARKS as u64))
                            {
                                let m = early_share_bucket(&mut buffered_unverified, lm_id);
                                if m.len() < cfg.validator_wots_epoch_roots.len() {
                                    m.entry(vid).or_insert(share);
                                }
                            }
                        }
                        LandmarkWotsWireMessage::StarkReady {
                            landmark_id,
                            statement,
                            stark_proof,
                        } => {
                            if landmark_id < latest_local_id.saturating_sub(511)
                                || proven_landmarks.contains(&landmark_id)
                                || *statement.validator_set_root != cfg.wots_validator_merkle_root
                                || statement.validator_count as usize
                                    != cfg.validator_wots_epoch_roots.len()
                            {
                                continue;
                            }
                            // Pre-verify the 58-query STARK proof OFF `spawn_qmdb_committer`'s
                            // critical `priority_queue` so invalid/replayed `StarkReady` broadcasts
                            // never stall speculative block merkleization or commits.
                            let candidate_lm = match local_landmarks.get(&landmark_id) {
                                Some((lm, _, _)) => Some(lm.clone()),
                                None => query_archive(Some(&archive), |reply| {
                                    ArchiveRequest::ResolveLandmarkAuth {
                                        target_height: 1,
                                        known_landmark_id: Some(landmark_id),
                                        reply,
                                    }
                                })
                                .await
                                .map(|(lm, _, _)| lm),
                            };
                            let Some(mut candidate) = candidate_lm else {
                                continue;
                            };
                            if matches!(candidate.auth, L1LandmarkAuthProof::Stark { .. }) {
                                proven_landmarks.insert(landmark_id);
                                continue;
                            }
                            candidate.auth = L1LandmarkAuthProof::Stark {
                                statement: statement.clone(),
                                stark_proof: stark_proof.clone(),
                            };
                            if rta_core::light_client::verify_l1_landmark_record(
                                &candidate,
                                None,
                                Some(&cfg.wots_validator_set_root),
                            )
                            .is_err()
                            {
                                continue;
                            }
                            let upgraded = query_archive(Some(&archive), |reply| {
                                ArchiveRequest::UpgradeLandmarkStark {
                                    landmark_id,
                                    statement,
                                    stark_proof: stark_proof.into_vec(),
                                    reply,
                                }
                            })
                            .await;
                            if matches!(upgraded, Some(Ok(_))) {
                                proven_landmarks.insert(landmark_id);
                            }
                        }
                    }
                }
            }
        }
    })
}
