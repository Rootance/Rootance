use super::*;

/// Accumulates consecutive finalized blocks for a `FinalizedBatch`, cutting only after a block
/// that carries its own finalization certificate (which then authenticates the whole batch).
#[derive(Default)]
pub(super) struct BatchBuilder {
    blocks: Vec<SimplexBlock>,
    bytes: usize,
    cut: Option<(usize, Vec<u8>)>,
}

impl BatchBuilder {
    /// Adds the next finalized block; returns `false` once the batch is full.
    pub(super) fn push(
        &mut self,
        block: SimplexBlock,
        encoded_len: usize,
        own_certificate: Option<&[u8]>,
    ) -> bool {
        // Cold catch-up entries have neither witnesses nor a direct certificate.
        // A later hot cut cannot authenticate them in strict replay mode.
        if block.header.is_some() && block.detached_witnesses.is_none() {
            return false;
        }
        let own_certificate = own_certificate.filter(|cert| !cert.is_empty());
        let next_bytes = self.bytes.saturating_add(encoded_len);
        let cert_len = own_certificate.map_or(0, <[u8]>::len);
        let total_with_cert = next_bytes.saturating_add(cert_len).saturating_add(64);
        // Once we already have a valid self-certified cut, respect `MAX_SYNC_BATCH_HARD_BYTES`;
        // before the first cut, allow up to `MAX_SYNC_BATCH_FIRST_CUT_BYTES` so large blocks or
        // uncertified ancestor runs cannot stall catch-up.
        let limit = if self.cut.is_some() {
            MAX_SYNC_BATCH_HARD_BYTES
        } else {
            MAX_SYNC_BATCH_FIRST_CUT_BYTES
        };
        if total_with_cert > limit || self.blocks.len() >= MAX_SYNC_BATCH_ACCEPT_BLOCKS {
            return false;
        }
        self.bytes = next_bytes;
        self.blocks.push(block);
        match own_certificate {
            Some(cert) => {
                self.cut = Some((self.blocks.len(), cert.to_vec()));
                self.blocks.len() < MAX_SYNC_BATCH_BLOCKS
                    && self.bytes < MAX_SYNC_BATCH_BYTES
            }
            None => true,
        }
    }

    pub(super) fn finish(mut self) -> Option<FinalizedRange> {
        let (len, certificate) = self.cut?;
        self.blocks.truncate(len);
        Some(FinalizedRange {
            blocks: self.blocks,
            certificate,
            auth: None,
        })
    }
}

/// Spawns the `CH_BACKFILL` receiver actor servicing `AnnounceBlock` / `RequestBlock` and the
/// `RequestFinalized` / `FinalizedBatch` catch-up exchange.
///
/// Archive read replies (`RequestBlock` / `RequestFinalized`) execute concurrently in a bounded
/// `FuturesUnordered` pool with per-peer `RequestFinalized` serialization so a malicious peer
/// cannot stall block ingestion or flood the QMDB committer.
pub fn spawn_backfill_actor<E, S, R>(
    context: E,
    automaton: SimplexAutomaton<S>,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock + Supervisor,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let in_flight_sync_peers: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>> =
        Arc::new(Mutex::new(BTreeSet::new()));
    let pending_assemblies: Arc<Mutex<BTreeSet<(u64, u64)>>> =
        Arc::new(Mutex::new(BTreeSet::new()));
    context.spawn(move |inner_ctx| async move {
        let mut in_flight: futures::stream::FuturesUnordered<
            Pin<Box<dyn Future<Output = ()> + Send>>,
        > = futures::stream::FuturesUnordered::new();

        loop {
            let next_msg = {
                let mut recv_fut = std::pin::pin!(receiver.recv());
                loop {
                    if in_flight.is_empty() {
                        break recv_fut.await;
                    }
                    match futures::future::select(in_flight.next(), &mut recv_fut).await {
                        futures::future::Either::Left((_, _)) => continue,
                        futures::future::Either::Right((msg, _)) => break msg,
                    }
                }
            };
            let Ok((sender_pk, bytes)) = next_msg else {
                break;
            };
            if bytes.len() > MAX_BACKFILL_MSG_BYTES {
                continue;
            }
            let Ok(msg) = cbor2::from_slice::<BackfillMessage>(bytes.as_ref()) else {
                continue;
            };
            match msg {
                BackfillMessage::AnnounceBlock { block } => {
                    let should_preverify = {
                        let st = automaton.state.lock().unwrap();
                        let tip_h = st.canonical_chain.height;
                        let digest = block.digest();
                        let valid_proposer = MlDsa65PublicKey::from_bytes(*block.proposer_pk)
                            .ok()
                            .is_some_and(|pk| {
                                st.scheme.participants().iter().any(|p| p == &pk)
                                    && block.proposer_account == st.proposer_account_for(&pk)
                            });
                        let within_capacity = st.received_raw.contains_key(&digest)
                            || st.received_raw.len() < MAX_RECEIVED_RAW_BLOCKS;
                        valid_proposer
                            && within_capacity
                            && block.height > tip_h
                            && block.height <= tip_h.saturating_add(MAX_BACKWARD_WALK_BLOCKS)
                    };
                    if should_preverify {
                        automaton.preverify_ready_chain(&block).await;
                    }
                    let (req_blocks, req_fin) = {
                        let mut st = automaton.state.lock().unwrap();
                        let actions = st.ingest_received_block(block);
                        automaton.push_commits(actions.committed);
                        let req_fin = actions
                            .request_finalized_from
                            .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                        (actions.request_blocks, req_fin)
                    };
                    automaton.release_approvals().await;
                    automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                }
                BackfillMessage::RequestBlock { digest } => {
                    let target = Sha256Digest::from(*digest);
                    let in_memory = automaton.state.lock().unwrap().get_known_block(&target);
                    if let Some(block) = in_memory {
                        automaton.send_backfill(
                            Recipients::One(sender_pk),
                            &BackfillMessage::AnnounceBlock { block },
                        );
                    } else if in_flight.len() < MAX_CONCURRENT_ARCHIVE_REPLIES {
                        let auto = automaton.clone();
                        in_flight.push(Box::pin(async move {
                            let block = query_archive(auto.archive.as_ref(), |tx| {
                                ArchiveRequest::Block(target, tx)
                            })
                            .await;
                            if let Some(block) = block {
                                auto.send_backfill(
                                    Recipients::One(sender_pk),
                                    &BackfillMessage::AnnounceBlock { block },
                                );
                            }
                        }));
                    }
                }
                BackfillMessage::RequestFinalized { from_height } => {
                    let in_memory = automaton.state.lock().unwrap().finalized_range(from_height);
                    if let Some(range) = in_memory {
                        automaton.send_backfill(
                            Recipients::One(sender_pk),
                            &BackfillMessage::FinalizedBatch {
                                blocks: range.blocks,
                                certificate: ByteBuf::from(range.certificate),
                                auth: range.auth,
                            },
                        );
                    } else if in_flight.len() < MAX_CONCURRENT_ARCHIVE_REPLIES {
                        let peer_allowed = in_flight_sync_peers
                            .lock()
                            .unwrap()
                            .insert(sender_pk.clone());
                        if !peer_allowed {
                            continue;
                        }
                        let auto = automaton.clone();
                        let peers_set = Arc::clone(&in_flight_sync_peers);
                        in_flight.push(Box::pin(async move {
                            let range = query_archive(auto.archive.as_ref(), |tx| {
                                ArchiveRequest::Range(from_height, tx)
                            })
                            .await;
                            peers_set.lock().unwrap().remove(&sender_pk);
                            if let Some(range) = range {
                                auto.send_backfill(
                                    Recipients::One(sender_pk),
                                    &BackfillMessage::FinalizedBatch {
                                        blocks: range.blocks,
                                        certificate: ByteBuf::from(range.certificate),
                                        auth: range.auth,
                                    },
                                );
                            }
                        }));
                    }
                }
                BackfillMessage::FinalizedBatch {
                    blocks,
                    certificate,
                    auth,
                } => {
                    if automaton.use_storage_commitments
                        && automaton.archive.is_some()
                        && blocks.len() <= MAX_SYNC_BATCH_ACCEPT_BLOCKS
                    {
                        let filtered: Option<(Vec<SimplexBlock>, bool)> = {
                            let st = automaton.state.lock().unwrap();
                            let tip_h = st.canonical_chain.height;
                            let cand: Vec<SimplexBlock> =
                                blocks.iter().filter(|b| b.height > tip_h).cloned().collect();
                            if let Some(last) = cand.last() {
                                let mut parent = st.tip_digest;
                                let mut linked = true;
                                for b in &cand {
                                    if Sha256Digest::from(*b.parent_digest) != parent {
                                        linked = false;
                                        break;
                                    }
                                    parent = b.digest();
                                }
                                let n = st.scheme.participants().len();
                                match auth.as_ref() {
                                    Some(BatchFinalityAuth::LandmarkAnchored {
                                        landmark,
                                        end_header_inclusion_proof,
                                    }) => (linked
                                        && st
                                            .verify_landmark_batch_auth_for_blocks(
                                                landmark,
                                                &cand,
                                                end_header_inclusion_proof,
                                            )
                                            .is_ok())
                                    .then_some((cand, true)),
                                    Some(BatchFinalityAuth::DirectQuorumCert {
                                        certificate: c,
                                    }) => (linked
                                        && MlDsa65Certificate::decode_cfg(c.to_vec(), &n)
                                            .is_ok_and(|cert| {
                                                verify_finalization(&st.scheme, last, parent, &cert)
                                            }))
                                    .then_some((cand, false)),
                                    None => (linked
                                        && MlDsa65Certificate::decode_cfg(certificate.to_vec(), &n)
                                            .is_ok_and(|cert| {
                                                verify_finalization(&st.scheme, last, parent, &cert)
                                            }))
                                    .then_some((cand, false)),
                                }
                            } else {
                                None
                            }
                        };
                        if let Some((valid_blocks, witness_free)) = filtered {
                            let mut last_verified: Option<Sha256Digest> = None;
                            for b in &valid_blocks {
                                match automaton
                                    .preverify_block_with_storage_mode(b, witness_free)
                                    .await
                                {
                                    Ok(d) => last_verified = Some(d),
                                    Err(_) => {
                                        last_verified = None;
                                        break;
                                    }
                                }
                            }
                            if let Some(tip_d) = last_verified {
                                automaton.preverify_ready_children_of(tip_d).await;
                            }
                        }
                    }
                    let (req_blocks, req_fin) = {
                        let mut st = automaton.state.lock().unwrap();
                        match st.apply_finalized_batch_with_auth(
                            blocks,
                            &certificate,
                            auth.as_ref(),
                        ) {
                            Ok(actions) => {
                                automaton.push_commits(actions.committed);
                                automaton.push_landmarks(actions.landmarks_to_persist);
                                let req_fin = actions
                                    .request_finalized_from
                                    .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                                (actions.request_blocks, req_fin)
                            }
                            Err(_) => {
                                let req_fin = st.retry_sync_after_bad_batch().map(|h| {
                                    let targets: Vec<MlDsa65PublicKey> = st
                                        .pick_sync_peers(None)
                                        .into_iter()
                                        .filter(|p| p != &sender_pk)
                                        .collect();
                                    (h, targets)
                                });
                                (Vec::new(), req_fin)
                            }
                        }
                    };
                    automaton.release_approvals().await;
                    automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                }
                BackfillMessage::AnnounceCompactProposal { proposal } => {
                    // Non-blocking `CompactProposal` assembly (`RFC-004` §6.2):
                    // NEVER `.await` missing micro-batches inside the `CH_BACKFILL` receive loop!
                    let (check_res, participants, batch_store_arc) = {
                        let st = automaton.state.lock().unwrap();
                        let tip_h = st.canonical_chain.height;
                        let parts: Vec<MlDsa65PublicKey> =
                            st.scheme.participants().iter().cloned().collect();
                        let prop_idx = proposal.header.proposer_validator_idx as usize;
                        let valid_proposer = parts.get(prop_idx).is_some_and(|pk| {
                            pk == &sender_pk
                                && proposal.header.proposer_account == st.proposer_account_for(pk)
                        });
                        let ok_window = valid_proposer
                            && st.received_raw.len() < MAX_RECEIVED_RAW_BLOCKS
                            && proposal.header.height > tip_h
                            && proposal.header.height
                                <= tip_h.saturating_add(MAX_BACKWARD_WALK_BLOCKS);
                        (ok_window, parts, Arc::clone(&st.batch_store))
                    };
                    if !check_res {
                        continue;
                    }
                    let attempt = {
                        let bs = batch_store_arc.lock().unwrap();
                        proposal.try_assemble_block(&bs, &participants)
                    };
                    match attempt {
                        Ok(Ok(block)) => {
                            automaton
                                .preverify_ready_chain_with_envelope(&block, true)
                                .await;
                            let (req_blocks, req_fin) = {
                                let mut st = automaton.state.lock().unwrap();
                                let actions = st.ingest_verified_compact_block(block);
                                automaton.push_commits(actions.committed);
                                let req_fin = actions
                                    .request_finalized_from
                                    .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                                (actions.request_blocks, req_fin)
                            };
                            automaton.release_approvals().await;
                            automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                        }
                        Ok(Err(initial_missing)) => {
                            let round_key = (proposal.header.epoch, proposal.header.view);
                            let admitted = {
                                let mut pa = pending_assemblies.lock().unwrap();
                                if pa.len() >= MAX_PENDING_BATCH_ASSEMBLIES
                                    || pa.contains(&round_key)
                                {
                                    false
                                } else {
                                    pa.insert(round_key);
                                    true
                                }
                            };
                            if !admitted {
                                continue;
                            }
                            let auto = automaton.clone();
                            let pa_arc = Arc::clone(&pending_assemblies);
                            let timer_ctx = inner_ctx.child("batch_pull");
                            let proposer_peer = sender_pk.clone();
                            in_flight.push(Box::pin(async move {
                                let mut missing = initial_missing;
                                let mut assembled: Option<SimplexBlock> = None;
                                // 3 concurrent fetch waves (`0 ms`, `+150 ms`, `+300 ms`), polling every 25 ms:
                                for wave in 0..3usize {
                                    if wave > 0 {
                                        let cur = {
                                            let bs = batch_store_arc.lock().unwrap();
                                            proposal.try_assemble_block(&bs, &participants)
                                        };
                                        match cur {
                                            Ok(Ok(blk)) => {
                                                assembled = Some(blk);
                                                break;
                                            }
                                            Ok(Err(m)) => missing = m,
                                            Err(_) => break,
                                        }
                                    }
                                    {
                                        let bs = batch_store_arc.lock().unwrap();
                                        if let Some(ref req_tx) = bs.requester {
                                            for &(orig_idx, bd) in &missing {
                                                let mut targets = vec![proposer_peer.clone()];
                                                if let Some(orig_pk) =
                                                    participants.get(orig_idx as usize)
                                                {
                                                    if orig_pk != &proposer_peer {
                                                        targets.push(orig_pk.clone());
                                                    }
                                                }
                                                let _ = req_tx.unbounded_send((
                                                    targets,
                                                    MicroBatchWireMessage::RequestMicroBatch {
                                                        origin_validator_idx: orig_idx,
                                                        batch_digest: ByteArray::new(bd),
                                                    },
                                                ));
                                            }
                                        }
                                    }
                                    let polls = (COMPACT_PROPOSAL_FETCH_RETRY_MS / 25).max(1);
                                    for _ in 0..polls {
                                        timer_ctx.sleep(Duration::from_millis(25)).await;
                                        let cur = {
                                            let bs = batch_store_arc.lock().unwrap();
                                            proposal.try_assemble_block(&bs, &participants)
                                        };
                                        if let Ok(Ok(blk)) = cur {
                                            assembled = Some(blk);
                                            break;
                                        }
                                    }
                                    if assembled.is_some() {
                                        break;
                                    }
                                }
                                pa_arc.lock().unwrap().remove(&round_key);
                                if let Some(block) = assembled {
                                    auto.preverify_ready_chain_with_envelope(&block, true).await;
                                    let (req_blocks, req_fin) = {
                                        let mut st = auto.state.lock().unwrap();
                                        let actions = st.ingest_verified_compact_block(block);
                                        auto.push_commits(actions.committed);
                                        let req_fin = actions
                                            .request_finalized_from
                                            .map(|h| (h, st.pick_sync_peers(Some(&proposer_peer))));
                                        (actions.request_blocks, req_fin)
                                    };
                                    auto.release_approvals().await;
                                    auto.run_network_actions(&proposer_peer, req_blocks, req_fin);
                                }
                            }));
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    })
}
