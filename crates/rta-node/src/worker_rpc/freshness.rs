use super::*;

pub(super) struct HeadRequest {
    index: usize,
    address: SocketAddr,
    body: std::sync::Weak<Vec<u8>>,
    until: std::time::Instant,
    reply: std::sync::mpsc::Sender<(usize, HeadReport)>,
}

// A worker processes one authenticated challenge at a time. Keep enough
// readers to make progress even if f endpoints stall. Allow the tail of
// the preceding flight to drain, skipping any expired challenges.
pub(super) fn head_readers(
    http: &UpstreamKeepAlivePool,
    n: usize,
) -> Result<std::sync::mpsc::SyncSender<HeadRequest>, String> {
    use std::sync::{mpsc, Arc, Mutex};
    let (tx, rx) = mpsc::sync_channel::<HeadRequest>(2 * n);
    let rx = Arc::new(Mutex::new(rx));
    let f = n.saturating_sub(rta_core::chain_kernel::bft_quorum(n));
    for _ in 0..(f + 4).min(n) {
        let (queue, client) = (rx.clone(), http.clone());
        std::thread::Builder::new()
            .name("threshold-head".into())
            .spawn(move || loop {
                let request = match queue.lock() {
                    Ok(reader) => reader.recv(),
                    Err(_) => return,
                };
                let Ok(req) = request else { return };
                let Some(body) = req.body.upgrade() else {
                    continue;
                };
                let Some(left) = req.until.checked_duration_since(std::time::Instant::now()) else {
                    continue;
                };
                if let Ok(r) = fetch(&client, req.address, "/rpc/threshold/head", &body, left)
                    .and_then(|b| decode::<HeadReport>(&b, 8192))
                {
                    let _ = req.reply.send((req.index, r));
                }
            })
            .map_err(|e| e.to_string())?;
    }
    Ok(tx)
}

pub(super) fn reuse_signing_head(
    elapsed: Duration,
    at_fetch: Option<(u64, Hash)>,
    current: Option<(u64, Hash)>,
    certified: (u64, Hash),
    fresh: bool,
) -> bool {
    elapsed < Duration::from_millis(600)
        && fresh
        && (current == at_fetch || current == Some(certified))
}

#[test]
fn signing_head_survives_pin_only_within_the_same_fresh_window() {
    let before = (10, [1; 32]);
    let head = (11, [2; 32]);
    let hit = |ms, current, fresh| {
        reuse_signing_head(
            Duration::from_millis(ms),
            Some(before),
            current,
            head,
            fresh,
        )
    };
    assert!(hit(1, Some(before), true));
    assert!(hit(599, Some(head), true));
    assert!(!hit(600, Some(head), true));
    assert!(!hit(20, Some(head), false));
    assert!(!hit(20, Some((11, [3; 32])), true));
    assert!(!hit(20, Some((12, head.1)), true));
    assert!(!hit(20, None, true));
    assert!(reuse_signing_head(Duration::ZERO, None, None, head, true));
}

fn fetch(
    http: &UpstreamKeepAlivePool,
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (code, _, ty, _, _, bytes) = http.forward_http(
        &addr.to_string(),
        if body.is_empty() { "GET" } else { "POST" },
        path,
        "application/cbor",
        "application/cbor",
        body,
        timeout,
    )?;
    if code != 200 || ty != "application/cbor" {
        return Err(format!("validator proof request failed ({code})"));
    }
    Ok(bytes)
}

// Only an exact tip with > f signed reports and a quorum at or below it
// can pass FreshnessChallenge. Unsupported outliers get no proof-fetch slots.
pub(super) fn proof_sources(reports: &[(u64, Hash, usize)], failures: &[usize], rotate: usize) -> Vec<usize> {
    let n = failures.len();
    let q = rta_core::chain_kernel::bft_quorum(n);
    let mut groups = BTreeMap::new();
    for &(h, d, _) in reports {
        *groups.entry((h, d)).or_insert(0usize) += 1;
    }
    let Some((&(h, d), _)) = groups.iter().rev().find(|((h, d), count)| {
        **count > n.saturating_sub(q)
            && reports
                .iter()
                .filter(|(height, digest, _)| height < h || (height == h && digest == d))
                .count()
                >= q
    }) else {
        return vec![];
    };
    let mut ids: Vec<_> = reports
        .iter()
        .filter(|(height, digest, _)| *height == h && *digest == d)
        .map(|r| r.2)
        .collect();
    ids.sort_unstable_by_key(|&i| (failures[i], (i + rotate) % n));
    ids
}

impl WorkerNetwork {
    pub(super) fn fresh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
    ) -> Result<(VerifiedHead, Proofs), String> {
        self.fresh_with_history(v, id, action, None)
    }
    pub(super) fn fresh_with_history<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
        history: Option<Id>,
    ) -> Result<(VerifiedHead, Proofs), String> {
        self.fresh_with_masters(v, id, action, history, &[])
    }

    pub(super) fn fresh_with_masters<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
        history: Option<Id>,
        masters: &[Hash],
    ) -> Result<(VerifiedHead, Proofs), String> {
        let checkpoint = v
            .verified_checkpoint()?
            .map(|(h, d, _, _)| (h, d))
            .unwrap_or((0, digest_bytes(&self.genesis.genesis_digest())));
        let mut path = format!("/rpc/threshold/proofs/{}/{id}", v.data.key_slot.tag_byte());
        if let Some(anchor) = history {
            path.push('/');
            path.push_str(&hex::encode(*anchor));
        } else if !masters.is_empty() {
            path.push_str("?masters=");
            path.push_str(
                &masters
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        let quorum = rta_core::chain_kernel::bft_quorum(self.validators.len());
        let chain = &self.genesis.chain_id;
        // Preserve the durable checkpoint for the entire challenge. The
        // high point of certified replies is an additional rollback guard.
        let mut observed = checkpoint;
        let mut failures = vec![0usize; self.validators.len()];
        let mut last = "proof unavailable".to_owned();
        let mut hint = if history.is_none() && masters.is_empty() {
            self.hint_bundle.lock().unwrap().take()
        } else {
            let _ = self.hint_bundle.lock().unwrap().take();
            None
        };
        for turn in 0..4 {
            let challenge = FreshnessChallenge::new(action, Duration::from_secs(8));
            let now = std::time::Instant::now();
            let deadline = now + Duration::from_secs(8);
            let collect_until = now + Duration::from_secs(3);
            let body = std::sync::Arc::new(challenge.body());
            let mut reports = Vec::new();
            let mut sources = Vec::new();
            let found = (|| -> Result<Option<(VerifiedHead, Proofs)>, String> {
                let (tx, rx) = std::sync::mpsc::channel();
                for (idx, (_, addr)) in self.validators.iter().enumerate() {
                    self.reports
                        .try_send(HeadRequest {
                            index: idx,
                            address: *addr,
                            body: std::sync::Arc::downgrade(&body),
                            until: collect_until,
                            reply: tx.clone(),
                        })
                        .map_err(|_| "validator poll queue unavailable")?;
                }
                drop(tx);
                let mut tried = BTreeSet::new();
                let accept = |idx: usize,
                              r: HeadReport,
                              sources: &mut Vec<_>,
                              reports: &mut Vec<HeadReport>| {
                    if r.height >= checkpoint.0
                        && (r.height != checkpoint.0 || *r.digest == checkpoint.1)
                        && challenge.authenticates(chain, &self.validators[idx].0, &r)
                    {
                        sources.push((r.height, *r.digest, idx));
                        reports.push(r);
                    }
                };
                loop {
                    for (i, r) in rx.try_iter() {
                        accept(i, r, &mut sources, &mut reports);
                    }
                    let wave = proof_sources(&sources, &failures, turn + v.data.node_id as usize)
                        .into_iter()
                        .filter(|idx| tried.insert(*idx))
                        .take(4)
                        .collect::<Vec<_>>();
                    if reports.len() >= quorum {
                        if let Some(raw_hint) = hint.take() {
                            let mut conflict = false;
                            let attempt = (|| {
                                let bundle: ProofBundle = decode(&raw_hint, MAX_BUNDLE)?;
                                if bundle.suffix.len() > 32 || bundle.height < observed.0 {
                                    return Err("invalid finality range".into());
                                }
                                let entry = FinalityPacket::verify(
                                    &bundle.packet,
                                    &self.scheme,
                                    chain,
                                    bundle.height,
                                    &bundle.suffix,
                                )?;
                                let digest = digest_bytes(&entry.digest);
                                if entry.height == observed.0 && digest != observed.1 {
                                    conflict = true;
                                    return Err("conflicting certified tip".into());
                                }
                                let head = challenge.verify_candidate(
                                    &self.scheme,
                                    chain,
                                    checkpoint,
                                    &reports,
                                    &entry,
                                    &bundle.suffix,
                                    &self.genesis,
                                )?;
                                observed = (entry.height, digest);
                                let proofs =
                                    bundle.proofs.into_iter().map(|(k, p)| (*k, p)).collect();
                                head.check_bundle(v.data.key_slot, id, &proofs)?;
                                Ok((head, proofs))
                            })();
                            match attempt {
                                Ok(pair) => return Ok(Some(pair)),
                                Err(err) if conflict => return Err(err),
                                Err(_) => {}
                            }
                        }
                    }
                    if reports.len() < quorum || wave.is_empty() {
                        let Some(left) =
                            collect_until.checked_duration_since(std::time::Instant::now())
                        else {
                            break;
                        };
                        let Ok((i, r)) = rx.recv_timeout(left) else {
                            break;
                        };
                        accept(i, r, &mut sources, &mut reports);
                        continue;
                    }
                    let Some(left) = deadline.checked_duration_since(std::time::Instant::now())
                    else {
                        break;
                    };
                    if left < Duration::from_millis(150) {
                        break;
                    }
                    // Each wave is joined before another starts. Rotate away
                    // from every failed source on subsequent challenges.
                    let until =
                        deadline.min(std::time::Instant::now() + Duration::from_millis(1500));
                    let replies = std::thread::scope(|scope| {
                        let (tx, rx) = std::sync::mpsc::channel();
                        for idx in wave {
                            let (addr, path, send) = (self.validators[idx].1, &path, tx.clone());
                            failures[idx] += 1;
                            let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
                                if let Some(left) =
                                    until.checked_duration_since(std::time::Instant::now())
                                {
                                    let _ = send.send(fetch(&self.http, addr, path, &[], left));
                                }
                            });
                        }
                        drop(tx);
                        rx.into_iter().collect::<Vec<_>>()
                    });
                    for reply in replies {
                        for (i, r) in rx.try_iter() {
                            accept(i, r, &mut sources, &mut reports);
                        }
                        let mut conflict = false;
                        let attempt = (|| {
                            let bundle: ProofBundle = decode(&reply?, MAX_BUNDLE)?;
                            if bundle.suffix.len() > 32 || bundle.height < observed.0 {
                                return Err("invalid finality range".into());
                            }
                            let entry = FinalityPacket::verify(
                                &bundle.packet,
                                &self.scheme,
                                chain,
                                bundle.height,
                                &bundle.suffix,
                            )?;
                            let digest = digest_bytes(&entry.digest);
                            if entry.height == observed.0 && digest != observed.1 {
                                conflict = true;
                                return Err("conflicting certified tip".into());
                            }
                            observed = (entry.height, digest);
                            let head = challenge.verify_candidate(
                                &self.scheme,
                                chain,
                                checkpoint,
                                &reports,
                                &entry,
                                &bundle.suffix,
                                &self.genesis,
                            )?;
                            let proofs = bundle.proofs.into_iter().map(|(k, p)| (*k, p)).collect();
                            head.check_bundle(v.data.key_slot, id, &proofs)?;
                            for master in masters {
                                head.lookup(&proofs, vetkd_master_state_key(master))?;
                            }
                            if let Some(key) = history {
                                if v.data.key_slot == Slot::VetKd {
                                    head.historical_delivery(&proofs, key, v.data.node_id)?;
                                } else {
                                    head.historical_batch(&proofs, key)?;
                                }
                            }
                            Ok((head, proofs))
                        })();
                        match attempt {
                            Ok(pair) => return Ok(Some(pair)),
                            Err(err) if conflict => return Err(err),
                            Err(err) => last = err,
                        }
                    }
                }
                Ok(None)
            })()?;
            if let Some(pair) = found {
                pair.0.still_fresh()?;
                return Ok(pair);
            }
        }
        Err(last)
    }
}
