//! Finalized beacon, timestamp and timelock proofs. Each published tip owns
//! its own single-flight cells so a slow build can never replace a newer tip.
use super::*;
use rta_core::{
    block::{CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload, SimplexHeader},
    chain_kernel::{Chain, SystemPrimitivePayload},
    light_client::{
        BeaconProofEnvelope, PublicTimelockKeyResponse, SimplexBeaconProofCbor,
        SimplexStateProof, SimplexTsaProofCbor, StateProofEnvelope, TimestampTokenEnvelope,
    },
    mtc_plants::mtc_node_hash,
    pq_vetkd::{PackedVetKdIdentityKeyV3, VetKdIdentityScope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY},
    state_delta::{timelock_utc_key_scoped_state_key, TimestampAnchorRecord, TimestampSource},
    system_ops::SystemOp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const HISTORY_LIMIT: usize = 23 * 1024 * 1024;
type Bytes = Arc<[u8]>;
type RpcResult<T> = Result<T, Error>;

pub(crate) struct TipBeaconBundleCache {
    height: u64,
    header_hash: [u8; 32],
    legacy_key: [u8; 32],
    known_masters: BTreeSet<[u8; 32]>,
    replies: [OnceLock<Bytes>; 2],
    building: [Mutex<()>; 2],
}

impl TipBeaconBundleCache {
    pub(crate) fn new(chain: &Chain) -> Self {
        Self {
            height: chain.height,
            header_hash: chain.last_block_header_hash,
            legacy_key: *chain.threshold_accounting.master.master_key_id,
            known_masters: chain.vetkd_masters.keys().copied().collect(),
            replies: Default::default(),
            building: Default::default(),
        }
    }

    fn get_or_build(
        &self,
        cbor: bool,
        build: impl FnOnce() -> RpcResult<(Bytes, u64)>,
    ) -> RpcResult<Bytes> {
        let i = usize::from(cbor);
        let cell = &self.replies[i];
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let _guard = self.building[i].lock().unwrap();
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let (bytes, height) = build()?;
        // Storage commits trail the published tip. Serve that proof, but pin
        // only a reply that describes this exact tip.
        if height != self.height {
            return Ok(bytes);
        }
        Ok(cell.get_or_init(|| bytes).clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Latest,
    Height(u64),
    Round(u64),
    Timestamp([u8; 32]),
    Timelock(u64, Option<[u8; 32]>),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    target: Target,
    cbor: bool,
    landmark: Option<u64>,
    omit_pks: bool,
}

impl Key {
    fn parse(req: &SimpleHttpRequest, fmt: WireFormat) -> RpcResult<Self> {
        let path = &req.path;
        let positive = |raw: &str| {
            raw.parse::<u64>()
                .ok()
                .filter(|n| *n != 0)
                .ok_or(Error::Bad("height or round must be a positive integer"))
        };
        let target = if path == "/rpc/randomness/latest" {
            Target::Latest
        } else if let Some(r) = path.strip_prefix("/rpc/randomness/round/") {
            Target::Round(positive(r)?)
        } else if let Some(h) = path.strip_prefix("/rpc/randomness/") {
            Target::Height(positive(h)?)
        } else if let Some(d) = path.strip_prefix("/rpc/tsa/") {
            Target::Timestamp(
                parse_hex_32(d, "digest").map_err(|_| Error::Bad("invalid 32-byte digest"))?,
            )
        } else {
            let secs = path
                .strip_prefix("/rpc/timelock/utc/")
                .or_else(|| path.strip_prefix("/rpc/timelock/"))
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Bad("invalid unlock_unix_secs"))?;
            let scoped = match parse_query_str(&req.query, "key_id") {
                Some(raw) => Some(
                    parse_hex_32(raw, "key_id")
                        .map_err(|_| Error::Missing(ApiError::new("UNKNOWN_MASTER")))?,
                ),
                None => None,
            };
            Target::Timelock(secs, scoped)
        };
        let cbor = fmt == WireFormat::Cbor;
        let landmark = parse_query_u64(&req.query, "known_landmark")
            .map_err(|_| Error::Bad("invalid known_landmark"))?;
        Ok(Self {
            target,
            cbor,
            landmark,
            omit_pks: wants_omit_pks(req),
        })
    }
}

#[derive(Default)]
struct History {
    entries: BTreeMap<Key, (u64, Bytes)>,
    order: BTreeSet<(u64, Key)>,
    tick: u64,
    used: usize,
}

impl History {
    fn get(&mut self, key: Key) -> Option<Bytes> {
        let (last, bytes) = self.entries.get_mut(&key)?;
        self.order.remove(&(*last, key));
        self.tick = self.tick.wrapping_add(1);
        *last = self.tick;
        self.order.insert((*last, key));
        Some(bytes.clone())
    }

    fn insert(&mut self, key: Key, bytes: Bytes) {
        // Charge both ordered indexes and Arc overhead, including small proofs.
        const OVERHEAD: usize = 512;
        let size = bytes.len() + OVERHEAD;
        if size > HISTORY_LIMIT || self.entries.contains_key(&key) {
            return;
        }
        while self.used + size > HISTORY_LIMIT {
            let (_, old) = self.order.pop_first().unwrap();
            self.used -= self.entries.remove(&old).unwrap().1.len() + OVERHEAD;
        }
        self.used += size;
        self.tick = self.tick.wrapping_add(1);
        self.order.insert((self.tick, key));
        self.entries.insert(key, (self.tick, bytes));
    }
}

pub(super) struct ProofCache {
    tip: Arc<RwLock<Arc<TipBeaconBundleCache>>>,
    history: Mutex<History>,
    tsa_tree: Mutex<Option<ProofTree>>,
}

enum Error {
    Bad(&'static str),
    Unavailable,
    Missing(ApiError),
    Locked(u64, ApiError),
}

impl ProofCache {
    pub(super) fn new(tip: Arc<RwLock<Arc<TipBeaconBundleCache>>>) -> Self {
        Self {
            tip,
            history: Default::default(),
            tsa_tree: Default::default(),
        }
    }

    pub(super) fn serve(
        &self,
        stream: &mut TcpStream,
        req: &SimpleHttpRequest,
        state: &Arc<Mutex<ConsensusState>>,
        archive: Option<&ArchiveSender>,
    ) {
        let Some(fmt) = negotiate_or_406(stream, req) else {
            return;
        };
        let result = Key::parse(req, fmt).and_then(|key| {
            let mut key = key;
            let tip = self.tip.read().unwrap().clone();
            // Enforce the explicit key even on immutable-cache hits.
            if let Target::Timelock(secs, Some(id)) = key.target {
                if id == tip.legacy_key {
                    key.target = Target::Timelock(secs, None);
                } else if tip.height != 0 && !tip.known_masters.contains(&id) {
                    return Err(Error::Missing(ApiError::new("UNKNOWN_MASTER")));
                }
            }
            let build = || {
                self.build(state, archive, key, &tip)
                    .map(|(bytes, height)| (Bytes::from(bytes), height))
            };
            let (bytes, policy) = if key.target == Target::Latest {
                let bytes = if key.landmark.is_none() && !key.omit_pks && tip.height > 0 {
                    tip.get_or_build(key.cbor, build)?
                } else {
                    build()?.0
                };
                (bytes, "no-store")
            } else {
                let hit = self.history.lock().unwrap().get(key);
                let bytes = match hit {
                    Some(bytes) => bytes,
                    None => {
                        let (bytes, _) = build()?;
                        self.history.lock().unwrap().insert(key, bytes.clone());
                        bytes
                    }
                };
                (bytes, IMMUTABLE)
            };
            write_http_response_with_cache(stream, 200, "OK", fmt.content_type(), Some(policy), &bytes);
            Ok(())
        });
        if let Err(err) = result {
            let (status, reason, retry, api_err) = match err {
                Error::Bad(msg) => (400, "Bad Request", None, ApiError::new(msg)),
                Error::Unavailable => (
                    503,
                    "Service Unavailable",
                    None,
                    ApiError::new("finalized proof unavailable"),
                ),
                Error::Missing(body) => (404, "Not Found", None, body),
                Error::Locked(wait, body) => (425, "Too Early", Some(wait.to_string()), body),
            };
            write_wire_with_headers(
                stream,
                fmt,
                status,
                reason,
                Some("no-store"),
                retry.as_deref(),
                &api_err,
            );
        }
    }

    fn build(
        &self,
        state: &Arc<Mutex<ConsensusState>>,
        archive: Option<&ArchiveSender>,
        key: Key,
        tip: &TipBeaconBundleCache,
    ) -> RpcResult<(Vec<u8>, u64)> {
        let fmt = if key.cbor {
            WireFormat::Cbor
        } else {
            WireFormat::Json
        };
        if let Target::Timelock(t, scoped) = key.target {
            let k = match scoped {
                Some(kid) => timelock_utc_key_scoped_state_key(&kid, t),
                None => timelock_utc_state_key(t),
            };
            let anchored = query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(k, tx))
                .ok_or(Error::Unavailable)?;
            let entry = match &anchored.proof {
                VerifiableStateProof::Inclusion { encoded_value, .. } => {
                    let Ok(DecodedStateEntry::BeaconEntry(e)) =
                        decode_state_db_entry(&k, encoded_value)
                    else {
                        return Err(Error::Unavailable);
                    };
                    Some(e)
                }
                VerifiableStateProof::Exclusion { .. } => None,
            };
            match entry {
                Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl })
                    if tl.unlock_unix_secs == t =>
                {
                    let (hdr, auth) = build_simplex_header_and_auth(
                        state,
                        archive,
                        anchored.anchor.height,
                        key.landmark,
                        key.omit_pks,
                        true,
                    )
                    .filter(|(h, _)| {
                        h.height == anchored.anchor.height
                            && h.state_root == anchored.anchor.state_root
                            && h.simplex_digest() == *anchored.anchor.simplex_digest
                    })
                    .ok_or(Error::Unavailable)?;
                    let packed_sk: PackedVetKdIdentityKeyV3 =
                        cbor2::from_slice(&tl.packed_sk_cbor).map_err(|_| Error::Unavailable)?;
                    let enforced_scope =
                        VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs: t }
                            .canonical_scope_for_chain(&hdr.chain_id);
                    let resp = PublicTimelockKeyResponse {
                        status: "unlocked".to_string(),
                        unlock_unix_secs: t,
                        master_key_id: tl.master_key_id,
                        extracted_height: tl.resolved_height,
                        extracted_timestamp_unix_ms: tl.resolved_timestamp_unix_ms,
                        mpk_digest: tl.mpk_digest,
                        enforced_scope,
                        identity: DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string(),
                        packed_sk,
                        proof: Some(StateProofEnvelope::Simplex(SimplexStateProof {
                            state_key: ByteArray::new(k),
                            proof: anchored.proof.to_qmdb_proof(),
                            target_header: hdr,
                            auth,
                        })),
                    };
                    let bytes = fmt.encode(&resp).map_err(|_| Error::Unavailable)?;
                    return Ok((bytes, tl.resolved_height));
                }
                None => {
                    let s = state.lock().unwrap().status_summary();
                    let wait = t.saturating_sub(s.last_block_timestamp_ms / 1000);
                    if wait > 0 {
                        return Err(Error::Locked(
                            wait,
                            ApiError {
                                error: "TIMELOCK_LOCKED".into(),
                                status: Some("locked".into()),
                                retry_after_secs: Some(wait),
                                unlock_unix_secs: Some(t),
                                bft_timestamp_unix_ms: Some(s.last_block_timestamp_ms),
                                finalized_height: Some(s.height),
                                ..Default::default()
                            },
                        ));
                    }
                    return Err(Error::Missing(ApiError {
                        error: "TIMELOCK_NOT_ARCHIVED_YET".into(),
                        status: Some("awaiting_extraction".into()),
                        unlock_unix_secs: Some(t),
                        bft_timestamp_unix_ms: Some(s.last_block_timestamp_ms),
                        finalized_height: Some(s.height),
                        ..Default::default()
                    }));
                }
                _ => return Err(Error::Unavailable),
            }
        }

        let mut anchor = None;
        let (height, kind) = match key.target {
            Target::Latest => {
                let mut height = tip.height;
                if height == 0 {
                    height = state
                        .lock()
                        .unwrap()
                        .last_storage_commit()
                        .ok_or(Error::Unavailable)?
                        .height;
                }
                (height, "latest")
            }
            Target::Height(height) => {
                if height > tip.height
                    && state
                        .lock()
                        .unwrap()
                        .last_storage_commit()
                        .is_none_or(|s| s.height < height)
                {
                    return Err(Error::Missing(ApiError::new("finalized block not found")));
                }
                (height, "height")
            }
            target => {
                let k = match target {
                    Target::Round(r) => beacon_round_state_key(r),
                    Target::Timestamp(d) => tsa_digest_state_key(&d),
                    _ => unreachable!(),
                };
                let local = state.lock().unwrap().beacon_entry(&k);
                let entry = if local.is_some() {
                    local
                } else {
                    query_archive_blocking(archive, |tx| ArchiveRequest::ReadBeacon(k, tx))
                        .ok_or(Error::Unavailable)?
                };
                match (target, entry) {
                    (
                        Target::Round(r),
                        Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: b }),
                    ) if b.round == r => (b.resolved_height, "round"),
                    (
                        Target::Timestamp(d),
                        Some(BeaconNamespaceEntry::TimestampAnchor {
                            timestamp_anchor: a,
                        }),
                    ) if d == *a.digest => {
                        let height = a.anchored_height;
                        anchor = Some(a);
                        (height, "timestamp")
                    }
                    (Target::Round(_), None) => {
                        return Err(Error::Missing(ApiError::new("strong beacon round not found")))
                    }
                    (Target::Timestamp(_), None) => {
                        return Err(Error::Missing(ApiError::new("timestamp digest not anchored")))
                    }
                    _ => return Err(Error::Unavailable),
                }
            }
        };

        let (hdr, auth, info) = simplex_proof_parts(
            state,
            archive,
            height,
            key.landmark,
            key.omit_pks,
            true,
            key.target == Target::Latest,
        )
        .ok_or(Error::Unavailable)?;
        if hdr.height != height
            || (key.target == Target::Latest
                && tip.height > 0
                && hdr.height == tip.height
                && *hdr.header_hash != tip.header_hash)
        {
            return Err(Error::Unavailable);
        }
        if let Target::Round(round) = key.target {
            if hdr
                .settled_strong_beacon
                .as_ref()
                .is_none_or(|b| b.round != round)
            {
                return Err(Error::Unavailable);
            }
        }
        if let Some(a) = anchor {
            let (ord, entry, path) = self
                .path(info.simplex_block, &hdr, &a)
                .ok_or(Error::Unavailable)?;
            let (tx_entry, sysop_entry) = match entry {
                Leaf::Tx(t) => (Some(t), None),
                Leaf::Op(op) => (None, Some(op)),
            };
            let env = TimestampTokenEnvelope::Simplex(SimplexTsaProofCbor {
                version: 1,
                digest: a.digest,
                submitter: a.submitter,
                target_header: hdr,
                tx_ordinal: ord,
                tx_entry,
                sysop_entry,
                tx_inclusion_proof: path.into(),
                auth,
            });
            return fmt
                .encode(&env)
                .map(|bytes| (bytes, height))
                .map_err(|_| Error::Unavailable);
        }

        let env = BeaconProofEnvelope::Simplex(SimplexBeaconProofCbor {
            version: 1,
            beacon_kind: kind.into(),
            target_header: hdr,
            auth,
        });
        fmt.encode(&env)
            .map(|bytes| (bytes, height))
            .map_err(|_| Error::Unavailable)
    }

    fn path(
        &self,
        mut block: crate::consensus_node::SimplexBlock,
        hdr: &SimplexHeader,
        a: &TimestampAnchorRecord,
    ) -> Option<(u32, Leaf, Vec<u8>)> {
        if a.timestamp_unix_ms != hdr.timestamp_unix_ms || a.anchored_height != hdr.height {
            return None;
        }
        if block.canonical_txs.is_empty() {
            block.canonical_txs = block.txs.iter().map(|tx| tx.split_witness().0).collect();
        }
        if block.canonical_sys_ops.is_empty() {
            block.canonical_sys_ops = block
                .system_ops
                .iter()
                .map(|op| op.split_witness().0)
                .collect();
        }
        let txs = &block.canonical_txs;
        let ops = &block.canonical_sys_ops;
        let tx_matches = |t: &CanonicalTxEntry| {
            t.sender == a.submitter
                && t.chain_id == hdr.chain_id
                && matches!(&t.payload, CanonicalTxPayload::Standard {
                payload: SystemPrimitivePayload::AnchorTimestampDigest { digest }
            } if *digest == a.digest)
        };
        let op_matches = |o: &CanonicalSysOpEntry| {
            matches!(o, CanonicalSysOpEntry::Standard {
            op: SystemOp::AnchorTimestampDigest { digest, height, timestamp_unix_ms, owner }
        } if *digest == a.digest && *owner == a.submitter && *height == hdr.height && *timestamp_unix_ms == hdr.timestamp_unix_ms)
        };
        let source = a
            .source
            .filter(|src| match *src {
                TimestampSource::Tx { ordinal } => {
                    txs.get(ordinal as usize).is_some_and(tx_matches)
                }
                TimestampSource::SysOp { ordinal } => {
                    ops.get(ordinal as usize).is_some_and(op_matches)
                }
            })
            .or_else(|| {
                txs.iter()
                    .position(tx_matches)
                    .map(|i| TimestampSource::Tx { ordinal: i as u32 })
            })
            .or_else(|| {
                ops.iter()
                    .position(op_matches)
                    .map(|i| TimestampSource::SysOp { ordinal: i as u32 })
            })?;
        let (ordinal, leaf, root, len) = match source {
            TimestampSource::Tx { ordinal } if txs.len() == hdr.tx_count as usize => (
                ordinal,
                Leaf::Tx(txs[ordinal as usize].clone()),
                *hdr.tx_subtree_root,
                txs.len(),
            ),
            TimestampSource::SysOp { ordinal } if ops.len() == hdr.system_op_count as usize => (
                ordinal,
                Leaf::Op(ops[ordinal as usize].clone()),
                *hdr.system_ops_subtree_root,
                ops.len(),
            ),
            _ => return None,
        };
        let mut cached = self.tsa_tree.lock().unwrap();
        if cached
            .as_ref()
            .is_none_or(|t| t.root != root || t.levels[0].len() != len)
        {
            let leaves = match source {
                TimestampSource::Tx { .. } => txs.iter().map(CanonicalTxEntry::leaf_hash).collect(),
                TimestampSource::SysOp { .. } => {
                    ops.iter().map(CanonicalSysOpEntry::leaf_hash).collect()
                }
            };
            *cached = Some(ProofTree::new(root, leaves)?);
        }
        let tree = cached.as_ref()?;
        let hash = match &leaf {
            Leaf::Tx(t) => t.leaf_hash(),
            Leaf::Op(op) => op.leaf_hash(),
        };
        if tree.levels[0][ordinal as usize] != hash {
            return None;
        }
        Some((ordinal, leaf, tree.path(ordinal as usize)))
    }
}

enum Leaf {
    Tx(CanonicalTxEntry),
    Op(CanonicalSysOpEntry),
}

// One bounded subtree for different anchors and proof formats in the same block.
// An odd rightmost node is promoted unchanged, as required by RFC 9162.
struct ProofTree {
    root: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
}

impl ProofTree {
    fn new(root: [u8; 32], leaves: Vec<[u8; 32]>) -> Option<Self> {
        if leaves.is_empty() || leaves.len() > 8192 {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.last()?.len() > 1 {
            let next = levels
                .last()?
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => mtc_node_hash(left, right),
                    _ => pair[0],
                })
                .collect();
            levels.push(next);
        }
        (levels.last()?[0] == root).then_some(Self { root, levels })
    }

    fn path(&self, mut pos: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32 * (self.levels.len() - 1));
        for level in &self.levels {
            if let Some(sibling) = level.get(pos ^ 1) {
                bytes.extend_from_slice(sibling);
            }
            pos /= 2;
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tip_cache_single_flight_retries_errors_and_isolates_new_heads() {
        let tip = |h| TipBeaconBundleCache {
            height: h,
            header_hash: [h as u8; 32],
            legacy_key: [0; 32],
            known_masters: Default::default(),
            replies: Default::default(),
            building: Default::default(),
        };
        let heads = RwLock::new(Arc::new(tip(1)));
        let previous = heads.read().unwrap().clone();
        assert!(previous
            .get_or_build(true, || Err(Error::Unavailable))
            .is_err());
        // A storage proof for another height is served but never pinned to this tip.
        let lagging = previous
            .get_or_build(false, || Ok((Arc::from([0]), 0)))
            .ok()
            .unwrap();
        assert_eq!(&*lagging, &[0]);
        assert!(previous.replies[0].get().is_none());
        let builds = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let bytes = previous
                        .get_or_build(true, || {
                            builds.fetch_add(1, Ordering::Relaxed);
                            Ok((Arc::from([1]), 1))
                        })
                        .ok()
                        .unwrap();
                    assert_eq!(&*bytes, &[1]);
                });
            }
        });
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            let hit = heads
                .read()
                .unwrap()
                .clone()
                .get_or_build(true, || panic!("rebuilt cached proof"))
                .ok()
                .unwrap();
            std::hint::black_box(hit);
        }
        eprintln!("tip cache average lookup {:?}", start.elapsed() / 10_000);
        *heads.write().unwrap() = Arc::new(tip(2));
        assert!(heads.read().unwrap().replies[1].get().is_none());
        assert!(previous.replies[0].get().is_none());
    }

    #[test]
    fn proof_cache_preserves_lru_and_separates_representations() {
        let mut cache = History::default();
        let base = Key {
            target: Target::Height(8),
            cbor: true,
            landmark: None,
            omit_pks: false,
        };
        let json = Key {
            cbor: false,
            ..base
        };
        let omitted = Key {
            omit_pks: true,
            ..base
        };
        let known = Key {
            landmark: Some(8),
            ..base
        };
        let bytes: Bytes = vec![7; HISTORY_LIMIT / 3 - 512].into();
        cache.insert(base, bytes.clone());
        cache.insert(json, bytes.clone());
        cache.insert(omitted, bytes.clone());
        assert!(Arc::ptr_eq(&cache.get(base).unwrap(), &bytes));
        cache.insert(known, bytes);
        assert!(cache.get(json).is_none());
        assert!(cache.used <= HISTORY_LIMIT);
        assert_eq!(cache.order.len(), 3);
    }

    #[test]
    fn tsa_paths_match_rfc9162_for_uneven_trees() {
        for n in 1..=23 {
            let leaves: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
            let root = rta_core::mtc_plants::mth_from_leaf_hashes(&leaves);
            let tree = ProofTree::new(root, leaves.clone()).unwrap();
            for i in 0..n {
                let expected =
                    rta_core::mtc_plants::build_subtree_inclusion_proof_from_leaf_hashes(
                        &leaves, 0, n as u64, i as u64,
                    )
                    .unwrap();
                assert_eq!(tree.path(i), expected);
            }
        }
    }
}
