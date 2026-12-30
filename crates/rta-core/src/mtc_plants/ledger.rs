//! Dual-Track MTC Certificate Registry Ledger & Zero-Clone Incremental Overlays (`W4.1` + `W4.2`).
//!
//! Replaces `SparseMerklePkiTree` (`smt_ct.rs`) and legacy `"QTCT"` `mtc_cqrp.rs` with:
//! 1. **`CertRegistryLedger`**: Authoritative certificate lifecycle registry (`PendingIssuance`,
//!    `CanceledIssuance`, `Active`, `Revoked`) maintaining **`O(1)` `active_count` and
//!    `revoked_count` counters** alongside the dual-track height-8 `C2SP mtc-tlog@v0.2.0`
//!    [`MtcDualTrackTiledStore`]. Its `root()` commits directly to the unified 32-byte
//!    `ct_mmb_root` (`RTA-MTC-DUAL-TRACK-ROOT-V3|`).
//! 2. **Zero-Clone Copy-on-Write Block Staging Overlays** ([`OverlayMap`], [`OverlaySet`],
//!    [`CertRegistryOverlay`], [`RewardLedgerOverlay`]): Eliminates every per-block full-table
//!    `.clone()` in `Chain::execute_tx_block_stage123`.

use crate::mtc_plants::tiled_log::{MtcDualTrackFrontier, MtcDualTrackTiledStore};
use crate::mtc_plants::{MtcCaTrack, MtcLogEntry, RTA_DEFAULT_PEN};
use crate::rewards::StakingRewardLedger;
use crate::state_tree::TrackedMap;
use cbor2::Cbor;
use core::borrow::Borrow;
use core::cmp::Ordering;
use core::iter::Peekable;
use core::ops::Index;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{btree_map, BTreeMap, BTreeSet};

pub type Hash256 = [u8; 32];
pub type Bytes32 = ByteArray<32>;

/// Chrome CQRP / CA/B BR short-lived certificate window in 2-second consensus slots (`7 days = 302,400` slots).
pub const CHROME_CQRP_SHORTLIVED_BLOCKS: u64 = (7 * 86_400) / 2;

/// Default end-entity certificate lifetime in 2-second consensus slots (`90 days = 3,888,000` slots).
pub const DEFAULT_LEAF_VALIDITY_BLOCKS: u64 = (90 * 86_400) / 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum CertLifecycleStatus {
    PendingIssuance {
        #[cbor(key = 2)]
        call_id: u64,
    },
    /// A terminal registration, never an issued certificate or a CRL entry.
    CanceledIssuance {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 1)]
        reason_code: u8,
    },
    Active,
    Revoked {
        #[cbor(key = 1)]
        reason_code: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CtCertRecord {
    #[cbor(key = 1)]
    pub serial_bytes: ByteBuf,
    #[cbor(key = 2)]
    pub subject_dn: String,
    #[cbor(key = 3)]
    pub spki_sha256: Bytes32,
    #[cbor(key = 4)]
    pub logged_at_height: u64,
    #[cbor(key = 5)]
    pub updated_at_height: u64,
    /// Protocol-committed expiry block height (bound into `leaf_hash()`).
    #[cbor(key = 6)]
    pub expires_at_height: u64,
    #[cbor(key = 7)]
    pub status: CertLifecycleStatus,
    /// Protocol-committed physical BFT wall-clock expiry timestamp in UTC seconds (`V06`).
    /// When non-zero, `authorize_tkd_verified_domain_extraction_at_time` checks physical UTC
    /// time (`current_unix_secs <= expires_at_unix_secs`) instead of block height!
    #[cbor(key = 8)]
    #[serde(default)]
    pub expires_at_unix_secs: u64,
}

impl CtCertRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        assert!(
            self.serial_bytes.len() <= u8::MAX as usize,
            "certificate serial length exceeds 255 bytes"
        );
        let subj = self.subject_dn.as_bytes();
        assert!(
            subj.len() <= u16::MAX as usize,
            "subject_dn length exceeds 65535 bytes"
        );
        let mut out = Vec::with_capacity(144);
        out.extend_from_slice(b"RTA-CT-LEAF-V3|");
        out.push(self.serial_bytes.len() as u8);
        out.extend_from_slice(&self.serial_bytes);
        out.extend_from_slice(&(subj.len() as u16).to_be_bytes());
        out.extend_from_slice(subj);
        out.extend_from_slice(&*self.spki_sha256);
        out.extend_from_slice(&self.logged_at_height.to_be_bytes());
        out.extend_from_slice(&self.updated_at_height.to_be_bytes());
        out.extend_from_slice(&self.expires_at_height.to_be_bytes());
        match self.status {
            CertLifecycleStatus::PendingIssuance { call_id } => {
                out.push(0x03);
                out.extend_from_slice(&call_id.to_be_bytes());
            }
            CertLifecycleStatus::CanceledIssuance {
                call_id,
                reason_code,
            } => {
                out.push(0x04);
                out.extend_from_slice(&call_id.to_be_bytes());
                out.push(reason_code);
            }
            CertLifecycleStatus::Active => {
                out.push(0x01);
                out.push(0x00);
            }
            CertLifecycleStatus::Revoked { reason_code } => {
                out.push(0x02);
                out.push(reason_code);
            }
        }
        if self.expires_at_unix_secs > 0 {
            out.extend_from_slice(&self.expires_at_unix_secs.to_be_bytes());
        }
        out
    }

    pub fn leaf_hash(&self) -> Hash256 {
        let mut h = Sha3_256::new();
        h.update([0x00]);
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

/// Deterministic 32-byte primary key for `StateDb` `CERT` namespace & `CertRegistryLedger`.
pub fn cert_smt_key(issuer_ski: &[u8; 20], serial_bytes: &[u8]) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(b"RTA-SMT-KEY-V1|");
    h.update(issuer_ski);
    h.update(serial_bytes);
    h.finalize().into()
}

/// Canonical RFC 8949 CBOR snapshot of [`CertRegistryLedger`] (zero `*_hex` fields).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CertRegistrySnapshot {
    #[cbor(key = 1)]
    pub block_height: u64,
    #[cbor(key = 2)]
    pub expected_root: Bytes32,
    #[cbor(key = 3)]
    pub records: Vec<(Bytes32, CtCertRecord)>,
    #[cbor(key = 4)]
    #[serde(default)]
    pub revocation_dates: Vec<(Bytes32, String)>,
    /// Ordered `(track_u8, mtc_log_entry_tls_bytes)` across Track A (`1`) and Track B (`2`).
    #[cbor(key = 5)]
    #[serde(default)]
    pub mtc_entries: Vec<(u8, ByteBuf)>,
    /// Full portable multi-generation dual-track MTC store snapshot (landmarks, checkpoints,
    /// historical rotated logs, and retired serial ranges; `M05`, `S05`).
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtc_store_state: Option<ByteBuf>,
}

/// Dual-Track IETF PLANTS MTC & X.509 Certificate Lifecycle Registry with `O(1)` statistics.
#[derive(Clone, Debug)]
pub struct CertRegistryLedger {
    pub block_height: u64,
    pub records: TrackedMap<Hash256, CtCertRecord>,
    pub revocation_dates: TrackedMap<Hash256, String>,
    active_count: u64,
    revoked_count: u64,
    pub mtc_logs: MtcDualTrackTiledStore,
    crl_cache: CrlCache,
}

// Derived data only. Independent clones and restored ledgers start cold.
// Cache the current version and at most one frozen order per issuer.
#[derive(Default, Debug)]
struct CrlCache {
    versions: std::sync::Mutex<BTreeMap<[u8; 20], crate::threshold::Id>>,
    frozen:
        std::sync::Mutex<BTreeMap<[u8; 20], (u64, crate::orders::CrlOrder, std::sync::Arc<[u8]>)>>,
}
impl Clone for CrlCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for CertRegistryLedger {
    fn eq(&self, other: &Self) -> bool {
        self.block_height == other.block_height
            && self.active_count == other.active_count
            && self.revoked_count == other.revoked_count
            && self.records == other.records
            && self.revocation_dates == other.revocation_dates
            && self.root() == other.root()
    }
}

impl Eq for CertRegistryLedger {}

impl Default for CertRegistryLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl CertRegistryLedger {
    pub fn new() -> Self {
        Self::with_pen(RTA_DEFAULT_PEN)
    }

    pub fn with_pen(pen: u64) -> Self {
        Self {
            block_height: 0,
            records: TrackedMap::default(),
            revocation_dates: TrackedMap::default(),
            active_count: 0,
            revoked_count: 0,
            mtc_logs: MtcDualTrackTiledStore::new_in_memory(pen),
            crl_cache: CrlCache::default(),
        }
    }

    /// `O(1)` count of currently `Active` certificates.
    #[inline]
    pub const fn active_count(&self) -> u64 {
        self.active_count
    }

    /// `O(1)` count of `Revoked` certificates (excluding `CanceledIssuance` reservations).
    #[inline]
    pub const fn revoked_count(&self) -> u64 {
        self.revoked_count
    }

    #[inline]
    pub(crate) fn sync_counts_to(&mut self, active: u64, revoked: u64) {
        if self.revoked_count != revoked {
            self.crl_cache = CrlCache::default();
        }
        self.active_count = active;
        self.revoked_count = revoked;
    }

    /// Unified 32-byte `ct_mmb_root` committing the dual-track `C2SP mtc-tlog` tree heads.
    #[inline]
    pub fn root(&self) -> Hash256 {
        self.mtc_logs.ct_commitment_root()
    }

    /// Compact `Copy` (`3,104 B`) speculative dual-track peak frontier.
    #[inline]
    pub fn frontier(&self) -> MtcDualTrackFrontier {
        self.mtc_logs.frontier()
    }

    fn adjust_counts_for_transition(
        active_count: &mut u64,
        revoked_count: &mut u64,
        old_status: Option<CertLifecycleStatus>,
        new_status: CertLifecycleStatus,
    ) {
        match old_status {
            Some(CertLifecycleStatus::Active) => {
                *active_count = active_count.saturating_sub(1);
            }
            Some(CertLifecycleStatus::Revoked { .. }) => {
                *revoked_count = revoked_count.saturating_sub(1);
            }
            _ => {}
        }
        match new_status {
            CertLifecycleStatus::Active => {
                *active_count = active_count.saturating_add(1);
            }
            CertLifecycleStatus::Revoked { .. } => {
                *revoked_count = revoked_count.saturating_add(1);
            }
            _ => {}
        }
    }

    pub fn upsert_record(&mut self, key: Hash256, record: CtCertRecord, new_height: u64) -> Hash256 {
        self.block_height = new_height;
        let new_status = record.status;
        let old = self.records.insert(key, record).map(|r| r.status);
        if matches!(old, Some(CertLifecycleStatus::Revoked { .. }))
            || matches!(new_status, CertLifecycleStatus::Revoked { .. })
        {
            self.crl_cache = CrlCache::default();
        }
        Self::adjust_counts_for_transition(
            &mut self.active_count,
            &mut self.revoked_count,
            old,
            new_status,
        );
        self.root()
    }

    /// Inserts or updates a certificate record while strictly preventing any revoked or canceled
    /// entry from transitioning back to `Active`.
    pub fn try_upsert_record(
        &mut self,
        key: Hash256,
        record: CtCertRecord,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if matches!(
            self.records.get(&key).map(|r| &r.status),
            Some(
                CertLifecycleStatus::Revoked { .. } | CertLifecycleStatus::CanceledIssuance { .. }
            )
        ) {
            return Err("CERT_RECORD_ALREADY_REVOKED: cannot overwrite a revoked certificate record");
        }
        Ok(self.upsert_record(key, record, new_height))
    }

    /// Appends one validated IETF PLANTS `MtcLogEntry` to `track`'s current active log, returning
    /// `(log_number, index, serial_u64)`.
    pub fn append_mtc_entry(
        &mut self,
        track: MtcCaTrack,
        entry: &MtcLogEntry,
        new_height: u64,
    ) -> Result<(u16, u64, u64), String> {
        self.block_height = new_height;
        let (log_no, first_idx, serials) = self
            .mtc_logs
            .append_to_current_log(track, std::slice::from_ref(entry))?;
        Ok((log_no, first_idx, serials[0]))
    }

    /// Appends a pre-validated `MTCLogEntry` wire payload without double-decoding or re-encoding (`P5`).
    pub fn append_prevalidated_mtc_wire(
        &mut self,
        track: MtcCaTrack,
        entry_wire: &[u8],
        entry_not_after_unix: u64,
        new_height: u64,
    ) -> Result<(u16, u64, u64), String> {
        self.block_height = new_height;
        self.mtc_logs.append_prevalidated_wire_to_current_log(
            track,
            entry_wire,
            entry_not_after_unix,
        )
    }

    /// Revokes a subscriber certificate record using CA/B BR §7.2.2 subscriber reason codes
    /// (`{0, 1, 3, 4, 5, 9}`).
    pub fn revoke_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_REVOCATION_REASON: allowed reasonCodes are 0, 1, 3, 4, 5, 9");
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    /// Revokes a CA certificate record (`{0, 1, 2, 3, 4, 5, 9, 10}`).
    pub fn revoke_ca_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        const CA_REVOCATION_REASONS: [u8; 8] = [0, 1, 2, 3, 4, 5, 9, 10];
        if !CA_REVOCATION_REASONS.contains(&reason_code) {
            return Err(
                "INVALID_CA_REVOCATION_REASON: allowed CA reasonCodes are 0, 1, 2, 3, 4, 5, 9, 10",
            );
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    fn revoke_record_unchecked_reason(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if crate::time_util::parse_x509_time(revocation_utc).is_none() {
            return Err("INVALID_REVOCATION_TIME: expected an RFC 5280 UTCTime/GeneralizedTime");
        }
        let mut rec = self
            .records
            .get(key)
            .cloned()
            .ok_or("certificate not found in CertRegistryLedger")?;
        rec.status = match rec.status {
            CertLifecycleStatus::PendingIssuance { call_id } => {
                if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
                    return Err("invalid cancellation reason");
                }
                CertLifecycleStatus::CanceledIssuance {
                    call_id,
                    reason_code,
                }
            }
            CertLifecycleStatus::Active => {
                self.revocation_dates
                    .insert(*key, revocation_utc.to_string());
                CertLifecycleStatus::Revoked { reason_code }
            }
            _ => return Err("certificate is already revoked or canceled"),
        };
        rec.updated_at_height = new_height;
        Ok(self.upsert_record(*key, rec, new_height))
    }

    /// Exports a deduplicated `CertRegistrySnapshot` without duplicating `mtc_entries` alongside
    /// `mtc_store_state`, and emits an `O(1)` `< 1 KiB` disk-anchor reference when `mtc_logs` is
    /// disk-backed (`MT-01`, `MT-02`).
    pub fn try_to_snapshot(&self) -> Result<CertRegistrySnapshot, String> {
        let store_bytes = if self.mtc_logs.is_frontier_only() {
            self.mtc_logs.to_frontier_only_bytes()?
        } else if self.mtc_logs.is_disk_backed() {
            self.mtc_logs.to_disk_anchor_bytes()?
        } else {
            self.mtc_logs.to_portable_snapshot_bytes()?
        };
        Ok(CertRegistrySnapshot {
            block_height: self.block_height,
            expected_root: ByteArray::new(self.root()),
            records: self
                .records
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
            revocation_dates: self
                .revocation_dates
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
            mtc_entries: Vec::new(),
            mtc_store_state: Some(ByteBuf::from(store_bytes)),
        })
    }

    pub fn to_snapshot(&self) -> CertRegistrySnapshot {
        self.try_to_snapshot()
            .expect("CertRegistryLedger::try_to_snapshot failed")
    }

    pub fn from_snapshot(snap: CertRegistrySnapshot) -> Result<Self, String> {
        Self::from_snapshot_with_mtc_dir(snap, None)
    }

    pub fn from_snapshot_with_mtc_dir(
        snap: CertRegistrySnapshot,
        mtc_dir: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let mut ledger = Self::new();
        for (k, rec) in snap.records {
            let key = k.into_array();
            if ledger.records.contains_key(&key) {
                return Err("duplicate certificate key in CertRegistrySnapshot".into());
            }
            ledger.upsert_record(key, rec, snap.block_height);
        }
        for (k, dt) in snap.revocation_dates {
            let key = k.into_array();
            if !matches!(
                ledger.records.get(&key).map(|r| r.status),
                Some(CertLifecycleStatus::Revoked { .. })
            ) {
                return Err("revocation_dates references non-revoked certificate record".into());
            }
            if crate::time_util::parse_x509_time(&dt).is_none() {
                return Err("invalid RFC 5280 revocationDate in CertRegistrySnapshot".into());
            }
            ledger.revocation_dates.insert(key, dt);
        }
        if let Some(ref store_bytes) = snap.mtc_store_state {
            if let Some(fo_store) =
                MtcDualTrackTiledStore::from_frontier_only_bytes(store_bytes)?
            {
                ledger.mtc_logs = fo_store;
            } else if let Some(ref dir) = mtc_dir {
                if let Some(disk_store) =
                    MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(dir.clone(), store_bytes)?
                {
                    ledger.mtc_logs = disk_store;
                } else {
                    ledger.mtc_logs =
                        MtcDualTrackTiledStore::from_portable_snapshot_bytes(store_bytes)?;
                }
            } else {
                ledger.mtc_logs =
                    MtcDualTrackTiledStore::from_portable_snapshot_bytes(store_bytes)?;
            }
        } else {
            for (track_tag, entry_bytes) in snap.mtc_entries {
                let track = match track_tag {
                    1 => MtcCaTrack::TrackAPublicWebPki,
                    2 => MtcCaTrack::TrackBSovereignAgent,
                    other => {
                        return Err(format!(
                            "invalid MtcCaTrack tag {other} in CertRegistrySnapshot"
                        ))
                    }
                };
                let entry = MtcLogEntry::decode(&entry_bytes)?;
                ledger.append_mtc_entry(track, &entry, snap.block_height)?;
            }
        }
        ledger.block_height = snap.block_height;
        if ledger.root() != *snap.expected_root {
            return Err("CertRegistrySnapshot root mismatch (tampered MTC log entries)".into());
        }
        Ok(ledger)
    }
}

// ============================================================================
// Zero-Clone Copy-on-Write Overlays (`W4.1`)
// ============================================================================

/// Read-only certificate registry view implemented for both [`CertRegistryLedger`] and
/// [`CertRegistryOverlay`] so `CrlOrder` and `supersede_identity_record_key` operate zero-clone.
pub trait CertRegistryRead {
    fn cert_get(&self, key: &Hash256) -> Option<&CtCertRecord>;
    fn cert_revocation_dates_for_each(&self, f: impl FnMut(&Hash256, &str) -> Result<(), String>) -> Result<(), String>;
}

/// Mutable certificate registry view implemented for both [`CertRegistryLedger`] and
/// [`CertRegistryOverlay`].
pub trait CertRegistryWrite: CertRegistryRead {
    fn cert_revoke_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str>;
}

impl CertRegistryRead for CertRegistryLedger {
    #[inline]
    fn cert_get(&self, key: &Hash256) -> Option<&CtCertRecord> {
        self.records.get(key)
    }

    fn cert_revocation_dates_for_each(
        &self,
        mut f: impl FnMut(&Hash256, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        for (k, v) in &self.revocation_dates {
            f(k, v)?;
        }
        Ok(())
    }
}

impl CertRegistryWrite for CertRegistryLedger {
    #[inline]
    fn cert_revoke_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        self.revoke_certificate_at(key, reason_code, revocation_utc, new_height)
    }
}

/// Read-only map abstraction implemented for both `BTreeMap<K, V>` and [`OverlayMap<'_, K, V>`].
pub trait MapRead<K: Ord, V> {
    fn map_get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized;

    fn map_contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.map_get(key).is_some()
    }
}

impl<K: Ord, V> MapRead<K, V> for BTreeMap<K, V> {
    #[inline]
    fn map_get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.get(key)
    }
}

/// Mutable map abstraction implemented for both `BTreeMap<K, V>` and [`OverlayMap<'_, K, V>`].
pub trait MapWrite<K: Ord + Clone, V: Clone>: MapRead<K, V> {
    fn map_get_mut(&mut self, key: &K) -> Option<&mut V>;
    fn map_insert(&mut self, key: K, val: V) -> Option<V>;
    fn map_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized;
}

impl<K: Ord + Clone, V: Clone> MapWrite<K, V> for BTreeMap<K, V> {
    #[inline]
    fn map_get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.get_mut(key)
    }

    #[inline]
    fn map_insert(&mut self, key: K, val: V) -> Option<V> {
        self.insert(key, val)
    }

    #[inline]
    fn map_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        self.remove(key)
    }
}

impl<K: Ord + Clone, V> MapRead<K, V> for TrackedMap<K, V> {
    #[inline]
    fn map_get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.get(key)
    }
}

impl<K: Ord + Clone, V: Clone> MapWrite<K, V> for TrackedMap<K, V> {
    #[inline]
    fn map_get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.get_mut(key)
    }

    #[inline]
    fn map_insert(&mut self, key: K, val: V) -> Option<V> {
        self.insert(key, val)
    }

    #[inline]
    fn map_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        self.remove(key)
    }
}

/// Three-state per-transaction savepoint for [`OverlayMap`] (`RFC-004` §5.1).
///
/// Records `prev_len` and the pre-transaction state of each key on its **first** write within
/// the active savepoint:
/// - `None`: key was absent from `self.writes` before the savepoint (unmodified pass-through to `base`);
/// - `Some(Some(old_v))`: `self.writes` already held an updated/inserted value `old_v`;
/// - `Some(None)`: `self.writes` already held a deletion tombstone `None`.
#[derive(Clone, Debug)]
pub struct MapSavepoint<K, V> {
    prev_len: usize,
    recorded: BTreeSet<K>,
    undo: Vec<(K, Option<Option<V>>)>,
}

impl<K, V> Default for MapSavepoint<K, V> {
    fn default() -> Self {
        Self {
            prev_len: 0,
            recorded: BTreeSet::new(),
            undo: Vec::new(),
        }
    }
}

/// Copy-on-Write write-set overlay over an immutable `&'a BTreeMap<K, V>`.
///
/// Pre-loaded key subset view built from `BoundedRowCache` + QMDB batch reads prior to block
/// execution (`Task 5.1` & `Task 5.2`).
///
/// Every key in `entries` is explicitly bound to `Some(V)` (present) or `None` (absent in QMDB).
/// When `strict_audit` is enabled, accessing any key omitted from `entries` records the missed
/// key (and panics when `panic_on_miss` is true) so static + indirect key extraction is provably
/// 100% complete across all transaction families.
#[derive(Debug)]
pub struct PrefetchedBacking<K, V> {
    entries: BTreeMap<K, Option<V>>,
    total_len: usize,
    strict_audit: bool,
    explicit_paged_audit: bool,
    panic_on_miss: bool,
    missed_count: std::sync::atomic::AtomicUsize,
    missed_keys: std::sync::Mutex<Vec<K>>,
}

impl<K: Clone, V: Clone> Clone for PrefetchedBacking<K, V> {
    fn clone(&self) -> Self {
        let missed = self
            .missed_keys
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Self {
            entries: self.entries.clone(),
            total_len: self.total_len,
            strict_audit: self.strict_audit,
            explicit_paged_audit: self.explicit_paged_audit,
            panic_on_miss: self.panic_on_miss,
            missed_count: std::sync::atomic::AtomicUsize::new(
                self.missed_count.load(std::sync::atomic::Ordering::Relaxed),
            ),
            missed_keys: std::sync::Mutex::new(missed),
        }
    }
}

impl<K: Ord, V> Default for PrefetchedBacking<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            total_len: 0,
            strict_audit: false,
            explicit_paged_audit: false,
            panic_on_miss: false,
            missed_count: std::sync::atomic::AtomicUsize::new(0),
            missed_keys: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl<K: Ord + Clone + core::fmt::Debug, V> PrefetchedBacking<K, V> {
    pub fn new(
        entries: BTreeMap<K, Option<V>>,
        total_len: usize,
        strict_audit: bool,
        panic_on_miss: bool,
    ) -> Self {
        Self {
            entries,
            total_len,
            strict_audit,
            explicit_paged_audit: strict_audit,
            panic_on_miss,
            missed_count: std::sync::atomic::AtomicUsize::new(0),
            missed_keys: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Creates a hybrid backing whose resident map is authoritative for resident-complete variants
    /// (`strict_audit = false` on generic `.get()`), while explicit paged probes via
    /// [`OverlayMap::contains_audited_paged_key`] still record misses and honor `panic_on_miss`.
    pub fn new_explicit_paged_audit(
        entries: BTreeMap<K, Option<V>>,
        total_len: usize,
        explicit_paged_audit: bool,
        panic_on_miss: bool,
    ) -> Self {
        Self {
            entries,
            total_len,
            strict_audit: false,
            explicit_paged_audit,
            panic_on_miss,
            missed_count: std::sync::atomic::AtomicUsize::new(0),
            missed_keys: std::sync::Mutex::new(Vec::new()),
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn prefetched_key_count(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn remove_entry_for_test(&mut self, key: &K) {
        self.entries.remove(key);
    }

    /// Distinguish a verified absence from a key outside the prefetch plan.
    pub fn fetched_value(&self, key: &K) -> Option<Option<&V>> {
        self.entries.get(key).map(Option::as_ref)
    }

    #[inline]
    pub fn missed_count(&self) -> usize {
        self.missed_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn missed_keys(&self) -> Vec<K> {
        self.missed_keys
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + core::fmt::Debug + ?Sized,
    {
        match self.entries.get(key) {
            Some(opt) => opt.as_ref(),
            None => {
                if self.strict_audit {
                    self.missed_count
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(mut guard) = self.missed_keys.lock() {
                        let owned = key.to_owned();
                        if !guard.contains(&owned) {
                            guard.push(owned);
                        }
                    }
                    assert!(
                        !self.panic_on_miss,
                        "PREFETCH_KEY_MISS: unprefetched key accessed during OverlayMap execution: {:?}",
                        key
                    );
                }
                None
            }
        }
    }

    #[inline]
    pub fn get_borrowed<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match self.entries.get(key) {
            Some(opt) => opt.as_ref(),
            None => {
                if self.strict_audit {
                    self.missed_count
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    assert!(
                        !self.panic_on_miss,
                        "PREFETCH_KEY_MISS: unprefetched borrowed key accessed during OverlayMap execution"
                    );
                }
                None
            }
        }
    }
}

#[derive(Clone, Debug)]
enum OverlayBacking<'a, K, V> {
    Full(&'a BTreeMap<K, V>),
    Prefetched(&'a PrefetchedBacking<K, V>),
    ResidentAndPrefetched {
        resident: &'a BTreeMap<K, V>,
        paged: &'a PrefetchedBacking<K, V>,
    },
}

impl<'a, K: Ord + Clone, V> OverlayBacking<'a, K, V> {
    #[inline]
    fn get_exact(&self, key: &K) -> Option<&'a V> {
        match self {
            Self::Full(m) => m.get(key),
            Self::ResidentAndPrefetched { resident, paged } => {
                if let Some(v) = resident.get(key) {
                    return Some(v);
                }
                match paged.entries.get(key) {
                    Some(opt) => opt.as_ref(),
                    None => {
                        if paged.strict_audit {
                            paged
                                .missed_count
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Ok(mut guard) = paged.missed_keys.lock() {
                                if !guard.contains(key) {
                                    guard.push(key.clone());
                                }
                            }
                            assert!(
                                !paged.panic_on_miss,
                                "PREFETCH_KEY_MISS: unprefetched key accessed during OverlayMap execution"
                            );
                        }
                        None
                    }
                }
            }
            Self::Prefetched(p) => match p.entries.get(key) {
                Some(opt) => opt.as_ref(),
                None => {
                    if p.strict_audit {
                        p.missed_count
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Ok(mut guard) = p.missed_keys.lock() {
                            if !guard.contains(key) {
                                guard.push(key.clone());
                            }
                        }
                        assert!(
                            !p.panic_on_miss,
                            "PREFETCH_KEY_MISS: unprefetched key accessed during OverlayMap execution"
                        );
                    }
                    None
                }
            },
        }
    }

    #[inline]
    fn get<Q>(&self, key: &Q) -> Option<&'a V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match self {
            Self::Full(m) => m.get(key),
            Self::ResidentAndPrefetched { resident, paged } => {
                if let Some(v) = resident.get(key) {
                    return Some(v);
                }
                match paged.entries.get(key) {
                    Some(opt) => opt.as_ref(),
                    None => {
                        if paged.strict_audit {
                            paged
                                .missed_count
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            assert!(
                                !paged.panic_on_miss,
                                "PREFETCH_KEY_MISS: unprefetched borrowed key accessed during OverlayMap execution"
                            );
                        }
                        None
                    }
                }
            }
            Self::Prefetched(p) => match p.entries.get(key) {
                Some(opt) => opt.as_ref(),
                None => {
                    if p.strict_audit {
                        p.missed_count
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        assert!(
                            !p.panic_on_miss,
                            "PREFETCH_KEY_MISS: unprefetched borrowed key accessed during OverlayMap execution"
                        );
                    }
                    None
                }
            },
        }
    }
}

/// Setup is **`O(1)` with zero allocations**; `get_mut` clones ONLY the single touched `V` on its
/// first mutation in the block; `commit_into` applies only `writes` in `O(|writes| log N)`.
/// Supports `O(|tx_writes|)` three-state per-transaction savepoints via [`Self::begin_savepoint`],
/// [`Self::commit_savepoint`], and [`Self::rollback_savepoint`], over either an in-memory
/// `BTreeMap` or a QMDB-prefetched [`PrefetchedBacking`].
#[derive(Clone, Debug)]
pub struct OverlayMap<'a, K, V> {
    base: OverlayBacking<'a, K, V>,
    writes: BTreeMap<K, Option<V>>,
    len: usize,
    savepoint_prev_len: usize,
    savepoint_active: bool,
    savepoint_buf: Option<Box<MapSavepoint<K, V>>>,
}

impl<'a, K: Ord + Clone, V: Clone> OverlayMap<'a, K, V> {
    #[inline]
    pub fn new(base: &'a BTreeMap<K, V>) -> Self {
        Self {
            base: OverlayBacking::Full(base),
            writes: BTreeMap::new(),
            len: base.len(),
            savepoint_prev_len: 0,
            savepoint_active: false,
            savepoint_buf: None,
        }
    }

    #[inline]
    pub fn with_prefetched(base: &'a PrefetchedBacking<K, V>) -> Self {
        Self {
            base: OverlayBacking::Prefetched(base),
            writes: BTreeMap::new(),
            len: base.total_len,
            savepoint_prev_len: 0,
            savepoint_active: false,
            savepoint_buf: None,
        }
    }

    #[inline]
    pub fn with_resident_and_prefetched(
        resident: &'a BTreeMap<K, V>,
        paged: &'a PrefetchedBacking<K, V>,
    ) -> Self {
        let shared = paged
            .entries
            .iter()
            .filter(|(key, row)| row.is_some() && resident.contains_key(*key))
            .count();
        Self {
            base: OverlayBacking::ResidentAndPrefetched { resident, paged },
            writes: BTreeMap::new(),
            len: resident.len().saturating_add(paged.total_len.saturating_sub(shared)),
            savepoint_prev_len: 0,
            savepoint_active: false,
            savepoint_buf: None,
        }
    }

    /// Starts a per-transaction three-state savepoint with zero heap allocation when untouched.
    #[inline]
    pub fn begin_savepoint(&mut self) {
        self.savepoint_prev_len = self.len;
        if let Some(ref mut sp) = self.savepoint_buf {
            sp.prev_len = self.len;
            sp.recorded.clear();
            sp.undo.clear();
        }
        self.savepoint_active = true;
    }

    /// Commits the active per-transaction savepoint, retaining internal buffer capacity for reuse.
    #[inline]
    pub fn commit_savepoint(&mut self) {
        if self.savepoint_active {
            self.savepoint_active = false;
            if let Some(ref mut sp) = self.savepoint_buf {
                sp.recorded.clear();
                sp.undo.clear();
            }
        }
    }

    /// Yields all keys mutated within the currently active savepoint (`O(|tx_writes|)`).
    #[inline]
    pub fn savepoint_touched_keys(&self) -> impl Iterator<Item = &K> {
        self.savepoint_buf
            .iter()
            .filter(move |_| self.savepoint_active)
            .flat_map(|sp| sp.recorded.iter())
    }

    /// Rolls back all mutations since [`Self::begin_savepoint`], restoring `self.writes` and
    /// `self.len` bit-for-bit without leaving phantom `None` tombstones.
    pub fn rollback_savepoint(&mut self) {
        if !self.savepoint_active {
            return;
        }
        self.savepoint_active = false;
        self.len = self.savepoint_prev_len;
        if let Some(ref mut sp) = self.savepoint_buf {
            for (k, prior) in sp.undo.drain(..).rev() {
                match prior {
                    None => {
                        self.writes.remove(&k);
                    }
                    Some(prev_entry) => {
                        self.writes.insert(k, prev_entry);
                    }
                }
            }
            sp.recorded.clear();
        }
    }

    #[inline]
    fn record_for_savepoint(&mut self, key: &K) {
        if self.savepoint_active {
            let cur_prev_len = self.savepoint_prev_len;
            let sp = self.savepoint_buf.get_or_insert_with(|| {
                Box::new(MapSavepoint {
                    prev_len: cur_prev_len,
                    recorded: BTreeSet::new(),
                    undo: Vec::new(),
                })
            });
            if sp.recorded.insert(key.clone()) {
                sp.undo.push((key.clone(), self.writes.get(key).cloned()));
            }
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        match self.writes.get(key) {
            Some(opt) => opt.as_ref(),
            None => self.base.get(key),
        }
    }

    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.get(key).is_some()
    }

    /// Fail-closed read for paged archive keys inside a hybrid `ResidentAndPrefetched` map:
    /// returns `Ok(Some(&V))` if present, `Ok(None)` if explicitly verified absent in `StateDb`,
    /// or `Err("PAGED_PREFETCH_KEY_MISS: ...")` (recording the miss and honoring `panic_on_miss`)
    /// if `key` was omitted from the prefetch plan (`F-01`).
    pub fn get_audited_paged_value(&self, key: &K) -> Result<Option<&V>, String>
    where
        K: core::fmt::Debug,
    {
        if let Some(opt) = self.writes.get(key) {
            return Ok(opt.as_ref());
        }
        match &self.base {
            OverlayBacking::Full(m) => Ok(m.get(key)),
            OverlayBacking::ResidentAndPrefetched { resident, paged } => {
                if let Some(v) = resident.get(key) {
                    return Ok(Some(v));
                }
                match paged.entries.get(key) {
                    Some(opt) => Ok(opt.as_ref()),
                    None => {
                        paged
                            .missed_count
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Ok(mut guard) = paged.missed_keys.lock() {
                            if !guard.contains(key) {
                                guard.push(key.clone());
                            }
                        }
                        if paged.explicit_paged_audit || paged.strict_audit {
                            assert!(
                                !paged.panic_on_miss,
                                "PREFETCH_KEY_MISS: unprefetched paged key accessed during OverlayMap execution: {:?}",
                                key
                            );
                        }
                        Err(format!(
                            "PAGED_PREFETCH_KEY_MISS: unprefetched paged key {key:?}"
                        ))
                    }
                }
            }
            OverlayBacking::Prefetched(p) => match p.entries.get(key) {
                Some(opt) => Ok(opt.as_ref()),
                None => {
                    let _ = p.get(key);
                    Err(format!(
                        "PAGED_PREFETCH_KEY_MISS: unprefetched key {key:?}"
                    ))
                }
            },
        }
    }

    /// Fail-closed existence check for paged archive keys inside a hybrid `ResidentAndPrefetched`
    /// map, returning `Err("PAGED_PREFETCH_KEY_MISS: ...")` if `key` was not prefetched (`F-01`).
    pub fn contains_audited_paged_key_strict(&self, key: &K) -> Result<bool, String>
    where
        K: core::fmt::Debug,
    {
        self.get_audited_paged_value(key).map(|opt| opt.is_some())
    }

    /// Existence check for paged archive keys inside a hybrid `ResidentAndPrefetched` map:
    /// records a prefetch miss (and honors `panic_on_miss`) if `key` is absent from both the
    /// resident core map and the prefetched entries (`F-01`).
    pub fn contains_audited_paged_key(&self, key: &K) -> bool
    where
        K: core::fmt::Debug,
    {
        self.contains_audited_paged_key_strict(key).unwrap_or(false)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let exists = match self.writes.get(key) {
            Some(Some(_)) => true,
            Some(None) => false,
            None => self.base.get_exact(key).is_some(),
        };
        if !exists {
            return None;
        }
        self.record_for_savepoint(key);
        if !self.writes.contains_key(key) {
            let cloned = self.base.get_exact(key)?.clone();
            self.writes.insert(key.clone(), Some(cloned));
        }
        self.writes
            .get_mut(key)
            .and_then(|opt| opt.as_mut())
    }

    pub fn entry_or_insert_with(&mut self, key: K, default: impl FnOnce() -> V) -> &mut V {
        self.record_for_savepoint(&key);
        if !self.writes.contains_key(&key) {
            match self.base.get_exact(&key) {
                Some(existing) => {
                    self.writes.insert(key.clone(), Some(existing.clone()));
                }
                None => {
                    self.len += 1;
                    self.writes.insert(key.clone(), Some(default()));
                }
            }
        } else if self.writes.get(&key).is_some_and(Option::is_none) {
            self.len += 1;
            self.writes.insert(key.clone(), Some(default()));
        }
        self.writes
            .get_mut(&key)
            .and_then(|opt| opt.as_mut())
            .expect("entry initialized")
    }

    pub fn entry_or_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.entry_or_insert_with(key, V::default)
    }

    pub fn insert(&mut self, key: K, val: V) -> Option<V> {
        self.record_for_savepoint(&key);
        match self.writes.insert(key.clone(), Some(val)) {
            Some(Some(prev)) => Some(prev),
            Some(None) => {
                self.len += 1;
                None
            }
            None => match self.base.get_exact(&key) {
                Some(base_prev) => Some(base_prev.clone()),
                None => {
                    self.len += 1;
                    None
                }
            },
        }
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        let owned = key.to_owned();
        let present = match self.writes.get(key) {
            Some(opt) => opt.is_some(),
            None => self.base.get_exact(&owned).is_some(),
        };
        if !present {
            return None;
        }
        self.record_for_savepoint(&owned);
        match self.writes.insert(owned.clone(), None) {
            Some(Some(prev)) => {
                self.len -= 1;
                Some(prev)
            }
            Some(None) => None,
            None => match self.base.get_exact(&owned) {
                Some(base_prev) => {
                    self.len -= 1;
                    Some(base_prev.clone())
                }
                None => {
                    self.writes.remove(key);
                    None
                }
            },
        }
    }

    /// Merged sorted iterator over `(key, value)` pairs without allocating any intermediate map.
    pub fn iter(&self) -> OverlayMapIter<'_, K, V> {
        let base_it = match self.base {
            OverlayBacking::Full(m) => OverlayBaseIter::Full(m.iter()),
            OverlayBacking::Prefetched(p) => OverlayBaseIter::Prefetched(p.entries.iter()),
            OverlayBacking::ResidentAndPrefetched {
                resident,
                paged,
            } => OverlayBaseIter::ResidentAndPrefetched {
                resident: resident.iter().peekable(),
                prefetched: paged.entries.iter().peekable(),
            },
        };
        OverlayMapIter {
            base_it: base_it.peekable(),
            write_it: self.writes.iter().peekable(),
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }

    /// Detaches the `'static` write-set, releasing the immutable borrow on `base` before applying
    /// mutations to the underlying map.
    #[inline]
    pub fn detach(self) -> OverlayMapDelta<K, V> {
        OverlayMapDelta {
            writes: self.writes,
        }
    }

    /// Applies only mutated/deleted entries to `target` in `O(|writes| log N)`.
    pub fn commit_into(self, target: &mut impl MapWrite<K, V>) {
        self.detach().apply(target);
    }
}

/// Owned `'static` write-set detached from [`OverlayMap`] so `base` borrow ends prior to `&mut` apply.
#[derive(Clone, Debug)]
pub struct OverlayMapDelta<K, V> {
    writes: BTreeMap<K, Option<V>>,
}

impl<K: Ord + Clone, V: Clone> OverlayMapDelta<K, V> {
    pub(crate) fn changes(&self) -> impl Iterator<Item = (&K, Option<&V>)> {
        self.writes.iter().map(|(k, v)| (k, v.as_ref()))
    }

    pub fn apply(self, target: &mut impl MapWrite<K, V>) {
        for (k, opt) in self.writes {
            match opt {
                Some(v) => {
                    target.map_insert(k, v);
                }
                None => {
                    target.map_remove(&k);
                }
            }
        }
    }

    pub fn apply_reversible(self, target: &mut impl MapWrite<K, V>) -> Self {
        let mut inverse = BTreeMap::new();
        for (k, opt) in self.writes {
            let prev = match opt {
                Some(v) => target.map_insert(k.clone(), v),
                None => target.map_remove(&k),
            };
            inverse.insert(k, prev);
        }
        Self { writes: inverse }
    }
}

impl<K: Ord + Clone, V: Clone> MapRead<K, V> for OverlayMap<'_, K, V> {
    #[inline]
    fn map_get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.get(key)
    }
}

impl<K: Ord + Clone, V: Clone> MapWrite<K, V> for OverlayMap<'_, K, V> {
    #[inline]
    fn map_get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.get_mut(key)
    }

    #[inline]
    fn map_insert(&mut self, key: K, val: V) -> Option<V> {
        self.insert(key, val)
    }

    #[inline]
    fn map_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        self.remove(key)
    }
}

impl<K, Q, V> Index<&Q> for OverlayMap<'_, K, V>
where
    K: Ord + Clone + Borrow<Q>,
    Q: Ord + ?Sized,
    V: Clone,
{
    type Output = V;

    #[inline]
    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key).expect("no entry found for key in OverlayMap")
    }
}

pub enum OverlayBaseIter<'a, K, V> {
    Full(btree_map::Iter<'a, K, V>),
    Prefetched(btree_map::Iter<'a, K, Option<V>>),
    ResidentAndPrefetched {
        resident: Peekable<btree_map::Iter<'a, K, V>>,
        prefetched: Peekable<btree_map::Iter<'a, K, Option<V>>>,
    },
}

impl<'a, K: Ord, V> Iterator for OverlayBaseIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Full(it) => it.next(),
            Self::Prefetched(it) => {
                for (k, opt) in it.by_ref() {
                    if let Some(v) = opt {
                        return Some((k, v));
                    }
                }
                None
            }
            Self::ResidentAndPrefetched {
                resident,
                prefetched,
            } => loop {
                while let Some(&(_, None)) = prefetched.peek() {
                    prefetched.next();
                }
                match (resident.peek(), prefetched.peek()) {
                    (None, None) => return None,
                    (Some(_), None) => return resident.next(),
                    (None, Some(_)) => {
                        let (pk, popt) = prefetched.next().unwrap();
                        return popt.as_ref().map(|pv| (pk, pv));
                    }
                    (Some(&(rk, _)), Some(&(pk, _))) => match rk.cmp(pk) {
                        Ordering::Less => return resident.next(),
                        Ordering::Equal => {
                            let _ = prefetched.next();
                            return resident.next();
                        }
                        Ordering::Greater => {
                            let (pk, popt) = prefetched.next().unwrap();
                            if let Some(pv) = popt {
                                return Some((pk, pv));
                            }
                        }
                    },
                }
            },
        }
    }
}

/// Zero-allocation sorted merge iterator over `OverlayMap`.
pub struct OverlayMapIter<'a, K: Ord, V> {
    base_it: Peekable<OverlayBaseIter<'a, K, V>>,
    write_it: Peekable<btree_map::Iter<'a, K, Option<V>>>,
}

impl<'a, K: Ord, V> Iterator for OverlayMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match (self.base_it.peek(), self.write_it.peek()) {
                (None, None) => return None,
                (Some(_), None) => return self.base_it.next(),
                (None, Some(_)) => {
                    let (wk, wopt) = self.write_it.next().unwrap();
                    if let Some(wv) = wopt {
                        return Some((wk, wv));
                    }
                }
                (Some(&(bk, _)), Some(&(wk, _))) => match bk.cmp(wk) {
                    Ordering::Less => return self.base_it.next(),
                    Ordering::Greater => {
                        let (wk, wopt) = self.write_it.next().unwrap();
                        if let Some(wv) = wopt {
                            return Some((wk, wv));
                        }
                    }
                    Ordering::Equal => {
                        let _ = self.base_it.next();
                        let (wk, wopt) = self.write_it.next().unwrap();
                        if let Some(wv) = wopt {
                            return Some((wk, wv));
                        }
                    }
                },
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct SetSavepoint<K> {
    recorded: BTreeSet<K>,
    undo: Vec<(K, bool, bool)>,
}

impl<K> Default for SetSavepoint<K> {
    fn default() -> Self {
        Self {
            recorded: BTreeSet::new(),
            undo: Vec::new(),
        }
    }
}

/// Copy-on-Write write-set overlay over an immutable `&'a BTreeSet<K>`.
#[derive(Clone, Debug)]
pub struct OverlaySet<'a, K> {
    base: &'a BTreeSet<K>,
    added: BTreeSet<K>,
    removed: BTreeSet<K>,
    savepoint_active: bool,
    savepoint_buf: Option<Box<SetSavepoint<K>>>,
}

impl<'a, K: Ord + Clone> OverlaySet<'a, K> {
    #[inline]
    pub fn new(base: &'a BTreeSet<K>) -> Self {
        Self {
            base,
            added: BTreeSet::new(),
            removed: BTreeSet::new(),
            savepoint_active: false,
            savepoint_buf: None,
        }
    }

    #[inline]
    pub fn begin_savepoint(&mut self) {
        if let Some(ref mut sp) = self.savepoint_buf {
            sp.recorded.clear();
            sp.undo.clear();
        }
        self.savepoint_active = true;
    }

    #[inline]
    pub fn commit_savepoint(&mut self) {
        if self.savepoint_active {
            self.savepoint_active = false;
            if let Some(ref mut sp) = self.savepoint_buf {
                sp.recorded.clear();
                sp.undo.clear();
            }
        }
    }

    pub fn rollback_savepoint(&mut self) {
        if !self.savepoint_active {
            return;
        }
        self.savepoint_active = false;
        if let Some(ref mut sp) = self.savepoint_buf {
            for (k, was_added, was_removed) in sp.undo.drain(..).rev() {
                if was_added {
                    self.added.insert(k.clone());
                } else {
                    self.added.remove(&k);
                }
                if was_removed {
                    self.removed.insert(k);
                } else {
                    self.removed.remove(&k);
                }
            }
            sp.recorded.clear();
        }
    }

    #[inline]
    fn record_for_savepoint(&mut self, value: &K) {
        if self.savepoint_active {
            let sp = self
                .savepoint_buf
                .get_or_insert_with(|| Box::new(SetSavepoint::default()));
            if sp.recorded.insert(value.clone()) {
                let was_added = self.added.contains(value);
                let was_removed = self.removed.contains(value);
                sp.undo.push((value.clone(), was_added, was_removed));
            }
        }
    }

    #[inline]
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        if self.removed.contains(value) {
            return false;
        }
        self.added.contains(value) || self.base.contains(value)
    }

    pub fn insert(&mut self, value: K) -> bool {
        let existed = self.contains(&value);
        self.record_for_savepoint(&value);
        self.removed.remove(&value);
        if !self.base.contains(&value) {
            self.added.insert(value);
        }
        !existed
    }

    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        if !self.contains(value) {
            return false;
        }
        let owned = value.to_owned();
        self.record_for_savepoint(&owned);
        self.added.remove(value);
        if self.base.contains(value) {
            self.removed.insert(owned);
        }
        true
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.base
            .len()
            .saturating_sub(self.removed.len())
            .saturating_add(self.added.len())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Counts elements inside `range` in `O(k + log N)` without allocating.
    pub fn count_range<R>(&self, range: R) -> usize
    where
        R: core::ops::RangeBounds<K> + Clone,
    {
        let base_n = self
            .base
            .range(range.clone())
            .filter(|k| !self.removed.contains(*k))
            .count();
        base_n + self.added.range(range).count()
    }

    /// Collects all elements inside `range` in ascending `Ord` order in `O(k + log N)`.
    pub fn collect_range<R>(&self, range: R) -> Vec<K>
    where
        R: core::ops::RangeBounds<K> + Clone,
    {
        let mut out = Vec::new();
        let mut base_it = self
            .base
            .range(range.clone())
            .filter(|k| !self.removed.contains(*k))
            .peekable();
        let mut add_it = self.added.range(range).peekable();
        loop {
            match (base_it.peek(), add_it.peek()) {
                (Some(&b), Some(&a)) => {
                    if b <= a {
                        out.push(b.clone());
                        base_it.next();
                    } else {
                        out.push(a.clone());
                        add_it.next();
                    }
                }
                (Some(&b), None) => {
                    out.push(b.clone());
                    base_it.next();
                }
                (None, Some(&a)) => {
                    out.push(a.clone());
                    add_it.next();
                }
                (None, None) => break,
            }
        }
        out
    }

    #[inline]
    pub fn detach(self) -> OverlaySetDelta<K> {
        OverlaySetDelta {
            added: self.added,
            removed: self.removed,
        }
    }

    pub fn commit_into(self, target: &mut BTreeSet<K>) {
        self.detach().apply(target);
    }
}

/// Owned `'static` write-set detached from [`OverlaySet`].
#[derive(Clone, Debug)]
pub struct OverlaySetDelta<K> {
    added: BTreeSet<K>,
    removed: BTreeSet<K>,
}

impl<K: Ord> OverlaySetDelta<K> {
    pub fn apply(self, target: &mut BTreeSet<K>) {
        for r in self.removed {
            target.remove(&r);
        }
        target.extend(self.added);
    }

    pub fn apply_reversible(self, target: &mut BTreeSet<K>) -> Self
    where
        K: Clone,
    {
        let mut inv_added = BTreeSet::new();
        let mut inv_removed = BTreeSet::new();
        for r in self.removed {
            if target.remove(&r) {
                inv_added.insert(r);
            }
        }
        for a in self.added {
            if target.insert(a.clone()) {
                inv_removed.insert(a);
            }
        }
        Self {
            added: inv_added,
            removed: inv_removed,
        }
    }
}

#[derive(Clone, Copy)]
struct CertOverlayScalarSavepoint {
    block_height: u64,
    active_count: u64,
    revoked_count: u64,
    mtc_frontier: MtcDualTrackFrontier,
    pending_mtc_len: usize,
}

/// Zero-clone block-staging overlay for [`CertRegistryLedger`] (`W4.1` + `W4.2`).
///
/// Tracks touched `CtCertRecord`s, touched `revocation_dates`, `O(1)` `active_count` / `revoked_count`
/// transitions, a `Copy` `3,104 B` [`MtcDualTrackFrontier`], and `pending_mtc_entries` without ever
/// cloning `CertRegistryLedger::records` or `MtcDualTrackTiledStore`.
pub struct CertRegistryOverlay<'a> {
    crl_cache: &'a CrlCache,
    pub records: OverlayMap<'a, Hash256, CtCertRecord>,
    pub revocation_dates: OverlayMap<'a, Hash256, String>,
    pub block_height: u64,
    active_count: u64,
    revoked_count: u64,
    mtc_frontier: MtcDualTrackFrontier,
    pending_mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
    scalar_savepoint: Option<CertOverlayScalarSavepoint>,
}

impl<'a> CertRegistryOverlay<'a> {
    pub(crate) fn crl_entries_if_changed(
        &self,
        ski: &[u8; 20],
        previous: Option<crate::threshold::Id>,
    ) -> Result<Option<Vec<crate::x509::RevokedEntry>>, String> {
        let clean = self.revocation_dates.writes.is_empty();
        if clean
            && previous.is_some()
            && self.crl_cache.versions.lock().unwrap().get(ski).copied() == previous
        {
            return Ok(None);
        }
        let entries = crate::orders::CrlOrder::entries(self, ski)?;
        let version = crate::orders::CrlOrder::version(&entries)?;
        if clean {
            self.crl_cache
                .versions
                .lock()
                .unwrap()
                .insert(*ski, version);
        }
        Ok((Some(version) != previous).then_some(entries))
    }

    pub(crate) fn frozen_crl_tbs(
        &self,
        crl: &crate::orders::CrlOrder,
        height: u64,
    ) -> Result<Option<std::sync::Arc<[u8]>>, String> {
        let ski = *crl.issuer_ski;
        if let Some((h, saved, bytes)) = self.crl_cache.frozen.lock().unwrap().get(&ski) {
            if *h == height && saved == crl {
                return Ok(Some(bytes.clone()));
            }
        }
        let entries = crate::orders::CrlOrder::entries_at(self, &ski, height)?;
        let Ok(tbs) = crl.reconstruct(&entries) else {
            return Ok(None);
        };
        let bytes: std::sync::Arc<[u8]> = tbs.into();
        if self.revocation_dates.writes.is_empty() {
            self.crl_cache
                .frozen
                .lock()
                .unwrap()
                .insert(ski, (height, crl.clone(), bytes.clone()));
        }
        Ok(Some(bytes))
    }

    pub fn new(base: &'a CertRegistryLedger) -> Self {
        Self {
            crl_cache: &base.crl_cache,
            records: OverlayMap::new(&base.records),
            revocation_dates: OverlayMap::new(&base.revocation_dates),
            block_height: base.block_height,
            active_count: base.active_count(),
            revoked_count: base.revoked_count(),
            mtc_frontier: base.frontier(),
            pending_mtc_entries: Vec::new(),
            scalar_savepoint: None,
        }
    }

    #[inline]
    pub fn begin_savepoint(&mut self) {
        self.records.begin_savepoint();
        self.revocation_dates.begin_savepoint();
        self.scalar_savepoint = Some(CertOverlayScalarSavepoint {
            block_height: self.block_height,
            active_count: self.active_count,
            revoked_count: self.revoked_count,
            mtc_frontier: self.mtc_frontier,
            pending_mtc_len: self.pending_mtc_entries.len(),
        });
    }

    #[inline]
    pub fn commit_savepoint(&mut self) {
        self.records.commit_savepoint();
        self.revocation_dates.commit_savepoint();
        self.scalar_savepoint = None;
    }

    pub fn rollback_savepoint(&mut self) {
        self.records.rollback_savepoint();
        self.revocation_dates.rollback_savepoint();
        if let Some(sp) = self.scalar_savepoint.take() {
            self.block_height = sp.block_height;
            self.active_count = sp.active_count;
            self.revoked_count = sp.revoked_count;
            self.mtc_frontier = sp.mtc_frontier;
            self.pending_mtc_entries.truncate(sp.pending_mtc_len);
        }
    }

    #[inline]
    pub const fn active_count(&self) -> u64 {
        self.active_count
    }

    #[inline]
    pub const fn revoked_count(&self) -> u64 {
        self.revoked_count
    }

    #[inline]
    pub fn root(&self) -> Hash256 {
        self.mtc_frontier.ct_commitment_root()
    }

    pub fn upsert_record(&mut self, key: Hash256, record: CtCertRecord, new_height: u64) -> Hash256 {
        self.block_height = new_height;
        let new_status = record.status;
        let old = self.records.insert(key, record).map(|r| r.status);
        CertRegistryLedger::adjust_counts_for_transition(
            &mut self.active_count,
            &mut self.revoked_count,
            old,
            new_status,
        );
        self.root()
    }

    pub fn try_upsert_record(
        &mut self,
        key: Hash256,
        record: CtCertRecord,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if matches!(
            self.records.get(&key).map(|r| &r.status),
            Some(
                CertLifecycleStatus::Revoked { .. } | CertLifecycleStatus::CanceledIssuance { .. }
            )
        ) {
            return Err("CERT_RECORD_ALREADY_REVOKED: cannot overwrite a revoked certificate record");
        }
        Ok(self.upsert_record(key, record, new_height))
    }

    /// Appends one validated `MtcLogEntry` to the speculative dual-track peak frontier and queues
    /// it for tile-store commit & `StateDelta` streaming, returning `(log_number, index, serial_u64)`.
    pub fn append_mtc_entry(
        &mut self,
        track: MtcCaTrack,
        entry: MtcLogEntry,
        new_height: u64,
    ) -> Result<(u16, u64, u64), String> {
        let res = self.mtc_frontier.append_entry(track, &entry)?;
        self.block_height = new_height;
        self.pending_mtc_entries.push((track, entry));
        Ok(res)
    }

    pub fn revoke_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_REVOCATION_REASON: allowed reasonCodes are 0, 1, 3, 4, 5, 9");
        }
        if crate::time_util::parse_x509_time(revocation_utc).is_none() {
            return Err("INVALID_REVOCATION_TIME: expected an RFC 5280 UTCTime/GeneralizedTime");
        }
        let mut rec = self
            .records
            .get(key)
            .cloned()
            .ok_or("certificate not found in CertRegistryLedger")?;
        rec.status = match rec.status {
            CertLifecycleStatus::PendingIssuance { call_id } => {
                CertLifecycleStatus::CanceledIssuance {
                    call_id,
                    reason_code,
                }
            }
            CertLifecycleStatus::Active => {
                self.revocation_dates
                    .insert(*key, revocation_utc.to_string());
                CertLifecycleStatus::Revoked { reason_code }
            }
            _ => return Err("certificate is already revoked or canceled"),
        };
        rec.updated_at_height = new_height;
        Ok(self.upsert_record(*key, rec, new_height))
    }

    /// Detaches `'static` write-sets and queued MTC log entries, releasing `&base` borrow.
    pub fn detach(self) -> CertRegistryDelta {
        CertRegistryDelta {
            records: self.records.detach(),
            revocation_dates: self.revocation_dates.detach(),
            block_height: self.block_height,
            active_count: self.active_count,
            revoked_count: self.revoked_count,
            expected_root: self.mtc_frontier.ct_commitment_root(),
            pending_mtc_entries: self.pending_mtc_entries,
        }
    }

    /// Commits only touched records and appends queued MTC entries to `target.mtc_logs`, returning
    /// the ordered `(MtcCaTrack, MtcLogEntry)` batch for `StateDelta`.
    pub fn commit_into(
        self,
        target: &mut CertRegistryLedger,
    ) -> Result<Vec<(MtcCaTrack, MtcLogEntry)>, String> {
        self.detach().apply(target)
    }
}

/// Owned `'static` delta detached from [`CertRegistryOverlay`].
pub struct CertRegistryDelta {
    records: OverlayMapDelta<Hash256, CtCertRecord>,
    revocation_dates: OverlayMapDelta<Hash256, String>,
    block_height: u64,
    active_count: u64,
    revoked_count: u64,
    expected_root: Hash256,
    pending_mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
}

/// Inverse `O(Δ)` rollback handle produced by [`CertRegistryDelta::apply_reversible`] (`R2-MT-01`).
#[derive(Clone, Debug)]
pub struct CertRegistryUndo {
    records: OverlayMapDelta<Hash256, CtCertRecord>,
    revocation_dates: OverlayMapDelta<Hash256, String>,
    prev_block_height: u64,
    prev_active_count: u64,
    prev_revoked_count: u64,
    mtc_undo: super::tiled_log::MtcDualTrackUndo,
}

impl CertRegistryUndo {
    pub fn rollback(self, target: &mut CertRegistryLedger) -> Result<(), String> {
        let mtc_res = target.mtc_logs.rollback_dual_track_undo(self.mtc_undo);
        self.records.apply(&mut target.records);
        target.crl_cache = CrlCache::default();
        self.revocation_dates.apply(&mut target.revocation_dates);
        target.block_height = self.prev_block_height;
        target.active_count = self.prev_active_count;
        target.revoked_count = self.prev_revoked_count;
        mtc_res
    }
}

impl CertRegistryDelta {
    pub fn apply(
        self,
        target: &mut CertRegistryLedger,
    ) -> Result<Vec<(MtcCaTrack, MtcLogEntry)>, String> {
        let (entries, _undo) = self.apply_reversible(target)?;
        Ok(entries)
    }

    pub fn apply_reversible(
        self,
        target: &mut CertRegistryLedger,
    ) -> Result<(Vec<(MtcCaTrack, MtcLogEntry)>, CertRegistryUndo), String> {
        let prev_h = target.block_height;
        let prev_act = target.active_count;
        let prev_rev = target.revoked_count;
        let mut track_a_batch = Vec::new();
        let mut track_b_batch = Vec::new();
        for (track, ref entry) in &self.pending_mtc_entries {
            match track {
                MtcCaTrack::TrackAPublicWebPki => track_a_batch.push(entry.clone()),
                MtcCaTrack::TrackBSovereignAgent => track_b_batch.push(entry.clone()),
            }
        }
        let (_, _, mtc_undo) = target
            .mtc_logs
            .append_dual_track_atomic_reversible(&track_a_batch, &track_b_batch)?;
        let inv_rec = self.records.apply_reversible(&mut target.records);
        if !self.revocation_dates.writes.is_empty() {
            target.crl_cache = CrlCache::default();
        }
        let inv_rev = self.revocation_dates.apply_reversible(&mut target.revocation_dates);
        target.block_height = self.block_height;
        target.active_count = self.active_count;
        target.revoked_count = self.revoked_count;
        if target.root() != self.expected_root {
            let undo = CertRegistryUndo {
                records: inv_rec,
                revocation_dates: inv_rev,
                prev_block_height: prev_h,
                prev_active_count: prev_act,
                prev_revoked_count: prev_rev,
                mtc_undo,
            };
            let _ = undo.rollback(target);
            return Err("CERT_REGISTRY_DELTA_ROOT_MISMATCH".into());
        }
        Ok((
            self.pending_mtc_entries,
            CertRegistryUndo {
                records: inv_rec,
                revocation_dates: inv_rev,
                prev_block_height: prev_h,
                prev_active_count: prev_act,
                prev_revoked_count: prev_rev,
                mtc_undo,
            },
        ))
    }
}

impl CertRegistryRead for CertRegistryOverlay<'_> {
    #[inline]
    fn cert_get(&self, key: &Hash256) -> Option<&CtCertRecord> {
        self.records.get(key)
    }

    fn cert_revocation_dates_for_each(
        &self,
        mut f: impl FnMut(&Hash256, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        for (k, v) in self.revocation_dates.iter() {
            f(k, v)?;
        }
        Ok(())
    }
}

impl CertRegistryWrite for CertRegistryOverlay<'_> {
    #[inline]
    fn cert_revoke_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        self.revoke_certificate_at(key, reason_code, revocation_utc, new_height)
    }
}

/// Zero-clone block-staging overlay for [`StakingRewardLedger`].
pub struct RewardLedgerOverlay {
    pub header: crate::stake::StakeHeader,
    pub validator_carry_urta: u64,
    pub signer_carry_urta: u64,
    carry_savepoint: Option<(u64, u64)>,
    header_savepoint_scratch: Option<Box<crate::stake::StakeHeader>>,
}

impl RewardLedgerOverlay {
    pub fn new(base: &StakingRewardLedger) -> Self {
        Self {
            header: base.header.clone(),
            validator_carry_urta: base.validator_carry_urta,
            signer_carry_urta: base.signer_carry_urta,
            carry_savepoint: None,
            header_savepoint_scratch: None,
        }
    }

    #[inline]
    pub fn begin_savepoint(&mut self) {
        match self.header_savepoint_scratch.as_mut() {
            Some(buf) => buf.as_mut().clone_from(&self.header),
            None => self.header_savepoint_scratch = Some(Box::new(self.header.clone())),
        }
        self.carry_savepoint = Some((self.validator_carry_urta, self.signer_carry_urta));
    }

    #[inline]
    pub fn commit_savepoint(&mut self) {
        self.carry_savepoint = None;
    }

    pub fn rollback_savepoint(&mut self) {
        if let Some((v, s)) = self.carry_savepoint.take() {
            if let Some(ref saved) = self.header_savepoint_scratch {
                self.header.clone_from(saved.as_ref());
            }
            self.validator_carry_urta = v;
            self.signer_carry_urta = s;
        }
    }

    pub fn distribute_block(
        &mut self,
        validator_amount: u64,
        signer_amount: u64,
    ) -> Result<(), String> {
        self.header
            .validator
            .advance(validator_amount, &mut self.validator_carry_urta)?;
        self.header
            .signer
            .advance(signer_amount, &mut self.signer_carry_urta)
    }

    #[inline]
    pub fn detach(self) -> RewardLedgerDelta {
        RewardLedgerDelta {
            header: self.header,
            validator_carry_urta: self.validator_carry_urta,
            signer_carry_urta: self.signer_carry_urta,
        }
    }

    pub fn commit_into(self, target: &mut StakingRewardLedger) {
        self.detach().apply(target);
    }
}

/// Owned `'static` delta detached from [`RewardLedgerOverlay`].
pub struct RewardLedgerDelta {
    header: crate::stake::StakeHeader,
    validator_carry_urta: u64,
    signer_carry_urta: u64,
}

/// Inverse `O(1)` rollback handle produced by [`RewardLedgerDelta::apply_reversible`].
#[derive(Clone, Debug)]
pub struct RewardLedgerUndo {
    header: crate::stake::StakeHeader,
    prev_validator_carry_urta: u64,
    prev_signer_carry_urta: u64,
}

impl RewardLedgerUndo {
    pub fn rollback(self, target: &mut StakingRewardLedger) {
        target.header = self.header;
        target.validator_carry_urta = self.prev_validator_carry_urta;
        target.signer_carry_urta = self.prev_signer_carry_urta;
    }
}

impl RewardLedgerDelta {
    pub fn apply(self, target: &mut StakingRewardLedger) {
        let _ = self.apply_reversible(target);
    }

    pub fn apply_reversible(self, target: &mut StakingRewardLedger) -> RewardLedgerUndo {
        let prev_v = target.validator_carry_urta;
        let prev_s = target.signer_carry_urta;
        target.validator_carry_urta = self.validator_carry_urta;
        target.signer_carry_urta = self.signer_carry_urta;
        RewardLedgerUndo {
            header: std::mem::replace(&mut target.header, self.header),
            prev_validator_carry_urta: prev_v,
            prev_signer_carry_urta: prev_s,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_map_zero_clone_semantics_and_sorted_merge_iter() {
        let mut base = BTreeMap::new();
        for i in 0..10u32 {
            base.insert(i, format!("v{i}"));
        }
        let mut ov = OverlayMap::new(&base);
        assert_eq!(ov.len(), 10);
        ov.get_mut(&3).unwrap().push_str("-mut");
        assert_eq!(ov.remove(&5), Some("v5".into()));
        assert_eq!(ov.insert(12, "v12".into()), None);
        assert_eq!(ov.len(), 10);
        // Base remains completely untouched before commit:
        assert_eq!(base[&3], "v3");
        assert!(base.contains_key(&5));
        assert!(!base.contains_key(&12));

        let merged: Vec<(u32, String)> = ov.iter().map(|(&k, v)| (k, v.clone())).collect();
        assert_eq!(merged.len(), 10);
        assert_eq!(merged[3], (3, "v3-mut".into()));
        assert!(!merged.iter().any(|(k, _)| *k == 5));
        assert_eq!(merged.last(), Some(&(12, "v12".into())));

        let mut target = base.clone();
        ov.commit_into(&mut target);
        let expected: Vec<(u32, String)> = target.into_iter().collect();
        assert_eq!(merged, expected);
    }

    #[test]
    fn overlay_map_three_state_savepoint_preserves_len_and_leaves_zero_phantom_tombstones() {
        let mut base = BTreeMap::new();
        for i in 0..5u32 {
            base.insert(i, format!("base-{i}"));
        }
        let mut ov = OverlayMap::new(&base);
        assert_eq!(ov.len(), 5);

        // Tx 1 (committed): mutate key 1, delete key 2, insert new key 10.
        ov.begin_savepoint();
        ov.get_mut(&1).unwrap().push_str("-tx1");
        assert_eq!(ov.remove(&2), Some("base-2".into()));
        assert_eq!(ov.insert(10, "new-10".into()), None);
        assert_eq!(ov.len(), 5);
        ov.commit_savepoint();

        let snap_writes_after_tx1 = ov.writes.clone();
        let snap_merged_after_tx1: Vec<(u32, String)> =
            ov.iter().map(|(&k, v)| (k, v.clone())).collect();

        // Tx 2 (rolled back): exercises all 3 prior states in `self.writes`!
        // - Unmodified key 0 (absent from `writes`): mutated via `get_mut` and then deleted
        // - Unmodified non-existent key 99 (absent from `writes` and `base`): inserted then mutated
        // - Modified key 1 (`Some(Some("base-1-tx1"))` in `writes`): mutated twice in-place + overwritten
        // - Tombstoned key 2 (`Some(None)` in `writes`): re-inserted via `entry_or_insert_with`
        // - Inserted key 10 (`Some(Some("new-10"))` in `writes`): removed
        ov.begin_savepoint();
        ov.get_mut(&0).unwrap().push_str("-tx2");
        assert_eq!(ov.remove(&0), Some("base-0-tx2".into()));
        assert_eq!(ov.insert(99, "phantom-99".into()), None);
        ov.get_mut(&99).unwrap().push_str("-mut");
        ov.get_mut(&1).unwrap().push_str("-tx2a");
        ov.get_mut(&1).unwrap().push_str("-tx2b");
        ov.insert(1, "overwritten-1".into());
        ov.entry_or_insert_with(2, || "resurrected-2".into())
            .push_str("!");
        assert_eq!(ov.remove(&10), Some("new-10".into()));
        assert_eq!(ov.len(), 5);

        // Roll back Tx 2:
        ov.rollback_savepoint();

        // Exact 3-state invariant: `len`, `writes` (zero phantom `None` for 0 or 99!), and `iter()`
        // match the post-Tx1 state bit-for-bit!
        assert_eq!(ov.len(), 5);
        assert!(!ov.writes.contains_key(&0), "key 0 must remain absent from writes");
        assert!(!ov.writes.contains_key(&99), "key 99 must not leave a None tombstone");
        assert_eq!(ov.writes, snap_writes_after_tx1);
        let merged_after_rollback: Vec<(u32, String)> =
            ov.iter().map(|(&k, v)| (k, v.clone())).collect();
        assert_eq!(merged_after_rollback, snap_merged_after_tx1);

        // OverlaySet 3-state savepoint check:
        let base_set: BTreeSet<u32> = [1, 2, 3].into_iter().collect();
        let mut oset = OverlaySet::new(&base_set);
        oset.begin_savepoint();
        assert!(oset.insert(4));
        assert!(oset.remove(&2));
        oset.commit_savepoint();

        oset.begin_savepoint();
        assert!(oset.insert(2));
        assert!(oset.insert(5));
        assert!(oset.remove(&1));
        assert!(oset.remove(&4));
        oset.rollback_savepoint();

        assert!(oset.contains(&1));
        assert!(!oset.contains(&2));
        assert!(oset.contains(&3));
        assert!(oset.contains(&4));
        assert!(!oset.contains(&5));
    }
}
