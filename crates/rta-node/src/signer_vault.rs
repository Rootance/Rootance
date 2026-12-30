//! Isolated Encrypted Local Vault & Commonware Fixed-Frame Nonce WAL for Standalone `rta-signer`
//! L2 Threshold & `PQ-TKD` Replicas (`RFC-001` §4.2 & `RFC-002` §6).
//!
//! - **Zero Master Seed**: Never reads or holds `devnet_keys.cbor` or any peer's secret share.
//! - Stores strictly THIS replica's own `ML-DSA-65` identity seed, FIPS 203 `ML-KEM-768`
//!   decapsulation key, current epoch threshold share + Pedersen blind + Poseidon2 blinding salt
//!   `rho_i^(e)`, and this replica's own pairwise PRF seeds.
//! - Encrypts the canonical CBOR vault payload with `ChaCha20-Poly1305` keyed via a hardened
//!   Argon2id KDF (unique 16-byte random salt, 12-byte random nonce,
//!   header bound as AEAD AAD) and persists it inside Commonware [`Metadata`] (dual-blob ping-pong
//!   + `CRC32`), ensuring power-loss atomic epoch rotations (`rotate_epoch`) with strict `Drop`
//!   zeroization of retired shares.
//! - Replaces raw `std::fs::OpenOptions` text files with Commonware's fixed-size append-only WAL
//!   [`fixed::Journal<E, ConsumedNonceFrame>`](commonware_storage::journal::contiguous::fixed::Journal) (`128 B` logical frame packed inside `PageCache`
//!   pages with page-level `CRC32`), requiring `append` + `sync` BEFORE releasing any partial
//!   signature or `PQ-TKD` share and integrating seamlessly with `commonware_runtime::deterministic`
//!   + `storage::faulty` torn-write chaos tests (`RFC-002 §6 & §8.3`).

use bytes::BufMut;
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use commonware_codec::{Buf, Error as CodecError, FixedSize, RangeCfg, Read, Write};
use commonware_runtime::{buffer::paged::CacheRef, ReadOptions};
use commonware_storage::{
    journal::contiguous::{
        fixed::{Config as FixedJournalConfig, Journal as FixedJournal},
        variable::{Config as VariableJournalConfig, Journal as VariableJournal},
        Contiguous as _,
    },
    metadata::{Config as MetadataConfig, Metadata},
    Context as StorageContext,
};
use commonware_utils::{sequence::prefixed_u64::U64, NZU64, NZUsize};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use futures::{pin_mut, StreamExt};
use fips204::{ml_dsa_65, traits::KeyGen as _, traits::SerDes as _};
use rta_core::{
    chain_kernel::{AccountId, SystemPrimitivePayload},
    committee::{sign_l2_liveness_heartbeat, validate_endpoint_hint, ThresholdKeySlot},
    ring::{os_seeded_rng, Poly, L},
    shamir::{NodeId, PairwisePrfBook},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

#[path = "signer_material.rs"]
mod material;
#[path = "signer_tkd_slots.rs"]
mod slots;
#[path = "signer_tkd_masters.rs"]
mod masters;
pub(crate) use masters::{DisputeInput, RotationCleanup, StagedMasterPoolInfo};

const VAULT_MAGIC: &[u8; 8] = b"RTAVLT21";
// PQ-TKD changed the CBOR key slot name and the detached slot and metadata partitions.
const VAULT_FORMAT_VERSION: u16 = 28;
const VAULT_HEADER_LEN: usize = 8 + 2 + 16 + 12; // magic + version + salt + nonce = 38 B
pub const VAULT_KDF_ROUNDS: u32 = 100_000;
/// Partition prefix of the `rta-signer` vault, nonce WAL and slot stores.
pub const SIGNER_PARTITION_PREFIX: &str = "rta-signer";
/// Production RFC 9106 Argon2id memory parameter (`65,536 KiB` = `64 MiB`, `X-03`).
pub const VAULT_ARGON2_M_COST_KIB: u32 = 65_536;
/// Production RFC 9106 Argon2id time cost (`3` passes over 64 MiB memory, `X-03`).
pub const VAULT_ARGON2_T_COST: u32 = 3;
/// Production RFC 9106 Argon2id parallelism (`1` lane, deterministic memory footprint).
pub const VAULT_ARGON2_P_COST: u32 = 1;
const MAX_ENCRYPTED_VAULT_BYTES: usize = 32 * 1024 * 1024;
const VAULT_BLOB_META_KEY_PREFIX: u8 = 0;
/// Metadata key prefix for persisted [`TkdDerivedBinding`] records (`V02`, disjoint from `0..=80`).
const TKD_DERIVED_BINDING_PREFIX: u8 = 120;
/// Owner of a legacy session-keyed binding, committed and expired with the binding.
const TKD_BINDING_OWNER_PREFIX: u8 = 123;

/// Persistent binding written atomically to `vault_meta` when an optimistic `PQ-TKD` share is
/// derived (`V02`), preventing post-restart dispute replay under a forged `delta_z_packed`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TkdDerivedBinding {
    #[cbor(key = 1)]
    pub decision: ByteArray<32>,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub session_id: u64,
    #[cbor(key = 4)]
    pub slot_id: u64,
    #[cbor(key = 5)]
    pub delta_z_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub transcript_digest: ByteArray<32>,
    #[cbor(key = 7)]
    pub output_digest: ByteArray<32>,
    #[cbor(key = 8)]
    pub retain_through: u64,
    #[cbor(key = 9)]
    pub path: Option<rta_core::pq_tkd::protocol::DeliveryPath>,
    #[cbor(key = 10)]
    #[serde(default)]
    pub public_tpk_verified: bool,
}

/// Sentinel `sub_slot` written by [`IsolatedSignerVault::consume_bundle`] to tombstone an entire
/// `bundle_id` (blocking every `sub_slot` of that bundle across restarts and epochs).
pub const WHOLE_BUNDLE_SUB_SLOT: u32 = u32::MAX;

/// Discriminator for [`ConsumedNonceFrame::kind`] (`RFC-002 §6`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NonceTombstoneKind {
    /// Consumed FIPS 204 `ML-DSA-65` pre-signing nonce bundle / slot (`kind = 1`).
    MlDsaBundleSlot = 1,
    /// Consumed `PQ-TKD` threshold derivation session (`kind = 2`).
    TkdSession = 2,
    OfflineFreeze = 3,
    Reserve = 4,
    ConsumeSlots = 5,
    Decision = 6,
    Material = 7,
    OpenWinner = 8,
    Close = 9,
    Ready = 10,
    // 11 and 12 retired. Unfinalized candidate votes are not exclusive.
    OfflineStart = 13,
    Prepare = 14,
    GenesisApproval = 15,
    SenderAdvance = 16,
}

impl NonceTombstoneKind {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Result<Self, CodecError> {
        match raw {
            1 => Ok(Self::MlDsaBundleSlot),
            2 => Ok(Self::TkdSession),
            3 => Ok(Self::OfflineFreeze),
            4 => Ok(Self::Reserve),
            5 => Ok(Self::ConsumeSlots),
            6 => Ok(Self::Decision),
            7 => Ok(Self::Material),
            8 => Ok(Self::OpenWinner),
            9 => Ok(Self::Close),
            10 => Ok(Self::Ready),
            13 => Ok(Self::OfflineStart),
            14 => Ok(Self::Prepare),
            15 => Ok(Self::GenesisApproval),
            16 => Ok(Self::SenderAdvance),
            _ => Err(CodecError::Invalid(
                "NonceTombstoneKind",
                "unknown protocol 21 WAL kind",
            )),
        }
    }
}

pub const fn slot_to_u8(slot: ThresholdKeySlot) -> u8 {
    slot.tag_byte()
}

pub const fn slot_from_u8(raw: u8) -> Result<ThresholdKeySlot, CodecError> {
    match raw {
        1 => Ok(ThresholdKeySlot::Root),
        2 => Ok(ThresholdKeySlot::Ica),
        3 => Ok(ThresholdKeySlot::Tkd),
        _ => Err(CodecError::Invalid(
            "ThresholdKeySlot",
            "unknown protocol 21 key slot",
        )),
    }
}

pub const ALL_SLOTS: u32 = (1 << (rta_zk::threshold::SLOTS as u32)) - 1;
/// Compact `Moulin` 6-slot pre-signature bundle slot count (`RTA-CN-UPGRADE` §4.4.1, `-62.5%` slots).
pub const MOULIN_COMPACT_SLOTS: usize = 6;
/// Full slot bitmap (`0x3F`) for compact 6-slot `Moulin` pre-signature bundles.
pub const ALL_MOULIN_COMPACT_SLOTS: u32 = (1 << (MOULIN_COMPACT_SLOTS as u32)) - 1;

/// Protocol 21 fixed journal record. Integer fields are big endian. Version,
/// flags and reserved bytes are implicit constants in the in-memory type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConsumedNonceFrame {
    pub kind: NonceTombstoneKind,
    pub key_slot: ThresholdKeySlot,
    pub epoch: u64,
    pub primary_id: u64,
    pub sub_slot: u32,
    pub bitmap: u32,
    pub key_id: [u8; 32],
    pub request_digest: [u8; 32],
    pub binding_digest: [u8; 32],
}
impl ConsumedNonceFrame {
    /// Isolated development tombstone. Live reservations use full digests.
    pub fn mldsa_bundle_slot(
        key_slot: ThresholdKeySlot,
        epoch: u64,
        primary_id: u64,
        sub_slot: u32,
        tag: [u8; 7],
    ) -> Self {
        let bitmap = if sub_slot == WHOLE_BUNDLE_SUB_SLOT {
            ALL_SLOTS
        } else {
            1u32.checked_shl(sub_slot).unwrap_or(0)
        };
        Self {
            kind: NonceTombstoneKind::MlDsaBundleSlot,
            key_slot,
            epoch,
            primary_id,
            sub_slot,
            bitmap,
            key_id: [0; 32],
            request_digest: [0; 32],
            binding_digest: Sha3_256::digest(tag).into(),
        }
    }
    pub fn tkd_session(
        key_slot: ThresholdKeySlot,
        epoch: u64,
        primary_id: u64,
        tag: [u8; 7],
    ) -> Self {
        Self {
            kind: NonceTombstoneKind::TkdSession,
            bitmap: 0,
            ..Self::mldsa_bundle_slot(key_slot, epoch, primary_id, 0, tag)
        }
    }
    /// Constructs a compact 6-slot `Moulin` pre-signature WAL tombstone (`sub_slot < 6` or
    /// [`WHOLE_BUNDLE_SUB_SLOT`], `RTA-CN-UPGRADE` §4.4.1).
    pub fn moulin_compact_bundle_slot(
        key_slot: ThresholdKeySlot,
        epoch: u64,
        bundle_id: u64,
        sub_slot: u32,
        tag: [u8; 7],
    ) -> Result<Self, String> {
        if key_slot == ThresholdKeySlot::Tkd {
            return Err("MOULIN_COMPACT_SLOT_REQUIRES_MLDSA_KEY_SLOT".into());
        }
        if sub_slot != WHOLE_BUNDLE_SUB_SLOT && (sub_slot as usize) >= MOULIN_COMPACT_SLOTS {
            return Err(format!(
                "MOULIN_COMPACT_SUB_SLOT_OUT_OF_RANGE: {sub_slot} >= {MOULIN_COMPACT_SLOTS}"
            ));
        }
        Ok(Self::mldsa_bundle_slot(
            key_slot,
            epoch,
            bundle_id,
            sub_slot,
            tag,
        ))
    }
    fn canonical(&self) -> bool {
        use NonceTombstoneKind::*;
        if self.kind != TkdSession && self.bitmap & !ALL_SLOTS != 0 {
            return false;
        }
        match self.kind {
            MlDsaBundleSlot => {
                self.key_id == [0; 32]
                    && self.request_digest == [0; 32]
                    && (if self.sub_slot == WHOLE_BUNDLE_SUB_SLOT {
                        self.bitmap == ALL_SLOTS
                    } else {
                        (self.sub_slot as usize) < rta_zk::threshold::SLOTS
                            && self.bitmap == 1 << self.sub_slot
                    })
            }
            TkdSession => {
                if self.key_id == [0; 32] {
                    self.bitmap == 0 && self.sub_slot == 0 && self.request_digest == [0; 32]
                } else {
                    self.key_slot == ThresholdKeySlot::Tkd
                        && (1..=rta_core::threshold::MASTER_LIMIT)
                            .contains(&u64::from(self.sub_slot))
                        && u64::from(self.bitmap) < rta_core::threshold::MASTER_LIMIT
                        && self.primary_id >> 56 < 5
                        && self.primary_id & ((1 << 56) - 1) != 0
                }
            }
            GenesisApproval => {
                self.epoch == 1 && self.primary_id == 1 && self.bitmap == 0 && self.sub_slot == 0
            }
            SenderAdvance => {
                self.key_slot != ThresholdKeySlot::Tkd
                    && (self.sub_slot as usize) + 1 < rta_zk::threshold::SLOTS
                    && self.bitmap != 0
            }
            OfflineStart | OfflineFreeze => {
                self.primary_id != 0 && self.bitmap == 0 && self.sub_slot == 0
            }
            Prepare => {
                self.key_slot != ThresholdKeySlot::Tkd
                    && self.primary_id > 0
                    && self.bitmap == 0
                    && (self.sub_slot as usize) < rta_zk::threshold::SLOTS
            }
            Material => self.bitmap == 0,
            Ready => {
                // `S03`: `bitmap` stores the exact sender `NodeId` (`1..=MAX_HEADER_NODE_ID = 65_535`)
                // directly so rotated/sparse committees with `NodeId > 16` persist and recover cleanly.
                self.bitmap >= 1
                    && self.bitmap <= rta_zk::poseidon::MAX_HEADER_NODE_ID
                    && (self.sub_slot as usize) < rta_zk::threshold::SLOTS
                    && self.key_slot != ThresholdKeySlot::Tkd
            }
            Reserve => self.sub_slot == 0 && self.bitmap == 0,
            Decision | ConsumeSlots | OpenWinner => {
                self.bitmap != 0 && (self.sub_slot as usize) < rta_zk::threshold::SLOTS
            }
            Close => self.bitmap == ALL_SLOTS,
        }
    }
}
impl FixedSize for ConsumedNonceFrame {
    const SIZE: usize = 128;
}
impl Write for ConsumedNonceFrame {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&[21, self.kind.to_u8(), slot_to_u8(self.key_slot), 0]);
        self.epoch.write(buf);
        self.primary_id.write(buf);
        self.sub_slot.write(buf);
        self.bitmap.write(buf);
        buf.put_u32(0);
        buf.put_slice(&self.key_id);
        buf.put_slice(&self.request_digest);
        buf.put_slice(&self.binding_digest);
    }
}
impl Read for ConsumedNonceFrame {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        if buf.get_u8() != 21 {
            return Err(CodecError::Invalid("WAL", "unsupported version"));
        }
        let kind = NonceTombstoneKind::from_u8(buf.get_u8())?;
        let key_slot = slot_from_u8(buf.get_u8())?;
        if buf.get_u8() != 0 {
            return Err(CodecError::Invalid("WAL", "unknown flags"));
        }
        let mut frame = Self {
            kind,
            key_slot,
            epoch: buf.get_u64(),
            primary_id: buf.get_u64(),
            sub_slot: buf.get_u32(),
            bitmap: buf.get_u32(),
            key_id: [0; 32],
            request_digest: [0; 32],
            binding_digest: [0; 32],
        };
        if buf.get_u32() != 0 {
            return Err(CodecError::Invalid("WAL", "nonzero reserved bytes"));
        }
        buf.copy_to_slice(&mut frame.key_id);
        buf.copy_to_slice(&mut frame.request_digest);
        buf.copy_to_slice(&mut frame.binding_digest);
        if !frame.canonical() {
            return Err(CodecError::Invalid("WAL", "noncanonical frame"));
        }
        Ok(frame)
    }
}

pub(crate) const WAL_FRAME_FLAG_MAC_V1: u8 = 0x01;
const FENCED_BUNDLE_FLOOR_META_KEY: U64 = U64::new(0, 11);
const FENCED_TKD_FLOOR_META_KEY: U64 = U64::new(0, 12);
const WAL_MAC_ENFORCED_META_KEY: U64 = U64::new(0, 13);

pub(crate) fn compute_wal_frame_mac(
    mac_key: &[u8; 32],
    wal_pos: u64,
    frame: &ConsumedNonceFrame,
) -> u32 {
    let mut h = Sha3_256::new();
    h.update(b"RTA-SIGNER-WAL-FRAME-MAC-V1|");
    h.update(mac_key);
    h.update(wal_pos.to_be_bytes());
    h.update([21, frame.kind.to_u8(), slot_to_u8(frame.key_slot)]);
    h.update(frame.epoch.to_be_bytes());
    h.update(frame.primary_id.to_be_bytes());
    h.update(frame.sub_slot.to_be_bytes());
    h.update(frame.bitmap.to_be_bytes());
    h.update(frame.key_id);
    h.update(frame.request_digest);
    h.update(frame.binding_digest);
    let digest: [u8; 32] = h.finalize().into();
    u32::from_be_bytes(digest[..4].try_into().unwrap()).max(1)
}

/// On-disk `128 B` fixed WAL frame carrying an optional vault-keyed position-bound MAC tag in the
/// `flags` + `u32` header slot (`F-07`), while keeping [`ConsumedNonceFrame`] equality purely logical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WireNonceFrame {
    pub frame: ConsumedNonceFrame,
    pub flags: u8,
    pub mac_tag: u32,
}

impl WireNonceFrame {
    pub fn authenticated(frame: ConsumedNonceFrame, mac_key: &[u8; 32], wal_pos: u64) -> Self {
        Self {
            frame,
            flags: WAL_FRAME_FLAG_MAC_V1,
            mac_tag: compute_wal_frame_mac(mac_key, wal_pos, &frame),
        }
    }
}

impl FixedSize for WireNonceFrame {
    const SIZE: usize = 128;
}

impl Write for WireNonceFrame {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&[
            21,
            self.frame.kind.to_u8(),
            slot_to_u8(self.frame.key_slot),
            self.flags,
        ]);
        self.frame.epoch.write(buf);
        self.frame.primary_id.write(buf);
        self.frame.sub_slot.write(buf);
        self.frame.bitmap.write(buf);
        buf.put_u32(self.mac_tag);
        buf.put_slice(&self.frame.key_id);
        buf.put_slice(&self.frame.request_digest);
        buf.put_slice(&self.frame.binding_digest);
    }
}

impl Read for WireNonceFrame {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        if buf.get_u8() != 21 {
            return Err(CodecError::Invalid("WAL", "unsupported version"));
        }
        let kind = NonceTombstoneKind::from_u8(buf.get_u8())?;
        let key_slot = slot_from_u8(buf.get_u8())?;
        let flags = buf.get_u8();
        if flags != 0 && flags != WAL_FRAME_FLAG_MAC_V1 {
            return Err(CodecError::Invalid("WAL", "unknown flags"));
        }
        let mut frame = ConsumedNonceFrame {
            kind,
            key_slot,
            epoch: buf.get_u64(),
            primary_id: buf.get_u64(),
            sub_slot: buf.get_u32(),
            bitmap: buf.get_u32(),
            key_id: [0; 32],
            request_digest: [0; 32],
            binding_digest: [0; 32],
        };
        let mac_tag = buf.get_u32();
        if flags == 0 && mac_tag != 0 {
            return Err(CodecError::Invalid("WAL", "nonzero reserved bytes"));
        }
        if flags == WAL_FRAME_FLAG_MAC_V1 && mac_tag == 0 {
            return Err(CodecError::Invalid("WAL", "zero MAC tag"));
        }
        buf.copy_to_slice(&mut frame.key_id);
        buf.copy_to_slice(&mut frame.request_digest);
        buf.copy_to_slice(&mut frame.binding_digest);
        if !frame.canonical() {
            return Err(CodecError::Invalid("WAL", "noncanonical frame"));
        }
        Ok(Self {
            frame,
            flags,
            mac_tag,
        })
    }
}

type ReservationKey = (ThresholdKeySlot, [u8; 32], u64, u64);
#[derive(Clone, Default)]
struct JournalIndex {
    reservations: BTreeMap<ReservationKey, ConsumedNonceFrame>,
    approvals: BTreeMap<(NonceTombstoneKind, ReservationKey, u32), ConsumedNonceFrame>,
    started: BTreeMap<(ThresholdKeySlot, [u8; 32], u64), u64>,
    frozen: BTreeSet<ReservationKey>,
    ready: BTreeMap<(ReservationKey, u32), BTreeMap<u32, [u8; 32]>>,
    materials: BTreeSet<(ThresholdKeySlot, [u8; 32], u64, [u8; 32])>,
    derived: BTreeMap<([u8; 32], u64), ConsumedNonceFrame>,
    // Exact 64-bit pages, including gaps and out-of-order reservations.
    // Never discard these when reclaiming the much larger delivery frames.
    sessions: BTreeMap<([u8; 32], u64), u64>,
    uses: BTreeMap<([u8; 32], u32), u64>,
    slots: BTreeMap<([u8; 32], u64, u32), u64>,
    session_count: usize,
    epoch_slots: BTreeMap<(u64, u32, [u8; 32]), u64>,
}
impl JournalIndex {
    fn spent(&self, key: [u8; 32], sid: u64) -> bool {
        self.sessions
            .get(&(key, sid / 64))
            .is_some_and(|word| word & (1 << (sid % 64)) != 0)
    }

    fn use_spent(&self, key: [u8; 32], sub_slot: u32) -> bool {
        self.uses
            .get(&(key, sub_slot / 64))
            .is_some_and(|word| word & (1u64 << (sub_slot % 64)) != 0)
    }

    fn slot_spent(&self, key: [u8; 32], epoch: u64, slot_id: u32) -> bool {
        self.slots
            .get(&(key, epoch, slot_id / 64))
            .is_some_and(|word| word & (1u64 << (slot_id % 64)) != 0)
    }

    fn forget_delivery(&mut self, epoch: u64, key: [u8; 32], slot: u32) {
        if let Some(sid) = self.epoch_slots.remove(&(epoch, slot, key)) {
            self.derived.remove(&(key, sid));
        }
    }

    fn accept(&mut self, f: ConsumedNonceFrame) -> Result<(), String> {
        use NonceTombstoneKind::*;
        if !f.canonical()
            || f.key_id == [0; 32]
            || f.request_digest == [0; 32]
            || f.binding_digest == [0; 32]
            || f.epoch == 0
        {
            return Err("invalid scoped tombstone".into());
        }
        let k = (f.key_slot, f.key_id, f.epoch, f.primary_id);
        let ok = match f.kind {
            GenesisApproval | Prepare => {
                if let std::collections::btree_map::Entry::Vacant(v) =
                    self.approvals.entry((f.kind, k, f.sub_slot))
                {
                    v.insert(f);
                    true
                } else {
                    false
                }
            }
            OfflineStart => {
                let last = self
                    .started
                    .entry((f.key_slot, f.key_id, f.epoch))
                    .or_default();
                if f.primary_id <= *last {
                    false
                } else {
                    *last = f.primary_id;
                    true
                }
            }
            OfflineFreeze => self.frozen.insert(k),
            Ready => {
                let entries = self.ready.entry((k, f.sub_slot)).or_default();
                let sender = f.bitmap;
                if let std::collections::btree_map::Entry::Vacant(v) = entries.entry(sender) {
                    v.insert(f.binding_digest);
                    true
                } else {
                    false
                }
            }
            Material => self
                .materials
                .insert((f.key_slot, f.key_id, f.epoch, f.binding_digest)),
            TkdSession => {
                // The per-master use index never resets. The slot number resets at rotation.
                let slot_id = f.bitmap;
                let use_page = (f.key_id, f.sub_slot / 64);
                let use_mask = 1u64 << (f.sub_slot % 64);
                let slot_page = (f.key_id, f.epoch, slot_id / 64);
                let slot_mask = 1u64 << (slot_id % 64);
                if self.spent(f.key_id, f.primary_id)
                    || self
                        .uses
                        .get(&use_page)
                        .is_some_and(|word| word & use_mask != 0)
                    || self
                        .slots
                        .get(&slot_page)
                        .is_some_and(|word| word & slot_mask != 0)
                {
                    false
                } else {
                    *self
                        .sessions
                        .entry((f.key_id, f.primary_id / 64))
                        .or_default() |= 1 << (f.primary_id % 64);
                    *self.uses.entry(use_page).or_default() |= use_mask;
                    *self.slots.entry(slot_page).or_default() |= slot_mask;
                    self.session_count += 1;
                    self.derived.insert((f.key_id, f.primary_id), f);
                    self.epoch_slots
                        .insert((f.epoch, slot_id, f.key_id), f.primary_id);
                    true
                }
            }
            Reserve
                if f.key_slot != ThresholdKeySlot::Tkd && !self.reservations.contains_key(&k) =>
            {
                self.reservations.insert(k, f);
                true
            }
            ConsumeSlots | Decision | SenderAdvance | OpenWinner | Close => {
                let last = self.reservations.get_mut(&k).ok_or("unreserved bundle")?;
                if last.request_digest != f.request_digest || last.kind == Close {
                    return Err("closed or conflicting reservation".into());
                }
                let valid = match f.kind {
                    ConsumeSlots => {
                        (last.kind == Reserve && f.sub_slot == 0
                            || matches!(last.kind, Decision | SenderAdvance)
                                && f.sub_slot == last.sub_slot + 1)
                            && f.bitmap != last.bitmap
                            && f.bitmap & last.bitmap == last.bitmap
                            && f.bitmap & (f.bitmap + 1) == 0
                    }
                    Decision | SenderAdvance => {
                        last.kind == ConsumeSlots
                            && last.sub_slot == f.sub_slot
                            && last.bitmap == f.bitmap
                    }
                    OpenWinner => {
                        last.kind == Decision
                            && last.sub_slot == f.sub_slot
                            && last.bitmap == f.bitmap
                    }
                    Close => true,
                    _ => false,
                };
                if valid {
                    *last = f;
                }
                valid
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err("replayed or out-of-order WAL transition".into())
        }
    }
    fn retire(&mut self) {
        for f in self.reservations.values_mut() {
            f.kind = NonceTombstoneKind::Close;
            f.bitmap = ALL_SLOTS;
        }
    }
}

/// Plaintext payload encrypted inside the `rta-signer` vault (strictly zeroized on drop; `Debug`
/// redacts every secret field).
#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct SignerVaultData {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub key_slot: ThresholdKeySlot,
    #[cbor(key = 3)]
    pub epoch: u64,
    /// Persistent `ML-DSA-65` identity seed (`32 B`) for `COSE_Sign1` and P2P PQ-mTLS.
    #[cbor(key = 4)]
    pub auth_sk_seed: ByteArray<32>,
    /// Persistent FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
    #[cbor(key = 5)]
    pub kem_ek: ByteBuf,
    /// Persistent FIPS 203 `ML-KEM-768` decapsulation key (`2,400 B`).
    #[cbor(key = 6)]
    pub kem_dk: ByteBuf,
    /// Current epoch canonical `ML-DSA-65` share coefficients (`1,280` mod `q` for `Root`/`Ica`;
    /// strictly empty for `Tkd`).
    #[cbor(key = 7)]
    pub share_coeffs: Vec<u64>,
    /// Optional legacy blinding vector coefficients (strictly empty for `Tkd`).
    #[cbor(key = 8)]
    pub blind_coeffs: Vec<u64>,
    /// Private 32-byte blinding salt `rho_i^(e)` opening on-chain Poseidon2 commitment `C_i^(e)`.
    #[cbor(key = 9)]
    pub share_salt: ByteArray<32>,
    /// Only THIS replica's shared pairwise PRF seeds (`peer_id -> 32 B seed`).
    #[cbor(key = 10)]
    pub pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 11)]
    pub offline: Option<crate::ceremony_net::StoredKey>,
    /// Compact Module-MP12 `PQ-TKD` V3 vault payload (`ByteBuf`, encrypted slot records live separately).
    #[cbor(key = 12)]
    pub tkd_mp12_payload: Option<ByteBuf>,
}

#[cfg(test)]
std::thread_local! {
    static LEGACY_HEADER_READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

impl std::fmt::Debug for SignerVaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerVaultData")
            .field("node_id", &self.node_id)
            .field("key_slot", &self.key_slot)
            .field("epoch", &self.epoch)
            .field("share_coeffs_len", &self.share_coeffs.len())
            .field(
                "tkd_mp12_payload_len",
                &self.tkd_mp12_payload.as_ref().map_or(0, |b| b.len()),
            )
            .field(
                "pairwise_peers",
                &self.pairwise_seeds.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for SignerVaultData {
    fn drop(&mut self) {
        (*self.auth_sk_seed).zeroize();
        self.kem_dk.as_mut().zeroize();
        self.share_coeffs.zeroize();
        self.blind_coeffs.zeroize();
        (*self.share_salt).zeroize();
        if let Some(ref mut buf) = self.tkd_mp12_payload {
            buf.as_mut().zeroize();
        }
        for seed in self.pairwise_seeds.values_mut() {
            (**seed).zeroize();
        }
    }
}

impl SignerVaultData {
    /// Builds the `RegisterL2Signer` payload for the operator `account` behind this replica, with
    /// the heartbeat that clears missed-duty strikes. The heartbeat is bound to `beacon`, the
    /// latest `(round, output)`, so it must be finalized before the next `StrongBeacon` round.
    pub fn l2_registration(
        &self,
        chain_id: &str,
        account: AccountId,
        beacon: (u64, &[u8; 32]),
        endpoint_hint: &str,
    ) -> Result<SystemPrimitivePayload, String> {
        if account.is_system_reserved() {
            return Err("operator account is system reserved".into());
        }
        validate_endpoint_hint(endpoint_hint)?;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.auth_sk_seed);
        let sig = sign_l2_liveness_heartbeat(chain_id, account, beacon.0, beacon.1, &sk)?;
        Ok(SystemPrimitivePayload::RegisterL2Signer {
            auth_pk: pk.into_bytes().into(),
            kem_ek: ByteBuf::from(self.kem_ek.to_vec()),
            endpoint_hint: endpoint_hint.into(),
            liveness_sig: Some(ByteBuf::from(sig.to_vec())),
        })
    }

    /// Generates a fresh standalone `rta-signer` vault identity (independent `ML-DSA-65` +
    /// `ML-KEM-768` keypairs) with zero reliance on any shared genesis seed.
    pub fn generate_fresh(
        node_id: NodeId,
        key_slot: ThresholdKeySlot,
        epoch: u64,
        share_coeffs: Vec<u64>,
        blind_coeffs: Vec<u64>,
        pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
    ) -> Self {
        let mut rng = os_seeded_rng();
        let mut auth_seed = Zeroizing::new([0u8; 32]);
        let mut kem_d = Zeroizing::new([0u8; 32]);
        let mut kem_z = Zeroizing::new([0u8; 32]);
        let mut share_salt = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *auth_seed);
        rng.fill(&mut *kem_d);
        rng.fill(&mut *kem_z);
        rng.fill(&mut *share_salt);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*kem_d, *kem_z);
        Self {
            node_id,
            key_slot,
            epoch,
            auth_sk_seed: ByteArray::new(*auth_seed),
            kem_ek: ByteBuf::from(ek.into_bytes().to_vec()),
            kem_dk: ByteBuf::from(dk.into_bytes().to_vec()),
            share_coeffs,
            blind_coeffs,
            offline: None,
            share_salt: ByteArray::new(*share_salt),
            pairwise_seeds: pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
            tkd_mp12_payload: None,
        }
    }

    /// Generates a fresh `ThresholdKeySlot::Tkd` vault holding a compact binary
    /// Module-MP12 `tkd_mp12_payload`.
    pub fn generate_fresh_tkd(
        node_id: NodeId,
        epoch: u64,
        mut tkd_payload: Zeroizing<Vec<u8>>,
        pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
    ) -> Self {
        let mut data = Self::generate_fresh(
            node_id,
            ThresholdKeySlot::Tkd,
            epoch,
            Vec::new(),
            Vec::new(),
            pairwise_seeds,
        );
        if !tkd_payload.is_empty() {
            data.tkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *tkd_payload)));
        }
        data
    }

    fn legacy_header_owner(&self) -> Result<Option<(u64, [u8; 32])>, String> {
        let Some(raw) = &self.tkd_mp12_payload else {
            return Ok(None);
        };
        #[cfg(test)]
        LEGACY_HEADER_READS.set(LEGACY_HEADER_READS.get() + 1);
        let header = rta_core::pq_tkd::tkd_vault_master_id(raw)?;
        let roster = self.offline.as_ref().map(|key| *key.key_id);
        if matches!((header, roster), (Some(h), Some(r)) if h != r) {
            return Err("TKD_DERIVED_BINDING_CONFLICT".into());
        }
        Ok(header.or(roster).map(|owner| (self.epoch, owner)))
    }

    /// Returns `true` iff this vault holds active provisioned secret share material.
    pub fn has_active_share(&self) -> bool {
        match self.key_slot {
            ThresholdKeySlot::Tkd => self
                .tkd_mp12_payload
                .as_ref()
                .is_some_and(|b| !b.is_empty()),
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => !self.share_coeffs.is_empty(),
        }
    }

    /// Enforces current share semantics and algebraically verifies `Tkd` vault openings (`Z07`, `V14`).
    pub fn validate_share_semantics(&self) -> Result<(), String> {
        match self.key_slot {
            ThresholdKeySlot::Tkd => {
                if !self.share_coeffs.is_empty() || !self.blind_coeffs.is_empty() {
                    return Err(
                        "VAULT_CORRUPT: Tkd vault must not contain legacy u64 share_coeffs/blind_coeffs"
                            .into(),
                    );
                }
                if let Some(ref raw) = self.tkd_mp12_payload {
                    if raw.is_empty() {
                        return Err("VAULT_CORRUPT: empty Tkd MP12 payload".into());
                    }
                    let _ = rta_core::committee::compute_tkd_vault_bytes_share_commitment(
                        self.epoch,
                        self.node_id,
                        raw,
                    )?;
                }
                Ok(())
            }
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                if self.tkd_mp12_payload.is_some() {
                    return Err(
                        "VAULT_CORRUPT: ML-DSA-65 vault must not contain Tkd MP12 payload".into(),
                    );
                }
                if !self.share_coeffs.is_empty() {
                    if self.share_coeffs.len() != rta_zk::MLDSA_COEFFS {
                        return Err(format!(
                            "VAULT_CORRUPT: expected {} ML-DSA-65 share coeffs, got {}",
                            rta_zk::MLDSA_COEFFS,
                            self.share_coeffs.len()
                        ));
                    }
                    if self.share_coeffs.iter().any(|&c| c >= rta_zk::Q_MLDSA) {
                        return Err("VAULT_CORRUPT: non-canonical ML-DSA-65 share coeff".into());
                    }
                }
                Ok(())
            }
        }
    }

    /// Computes and verifies this vault's active Poseidon2 share/anchor commitment `C_i^(e)`
    /// across both `ML-DSA-65` (`Root`/`Ica`) and Module-MP12 `Tkd` (`Z07`, `V13`, `V14`).
    pub fn active_share_commitment(&self) -> Result<[u8; 32], String> {
        match self.key_slot {
            ThresholdKeySlot::Tkd => {
                if !self.share_coeffs.is_empty() || !self.blind_coeffs.is_empty() {
                    return Err("legacy TKD vault share".into());
                }
                let raw = self
                    .tkd_mp12_payload
                    .as_ref()
                    .ok_or_else(|| "UNPROVISIONED_TKD_VAULT_SHARE".to_string())?;
                rta_core::committee::compute_tkd_vault_bytes_share_commitment(
                    self.epoch,
                    self.node_id,
                    raw,
                )
            }
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                self.validate_share_semantics()?;
                rta_zk::compute_share_commitment(
                    self.key_slot.tag_byte(),
                    self.key_slot.share_profile(),
                    self.epoch,
                    self.node_id,
                    &self.share_coeffs,
                    &self.share_salt,
                )
            }
        }
    }

    /// Reconstructs this replica's `ML-DSA-65` `[Poly; L]` secret share from `share_coeffs`.
    pub fn mldsa_s1_share(&self) -> Result<[Poly; L], String> {
        rta_core::committee::mldsa_share_from_u64(&self.share_coeffs)
    }

    /// Reconstructs this replica's [`PairwisePrfBook`] from its local `pairwise_seeds`.
    pub fn pairwise_prf_book(&self) -> PairwisePrfBook {
        PairwisePrfBook {
            peer_seeds: self
                .pairwise_seeds
                .iter()
                .map(|(&id, s)| (id, **s))
                .collect(),
        }
    }
}

fn derive_vault_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    kdf_rounds: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if kdf_rounds == 0 {
        return Err("VAULT_KDF_INVALID: kdf_rounds must be >= 1".into());
    }
    let (m_cost_kib, t_cost, p_cost) = if kdf_rounds >= VAULT_KDF_ROUNDS {
        (
            VAULT_ARGON2_M_COST_KIB,
            VAULT_ARGON2_T_COST,
            VAULT_ARGON2_P_COST,
        )
    } else {
        // Lightweight deterministic test profile (`256 KiB`, `1` pass) used exclusively when
        // tests call `create_with_rounds(..., < 100_000)` under the 16 GB RAM host guardrail.
        (256u32, 1u32, 1u32)
    };
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("VAULT_KDF_PARAMS_INVALID: {e}"))?;
    let mut domain_salt = Zeroizing::new([0u8; 32]);
    let mut h = Sha3_256::new();
    h.update(b"RTA-SIGNER-VAULT-ARGON2ID-V24|");
    h.update(VAULT_FORMAT_VERSION.to_be_bytes());
    h.update(m_cost_kib.to_be_bytes());
    h.update(t_cost.to_be_bytes());
    h.update(p_cost.to_be_bytes());
    h.update(salt);
    domain_salt.copy_from_slice(&h.finalize());

    let mut out_key = Zeroizing::new([0u8; 32]);
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::secret_slice(passphrase);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, domain_salt.as_slice(), &mut *out_key)
        .map_err(|e| format!("VAULT_ARGON2ID_FAILED: {e}"))?;
    rta_ct::secret_slice(&*out_key);
    Ok(out_key)
}

/// Encrypts `data` into the canonical `RTAVLT21` wire format with fresh random salt & nonce.
pub fn encrypt_vault_bytes(
    data: &SignerVaultData,
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::wiped!(65536, {
        data.validate_share_semantics()?;
        let mut rng = os_seeded_rng();
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt);
        rng.fill(&mut nonce_bytes);

        let mut header = Vec::with_capacity(VAULT_HEADER_LEN);
        header.extend_from_slice(VAULT_MAGIC);
        header.extend_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_bytes);

        let plaintext = Zeroizing::new(
            cbor2::to_canonical_vec(data).map_err(|e| format!("vault CBOR encode failed: {e}"))?,
        );
        rta_ct::secret_slice(&plaintext);
        if plaintext.len() > MAX_ENCRYPTED_VAULT_BYTES - VAULT_HEADER_LEN - 16 {
            return Err("vault exceeds recoverable metadata limit".into());
        }
        let key = derive_vault_key(passphrase, &salt, kdf_rounds)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| "vault AEAD key init failed".to_string())?;
        let ciphertext = cipher
            .encrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &header,
                },
            )
            .map_err(|_| "vault AEAD encryption failed".to_string())?;
        rta_ct::open_slice(&ciphertext);

        let mut out = Vec::with_capacity(header.len() + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    });
}

/// Decrypts and authenticates `RTAVLT21` ciphertext bytes using `passphrase`.
pub fn decrypt_vault_bytes(
    raw: &[u8],
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<SignerVaultData, String> {
    let _hw = rta_ct::hw::HardwareCtGuard::enter();
    rta_ct::wiped!(65536, {
        if raw.len() < VAULT_HEADER_LEN + 16 || raw.len() > MAX_ENCRYPTED_VAULT_BYTES {
            return Err("VAULT_CORRUPT: payload shorter than header + AEAD tag".into());
        }
        if &raw[..8] != VAULT_MAGIC {
            return Err("VAULT_CORRUPT: invalid magic header".into());
        }
        let ver = u16::from_be_bytes([raw[8], raw[9]]);
        if ver != VAULT_FORMAT_VERSION {
            return Err(format!("VAULT_UNSUPPORTED_VERSION: {ver}"));
        }
        let salt: [u8; 16] = raw[10..26].try_into().unwrap();
        let nonce_bytes: [u8; 12] = raw[26..38].try_into().unwrap();
        let header = &raw[..VAULT_HEADER_LEN];
        let ciphertext = &raw[VAULT_HEADER_LEN..];

        let key = derive_vault_key(passphrase, &salt, kdf_rounds)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&*key)
            .map_err(|_| "vault AEAD key init failed".to_string())?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    (&nonce_bytes).into(),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| "VAULT_AUTH_FAILED: wrong passphrase or tampered vault".to_string())?,
        );
        let decoded: SignerVaultData = cbor2::from_slice(&plaintext)
            .map_err(|e| format!("VAULT_CORRUPT: CBOR decode failed: {e}"))?;
        decoded.validate_share_semantics()?;
        Ok(decoded)
    });
}

fn vault_blob_meta_key() -> U64 {
    U64::new(VAULT_BLOB_META_KEY_PREFIX, 0)
}

fn fixed_wal_config(partition_prefix: &str) -> FixedJournalConfig {
    FixedJournalConfig {
        partition: format!("{partition_prefix}-nonce-wal"),
        items_per_blob: NZU64!(4_096),
        page_cache: CacheRef::new(
            commonware_runtime::buffer::paged::page_size(4_096),
            NZUsize!(64),
        ),
        write_buffer: NZUsize!(32 * 1024),
        replay_buffer: NZUsize!(64 * 1024),
    }
}

fn scoped_runtime_wal_config(partition_prefix: &str) -> VariableJournalConfig<(RangeCfg<usize>, ())> {
    VariableJournalConfig {
        partition: format!("{partition_prefix}-tkd-scoped-wal"),
        items_per_section: NZU64!(4_096),
        write_buffer: NZUsize!(32 * 1024),
        replay_buffer: NZUsize!(64 * 1024),
        compression: None,
        codec_config: ((0..=(MAX_ENCRYPTED_VAULT_BYTES + 64)).into(), ()),
        page_cache: CacheRef::new(
            commonware_runtime::buffer::paged::page_size(4_096),
            NZUsize!(64),
        ),
    }
}

/// Type alias matching `RFC-002 §6.1`.
pub type SignerVault<E> = IsolatedSignerVault<E>;

/// Commonware-backed isolated L2 signer vault (`RFC-002 §6`):
/// - Dual-blob ping-pong + `CRC32` [`Metadata`] for encrypted `RTAVLT21` key share storage;
/// - Fixed-frame [`FixedJournal<E, ConsumedNonceFrame>`] (`128 B` logical frames inside `CRC32`-protected
///   `PageCache` pages) for crash-safe Nonce and `PQ-TKD` session tombstones.
pub struct IsolatedSignerVault<E: StorageContext> {
    pub(crate) kdf_rounds: u32,
    storage_ctx: E,
    slot_blob_partition: String,
    pub data: SignerVaultData,
    pub(crate) staged: Option<SignerVaultData>,
    pub(crate) using_staged: bool,
    vault_meta: Option<Metadata<E, U64, Vec<u8>>>,
    nonce_meta: Option<Metadata<E, U64, Vec<u8>>>,
    tkd_slots: Option<Metadata<E, slots::SlotKey, Vec<u8>>>,
    scoped_runtime_meta: Option<Metadata<E, slots::SlotKey, Vec<u8>>>,
    scoped_runtime_records: BTreeMap<slots::SlotKey, Vec<u8>>,
    scoped_runtime_wal: Option<VariableJournal<E, Vec<u8>>>,
    scoped_runtime_wal_dead_ops: usize,
    dispute_meta: Option<Metadata<E, material::DeliveryKey, Vec<u8>>>,
    wal: Option<FixedJournal<E, WireNonceFrame>>,
    fenced_bundle_floor: Option<u64>,
    fenced_tkd_floor: Option<u64>,
    poisoned: bool,
    journal_index: JournalIndex,
    consumed_bundle_slots: BTreeSet<(ThresholdKeySlot, u64, u64, u32)>,
    consumed_whole_bundles: BTreeSet<u64>,
    consumed_any_slot_bundles: BTreeSet<u64>,
    legacy_tkd_sessions: BTreeMap<u64, u64>,
    // Extract these public identities once from each authenticated vault generation.
    legacy_owner: Option<(u64, [u8; 32])>,
    staged_legacy_owner: Option<(u64, [u8; 32])>,
    cached_tkd_share: Option<VerifiedPool>,
    scoped_cache: masters::ScopedMasterRuntime,
}

// The public data field is also used by fixture builders. Compare the exact
// serialized value so replacing a payload cannot reuse the prior verification.
struct VerifiedPool {
    bytes: Zeroizing<Vec<u8>>,
    commitment: [u8; 32],
    share: Arc<rta_core::pq_tkd::ReplicaTkdShare>,
}

/// Retries of one `PQ-TKD` session keep its base id and count attempts in the bits above it, so
/// ordering raw ids would let a retry slip past a rollback fence.
const fn tkd_base_session(session_id: u64) -> u64 {
    session_id & (rta_core::p2p_node::TKD_BASE_SESSION_LIMIT - 1)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    /// Returns `true` if a prior ownership-consuming WAL or Metadata I/O failure left the vault
    /// handle unavailable. Callers must drop and re-open the vault to recover cleanly.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn check_not_poisoned(&self) -> Result<(), String> {
        if self.poisoned {
            Err("SIGNER_VAULT_POISONED: reopen IsolatedSignerVault after storage I/O failure".into())
        } else {
            Ok(())
        }
    }

    fn take_wal(&mut self) -> Result<FixedJournal<E, WireNonceFrame>, String> {
        self.check_not_poisoned()?;
        self.wal
            .take()
            .ok_or_else(|| "SIGNER_VAULT_POISONED: signer WAL handle missing".into())
    }

    pub(crate) fn wal_frame_mac_key(&self) -> Zeroizing<[u8; 32]> {
        let mut h = Sha3_256::new();
        h.update(b"RTA-SIGNER-WAL-MAC-KEY-V1|");
        h.update([slot_to_u8(self.data.key_slot)]);
        h.update(self.data.auth_sk_seed.as_slice());
        Zeroizing::new(h.finalize().into())
    }

    pub fn fenced_high_water_floors(&self) -> (u64, u64) {
        (
            self.fenced_bundle_floor.unwrap_or(0),
            self.fenced_tkd_floor.unwrap_or(0),
        )
    }

    pub fn fenced_high_water_bounds(&self) -> (Option<u64>, Option<u64>) {
        (self.fenced_bundle_floor, self.fenced_tkd_floor)
    }

    #[inline]
    fn is_bundle_id_fenced(&self, bundle_id: u64) -> bool {
        self.fenced_bundle_floor
            .is_some_and(|floor| bundle_id <= floor)
    }

    #[inline]
    fn is_tkd_session_fenced(&self, session_id: u64) -> bool {
        self.fenced_tkd_floor
            .is_some_and(|floor| tkd_base_session(session_id) <= tkd_base_session(floor))
    }

    /// Durably advances this signer's monotonic bundle / `PQ-TKD` session high-water fences
    /// using explicit `Option<u64>` bounds (where `Some(0)` explicitly fences ID `0` inclusive,
    /// while `None` leaves that axis unchanged). A session bound may carry retry bits: the fence
    /// covers every attempt of each base session up to it.
    pub async fn fence_attested_high_water_exact(
        &mut self,
        attested_max_bundle_id: Option<u64>,
        attested_max_tkd_session: Option<u64>,
    ) -> Result<(Option<u64>, Option<u64>), String> {
        self.check_not_poisoned()?;
        let next_bundle = match (self.fenced_bundle_floor, attested_max_bundle_id) {
            (Some(cur), Some(req)) => Some(cur.max(req)),
            (Some(cur), None) => Some(cur),
            (None, Some(req)) => Some(req),
            (None, None) => None,
        };
        let next_tkd = self
            .fenced_tkd_floor
            .into_iter()
            .chain(attested_max_tkd_session)
            .map(tkd_base_session)
            .max();
        if next_bundle == self.fenced_bundle_floor && next_tkd == self.fenced_tkd_floor {
            return Ok((next_bundle, next_tkd));
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if let Some(b) = next_bundle {
            meta.put(FENCED_BUNDLE_FLOOR_META_KEY, b.to_be_bytes().to_vec());
        }
        if let Some(t) = next_tkd {
            meta.put(FENCED_TKD_FLOOR_META_KEY, t.to_be_bytes().to_vec());
        }
        let synced = meta
            .sync()
            .await
            .map_err(|e| format!("sync attested WAL high-water fence failed: {e}"))?;
        self.vault_meta = Some(synced);
        self.fenced_bundle_floor = next_bundle;
        self.fenced_tkd_floor = next_tkd;
        self.poisoned = false;
        Ok((next_bundle, next_tkd))
    }

    /// Durably advances this signer's monotonic bundle / `PQ-TKD` session high-water fences against
    /// peer-quorum or L1-attested watermarks (`F-07` VM-snapshot rollback defense; non-zero inputs
    /// advance the respective axis, while `0` leaves that axis unchanged — use
    /// [`Self::fence_attested_high_water_exact`] to explicitly fence ID `0`).
    pub async fn fence_attested_high_water(
        &mut self,
        attested_max_bundle_id: u64,
        attested_max_tkd_session: u64,
    ) -> Result<(u64, u64), String> {
        let (b, t) = self
            .fence_attested_high_water_exact(
                (attested_max_bundle_id > 0).then_some(attested_max_bundle_id),
                (attested_max_tkd_session > 0).then_some(attested_max_tkd_session),
            )
            .await?;
        Ok((b.unwrap_or(0), t.unwrap_or(0)))
    }

    fn take_vault_meta(&mut self) -> Result<Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        // Persist the high-water mark with the next metadata write, never
        // pay a second sync for an individual journal frame.
        let size = self.wal.as_ref().ok_or("missing signer WAL")?.size();
        let mut meta = self.vault_meta.take().ok_or("missing signer metadata")?;
        meta.put(U64::new(0, 1), size.to_be_bytes().to_vec());
        Ok(meta)
    }

    fn matching_pool(&self) -> Option<&VerifiedPool> {
        let cached = self.cached_tkd_share.as_ref()?;
        let data = &self.data;
        (data.key_slot == ThresholdKeySlot::Tkd
            && data.node_id == cached.share.node_id
            && data.epoch == cached.share.epoch
            && data.share_coeffs.is_empty()
            && data.blind_coeffs.is_empty()
            && cached.bytes.as_slice() == data.tkd_mp12_payload.as_ref()?.as_slice())
        .then_some(cached)
    }

    pub(crate) fn verified_commitment(&self) -> Result<[u8; 32], String> {
        if let Some(cached) = self.matching_pool() {
            return Ok(cached.commitment);
        }
        self.data.active_share_commitment()
    }

    pub fn load_cached_tkd_share(
        &mut self,
        epoch: u64,
        mpk: &rta_core::pq_tkd::PqTkdMasterPublicKey,
    ) -> Result<Arc<rta_core::pq_tkd::ReplicaTkdShare>, String> {
        self.load_cached_tkd_share_for_anchor(epoch, mpk, None)
    }

    pub fn load_cached_tkd_share_for_anchor(
        &mut self,
        epoch: u64,
        mpk: &rta_core::pq_tkd::PqTkdMasterPublicKey,
        expected_anchor: Option<&[u8; 32]>,
    ) -> Result<Arc<rta_core::pq_tkd::ReplicaTkdShare>, String> {
        self.check_not_poisoned()?;
        if self.data.tkd_mp12_payload.is_none() {
            return self.load_imported_master_for_anchor(epoch, mpk, expected_anchor);
        }
        let raw_payload = self
            .data
            .tkd_mp12_payload
            .as_ref()
            .ok_or("unprovisioned Tkd MP12 vault payload")?;
        let node = self.data.node_id;
        if let Some(cached) = self.matching_pool() {
            if cached.share.epoch == epoch && &cached.share.mpk == mpk {
                return Ok(Arc::clone(&cached.share));
            }
        }
        let rep = rta_core::committee::tkd_share_from_vault_bytes(
            node,
            epoch,
            mpk,
            raw_payload,
            self.data.pairwise_prf_book(),
        )?;
        let key_id = mpk.master_key_id()?;
        if self.legacy_owner.is_some_and(|pin| pin != (epoch, key_id)) {
            return Err("TKD_DERIVED_BINDING_CONFLICT".into());
        }
        {
            let mut rt = rep
                .runtime_slots
                .lock()
                .map_err(|_| "slot cache poisoned")?;
            rt.detached_slots.extend(
                rep.public_anchor
                    .perturb_commitments
                    .keys()
                    .copied()
                    .filter(|&id| self.has_slot_record(&rep, id)),
            );
            for f in self
                .journal_index
                .derived
                .values()
                .filter(|f| f.key_id == key_id && f.epoch == epoch)
            {
                let slot = u64::from(f.bitmap);
                rt.reserved_slots.insert(slot, f.primary_id);
                if let Some(b) = self.legacy_binding_for_frame(f)? {
                    rt.consumed_slots
                        .insert(slot, (b.session_id, *b.delta_z_digest));
                }
            }
        }
        let arc = Arc::new(rep);
        self.cached_tkd_share = Some(VerifiedPool {
            commitment: arc.public_anchor.anchor_commitment(epoch, node)?,
            share: Arc::clone(&arc),
            bytes: Zeroizing::new(raw_payload.to_vec()),
        });
        Ok(arc)
    }

    fn tkd_binding_meta_key(session: u64) -> U64 {
        U64::new(TKD_DERIVED_BINDING_PREFIX, session)
    }

    /// Persists the exact `(decision, epoch, session_id, slot_id, delta_z_digest, transcript_digest, output_digest)`
    /// binding durably in `vault_meta` BEFORE returning an optimistic share (`V02`).
    pub async fn record_tkd_derived_binding(
        &mut self,
        binding: &TkdDerivedBinding,
    ) -> Result<(), String> {
        let owner = self.resolve_legacy_owner(binding)?;
        self.write_legacy_binding(binding, owner).await
    }

    async fn write_legacy_binding(
        &mut self,
        binding: &TkdDerivedBinding,
        owner: Option<[u8; 32]>,
    ) -> Result<(), String> {
        let key = Self::tkd_binding_meta_key(binding.session_id);
        let owner_key = U64::new(TKD_BINDING_OWNER_PREFIX, binding.session_id);
        if let Some(frame) =
            owner.and_then(|id| self.journal_index.derived.get(&(id, binding.session_id)))
        {
            masters::check_binding(frame, binding)?;
        }
        if let Some(existing) = self.read_legacy_binding(binding.session_id)? {
            if existing != *binding {
                return Err("TKD_DERIVED_BINDING_CONFLICT".into());
            }
            let prior = self
                .vault_meta
                .as_ref()
                .ok_or("missing vault")?
                .get(&owner_key);
            match (owner, prior) {
                (Some(id), Some(raw)) if raw.as_slice() != id => {
                    return Err("TKD_DERIVED_BINDING_CONFLICT".into());
                }
                (Some(_), None) => {}
                _ => return Ok(()),
            }
        }
        let raw = cbor2::to_canonical_vec(binding)
            .map_err(|e| format!("encode TkdDerivedBinding failed: {e}"))?;
        let mut meta = self.take_vault_meta()?;
        meta.put(key, raw);
        if let Some(owner) = owner {
            meta.put(owner_key, owner.to_vec());
        } else {
            meta.remove(&owner_key);
        }
        let synced = meta.sync().await.map_err(|e| {
            self.poisoned = true;
            format!("sync TkdDerivedBinding failed: {e}")
        })?;
        self.vault_meta = Some(synced);
        Ok(())
    }

    /// Loads the persisted [`TkdDerivedBinding`] for `decision`, if any (`V02`).
    pub fn load_tkd_derived_binding(
        &self,
        session: u64,
        decision: &[u8; 32],
    ) -> Result<Option<TkdDerivedBinding>, String> {
        let binding = self.read_legacy_binding(session)?;
        if let Some(b) = &binding {
            if *b.decision != *decision {
                return Err("TKD_DERIVED_BINDING_CONFLICT".into());
            }
            let _ = self.find_legacy_reservation(b)?;
        }
        Ok(binding)
    }

    fn read_legacy_binding(&self, session: u64) -> Result<Option<TkdDerivedBinding>, String> {
        self.check_not_poisoned()?;
        let meta = self
            .vault_meta
            .as_ref()
            .ok_or("SIGNER_VAULT_POISONED: signer vault Metadata handle missing")?;
        let key = Self::tkd_binding_meta_key(session);
        let Some(raw) = meta.get(&key) else {
            return Ok(None);
        };
        let b: TkdDerivedBinding = cbor2::from_slice(raw)
            .map_err(|e| format!("decode TkdDerivedBinding failed: {e}"))?;
        if b.session_id != session {
            return Err("TKD_DERIVED_BINDING_CONFLICT".into());
        }
        Ok(Some(b))
    }

    /// Creates and durably persists a new encrypted vault and empty fixed-frame WAL in `context`.
    /// Refuses to overwrite an already-initialized vault (`VAULT_ALREADY_EXISTS`).
    pub async fn create(
        context: E,
        partition_prefix: &str,
        data: SignerVaultData,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        Self::create_with_rounds(
            context,
            partition_prefix,
            data,
            passphrase,
            VAULT_KDF_ROUNDS,
        )
        .await
    }

    pub async fn create_with_rounds(
        context: E,
        partition_prefix: &str,
        data: SignerVaultData,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        let mut vault_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("vault_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-vault-enc"),
                codec_config: ((0..=MAX_ENCRYPTED_VAULT_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("init signer vault Metadata failed: {e}"))?;
        if vault_meta.get(&vault_blob_meta_key()).is_some() {
            return Err(format!(
                "VAULT_ALREADY_EXISTS: encrypted signer vault already initialized under '{partition_prefix}'; refusing overwrite"
            ));
        }
        let mut tkd_slots =
            Some(material::partition(&context, partition_prefix, "tkd_slots").await?);
        let legacy_owner = data.legacy_header_owner()?;
        let mut data = data;
        slots::provision(&mut tkd_slots, &mut data, None).await?;
        let enc = encrypt_vault_bytes(&data, passphrase, kdf_rounds)?;
        vault_meta.put(vault_blob_meta_key(), enc);
        vault_meta.put(WAL_MAC_ENFORCED_META_KEY, vec![1u8]);
        vault_meta = vault_meta
            .sync()
            .await
            .map_err(|e| format!("sync signer vault Metadata failed: {e}"))?;

        let wal = FixedJournal::<E, WireNonceFrame>::init(
            context.child("nonce_wal"),
            fixed_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("init signer fixed::Journal WAL failed: {e}"))?
        .sync()
        .await
        .map_err(|e| format!("initial sync signer fixed::Journal WAL failed: {e}"))?;

        let scoped_runtime_wal = VariableJournal::<E, Vec<u8>>::init(
            context.child("tkd_scoped_wal"),
            scoped_runtime_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("init signer scoped runtime WAL failed: {e}"))?;

        if let Some(w) = vault_meta.get(&U64::new(0, 1)) {
            let expected = u64::from_be_bytes(
                w.as_slice()
                    .try_into()
                    .map_err(|_| "corrupt WAL watermark")?,
            );
            if wal.bounds().start != 0 || wal.size() < expected {
                return Err("missing or rolled-back signer WAL".into());
            }
        }
        let fenced_bundle_floor = vault_meta
            .get(&FENCED_BUNDLE_FLOOR_META_KEY)
            .map(|b| {
                b.as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| "corrupt fenced bundle floor".to_string())
            })
            .transpose()?;
        let fenced_tkd_floor = vault_meta
            .get(&FENCED_TKD_FLOOR_META_KEY)
            .map(|b| {
                b.as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| "corrupt fenced TKD floor".to_string())
            })
            .transpose()?;
        let mut vault = Self {
            kdf_rounds,
            storage_ctx: context.child("tkd_slot_blobs"),
            slot_blob_partition: format!("{partition_prefix}-tkd-slot-blobs"),
            staged: None,
            using_staged: false,
            legacy_owner,
            staged_legacy_owner: None,
            data,
            vault_meta: Some(vault_meta),
            tkd_slots,
            scoped_runtime_meta: Some(
                material::partition(&context, partition_prefix, "tkd_scoped_meta").await?,
            ),
            scoped_runtime_records: BTreeMap::new(),
            scoped_runtime_wal: Some(scoped_runtime_wal),
            scoped_runtime_wal_dead_ops: 0,
            nonce_meta: Some(material::partition(&context, partition_prefix, "nonce_stock").await?),
            dispute_meta: Some(
                material::partition(&context, partition_prefix, "dispute_seeds").await?,
            ),
            wal: Some(wal),
            fenced_bundle_floor,
            fenced_tkd_floor,
            poisoned: false,
            journal_index: JournalIndex::default(),
            consumed_bundle_slots: BTreeSet::new(),
            consumed_whole_bundles: BTreeSet::new(),
            consumed_any_slot_bundles: BTreeSet::new(),
            legacy_tkd_sessions: BTreeMap::new(),
            cached_tkd_share: None,
            scoped_cache: masters::ScopedMasterRuntime::default(),
        };
        vault.replay_scoped_runtime_wal().await?;
        vault.replay_existing_wal().await?;
        vault.discard_interrupted().await?;
        if let Some(rotation) = vault.pending_rotation()? {
            let raw = vault
                .vault_meta
                .as_ref()
                .and_then(|m| m.get(&U64::new(0, 3)))
                .ok_or("missing staged epoch")?;
            let next = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
            if next.key_slot != vault.data.key_slot
                || next.auth_sk_seed != vault.data.auth_sk_seed
                || vault.data.epoch.checked_add(1) != Some(next.epoch)
                || *rotation == [0; 32]
            {
                return Err("invalid staged epoch".into());
            }
            vault.staged_legacy_owner = next.legacy_header_owner()?;
            vault.staged = Some(next);
            vault.swap_staged()?;
            vault.discard_interrupted().await?;
            vault.swap_staged()?;
        }
        vault.journal_index.retire();
        vault.recover_legacy_binding_owners().await?;
        vault.recover_scoped_retirements().await?;
        vault.hydrate_scoped_cache()?;
        vault.reconcile_scoped_storage_on_open().await?;
        Ok(vault)
    }

    /// Opens an existing encrypted vault from `Metadata` and replays all intact `CRC32`-verified
    /// [`ConsumedNonceFrame`] tombstones from `fixed::Journal` (`RFC-002 §6.2`).
    pub async fn open(
        context: E,
        partition_prefix: &str,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        Self::open_with_rounds(context, partition_prefix, passphrase, VAULT_KDF_ROUNDS).await
    }

    pub async fn open_with_rounds(
        context: E,
        partition_prefix: &str,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        let vault_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("vault_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-vault-enc"),
                codec_config: ((0..=MAX_ENCRYPTED_VAULT_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("open signer vault Metadata failed: {e}"))?;
        let raw = vault_meta.get(&vault_blob_meta_key()).ok_or_else(|| {
            format!(
                "VAULT_NOT_FOUND: no encrypted signer vault initialized under '{partition_prefix}'"
            )
        })?;
        let data = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
        // Older journals used 4096 payload bytes per page, not 4096 physical
        // bytes. Opening one with the aligned configuration can repair away
        // consumed slots before replay gets a chance to check any frames.
        if vault_meta
            .get(&WAL_MAC_ENFORCED_META_KEY)
            .map(Vec::as_slice)
            != Some(&[1])
        {
            return Err(
                "VAULT_UNSUPPORTED_WAL_LAYOUT: missing or invalid authenticated WAL marker".into(),
            );
        }
        let tkd_slots =
            Some(material::partition(&context, partition_prefix, "tkd_slots").await?);

        let wal = FixedJournal::<E, WireNonceFrame>::init(
            context.child("nonce_wal"),
            fixed_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("recover signer fixed::Journal WAL failed: {e}"))?;

        let scoped_runtime_wal = VariableJournal::<E, Vec<u8>>::init(
            context.child("tkd_scoped_wal"),
            scoped_runtime_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("recover signer scoped runtime WAL failed: {e}"))?;

        if let Some(w) = vault_meta.get(&U64::new(0, 1)) {
            let expected = u64::from_be_bytes(
                w.as_slice()
                    .try_into()
                    .map_err(|_| "corrupt WAL watermark")?,
            );
            if wal.bounds().start != 0 || wal.size() < expected {
                return Err("missing or rolled-back signer WAL".into());
            }
        }
        let fenced_bundle_floor = vault_meta
            .get(&FENCED_BUNDLE_FLOOR_META_KEY)
            .map(|b| {
                b.as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| "corrupt fenced bundle floor".to_string())
            })
            .transpose()?;
        let fenced_tkd_floor = vault_meta
            .get(&FENCED_TKD_FLOOR_META_KEY)
            .map(|b| {
                b.as_slice()
                    .try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| "corrupt fenced TKD floor".to_string())
            })
            .transpose()?;
        let mut vault = Self {
            kdf_rounds,
            storage_ctx: context.child("tkd_slot_blobs"),
            slot_blob_partition: format!("{partition_prefix}-tkd-slot-blobs"),
            staged: None,
            using_staged: false,
            legacy_owner: data.legacy_header_owner()?,
            staged_legacy_owner: None,
            data,
            vault_meta: Some(vault_meta),
            tkd_slots,
            scoped_runtime_meta: Some(
                material::partition(&context, partition_prefix, "tkd_scoped_meta").await?,
            ),
            scoped_runtime_records: BTreeMap::new(),
            scoped_runtime_wal: Some(scoped_runtime_wal),
            scoped_runtime_wal_dead_ops: 0,
            nonce_meta: Some(material::partition(&context, partition_prefix, "nonce_stock").await?),
            dispute_meta: Some(
                material::partition(&context, partition_prefix, "dispute_seeds").await?,
            ),
            wal: Some(wal),
            fenced_bundle_floor,
            fenced_tkd_floor,
            poisoned: false,
            journal_index: JournalIndex::default(),
            consumed_bundle_slots: BTreeSet::new(),
            consumed_whole_bundles: BTreeSet::new(),
            consumed_any_slot_bundles: BTreeSet::new(),
            legacy_tkd_sessions: BTreeMap::new(),
            cached_tkd_share: None,
            scoped_cache: masters::ScopedMasterRuntime::default(),
        };
        vault.replay_scoped_runtime_wal().await?;
        vault.replay_existing_wal().await?;
        vault.discard_interrupted().await?;
        if let Some(rotation) = vault.pending_rotation()? {
            let raw = vault
                .vault_meta
                .as_ref()
                .and_then(|m| m.get(&U64::new(0, 3)))
                .ok_or("missing staged epoch")?;
            let next = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
            if next.key_slot != vault.data.key_slot
                || next.auth_sk_seed != vault.data.auth_sk_seed
                || vault.data.epoch.checked_add(1) != Some(next.epoch)
                || *rotation == [0; 32]
            {
                return Err("invalid staged epoch".into());
            }
            vault.staged_legacy_owner = next.legacy_header_owner()?;
            vault.staged = Some(next);
            vault.swap_staged()?;
            vault.discard_interrupted().await?;
            vault.swap_staged()?;
        }
        vault.journal_index.retire();
        vault.recover_legacy_binding_owners().await?;
        vault.recover_scoped_retirements().await?;
        vault.hydrate_scoped_cache()?;
        vault.reconcile_scoped_storage_on_open().await?;
        Ok(vault)
    }

    async fn replay_existing_wal(&mut self) -> Result<(), String> {
        self.check_not_poisoned()?;
        // An abandoned self-test may leave tombstones for the next epoch.
        // Keep them, including their original request and master bindings.
        let maximum = match self
            .vault_meta
            .as_ref()
            .and_then(|m| m.get(&U64::new(0, 5)))
        {
            Some(raw) => u64::from_be_bytes(
                raw.as_slice()
                    .try_into()
                    .map_err(|_| "bad WAL epoch bound")?,
            ),
            None => self.data.epoch,
        };
        if maximum < self.data.epoch || maximum > self.data.epoch.saturating_add(1) {
            return Err("wrong WAL epoch bound".into());
        }
        // Replay is called only on the unpublished vault being opened. A failure
        // drops it, so no partially indexed vault can ever accept requests.
        self.load_scoped_indices()?;
        let legacy_slots = self.legacy_slot_locations();
        let mac_key = self.wal_frame_mac_key();
        let wal = self.take_wal()?;
        let bounds = wal.bounds();
        if bounds.start < bounds.end {
            let mut cur_pos = bounds.start;
            let stream = wal
                .replay(bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
                .map_err(|e| format!("replay signer fixed::Journal WAL failed: {e}"))?;
            pin_mut!(stream);
            while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in signer fixed::Journal WAL: {e}"))?;
                for wire in batch.items {
                    let pos = cur_pos;
                    cur_pos = cur_pos.saturating_add(1);
                    if wire.flags == WAL_FRAME_FLAG_MAC_V1 {
                        let expected_mac = compute_wal_frame_mac(&mac_key, pos, &wire.frame);
                        if wire.mac_tag != expected_mac {
                            return Err(format!(
                                "WAL_FRAME_MAC_MISMATCH: tampered, foreign, or reordered frame at pos {pos}"
                            ));
                        }
                    } else {
                        return Err(format!(
                            "WAL_FRAME_DOWNGRADE_REJECTED: unauthenticated WAL frame at pos {pos}"
                        ));
                    }
                    let frame = wire.frame;
                    if frame.key_slot != self.data.key_slot || frame.epoch > maximum {
                        return Err("WAL identity mismatch".into());
                    }
                    if frame.key_id != [0; 32] {
                        self.journal_index.accept(frame)?;
                        if frame.kind == NonceTombstoneKind::TkdSession
                            && !legacy_slots.contains(&(frame.epoch, u64::from(frame.bitmap)))
                            && !self.retain_wal_delivery(&frame)?
                        {
                            self.journal_index.forget_delivery(
                                frame.epoch,
                                frame.key_id,
                                frame.bitmap,
                            );
                            continue;
                        }
                    }
                    self.record_frame_in_memory(&frame);
                }
            }
        }
        self.wal = Some(wal);
        Ok(())
    }

    fn record_frame_in_memory(&mut self, frame: &ConsumedNonceFrame) {
        match frame.kind {
            NonceTombstoneKind::MlDsaBundleSlot => {
                self.consumed_any_slot_bundles.insert(frame.primary_id);
                if frame.sub_slot == WHOLE_BUNDLE_SUB_SLOT {
                    self.consumed_whole_bundles.insert(frame.primary_id);
                } else {
                    self.consumed_bundle_slots.insert((
                        frame.key_slot,
                        frame.epoch,
                        frame.primary_id,
                        frame.sub_slot,
                    ));
                }
            }
            NonceTombstoneKind::TkdSession => {
                // Scoped sessions already have an exact (K, session) index.
                if frame.key_id == [0; 32] {
                    self.legacy_tkd_sessions.insert(frame.primary_id, frame.epoch);
                } else {
                    if let Some(cached) = self.matching_pool().filter(|p| {
                        p.share.epoch == frame.epoch
                            && p.share.mpk.master_key_id().ok() == Some(frame.key_id)
                    }) {
                        cached
                            .share
                            .runtime_slots
                            .lock()
                            .unwrap()
                            .reserved_slots
                            .insert(u64::from(frame.bitmap), frame.primary_id);
                    }
                    self.scoped_cache.note_reserved_slot(
                        frame.epoch,
                        &frame.key_id,
                        u64::from(frame.bitmap),
                        frame.primary_id,
                    );
                }
            }
            _ => {}
        }
    }

    pub fn verified_checkpoint(&self) -> Result<Option<(u64, [u8; 32], u64, [u8; 32])>, String> {
        self.check_not_poisoned()?;
        let meta = self.vault_meta.as_ref().ok_or("missing vault metadata")?;
        let Some(v) = meta.get(&U64::new(0, 2)) else {
            return Ok(None);
        };
        if v.len() != 80 {
            return Err("invalid checkpoint".into());
        }
        Ok(Some((
            u64::from_be_bytes(v[..8].try_into().unwrap()),
            v[8..40].try_into().unwrap(),
            u64::from_be_bytes(v[40..48].try_into().unwrap()),
            v[48..].try_into().unwrap(),
        )))
    }
    pub(crate) async fn checkpoint(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        scope: [u8; 32],
    ) -> Result<(), String> {
        self.checkpoint_inner(h, digest, usage, scope, None, None)
            .await
    }

    /// Sentinel scope recorded when an uncheckpointed spare vault advances its monotonic
    /// rollback floor during retirement/sweep before ever binding to an active on-chain
    /// `AccountId`. `checkpoint_inner` allows a strict one-way promotion from
    /// `UNBOUND_VAULT_SCOPE` to a canonical 6-tuple `VaultScope` when the spare later
    /// activates or rejoins via `Job::StageRotation`.
    pub(crate) const UNBOUND_VAULT_SCOPE: [u8; 32] = [0u8; 32];

    pub(crate) async fn checkpoint_inner(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        scope: [u8; 32],
        watermarks: Option<Vec<u8>>,
        observed: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        if let Some((old, prior, used, identity)) = self.verified_checkpoint()? {
            let scope_mismatch =
                identity != Self::UNBOUND_VAULT_SCOPE && identity != scope;
            if h < old || (h == old && digest != prior) || usage < used || scope_mismatch {
                return Err("rollback or foreign vault".into());
            }
        }
        self.retry_slot_chunk_cleanup().await?;
        if watermarks.is_none()
            && observed.is_none()
            && self.verified_checkpoint()? == Some((h, digest, usage, scope))
        {
            return Ok(());
        }
        self.retire_allocations(Some(h)).await?;
        self.expire_disputes(h).await?;
        self.expire_tkd_slots(h, observed).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;

        if let Some(watermarks) = watermarks {
            meta.put(masters::watermark_key(), watermarks);
        }
        meta.put(
            U64::new(0, 2),
            [
                h.to_be_bytes().as_slice(),
                &digest,
                &usage.to_be_bytes(),
                &scope,
            ]
            .concat(),
        );
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("sync checkpoint failed: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn latest_reservation(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Option<ConsumedNonceFrame> {
        self.journal_index
            .reservations
            .get(&(frame.key_slot, frame.key_id, frame.epoch, frame.primary_id))
            .copied()
    }

    pub(crate) fn latest_tkd_session(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Option<ConsumedNonceFrame> {
        self.journal_index
            .derived
            .get(&(frame.key_id, frame.primary_id))
            .copied()
            .filter(|f| f.key_slot == frame.key_slot && f.epoch == frame.epoch)
    }

    pub(crate) async fn confirm_headers(
        &mut self,
        f: ConsumedNonceFrame,
        headers: &rta_core::threshold::Headers,
    ) -> Result<(), String> {
        let key = ((f.key_slot, f.key_id, f.epoch, f.primary_id), f.sub_slot);
        if f.kind != NonceTombstoneKind::Ready
            || headers
                .keys()
                .any(|&i| i == 0 || i > rta_zk::poseidon::MAX_HEADER_NODE_ID)
            || self.journal_index.ready.get(&key).is_some_and(|prior| {
                prior
                    .iter()
                    .any(|(i, d)| headers.get(i).is_none_or(|h| **h != *d))
            })
        {
            return Err("conflicting or shrinking delivery coverage".into());
        }
        // `S03` + `S06`: Validate all new sender headers first, then append all frames and perform
        // one WAL sync for the entire batch before returning ready.
        let mut new_frames = Vec::new();
        for (&i, h) in headers {
            if !self
                .journal_index
                .ready
                .get(&key)
                .is_some_and(|old| old.contains_key(&i))
            {
                new_frames.push(ConsumedNonceFrame {
                    bitmap: i,
                    binding_digest: **h,
                    ..f
                });
            }
        }
        if !new_frames.is_empty() {
            self.record_authorized_batch(&new_frames).await?;
        }
        Ok(())
    }

    /// Validate the entire batch before any append and sync once before release.
    async fn record_authorized_batch(
        &mut self,
        frames: &[ConsumedNonceFrame],
    ) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if frames.is_empty() {
            return Err("empty WAL batch".into());
        }
        for frame in frames {
            if frame.key_slot != self.data.key_slot || frame.epoch != self.data.epoch {
                return Err("wrong WAL epoch or slot".into());
            }
            if !frame.canonical() {
                return Err("invalid WAL frame".into());
            }
        }
        // Ready rows only insert new (reservation, batch, sender) keys. Check
        // against history by lookup and detect duplicates locally in O(batch) space.
        let mut staged = JournalIndex::default();
        for &frame in frames {
            if frame.kind != NonceTombstoneKind::Ready {
                return Err("only ready headers can be batched".into());
            }
            let k = (frame.key_slot, frame.key_id, frame.epoch, frame.primary_id);
            if self
                .journal_index
                .ready
                .get(&(k, frame.sub_slot))
                .is_some_and(|row| row.contains_key(&frame.bitmap))
            {
                return Err("replayed ready header".into());
            }
            staged.accept(frame)?;
        }
        let mac_key = self.wal_frame_mac_key();
        let wal = self.take_wal()?;
        self.poisoned = true;
        let mut cur_wal = wal;
        let mut last_pos = 0u64;
        for frame in frames {
            let wire = WireNonceFrame::authenticated(*frame, &mac_key, cur_wal.size());
            match cur_wal.append(&wire).await {
                Ok((w, pos)) => {
                    cur_wal = w;
                    last_pos = pos;
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("append signer WAL frame batch failed: {e}"));
                }
            }
        }
        let wal = match cur_wal.sync().await {
            Ok(w) => w,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync signer WAL frame batch failed: {e}"));
            }
        };
        self.wal = Some(wal);
        for (key, row) in staged.ready {
            self.journal_index.ready.entry(key).or_default().extend(row);
        }
        self.poisoned = false;
        for frame in frames {
            self.record_frame_in_memory(frame);
        }
        Ok(last_pos)
    }

    pub(crate) async fn pin_approval(&mut self, f: ConsumedNonceFrame) -> Result<(), String> {
        self.check_not_poisoned()?;
        if !matches!(f.kind, NonceTombstoneKind::GenesisApproval) {
            return Err("invalid approval kind".into());
        }
        let pos = (
            f.kind,
            (f.key_slot, f.key_id, f.epoch, f.primary_id),
            f.sub_slot,
        );
        if let Some(saved) = self.journal_index.approvals.get(&pos) {
            return if *saved == f {
                Ok(())
            } else {
                Err("conflicting approval".into())
            };
        }
        self.record_authorized(f).await.map(|_| ())
    }

    /// Apply only after a fresh authorization check. Never release on cancellation or I/O error.
    pub async fn record_authorized(&mut self, frame: ConsumedNonceFrame) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if frame.key_slot != self.data.key_slot || frame.epoch != self.data.epoch {
            return Err("wrong WAL epoch or slot".into());
        }
        if frame.key_slot != ThresholdKeySlot::Tkd
            && matches!(
                frame.kind,
                NonceTombstoneKind::OfflineStart
                    | NonceTombstoneKind::Prepare
                    | NonceTombstoneKind::Reserve
            )
            && self.is_bundle_id_fenced(frame.primary_id)
            && !self.journal_index.reservations.contains_key(&(
                frame.key_slot,
                frame.key_id,
                frame.epoch,
                frame.primary_id,
            ))
        {
            return Err(format!(
                "NONCE_ROLLBACK_FENCED: bundle_id {} <= attested fence {}",
                frame.primary_id,
                self.fenced_bundle_floor.unwrap_or(0)
            ));
        }
        if frame.kind == NonceTombstoneKind::TkdSession {
            if self.is_tkd_session_fenced(frame.primary_id) {
                return Err(format!(
                    "TKD_ROLLBACK_FENCED: session_id {} <= attested fence {}",
                    frame.primary_id,
                    self.fenced_tkd_floor.unwrap_or(0)
                ));
            }
            self.check_scoped_reservation(&frame)?;
        }
        self.journal_index.accept(frame)?;
        self.append_and_sync_frame(frame).await
    }

    async fn append_and_sync_frame(&mut self, frame: ConsumedNonceFrame) -> Result<u64, String> {
        if !frame.canonical() {
            return Err("invalid WAL frame".into());
        }
        let mac_key = self.wal_frame_mac_key();
        let wal = self.take_wal()?;
        self.poisoned = true;
        let wire = WireNonceFrame::authenticated(frame, &mac_key, wal.size());
        let (wal, pos) = match wal.append(&wire).await {
            Ok(pair) => pair,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("append signer WAL frame failed: {e}"));
            }
        };
        let wal = match wal.sync().await {
            Ok(w) => w,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync signer WAL frame failed: {e}"));
            }
        };
        if matches!(
            frame.kind,
            NonceTombstoneKind::Close | NonceTombstoneKind::OpenWinner
        ) {
            // The synced reservation is authoritative on restart. Coalesce
            // ciphertext cleanup into the next stock and checkpoint writes.
            self.vault_meta
                .as_mut()
                .ok_or("missing vault")?
                .remove(&U64::new(
                    material::bank(frame.epoch) + material::ALLOCATION,
                    frame.primary_id,
                ));
            let stock = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
            for i in 1..=rta_zk::threshold::SLOTS as u8 {
                stock.remove(&U64::new(material::bank(frame.epoch) + i, frame.primary_id));
            }
        }
        self.wal = Some(wal);
        self.poisoned = false;
        self.record_frame_in_memory(&frame);
        Ok(pos)
    }

    /// Appends a [`ConsumedNonceFrame`] WITHOUT calling `sync()` — strictly for `storage::faulty`
    /// power-loss torn-write tests simulating a crash mid-write before `sync()` completes.
    #[cfg(test)]
    pub(crate) async fn append_unsynced_frame_for_fault_test(
        &mut self,
        frame: ConsumedNonceFrame,
    ) -> Result<u64, String> {
        let mac_key = self.wal_frame_mac_key();
        let wal = self.take_wal()?;
        self.poisoned = true;
        let wire = WireNonceFrame::authenticated(frame, &mac_key, wal.size());
        let (wal, pos) = match wal.append(&wire).await {
            Ok(pair) => pair,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("append unsynced WAL frame failed: {e}"));
            }
        };
        self.wal = Some(wal);
        self.poisoned = false;
        Ok(pos)
    }

    /// Atomically tombstones `(key_slot, epoch, bundle_id, sub_slot)` in `fixed::Journal` (`append`
    /// + `sync`) BEFORE releasing any signature share (`RFC-002 §6.2`).
    ///
    /// Distinct `sub_slot`s of the same `bundle_id` may be consumed independently unless the whole
    /// bundle was tombstoned via [`Self::consume_bundle`].
    pub async fn consume_bundle_slot(
        &mut self,
        bundle_id: u64,
        sub_slot: u32,
        reserved_tag: [u8; 7],
    ) -> Result<u64, String> {
        self.check_not_poisoned()?;
        let key = (self.data.key_slot, self.data.epoch, bundle_id, sub_slot);
        if self.is_bundle_id_fenced(bundle_id)
            || self.scoped_spent(bundle_id)
            || self.consumed_whole_bundles.contains(&bundle_id)
            || (sub_slot == WHOLE_BUNDLE_SUB_SLOT
                && self.consumed_any_slot_bundles.contains(&bundle_id))
            || self.consumed_bundle_slots.contains(&key)
        {
            return Err(format!(
                "NONCE_REUSE_ABORT: bundle_id {bundle_id} (slot {sub_slot}) already tombstoned or fenced in WAL"
            ));
        }
        let frame = ConsumedNonceFrame::mldsa_bundle_slot(
            self.data.key_slot,
            self.data.epoch,
            bundle_id,
            sub_slot,
            reserved_tag,
        );
        self.append_and_sync_frame(frame).await
    }

    /// Atomically tombstones the entire `bundle_id` (`sub_slot = WHOLE_BUNDLE_SUB_SLOT`) in
    /// `fixed::Journal` (`append` + `sync`), blocking all slots of `bundle_id` permanently.
    pub async fn consume_bundle(&mut self, bundle_id: u64) -> Result<u64, String> {
        self.consume_bundle_slot(bundle_id, WHOLE_BUNDLE_SUB_SLOT, [0u8; 7])
            .await
    }

    /// Atomically tombstones a `PQ-TKD` `session_id` in `fixed::Journal` (`append` + `sync`).
    pub async fn consume_tkd_session(&mut self, session_id: u64) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if self.is_tkd_session_fenced(session_id)
            || self.legacy_tkd_sessions.contains_key(&session_id)
        {
            return Err(format!(
                "TKD_REPLAY_ABORT: session_id {session_id} already tombstoned or fenced in WAL"
            ));
        }
        let frame = ConsumedNonceFrame::tkd_session(
            self.data.key_slot,
            self.data.epoch,
            session_id,
            [0u8; 7],
        );
        self.append_and_sync_frame(frame).await
    }

    pub(crate) fn closed(&self, bundle: u64) -> bool {
        self.data
            .offline
            .as_ref()
            .and_then(|k| {
                self.journal_index.reservations.get(&(
                    self.data.key_slot,
                    *k.key_id,
                    self.data.epoch,
                    bundle,
                ))
            })
            .is_some_and(|r| {
                matches!(
                    r.kind,
                    NonceTombstoneKind::Close | NonceTombstoneKind::OpenWinner
                )
            })
    }

    fn scoped_spent(&self, id: u64) -> bool {
        if let Some(key) = &self.data.offline {
            self.journal_index.reservations.contains_key(&(
                self.data.key_slot,
                *key.key_id,
                self.data.epoch,
                id,
            ))
        } else {
            self.journal_index
                .reservations
                .keys()
                .any(|&(slot, _, epoch, bundle)| {
                    slot == self.data.key_slot && epoch == self.data.epoch && bundle == id
                })
        }
    }
    pub fn is_bundle_consumed(&self, bundle_id: u64) -> bool {
        self.is_bundle_id_fenced(bundle_id)
            || self.scoped_spent(bundle_id)
            || self.consumed_any_slot_bundles.contains(&bundle_id)
    }

    pub fn is_bundle_slot_consumed(&self, bundle_id: u64, sub_slot: u32) -> bool {
        self.is_bundle_id_fenced(bundle_id)
            || self.scoped_spent(bundle_id)
            || self.consumed_whole_bundles.contains(&bundle_id)
            || self.consumed_bundle_slots.contains(&(
                self.data.key_slot,
                self.data.epoch,
                bundle_id,
                sub_slot,
            ))
    }

    /// Legacy (unscoped) sessions only. Scoped WAL records never reserve this namespace.
    pub fn is_tkd_session_consumed(&self, session_id: u64) -> bool {
        self.is_tkd_session_consumed_for(&[0; 32], session_id)
    }

    pub fn is_tkd_session_consumed_for(&self, key_id: &[u8; 32], session_id: u64) -> bool {
        if self.is_tkd_session_fenced(session_id) {
            return true;
        }
        if *key_id == [0; 32] {
            self.legacy_tkd_sessions.contains_key(&session_id)
        } else {
            self.journal_index.spent(*key_id, session_id)
        }
    }

    pub fn consumed_bundle_count(&self) -> usize {
        self.consumed_any_slot_bundles.len() + self.journal_index.reservations.len()
    }

    pub fn consumed_tkd_count(&self) -> usize {
        self.legacy_tkd_sessions.len() + self.journal_index.session_count
    }

    pub fn wal_frame_count(&self) -> u64 {
        self.wal.as_ref().map_or(0, FixedJournal::size)
    }

    pub(crate) async fn install_dkg(
        &mut self,
        next: SignerVaultData,
        passphrase: &[u8],
    ) -> Result<(), String> {
        if self.data.has_active_share()
            || self.data.offline.is_some()
            || self.has_scoped_masters()?
            || self.data.key_slot != next.key_slot
            || self.data.node_id != next.node_id
            || self.data.epoch != next.epoch
            || next.offline.is_none()
        {
            return Err("cannot replace an active DKG".into());
        }
        let mut next = next;
        slots::provision(&mut self.tkd_slots, &mut next, Some(&mut self.poisoned)).await?;
        let next_owner = next.legacy_header_owner()?;
        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.put(vault_blob_meta_key(), enc);
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("DKG persistence: {e}"))?,
        );
        self.legacy_owner = next_owner;
        self.data = next;
        self.poisoned = false;
        Ok(())
    }
    /// The pool candidate is encrypted independently and never replaces the
    /// active vault until its exact commitment is observed in finalized state.
    pub(crate) fn pending_pool(&self, pass: &[u8]) -> Result<Option<SignerVaultData>, String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        meta.get(&U64::new(0, 6))
            .map(|raw| decrypt_vault_bytes(raw, pass, self.kdf_rounds))
            .transpose()
    }

    pub(crate) async fn clear_pending_pool(&mut self) -> Result<(), String> {
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.remove(&U64::new(0, 6));
        meta.remove(&U64::new(0, 8));
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("discard stale pool: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }

    /// The pending encrypted vault and its sealed boundary share one metadata sync.
    pub(crate) fn pending_pool_matches(
        &self,
        start: u64,
        end: u64,
        current: &[u8; 32],
    ) -> Result<bool, String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let (Some(blob), Some(seal)) = (meta.get(&U64::new(0, 6)), meta.get(&U64::new(0, 8)))
        else {
            return Ok(false);
        };
        let boundary =
            self.data
                .open_material(b"\x08pool-boundary", &Sha3_256::digest(blob), seal)?;
        let expected = [
            self.data.epoch.to_be_bytes().as_slice(),
            &start.to_be_bytes(),
            &end.to_be_bytes(),
            current,
        ]
        .concat();
        Ok(*boundary == expected)
    }

    pub(crate) async fn stage_pool(
        &mut self,
        next: &SignerVaultData,
        pass: &[u8],
        start: u64,
        end: u64,
        current: &[u8; 32],
    ) -> Result<(), String> {
        if self.has_scoped_masters()?
            || next.node_id != self.data.node_id
            || next.epoch != self.data.epoch
            || next.key_slot != ThresholdKeySlot::Tkd
            || self.data.key_slot != next.key_slot
            || self.pending_rotation()?.is_some()
        {
            return Err("wrong pool epoch".into());
        }
        let blob = encrypt_vault_bytes(next, pass, self.kdf_rounds)?;
        let boundary = [
            self.data.epoch.to_be_bytes().as_slice(),
            &start.to_be_bytes(),
            &end.to_be_bytes(),
            current,
        ]
        .concat();
        let seal =
            self.data
                .seal_material(b"\x08pool-boundary", &Sha3_256::digest(&blob), &boundary)?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.put(U64::new(0, 8), seal);
        meta.put(U64::new(0, 6), blob);
        self.vault_meta = Some(meta.sync().await.map_err(|e| format!("stage pool: {e}"))?);
        self.poisoned = false;
        Ok(())
    }

    pub(crate) async fn accept_pool(
        &mut self,
        next: SignerVaultData,
        expected: [u8; 32],
    ) -> Result<(), String> {
        if next.node_id != self.data.node_id
            || next.epoch != self.data.epoch
            || next.key_slot != ThresholdKeySlot::Tkd
            || next.active_share_commitment()? != expected
        {
            return Err("pool candidate commitment mismatch".into());
        }
        let next_owner = next.legacy_header_owner()?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        let key = U64::new(0, 6);
        let enc = meta.get(&key).ok_or("missing staged pool")?.clone();
        meta.put(vault_blob_meta_key(), enc);
        meta.remove(&U64::new(0, 8));
        meta.remove(&key);
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("activate pool: {e}"))?,
        );
        self.legacy_owner = next_owner;
        self.data = next;
        self.cached_tkd_share = None;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn pending_rotation(&self) -> Result<Option<serde_bytes::ByteArray<32>>, String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        match (meta.get(&U64::new(0, 3)), meta.get(&U64::new(0, 4))) {
            (Some(_), Some(id)) => Ok(Some(serde_bytes::ByteArray::new(
                id.as_slice().try_into().map_err(|_| "bad rotation id")?,
            ))),
            (None, None) => Ok(None),
            _ => Err("incomplete rotation backup".into()),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn erase_superseded(&mut self, pass: &[u8]) -> Result<(), String> {
        self.erase_superseded_with_dispute_unlinks(pass, &[]).await
    }

    pub(crate) async fn erase_superseded_with_dispute_unlinks(
        &mut self,
        pass: &[u8],
        pending_dispute_unlinks: &[ConsumedNonceFrame],
    ) -> Result<(), String> {
        if self.staged.is_some() || self.using_staged {
            return Err("resolve staged epoch first".into());
        }
        let blank = SignerVaultData {
            auth_sk_seed: self.data.auth_sk_seed,
            node_id: self.data.node_id,
            epoch: self.data.epoch,
            key_slot: self.data.key_slot,
            share_salt: ByteArray::new([0; 32]),
            share_coeffs: vec![],
            blind_coeffs: vec![],
            pairwise_seeds: BTreeMap::new(),
            kem_ek: ByteBuf::new(),
            kem_dk: ByteBuf::new(),
            offline: None,
            tkd_mp12_payload: None,
        };
        let sealed = encrypt_vault_bytes(&blank, pass, self.kdf_rounds)?;
        self.retire_allocations(None).await?;
        self.erase_nonce_bank(self.data.epoch).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.remove(&U64::new(0, 6));
        meta.remove(&U64::new(0, 8));
        meta.put(vault_blob_meta_key(), sealed);
        Self::stage_pending_dispute_unlinks_in_meta(&mut meta, pending_dispute_unlinks)?;
        self.vault_meta = Some(meta.sync().await.map_err(|e| format!("retire sync: {e}"))?);
        self.cached_tkd_share = None;
        self.scoped_cache.clear_epoch_caches();
        self.legacy_owner = None;
        self.data = blank;
        self.poisoned = false;
        let epoch = self.data.epoch;
        let erase_res = self.erase_tkd_epoch(epoch).await;
        self.prune_closed_deliveries(|f| f.epoch == epoch)?;
        erase_res
    }

    pub(crate) fn swap_staged(&mut self) -> Result<(), String> {
        let next = self.staged.as_mut().ok_or("no staged epoch")?;
        self.cached_tkd_share = None;
        std::mem::swap(&mut self.data, next);
        std::mem::swap(&mut self.legacy_owner, &mut self.staged_legacy_owner);
        self.using_staged = !self.using_staged;
        Ok(())
    }
    pub(crate) fn decode_transition(
        &self,
        data: &[u8],
        pass: &[u8],
    ) -> Result<SignerVaultData, String> {
        decrypt_vault_bytes(data, pass, self.kdf_rounds)
    }
    /// Consume all abandoned assignments before deleting the losing bank.
    /// Keep both epochs' unexpired, individually encrypted complaint records.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn resolve_rotation(
        &mut self,
        active: bool,
        pass: &[u8],
    ) -> Result<(), String> {
        self.resolve_rotation_with_dispute_unlinks(active, pass, &[])
            .await
    }

    pub(crate) async fn resolve_rotation_with_dispute_unlinks(
        &mut self,
        active: bool,
        pass: &[u8],
        pending_dispute_unlinks: &[ConsumedNonceFrame],
    ) -> Result<(), String> {
        self.pending_rotation()?.ok_or("no rotation pending")?;
        if self.using_staged {
            return Err("cannot resolve from staged context".into());
        }
        let raw = self
            .vault_meta
            .as_ref()
            .and_then(|m| m.get(&U64::new(0, 3)))
            .ok_or("missing staged key")?
            .clone();
        if self.staged.as_ref() != Some(&self.decode_transition(&raw, pass)?) {
            return Err("staged key mismatch".into());
        }
        if !active {
            self.swap_staged()?;
        }
        let epoch = self.data.epoch;
        let retired = self.retire_allocations(None).await;
        if !active {
            self.swap_staged()?;
        }
        retired?;
        self.erase_nonce_bank(epoch).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if active {
            meta.remove(&U64::new(0, 6));
            meta.remove(&U64::new(0, 8));
            meta.put(vault_blob_meta_key(), raw);
            Self::stage_pending_dispute_unlinks_in_meta(&mut meta, pending_dispute_unlinks)?;
        }
        meta.remove(&U64::new(0, 3));
        meta.remove(&U64::new(0, 4));
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("rotation sync: {e}"))?,
        );
        if active {
            self.cached_tkd_share = None;
            self.data = self.staged.take().ok_or("missing activated epoch")?;
            self.legacy_owner = self.staged_legacy_owner;
        }
        self.staged = None;
        self.staged_legacy_owner = None;
        self.poisoned = false;
        let erase_res = self.erase_tkd_epoch(epoch).await;
        self.prune_closed_deliveries(|f| f.epoch == epoch)?;
        erase_res
    }

    /// Phase 4 Epoch Rotation & Old-Epoch Erasure (`RFC-001` §2.2 & `RFC-002` §6.3):
    /// Atomically persists the new epoch's reshared secret & fresh pairwise seeds via Commonware
    /// ping-pong [`Metadata`] (`put` + `sync`), then zeroizes the retired epoch's in-memory share!
    pub async fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        self.install_rotation(
            new_epoch,
            new_share_coeffs,
            new_blind_coeffs,
            None,
            new_share_salt,
            new_pairwise_seeds,
            new_kem_ek,
            new_kem_dk,
            None,
            passphrase,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn install_rotation(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_tkd_payload: Option<ByteBuf>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        rotation: Option<crate::authorization::VerifiedRotation>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        self.install_rotation_with_dispute_unlinks(
            new_epoch,
            new_share_coeffs,
            new_blind_coeffs,
            new_tkd_payload,
            new_share_salt,
            new_pairwise_seeds,
            new_kem_ek,
            new_kem_dk,
            rotation,
            passphrase,
            &[],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn install_rotation_with_dispute_unlinks(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_tkd_payload: Option<ByteBuf>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        rotation: Option<crate::authorization::VerifiedRotation>,
        passphrase: &[u8],
        pending_dispute_unlinks: &[ConsumedNonceFrame],
    ) -> Result<(), String> {
        if self.has_scoped_masters()? {
            return Err("batch handover required for imported TKD masters".into());
        }
        // Build a separate payload. Replacing fields on a clone would drop
        // copies of the retired secrets before SignerVaultData::drop.
        let mut next = SignerVaultData {
            node_id: rotation.as_ref().map_or(self.data.node_id, |r| r.node),
            key_slot: self.data.key_slot,
            epoch: new_epoch,
            offline: None,
            auth_sk_seed: self.data.auth_sk_seed,
            share_coeffs: new_share_coeffs,
            blind_coeffs: new_blind_coeffs,
            share_salt: ByteArray::new(new_share_salt),
            pairwise_seeds: new_pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
            kem_ek: ByteBuf::from(new_kem_ek.to_vec()),
            kem_dk: ByteBuf::from(new_kem_dk.to_vec()),
            tkd_mp12_payload: new_tkd_payload,
        };
        self.check_not_poisoned()?;
        if self.data.epoch.checked_add(1) != Some(new_epoch) {
            return Err(format!(
                "INVALID_EPOCH_ROTATION: new_epoch {} does not follow {}",
                new_epoch, self.data.epoch
            ));
        }
        if next.kem_ek == self.data.kem_ek {
            return Err("reused epoch transport key".into());
        }
        let ek = ml_kem_768::EncapsKey::try_from_bytes(new_kem_ek)
            .map_err(|_| "invalid transport public key")?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*new_kem_dk)
            .map_err(|_| "invalid transport secret key")?;
        let (ss, ct) = ek.try_encaps().map_err(|_| "encapsulation failed")?;
        let recovered = dk.try_decaps(&ct).map_err(|_| "decapsulation failed")?;
        if ss != recovered {
            return Err("mismatched epoch transport key pair".into());
        }

        match (&self.data.offline, rotation.as_ref()) {
            (None, None) => {}
            (Some(old), Some(target)) => {
                next.offline = Some(target.bind(old, &next)?);
                self.checkpoint(target.height, target.head, target.used, target.scope)
                    .await?;
            }
            _ => return Err("missing authenticated roster transition".into()),
        }
        if self.pending_rotation()?.is_some() {
            return Err("resolve existing rotation first".into());
        }
        let pending = rotation.as_ref().and_then(|r| r.pending);
        let mut next = next;
        slots::provision(&mut self.tkd_slots, &mut next, Some(&mut self.poisoned)).await?;
        let next_owner = next.legacy_header_owner()?;
        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        if pending.is_none() {
            self.retire_allocations(None).await?;
            self.erase_nonce_bank(self.data.epoch).await?;
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if let Some(id) = pending {
            meta.put(U64::new(0, 3), enc);
            meta.put(U64::new(0, 4), id.to_vec());
        } else {
            meta.put(vault_blob_meta_key(), enc);
        }
        if pending.is_none() {
            meta.remove(&U64::new(0, 6));
            meta.remove(&U64::new(0, 8));
            Self::stage_pending_dispute_unlinks_in_meta(&mut meta, pending_dispute_unlinks)?;
        }
        meta.put(U64::new(0, 5), new_epoch.to_be_bytes().to_vec());
        match meta.sync().await {
            Ok(meta) => self.vault_meta = Some(meta),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync rotated signer vault Metadata failed: {e}"));
            }
        }

        let erase_res = if pending.is_some() {
            self.staged_legacy_owner = next_owner;
            self.staged = Some(next);
            self.poisoned = false;
            Ok(())
        } else {
            self.cached_tkd_share = None;
            self.legacy_owner = next_owner;
            self.data = next;
            self.poisoned = false;
            let res = self.erase_tkd_epoch(new_epoch - 1).await;
            self.prune_closed_deliveries(|f| f.epoch < new_epoch)?;
            res
        };
        erase_res
    }
}

#[cfg(test)]
mod tests;
