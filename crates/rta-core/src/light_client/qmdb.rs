//! Standalone verifier for the ordered, fixed-leaf (`64 B` `FixedStateLeafV1`) StateDb wire format.
//! One active operation is proven in a backward-bagged MMB. Each 256 operations
//! share a 32-byte bitmap, grafted at height 8 once that node exists.
//! Keep the differential tests in rta-node in sync with any storage changes.

use super::Hash256;
use crate::ring::ct_eq_bytes;
use cbor2::Cbor;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

const MAX_VALUE: usize = 1 << 20;
const MAX_LEAVES: u64 = 0x4000_0000_0000_001e;
const GRAFT_HEIGHT: u32 = 8;
const CHUNK_BITS: u64 = 1 << GRAFT_HEIGHT;

/// Fixed width (`64 B`) of every active leaf value stored inside `StateDb` (`Phase 2`).
pub const FIXED_STATE_LEAF_BYTES: usize = 64;

/// Maximum raw value byte length stored inline inside [`FIXED_STATE_LEAF_BYTES`] (`0..=63 B`, zero external I/O).
pub const FIXED_STATE_INLINE_MAX_BYTES: usize = 63;

const FIXED_STATE_EXTERNAL_BIT: u8 = 0x80;
const FIXED_COMMIT_ZERO_PAD: [u8; 55] = [0u8; 55];

use crate::state_delta::{TAG_APP_COLLECTION, TAG_APP_RECORD};

#[inline]
fn external_leaf_flags(raw_value: &[u8]) -> u8 {
    match raw_value.first().copied().unwrap_or(0) {
        TAG_APP_COLLECTION => 0x01,
        TAG_APP_RECORD => 0x02,
        _ => 0x00,
    }
}

/// Encodes an authoritative `StateDb` entry value (`0..=1 MiB`) into the deterministic
/// `64 B` fixed-width QMDB leaf representation (`FixedStateLeafV1`, `Phase 2`):
/// - **Inline (`raw_value.len() <= 63`)**:
///   `leaf[0] = len as u8` (`0x00..=0x3F`, bit 7 = `0`),
///   `leaf[1..1 + len] = raw_value`, `leaf[1 + len..64] = 0`.
/// - **External (`raw_value.len() >= 64`)**:
///   `leaf[0] = 0x80 | (raw_value[0] & 0x7F)`,
///   `leaf[1] = deterministic_flags` (`0x01` `TAG_APP_COLLECTION`, `0x02` `TAG_APP_RECORD`),
///   `leaf[2..6] = (raw_value.len() as u32).to_be_bytes()`,
///   `leaf[6..14] = 0u64.to_be_bytes()` (reserved deterministic field),
///   `leaf[14..46] = Sha256(raw_value)` (`32 B` content address),
///   `leaf[46..64] = raw_value[1..19]` (`18 B` deterministic payload prefix).
pub fn encode_fixed_state_leaf_v1(raw_value: &[u8]) -> [u8; FIXED_STATE_LEAF_BYTES] {
    let mut leaf = [0u8; FIXED_STATE_LEAF_BYTES];
    if raw_value.len() <= FIXED_STATE_INLINE_MAX_BYTES {
        leaf[0] = raw_value.len() as u8;
        leaf[1..1 + raw_value.len()].copy_from_slice(raw_value);
    } else {
        leaf[0] = FIXED_STATE_EXTERNAL_BIT | (raw_value[0] & 0x7F);
        leaf[1] = external_leaf_flags(raw_value);
        let len_u32 = u32::try_from(raw_value.len()).expect("validated StateDb value fits u32");
        leaf[2..6].copy_from_slice(&len_u32.to_be_bytes());
        let digest: Hash256 = Sha256::digest(raw_value).into();
        leaf[14..46].copy_from_slice(&digest);
        leaf[46..64].copy_from_slice(&raw_value[1..19]);
    }
    leaf
}

/// Decoded view of a `64 B` [`encode_fixed_state_leaf_v1`] leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedFixedStateLeaf<'a> {
    Inline(&'a [u8]),
    External {
        tag7: u8,
        flags: u8,
        value_len: u32,
        value_sha256: Hash256,
        prefix18: [u8; 18],
    },
}

/// Decodes and structurally validates a `64 B` `FixedStateLeafV1` leaf.
pub fn decode_fixed_state_leaf_v1(
    leaf: &[u8; FIXED_STATE_LEAF_BYTES],
) -> Result<DecodedFixedStateLeaf<'_>, String> {
    let hdr = leaf[0];
    if (hdr & FIXED_STATE_EXTERNAL_BIT) == 0 {
        let len = usize::from(hdr);
        if len > FIXED_STATE_INLINE_MAX_BYTES {
            return Err(format!("CORRUPT_FIXED_STATE_LEAF_INLINE_LEN: {len}"));
        }
        if leaf[1 + len..].iter().any(|&b| b != 0) {
            return Err("CORRUPT_FIXED_STATE_LEAF_NONZERO_INLINE_PADDING".into());
        }
        Ok(DecodedFixedStateLeaf::Inline(&leaf[1..1 + len]))
    } else {
        let tag7 = hdr & 0x7F;
        let flags = leaf[1];
        let value_len = u32::from_be_bytes(leaf[2..6].try_into().unwrap());
        if (value_len as usize) <= FIXED_STATE_INLINE_MAX_BYTES || (value_len as usize) > MAX_VALUE
        {
            return Err(format!("CORRUPT_FIXED_STATE_LEAF_EXTERNAL_LEN: {value_len}"));
        }
        if leaf[6..14] != [0u8; 8] {
            return Err("CORRUPT_FIXED_STATE_LEAF_NONZERO_RESERVED".into());
        }
        let value_sha256: Hash256 = leaf[14..46].try_into().unwrap();
        let prefix18: [u8; 18] = leaf[46..64].try_into().unwrap();
        Ok(DecodedFixedStateLeaf::External {
            tag7,
            flags,
            value_len,
            value_sha256,
            prefix18,
        })
    }
}

/// Verifies in constant time that an externally fetched value blob matches its `64 B`
/// `StateDb` leaf byte-for-byte (`encode_fixed_state_leaf_v1(raw_value) == *leaf`), catching
/// any silent bit-rot, truncation, or malicious substitution in `ExternalValueStore`.
pub fn verify_external_value_against_fixed_leaf(
    leaf: &[u8; FIXED_STATE_LEAF_BYTES],
    raw_value: &[u8],
) -> Result<(), String> {
    if raw_value.len() <= FIXED_STATE_INLINE_MAX_BYTES || raw_value.len() > MAX_VALUE {
        return Err(format!(
            "CORRUPT_EXTERNAL_STATE_VALUE_LEN: {}",
            raw_value.len()
        ));
    }
    let recomputed = encode_fixed_state_leaf_v1(raw_value);
    if !ct_eq_bytes(leaf, &recomputed) {
        return Err("CORRUPT_EXTERNAL_STATE_VALUE_LEAF_MISMATCH".into());
    }
    Ok(())
}

/// Portable QMDB StateDb inclusion or exclusion proof (`rta-node` `VerifiableStateProof`),
/// represented identically in JSON (`application/json`) and CBOR (`application/cbor`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QmdbStateProof {
    Inclusion {
        #[cbor(key = 1)]
        encoded_value: ByteBuf,
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
    Exclusion {
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
}

impl QmdbStateProof {
    /// Verifies this StateDb proof against an independently authenticated `expected_state_root`.
    /// Returns `Some(encoded_value)` for inclusion, or `None` for proven absence.
    pub fn verify(
        &self,
        expected_key: &Hash256,
        expected_state_root: &Hash256,
    ) -> Result<Option<Vec<u8>>, String> {
        let (value, bytes) = match self {
            Self::Inclusion {
                encoded_value,
                proof_bytes,
            } => {
                if encoded_value.len() > MAX_VALUE {
                    return Err("QMDB_VALUE_TOO_LARGE".into());
                }
                if proof_bytes.len() > 8192 {
                    return Err("QMDB_PROOF_TOO_LARGE".into());
                }
                (Some(encoded_value.as_slice()), proof_bytes.as_slice())
            }
            Self::Exclusion { proof_bytes } => {
                // Fixed-leaf (`64 B`) ordered QMDB gap exclusion proofs embed only the
                // predecessor's `128 B` `(prev_key, fixed_leaf_64B, next_key)` record alongside
                // the MMB peaks, siblings, and graft bitmap (`< 1.2 KiB` worst case).
                if proof_bytes.len() > 8192 {
                    return Err("QMDB_PROOF_TOO_LARGE".into());
                }
                (None, proof_bytes.as_slice())
            }
        };
        let root = reconstruct_root(expected_key, value, bytes).ok_or("QMDB_INVALID_PROOF")?;
        if &root != expected_state_root {
            return Err("QMDB_ROOT_MISMATCH".into());
        }
        Ok(value.map(<[u8]>::to_vec))
    }
}

/// Verify a CBOR-encoded [`QmdbStateProof`] against an independently authenticated root.
/// Returns the encoded value for inclusion, or None for proven absence.
pub fn verify_qmdb_verifiable_state_proof_cbor(
    expected_key: &Hash256,
    expected_state_root: &Hash256,
    verifiable_proof_cbor: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    // At most 62 peaks and 62 siblings, plus fixed fields and one bounded value.
    if verifiable_proof_cbor.len() > MAX_VALUE + 8192 {
        return Err("QMDB_PROOF_TOO_LARGE".into());
    }
    let mut decoder = cbor2::de::Deserializer::from_slice(verifiable_proof_cbor);
    let proof =
        QmdbStateProof::deserialize(&mut decoder).map_err(|e| format!("QMDB_INVALID_CBOR: {e}"))?;
    if decoder.offset() != verifiable_proof_cbor.len() {
        return Err("QMDB_TRAILING_CBOR".into());
    }
    proof.verify(expected_key, expected_state_root)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    // Commonware UInt uses canonical unsigned LEB128 for locations and lengths.
    fn uint(&mut self) -> Option<u64> {
        let mut n = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            if (shift == 63 && byte > 1) || (shift > 0 && byte == 0) {
                return None;
            }
            n |= u64::from(byte & 0x7f) << shift;
            if byte < 128 {
                return Some(n);
            }
        }
        None
    }

    fn hash(&mut self) -> Option<&'a Hash256> {
        self.take(32)?.try_into().ok()
    }

    fn optional_hash(&mut self) -> Option<Option<&'a Hash256>> {
        match self.byte()? {
            0 => Some(None),
            1 => Some(Some(self.hash()?)),
            _ => None,
        }
    }
}

#[cfg(test)]
fn hash_uint(h: &mut Sha256, mut n: u64) {
    while n >= 128 {
        h.update([n as u8 | 0x80]);
        n >>= 7;
    }
    h.update([n as u8]);
}

fn leaf_position(loc: u64) -> u64 {
    2 * loc - u64::from((loc + 1).ilog2())
}

enum Claim<'a> {
    Inclusion(&'a [u8]),
    Gap,
    Empty,
}

fn operation_digest(
    reader: &mut Reader<'_>,
    key: &Hash256,
    claim: Claim<'_>,
    loc: u64,
) -> Option<Hash256> {
    let mut h = Sha256::new();
    h.update(leaf_position(loc).to_be_bytes());
    let tail = reader.0;
    match claim {
        Claim::Inclusion(value) => {
            let fixed_leaf = encode_fixed_state_leaf_v1(value);
            h.update([1]); // ordered fixed Update (`1 + 32 + 64 + 32 = 129 B`)
            h.update(key);
            h.update(fixed_leaf);
            h.update(reader.hash()?);
        }
        Claim::Gap => {
            let prev = reader.hash()?;
            let _prev_leaf = reader.take(FIXED_STATE_LEAF_BYTES)?;
            let next = reader.hash()?;
            // A single active key wraps to itself. Neither endpoint is absent.
            let inside = if prev < next {
                prev < key && key < next
            } else {
                prev < key || key < next
            };
            if !inside {
                return None;
            }
            h.update([1]);
            h.update(tail); // canonical 128 B predecessor update -> 129 B total
        }
        Claim::Empty => {
            // `ExclusionProof::Commit` serializes `Option<FixedBytes<64>>` (`[0]` or `[1, 64B]`),
            // while `FixedEncoding<FixedBytes<64>>::write_operation(Commit(meta, loc))` hashes
            // `[0]` + (`[0; 65]` or `[1, 64B]`) + `loc.to_be_bytes()` (`8 B`) + `[0; 55]` (`129 B`).
            h.update([0]); // Commit(metadata, inactivity_floor == loc)
            match reader.byte()? {
                0 => h.update([0u8; 1 + FIXED_STATE_LEAF_BYTES]),
                1 => {
                    let meta = reader.take(FIXED_STATE_LEAF_BYTES)?;
                    h.update([1]);
                    h.update(meta);
                }
                _ => return None,
            }
            h.update(loc.to_be_bytes());
            h.update(FIXED_COMMIT_ZERO_PAD);
        }
    }
    reader.0.is_empty().then(|| h.finalize().into())
}

fn pair(left: &Hash256, right: &Hash256) -> Hash256 {
    Sha256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

fn grafted_root(
    leaves: u64,
    loc: u64,
    inactive: usize,
    digests: &[Hash256],
    bitmap: &Hash256,
    mut node: Hash256,
) -> Option<Hash256> {
    // The i-th peak from the right has height i or i+1, selected by bit i of N+1.
    let count = (leaves + 1).ilog2() as usize;
    if inactive > count {
        return None;
    }
    let mut start = 0;
    let (before, height) = (0..count).rev().enumerate().find_map(|(index, i)| {
        let height = i + (((leaves + 1) >> i) & 1) as usize;
        let end = start + (1 << height);
        if loc < end {
            return Some((index, height));
        }
        start = end;
        None
    })?;

    // The wire carries a folded inactive prefix, individual boundary peaks,
    // a backward-folded active suffix, then left-to-right siblings.
    let folded = inactive.min(before);
    let prefix = before - folded + usize::from(folded != 0);
    let suffix =
        inactive.saturating_sub(before + 1) + usize::from(count > inactive.max(before + 1));
    if digests.len() != prefix + suffix + height {
        return None;
    }
    let (other, siblings) = digests.split_at(prefix + suffix);
    let offset = loc - start;
    let (left, right) = siblings.split_at_checked(offset.count_ones() as usize)?;
    let mut left = left.iter().rev();
    let mut right = right.iter();
    for level in 1..=height {
        let half = 1u64 << (level - 1);
        let (a, b) = if offset & half == 0 {
            (&node, right.next()?)
        } else {
            (left.next()?, &node)
        };
        // MMB parents are appended one position after their delayed birth leaf.
        let birth = start + ((offset >> level) << level) + 3 * half - 2;
        let pos = leaf_position(birth) + 1;
        node = Sha256::new()
            .chain_update(pos.to_be_bytes())
            .chain_update(a)
            .chain_update(b)
            .finalize()
            .into();
        if level == GRAFT_HEIGHT as usize {
            node = pair(bitmap, &node);
        }
    }

    let mut peaks = other.to_vec();
    peaks.insert(prefix, node);
    let boundary = (inactive - folded + usize::from(folded != 0)).max(1);
    let (old, active) = peaks.split_at_checked(boundary)?;
    let mut folded_peaks = old.iter().copied().reduce(|a, b| pair(&a, &b))?;
    if let Some(bag) = active.iter().rev().copied().reduce(|b, a| pair(&a, &b)) {
        folded_peaks = pair(&folded_peaks, &bag);
    }
    let mut h = Sha256::new();
    h.update([1, 1]); // MMB family, backward bagging
    h.update(leaves.to_be_bytes());
    if inactive != 0 {
        h.update((inactive as u64).to_be_bytes());
    }
    h.update(folded_peaks);
    Some(h.finalize().into())
}

fn reconstruct_root(key: &Hash256, value: Option<&[u8]>, bytes: &[u8]) -> Option<Hash256> {
    let mut reader = Reader(bytes);
    let claim = match value {
        Some(value) => Claim::Inclusion(value),
        None => match reader.byte()? {
            0 => Claim::Gap,
            1 => Claim::Empty,
            _ => return None,
        },
    };
    let loc = reader.uint()?;
    let bitmap = reader.hash()?;
    let leaves = reader.uint()?;
    if leaves > MAX_LEAVES
        || loc >= leaves
        || bitmap[(loc % CHUNK_BITS / 8) as usize] & (1 << (loc % 8)) == 0
    {
        return None;
    }
    let inactive = usize::try_from(reader.uint()?).ok()?;
    let n = reader.uint()?;
    if n > 124 {
        return None;
    }
    let (digests, _) = reader.take(n as usize * 32)?.as_chunks::<32>();
    let pending = reader.optional_hash()?;
    let partial = reader.optional_hash()?;
    let ops_root = reader.hash()?;
    let operation = operation_digest(&mut reader, key, claim, loc)?;

    // A full chunk remains pending for 127 leaves until its height-8 merge.
    // Pending and partial chunks are committed separately from the grafted tree.
    let complete = leaves / CHUNK_BITS;
    let remainder = leaves % CHUNK_BITS;
    let grafted = leaves.saturating_sub(CHUNK_BITS / 2 - 1) / CHUNK_BITS;
    if pending.is_some() != (complete > grafted) || partial.is_some() != (remainder != 0) {
        return None;
    }
    let chunk = loc / CHUNK_BITS;
    if chunk >= grafted {
        let digest: Hash256 = Sha256::digest(bitmap).into();
        if digest
            != *if chunk == complete {
                partial?
            } else {
                pending?
            }
        {
            return None;
        }
    }
    let root = grafted_root(leaves, loc, inactive, digests, bitmap, operation)?;
    let mut h = Sha256::new();
    h.update(ops_root);
    h.update(root);
    if let Some(d) = pending {
        h.update(d);
    }
    if let Some(d) = partial {
        h.update(remainder.to_be_bytes());
        h.update(d);
    }
    Some(h.finalize().into())
}

/// Deterministic 1-leaf QMDB inclusion proof fixture for offline light-client and CLI unit tests.
#[cfg(feature = "dev-single-host")]
#[doc(hidden)]
pub fn test_single_leaf_qmdb_inclusion_proof(
    key: &Hash256,
    value: &[u8],
) -> (Hash256, QmdbStateProof) {
    let mut bitmap = [0u8; 32];
    bitmap[0] = 1;
    let mut proof = vec![0]; // loc = 0
    proof.extend_from_slice(&bitmap);
    proof.extend_from_slice(&[1, 0, 0, 0, 1]); // leaves=1, inactive=0, n=0, pending=None, partial=Some
    proof.extend_from_slice(&Sha256::digest(bitmap));
    proof.extend_from_slice(&[8u8; 32]); // ops_root
    proof.extend_from_slice(key); // next_key wraps to key
    let root = reconstruct_root(key, Some(value), &proof).expect("1-leaf inclusion proof");
    (
        root,
        QmdbStateProof::Inclusion {
            encoded_value: value.to_vec().into(),
            proof_bytes: proof.into(),
        },
    )
}

/// Deterministic 1-leaf QMDB empty-commit exclusion proof fixture for offline light-client unit tests.
#[cfg(feature = "dev-single-host")]
#[doc(hidden)]
pub fn test_single_leaf_qmdb_exclusion_proof(key: &Hash256) -> (Hash256, QmdbStateProof) {
    let mut bitmap = [0u8; 32];
    bitmap[0] = 1;
    let mut proof = vec![1, 0]; // Claim::Empty, loc = 0
    proof.extend_from_slice(&bitmap);
    proof.extend_from_slice(&[1, 0, 0, 0, 1]);
    proof.extend_from_slice(&Sha256::digest(bitmap));
    proof.extend_from_slice(&[8u8; 32]);
    proof.push(0);
    let root = reconstruct_root(key, None, &proof).expect("1-leaf exclusion proof");
    (
        root,
        QmdbStateProof::Exclusion {
            proof_bytes: proof.into(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qmdb_uint_is_canonical_and_bounded() {
        for (bytes, expected) in [
            (&[0][..], 0),
            (&[0x80, 1], 128),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
                u64::MAX,
            ),
        ] {
            assert_eq!(Reader(bytes).uint(), Some(expected));
            let mut h = Sha256::new();
            hash_uint(&mut h, expected);
            assert_eq!(h.finalize(), Sha256::digest(bytes));
        }
        for bytes in [&[0x80][..], &[0x81, 0], &[0xff; 10]] {
            assert_eq!(Reader(bytes).uint(), None);
        }
    }

    #[test]
    fn qmdb_empty_commit_binds_activity_bitmap_and_exact_proof_length() {
        let key = [1; 32];
        let mut bitmap = [0; 32];
        bitmap[0] = 1;
        // Commit(None, floor = 0), one active operation, no siblings or pending chunk.
        let mut proof = vec![1, 0];
        proof.extend_from_slice(&bitmap);
        proof.extend_from_slice(&[1, 0, 0, 0, 1]);
        proof.extend_from_slice(&Sha256::digest(bitmap));
        proof.extend_from_slice(&[8; 32]);
        proof.push(0);
        let root = reconstruct_root(&key, None, &proof).unwrap();
        let verify = |raw: &[u8]| {
            let bytes = cbor2::to_canonical_vec(&QmdbStateProof::Exclusion {
                proof_bytes: raw.to_vec().into(),
            })
            .unwrap();
            verify_qmdb_verifiable_state_proof_cbor(&key, &root, &bytes)
        };
        assert_eq!(verify(&proof), Ok(None));
        for end in 0..proof.len() {
            assert!(verify(&proof[..end]).is_err());
        }
        proof[2] = 0;
        assert!(verify(&proof).is_err());
        proof[2] = 3;
        assert!(verify(&proof).is_err());
        proof[2] = 1;
        proof.push(0);
        assert!(verify(&proof).is_err());
    }

    #[test]
    fn fixed_state_leaf_v1_inline_and_external_encoding_and_tamper_detection() {
        for len in [0usize, 1, 25, 41, 63] {
            let raw: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(17)).collect();
            let leaf = encode_fixed_state_leaf_v1(&raw);
            assert_eq!(decode_fixed_state_leaf_v1(&leaf).unwrap(), DecodedFixedStateLeaf::Inline(&raw));
            if len < 63 {
                let mut bad_pad = leaf;
                bad_pad[63] = 1;
                assert!(decode_fixed_state_leaf_v1(&bad_pad).is_err());
            }
        }
        for hdr in [0x40, 0x7F] {
            let mut bad_len = [0u8; FIXED_STATE_LEAF_BYTES];
            bad_len[0] = hdr;
            assert!(decode_fixed_state_leaf_v1(&bad_len).is_err());
        }
        let mut ext = vec![TAG_APP_RECORD; 512]; // TAG_APP_RECORD = 0x16 (22)
        for (i, b) in ext.iter_mut().enumerate().skip(1) {
            *b = (i as u8).wrapping_add(3);
        }
        let leaf = encode_fixed_state_leaf_v1(&ext);
        match decode_fixed_state_leaf_v1(&leaf).unwrap() {
            DecodedFixedStateLeaf::External {
                tag7,
                flags,
                value_len,
                value_sha256,
                prefix18,
            } => {
                assert_eq!(tag7, TAG_APP_RECORD);
                assert_eq!(flags, 0x02);
                assert_eq!(value_len, 512);
                assert_eq!(value_sha256, Hash256::from(Sha256::digest(&ext)));
                assert_eq!(&prefix18, &ext[1..19]);
            }
            other => panic!("expected External leaf, got {other:?}"),
        }
        let col = vec![TAG_APP_COLLECTION; 96];
        match decode_fixed_state_leaf_v1(&encode_fixed_state_leaf_v1(&col)).unwrap() {
            DecodedFixedStateLeaf::External { tag7, flags, .. } => {
                assert_eq!(tag7, TAG_APP_COLLECTION);
                assert_eq!(flags, 0x01);
            }
            other => panic!("expected External collection leaf, got {other:?}"),
        }
        verify_external_value_against_fixed_leaf(&leaf, &ext).unwrap();
        let mut tampered = ext.clone();
        tampered[300] ^= 0x01;
        assert!(verify_external_value_against_fixed_leaf(&leaf, &tampered).is_err());
    }
}
