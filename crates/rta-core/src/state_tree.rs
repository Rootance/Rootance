//! Incremental authenticated map behind the standalone `V8` state root.
//!
//! A binary Merkle tree over 256-bit keys with single-child paths removed (a crit-bit tree). Its
//! shape depends only on the key set, so an incremental update and a rebuild from scratch give the
//! same root. A write rehashes `O(log N)` nodes instead of the whole ledger, and clones share
//! nodes, so a snapshot for proof serving is `O(1)`.
//!
//! ```text
//! leaf   = SHA-256(0x00 || "RTA-STATE-LEAF-V9|" || key || SHA-256(value))
//! branch = SHA-256(0x01 || "RTA-STATE-NODE-V9|" || bit || left || right)
//! ```
//!
//! `bit` counts from the most significant bit of the key. Keys below a branch agree on every
//! earlier bit; those with `bit` clear are on the left. Hashing `bit` lets a verifier follow a key
//! without trusting the prover about the shape, which is what makes exclusion proofs sound.

use crate::mtc_plants::Hash256;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ops::Deref;
use std::sync::{Arc, Mutex, OnceLock};

const EMPTY_ROOT_DOMAIN: &[u8] = b"RTA-STATE-ROOT-V9-EMPTY|";
const LEAF_DOMAIN: &[u8] = b"RTA-STATE-LEAF-V9|";
const NODE_DOMAIN: &[u8] = b"RTA-STATE-NODE-V9|";
/// Smallest subtree worth handing to another thread during a bulk build.
const PARALLEL_BUILD_MIN: usize = 2_048;

fn sha256(parts: &[&[u8]]) -> Hash256 {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

fn leaf_hash(key: &Hash256, value_hash: &Hash256) -> Hash256 {
    sha256(&[&[0x00], LEAF_DOMAIN, key, value_hash])
}

fn branch_hash(bit: u8, left: &Hash256, right: &Hash256) -> Hash256 {
    sha256(&[&[0x01], NODE_DOMAIN, &[bit], left, right])
}

fn empty_root() -> Hash256 {
    sha256(&[EMPTY_ROOT_DOMAIN])
}

fn bit_is_set(key: &Hash256, bit: u8) -> bool {
    key[usize::from(bit / 8)] & (0x80 >> (bit % 8)) != 0
}

fn first_differing_bit(a: &Hash256, b: &Hash256) -> Option<u8> {
    let byte = a.iter().zip(b).position(|(x, y)| x != y)?;
    Some((byte * 8) as u8 + (a[byte] ^ b[byte]).leading_zeros() as u8)
}

/// Sibling at one branch of an audit path.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct V8MerkleStep {
    #[cbor(key = 1)]
    pub sibling: ByteArray<32>,
    /// Key bit this branch splits on. The key's own bit tells which side the path is on.
    #[cbor(key = 2)]
    pub bit: u8,
}

/// Merkle path authenticating one `(key, value)` entry, siblings from the leaf up to the root.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct V8LeafMerklePath {
    #[cbor(key = 1)]
    pub key: ByteArray<32>,
    #[cbor(key = 2)]
    pub value: ByteBuf,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<V8MerkleStep>,
}

/// The entry found where an absent key would have to be.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct V8ExclusionPath {
    #[cbor(key = 1)]
    pub key: ByteArray<32>,
    #[cbor(key = 2)]
    pub value_sha256: ByteArray<32>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<V8MerkleStep>,
}

/// Proof that a key of the unified `RTA-STATE-V8|<NS>|` keyspace holds a value, or is absent.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum V8StateProof {
    Inclusion(V8LeafMerklePath),
    Exclusion {
        /// `None` only for an empty state.
        #[cbor(key = 1)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        occupant: Option<V8ExclusionPath>,
    },
}

/// Follows `target` from the leaf `(key, value_hash)` up to the root. `None` if the path is not
/// the one a lookup of `target` takes.
fn fold_path(
    target: &Hash256,
    key: &Hash256,
    value_hash: &Hash256,
    steps: &[V8MerkleStep],
) -> Option<Hash256> {
    let mut hash = leaf_hash(key, value_hash);
    let mut below: Option<u8> = None;
    for step in steps {
        let right = bit_is_set(key, step.bit);
        if below.is_some_and(|bit| step.bit >= bit) || right != bit_is_set(target, step.bit) {
            return None;
        }
        below = Some(step.bit);
        hash = if right {
            branch_hash(step.bit, &step.sibling, &hash)
        } else {
            branch_hash(step.bit, &hash, &step.sibling)
        };
    }
    Some(hash)
}

pub fn verify_v8_leaf_path(path: &V8LeafMerklePath, expected_root: &Hash256) -> bool {
    let value_hash = sha256(&[&path.value]);
    fold_path(&path.key, &path.key, &value_hash, &path.steps).as_ref() == Some(expected_root)
}

/// Verifies `proof` for `queried_key` against `expected_root`. Returns `Some(value)` for a valid
/// inclusion proof, `None` for a valid exclusion proof, and an error for anything else.
pub fn verify_standalone_v8_state_proof<'a>(
    proof: &'a V8StateProof,
    queried_key: &Hash256,
    expected_root: &Hash256,
) -> Result<Option<&'a [u8]>, String> {
    match proof {
        V8StateProof::Inclusion(path) => {
            if path.key.as_ref() != queried_key {
                return Err(
                    "V8_STATE_PROOF_INVALID: inclusion key does not match queried key".into(),
                );
            }
            if !verify_v8_leaf_path(path, expected_root) {
                return Err("V8_STATE_PROOF_INVALID: Merkle path does not reach state_root".into());
            }
            Ok(Some(path.value.as_slice()))
        }
        V8StateProof::Exclusion { occupant: None } => {
            if *expected_root != empty_root() {
                return Err(
                    "V8_STATE_PROOF_INVALID: empty exclusion proof against non-empty state_root"
                        .into(),
                );
            }
            Ok(None)
        }
        V8StateProof::Exclusion { occupant: Some(o) } => {
            if o.key.as_ref() == queried_key {
                return Err("V8_STATE_PROOF_INVALID: queried key is present".into());
            }
            if fold_path(queried_key, &o.key, &o.value_sha256, &o.steps).as_ref()
                != Some(expected_root)
            {
                return Err(
                    "V8_STATE_PROOF_INVALID: exclusion path does not reach state_root".into(),
                );
            }
            Ok(None)
        }
    }
}

#[derive(Clone, Debug)]
enum Node {
    Leaf {
        key: Hash256,
        value: Arc<[u8]>,
        hash: Hash256,
    },
    Branch {
        bit: u8,
        left: Arc<Node>,
        right: Arc<Node>,
        hash: OnceLock<Hash256>,
    },
}

impl Node {
    fn leaf(key: Hash256, value: Vec<u8>) -> Arc<Self> {
        let hash = leaf_hash(&key, &sha256(&[&value]));
        Arc::new(Self::Leaf {
            key,
            value: value.into(),
            hash,
        })
    }

    fn branch(bit: u8, left: Arc<Self>, right: Arc<Self>) -> Arc<Self> {
        Arc::new(Self::Branch {
            bit,
            left,
            right,
            hash: OnceLock::new(),
        })
    }

    fn hash(&self) -> Hash256 {
        match self {
            Self::Leaf { hash, .. } => *hash,
            Self::Branch {
                bit,
                left,
                right,
                hash,
            } => *hash.get_or_init(|| branch_hash(*bit, &left.hash(), &right.hash())),
        }
    }

    /// The leaf a lookup of `target` ends at, which holds `target` if any leaf does.
    fn walk(&self, target: &Hash256, mut visit: impl FnMut(u8, &Self)) -> (&Hash256, &Arc<[u8]>) {
        let mut node = self;
        loop {
            match node {
                Self::Leaf { key, value, .. } => return (key, value),
                Self::Branch {
                    bit, left, right, ..
                } => {
                    let (next, sibling) = if bit_is_set(target, *bit) {
                        (right, left)
                    } else {
                        (left, right)
                    };
                    visit(*bit, sibling);
                    node = next;
                }
            }
        }
    }

    /// Puts `leaf` where its key belongs: over the leaf with the same key (`split == None`), or
    /// under a new branch at bit `split`.
    fn put(node: &mut Arc<Self>, key: &Hash256, split: Option<u8>, leaf: Arc<Self>) {
        let mut slot = node;
        while matches!(&**slot, Self::Branch { bit, .. } if split.is_none_or(|s| *bit < s)) {
            let Self::Branch {
                bit,
                left,
                right,
                hash,
            } = Arc::make_mut(slot)
            else {
                unreachable!("checked above")
            };
            hash.take();
            slot = if bit_is_set(key, *bit) { right } else { left };
        }
        *slot = match split {
            None => leaf,
            Some(bit) if bit_is_set(key, bit) => Self::branch(bit, Arc::clone(slot), leaf),
            Some(bit) => Self::branch(bit, leaf, Arc::clone(slot)),
        };
    }

    /// Removes the leaf of `key`, which must be below this branch.
    fn remove(slot: &mut Arc<Self>, key: &Hash256) {
        let sibling = match Arc::make_mut(slot) {
            Self::Leaf { .. } => unreachable!("the caller removes a lone leaf"),
            Self::Branch {
                bit,
                left,
                right,
                hash,
            } => {
                hash.take();
                let (child, sibling) = if bit_is_set(key, *bit) {
                    (right, left)
                } else {
                    (left, right)
                };
                if matches!(**child, Self::Branch { .. }) {
                    return Self::remove(child, key);
                }
                Arc::clone(sibling)
            }
        };
        *slot = sibling;
    }

    /// Builds the subtree of `entries`, which are non-empty, sorted and distinct.
    fn build(entries: &mut [(Hash256, Vec<u8>)]) -> Arc<Self> {
        let Some(bit) = first_differing_bit(&entries[0].0, &entries[entries.len() - 1].0) else {
            let (key, value) = &mut entries[0];
            return Self::leaf(*key, std::mem::take(value));
        };
        let parallel = entries.len() >= PARALLEL_BUILD_MIN;
        let (low, high) =
            entries.split_at_mut(entries.partition_point(|(key, _)| !bit_is_set(key, bit)));
        let (left, right) = if parallel {
            rayon::join(|| Self::build(low), || Self::build(high))
        } else {
            (Self::build(low), Self::build(high))
        };
        let node = Self::branch(bit, left, right);
        node.hash();
        node
    }
}

/// See the [module documentation](self).
#[derive(Clone, Debug, Default)]
pub struct StateTree {
    root: Option<Arc<Node>>,
}

impl FromIterator<(Hash256, Vec<u8>)> for StateTree {
    fn from_iter<I: IntoIterator<Item = (Hash256, Vec<u8>)>>(entries: I) -> Self {
        // A map keeps the last value of a repeated key, like repeated `insert` calls would.
        let sorted: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
        let mut sorted: Vec<_> = sorted.into_iter().collect();
        Self {
            root: (!sorted.is_empty()).then(|| Node::build(&mut sorted)),
        }
    }
}

impl StateTree {
    pub fn root(&self) -> Hash256 {
        self.root.as_ref().map_or_else(empty_root, |n| n.hash())
    }

    pub fn get(&self, key: &Hash256) -> Option<&[u8]> {
        let (found, value) = self.root.as_ref()?.walk(key, |_, _| {});
        (found == key).then_some(value)
    }

    pub fn insert(&mut self, key: Hash256, value: Vec<u8>) {
        let Some(root) = self.root.as_mut() else {
            self.root = Some(Node::leaf(key, value));
            return;
        };
        let (nearest, old) = root.walk(&key, |_, _| {});
        let split = first_differing_bit(nearest, &key);
        if split.is_none() && **old == *value {
            return;
        }
        Node::put(root, &key, split, Node::leaf(key, value));
    }

    pub fn remove(&mut self, key: &Hash256) {
        if self.get(key).is_none() {
            return;
        }
        match self.root.as_mut() {
            Some(root) if matches!(**root, Node::Branch { .. }) => Node::remove(root, key),
            _ => self.root = None,
        }
    }

    /// Sets (`Some`) or deletes (`None`) `key`.
    pub fn write(&mut self, key: Hash256, value: Option<Vec<u8>>) {
        match value {
            Some(value) => self.insert(key, value),
            None => self.remove(&key),
        }
    }

    pub fn prove(&self, queried_key: &Hash256) -> V8StateProof {
        let Some(root) = self.root.as_ref() else {
            return V8StateProof::Exclusion { occupant: None };
        };
        let mut steps = Vec::new();
        let (key, value) = root.walk(queried_key, |bit, sibling| {
            steps.push(V8MerkleStep {
                sibling: ByteArray::new(sibling.hash()),
                bit,
            });
        });
        steps.reverse();
        let key_bytes = ByteArray::new(*key);
        if key == queried_key {
            V8StateProof::Inclusion(V8LeafMerklePath {
                key: key_bytes,
                value: ByteBuf::from(value.to_vec()),
                steps,
            })
        } else {
            V8StateProof::Exclusion {
                occupant: Some(V8ExclusionPath {
                    key: key_bytes,
                    value_sha256: ByteArray::new(sha256(&[value])),
                    steps,
                }),
            }
        }
    }
}

/// A `BTreeMap` that remembers which keys changed since one particular reader last looked.
///
/// Reads go through `Deref`. There is no `DerefMut`, so code that changes an entry without
/// recording it does not compile.
#[derive(Debug)]
pub struct TrackedMap<K, V> {
    map: std::collections::BTreeMap<K, V>,
    changes: Mutex<Changes<K>>,
}

#[derive(Debug)]
struct Changes<K> {
    /// Identifies the last [`TrackedMap::take_changes`] call. `0`: nobody is following this map,
    /// so nothing is recorded.
    cursor: u64,
    keys: BTreeSet<K>,
}

impl<K> Default for Changes<K> {
    fn default() -> Self {
        Self {
            cursor: 0,
            keys: BTreeSet::new(),
        }
    }
}

impl<K: Ord + Clone, V> TrackedMap<K, V> {
    pub(crate) fn stop_tracking_changes(&mut self) {
        *self.changes.get_mut().unwrap() = Changes::default();
    }

    fn touch(&mut self, key: &K) {
        let changes = self.changes.get_mut().unwrap();
        if changes.cursor != 0 && !changes.keys.contains(key) {
            changes.keys.insert(key.clone());
        }
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.touch(&key);
        self.map.insert(key, value)
    }

    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Ord + ?Sized,
    {
        let (key, value) = self.map.remove_entry(key)?;
        self.touch(&key);
        Some(value)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        if self.map.contains_key(key) {
            self.touch(key);
        }
        self.map.get_mut(key)
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn into_map(self) -> std::collections::BTreeMap<K, V> {
        self.map
    }

    /// Keys changed since the call that returned `cursor`, which is moved to now. `None` if that
    /// call was not the last one on this very map, so the caller must read all of it again.
    pub fn take_changes(&self, cursor: &mut u64) -> Option<BTreeSet<K>> {
        static NEXT_CURSOR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let mut changes = self.changes.lock().unwrap();
        let known = changes.cursor != 0 && changes.cursor == *cursor;
        let keys = std::mem::take(&mut changes.keys);
        changes.cursor = NEXT_CURSOR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *cursor = changes.cursor;
        known.then_some(keys)
    }
}

impl<K, V> Deref for TrackedMap<K, V> {
    type Target = std::collections::BTreeMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<K, V> Default for TrackedMap<K, V> {
    fn default() -> Self {
        std::collections::BTreeMap::new().into()
    }
}

impl<K, V> From<std::collections::BTreeMap<K, V>> for TrackedMap<K, V> {
    fn from(map: std::collections::BTreeMap<K, V>) -> Self {
        Self {
            map,
            changes: Mutex::default(),
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for TrackedMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(entries: I) -> Self {
        entries
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>()
            .into()
    }
}

/// A clone is a different map with no reader of its own.
impl<K: Clone, V: Clone> Clone for TrackedMap<K, V> {
    fn clone(&self) -> Self {
        self.map.clone().into()
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for TrackedMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl<K: Eq, V: Eq> Eq for TrackedMap<K, V> {}

impl<'a, K, V> IntoIterator for &'a TrackedMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::btree_map::Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, RngExt, SeedableRng};
    use std::collections::BTreeMap;

    fn key(rng: &mut StdRng) -> Hash256 {
        // Few distinct leading bytes, so that long shared prefixes occur.
        let mut k = [0u8; 32];
        k[0] = rng.random_range(0..4);
        k[31] = rng.random_range(0..64);
        k
    }

    #[test]
    fn incremental_updates_match_a_rebuild_and_every_proof_verifies() {
        let mut rng = StdRng::seed_from_u64(9);
        let mut map: BTreeMap<Hash256, Vec<u8>> = BTreeMap::new();
        let mut tree = StateTree::default();
        for step in 0..3_000u32 {
            let k = key(&mut rng);
            let value = rng.random_bool(0.6).then(|| step.to_be_bytes().to_vec());
            match &value {
                Some(v) => map.insert(k, v.clone()),
                None => map.remove(&k),
            };
            let before = tree.clone();
            let before_root = before.root();
            tree.write(k, value);
            assert_eq!(
                before.root(),
                before_root,
                "a clone is an unaffected snapshot"
            );
            let root = tree.root();
            assert_eq!(root, map.clone().into_iter().collect::<StateTree>().root());
            let q = key(&mut rng);
            let proof = tree.prove(&q);
            let found = verify_standalone_v8_state_proof(&proof, &q, &root).unwrap();
            assert_eq!(found, map.get(&q).map(Vec::as_slice));
            assert_eq!(tree.get(&q), found);
        }
        for k in map.keys() {
            tree.remove(k);
        }
        assert_eq!(tree.root(), StateTree::default().root());
    }

    #[test]
    fn forged_proofs_are_rejected() {
        let mut rng = StdRng::seed_from_u64(10);
        let map: BTreeMap<Hash256, Vec<u8>> =
            (0..200).map(|n| (rng.random(), vec![n as u8; 3])).collect();
        let tree: StateTree = map.clone().into_iter().collect();
        let root = tree.root();
        let reject = |proof: &V8StateProof, key: &Hash256| {
            assert!(verify_standalone_v8_state_proof(proof, key, &root).is_err());
        };
        let present: Vec<Hash256> = map.keys().copied().collect();
        for (k, other) in present.iter().zip(present.iter().skip(1)) {
            let V8StateProof::Inclusion(path) = tree.prove(k) else {
                panic!("present key")
            };
            // A present key cannot be shown absent through any real leaf, its own or another.
            let V8StateProof::Inclusion(other_path) = tree.prove(other) else {
                panic!("present key")
            };
            for p in [&path, &other_path] {
                let occupant = V8ExclusionPath {
                    key: p.key,
                    value_sha256: ByteArray::new(sha256(&[&p.value])),
                    steps: p.steps.clone(),
                };
                reject(
                    &V8StateProof::Exclusion {
                        occupant: Some(occupant),
                    },
                    k,
                );
            }
            let mut p = path.clone();
            p.value.push(0);
            reject(&V8StateProof::Inclusion(p), k);
            let mut p = path.clone();
            p.steps[0].bit = p.steps[0].bit.wrapping_add(1);
            reject(&V8StateProof::Inclusion(p), k);
            let mut p = path.clone();
            p.steps.pop();
            reject(&V8StateProof::Inclusion(p), k);
            reject(&V8StateProof::Exclusion { occupant: None }, k);
        }
        let absent: Hash256 = rng.random();
        reject(&V8StateProof::Exclusion { occupant: None }, &absent);
        let proof = tree.prove(&absent);
        assert_eq!(
            verify_standalone_v8_state_proof(&proof, &absent, &root).unwrap(),
            None
        );
        // An exclusion proof only speaks for the key it was made for.
        let far: Hash256 = std::array::from_fn(|i| !absent[i]);
        reject(&proof, &far);
    }

    #[test]
    fn tracked_map_reports_changes_only_to_the_reader_that_is_up_to_date() {
        let mut m: TrackedMap<u8, u8> = [(1, 1), (2, 2), (3, 3)].into_iter().collect();
        let mut a = 0;
        assert_eq!(m.take_changes(&mut a), None);
        m.insert(4, 4);
        *m.get_mut(&1).unwrap() = 9;
        m.remove(&2);
        assert!(m.get_mut(&7).is_none() && m.remove(&8).is_none());
        assert_eq!(m.take_changes(&mut a), Some([1, 2, 4].into()));
        assert_eq!(m.take_changes(&mut a), Some([].into()));

        // Another reader, a clone or a replacement cannot pass as already seen.
        let mut b = a;
        m.insert(5, 5);
        assert_eq!(m.take_changes(&mut b), Some([5].into()));
        assert_eq!(m.take_changes(&mut a), None);
        assert_eq!(m.clone().take_changes(&mut a.clone()), None);
        m.clear();
        assert_eq!(m.take_changes(&mut a), None);
    }
}
