//! Protocol 21 consensus. Only finalized, authenticated actions can advance a call.
//! Network I/O, clocks and the keeper of signing material are outside this module.
use crate::{
    account_id::AccountId,
    chain_kernel::{QueuedThresholdSyscall as Call, ThresholdSyscallReceipt as Receipt},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    p2p_node::{verify_threshold_vote, VETKD_BASE_SESSION_LIMIT},
    pq_vetkd::AggregatedEncryptedVetKdShare,
    ring::{PK_BYTES, SIG_BYTES},
    x509::assemble_x509_certificate_der,
};
use cbor2::Cbor;
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use rta_zk::threshold::{batch_slots, hash, Hash, VERSION};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[path = "threshold_ceremony.rs"]
mod ceremony;
pub use ceremony::*;
#[path = "threshold_budget.rs"]
mod budget;
pub(crate) use budget::verify_registered_queue;
pub use budget::{RegisteredHold, VetKdPolicy};
pub type Id = ByteArray<32>;
pub const TTL: u64 = 150;
pub const ATTEMPT_TTL: u64 = 30;
pub const MASTER_LIMIT: u64 = 1 << 20;
pub const MAX_PENDING: usize = 1024;
pub type Votes = BTreeMap<u32, ByteBuf>;
mod slot_wire {
    use super::Slot;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(slot: &Slot, s: S) -> Result<S::Ok, S::Error> {
        slot.tag_byte().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Slot, D::Error> {
        match u8::deserialize(d)? {
            1 => Ok(Slot::Root),
            2 => Ok(Slot::Ica),
            3 => Ok(Slot::VetKd),
            _ => Err(serde::de::Error::custom("unknown key slot")),
        }
    }
}
mod slot_map {
    use super::{BTreeMap, Slot};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer, V: Serialize>(
        v: &BTreeMap<Slot, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|(k, v)| (k.tag_byte(), v))
            .collect::<BTreeMap<_, _>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        d: D,
    ) -> Result<BTreeMap<Slot, V>, D::Error> {
        BTreeMap::<u8, V>::deserialize(d)?
            .into_iter()
            .map(|(k, v)| {
                Ok((
                    match k {
                        1 => Slot::Root,
                        2 => Slot::Ica,
                        3 => Slot::VetKd,
                        _ => return Err(serde::de::Error::custom("unknown slot")),
                    },
                    v,
                ))
            })
            .collect()
    }
}
pub type Headers = BTreeMap<u32, Id>;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MasterUsage {
    #[cbor(key = 1)]
    pub master_key_id: Id,
    #[cbor(key = 2)]
    pub used: u64,
    #[cbor(key = 3)]
    pub limit: u64,
    #[cbor(key = 4)]
    pub retired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Accounting {
    #[cbor(key = 1)]
    pub master: MasterUsage,
    #[cbor(key = 2)]
    // Disjoint, maximally coalesced inclusive ranges. Gaps stay usable.
    pub spent_bundles: BTreeMap<(u8, Id, u64), BTreeMap<u64, u64>>,
    #[cbor(key = 3)]
    pub retired_masters: BTreeMap<Id, MasterUsage>,
    #[cbor(key = 4)]
    #[serde(with = "slot_map")]
    pub rotation_seq: BTreeMap<Slot, u64>,
    #[cbor(key = 5)]
    pub signed_genesis: bool,
    #[cbor(key = 6)]
    #[serde(with = "slot_map")]
    pub crls: BTreeMap<Slot, crate::orders::CrlHead>,
    #[cbor(key = 7)]
    #[serde(with = "slot_map")]
    pub ceremonies: BTreeMap<Slot, CeremonyState>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetkd_epoch_used: BTreeMap<u64, u64>,
    /// Per-epoch authorized `PQ-vetKD` perturbation slot capacity (`R2-VK-03`, `V04`).
    /// Defaults to `DEFAULT_PERTURBATION_POOL_SLOTS` (`64`) when absent; raised on-chain by
    /// quorum-signed `ReplenishVetKdPerturbationPool` ceremonies.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetkd_epoch_capacity: BTreeMap<u64, u64>,
    /// Opt-in consensus policy, fixed in the signed genesis snapshot.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vetkd_policy: Option<VetKdPolicy>,
    /// Set at genesis. Older snapshots omit this key and retain their exact TBS bytes.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub rootance_issuer_urls: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

const MAX_SPENT_RANGES: usize = 4096;
const BUNDLE_END: u64 = 0xffff_ffff_0000_0001;

impl Accounting {
    /// CRL distribution point and CA issuers URL committed by threshold orders.
    pub fn issuer_urls(&self) -> (&'static str, &'static str) {
        if self.rootance_issuer_urls {
            (
                crate::pki_chain::DEFAULT_PUBLIC_CRL_URL,
                crate::pki_chain::DEFAULT_PUBLIC_ICA_URL,
            )
        } else {
            (
                "https://pki.quantumtrust.network/crl.pem",
                "https://pki.quantumtrust.network/ica.pem",
            )
        }
    }

    pub fn bundle_spent(&self, c: &OrderContext, epoch: u64, id: u64) -> bool {
        self.spent_bundles
            .get(&(c.key_slot.tag_byte(), c.key_id, epoch))
            .and_then(|ranges| ranges.range(..=id).next_back())
            .is_some_and(|(_, end)| id <= *end)
    }
    pub fn can_allocate(&self, c: &OrderContext, epoch: u64, id: u64) -> bool {
        if !(1..BUNDLE_END).contains(&id)
            || epoch == 0
            || c.key_slot == Slot::VetKd
            || self.bundle_spent(c, epoch, id)
        {
            return false;
        }
        self.spent_bundles
            .get(&(c.key_slot.tag_byte(), c.key_id, epoch))
            .is_none_or(|ranges| {
                ranges.len() < MAX_SPENT_RANGES
                    || ranges.contains_key(&(id + 1))
                    || ranges
                        .range(..id)
                        .next_back()
                        .is_some_and(|(_, v)| *v == id - 1)
            })
    }
    fn consume_bundle(&mut self, c: &OrderContext, epoch: u64, id: u64) -> Result<(), String> {
        if !self.can_allocate(c, epoch, id) {
            return Err("spent or invalid bundle".into());
        }
        let ranges = self
            .spent_bundles
            .entry((c.key_slot.tag_byte(), c.key_id, epoch))
            .or_default();
        let lo = ranges
            .range(..id)
            .next_back()
            .filter(|(_, end)| **end == id - 1)
            .map_or(id, |(&start, _)| start);
        let hi = ranges.get(&(id + 1)).copied().unwrap_or(id);
        ranges.remove(&(id + 1));
        ranges.insert(lo, hi);
        Ok(())
    }
    pub fn replace_retired_master(&mut self, new: Id) -> Result<(), String> {
        let old = &self.master;
        if self.vetkd_policy.is_some()
            || !old.retired
            || new == old.master_key_id
            || *new == [0; 32]
            || self.retired_masters.contains_key(&new)
        {
            return Err("master is active or replacement was already used".into());
        }
        self.retired_masters.insert(old.master_key_id, old.clone());
        self.vetkd_epoch_used.clear();
        self.vetkd_epoch_capacity.clear();
        self.master = MasterUsage {
            master_key_id: new,
            used: 0,
            limit: MASTER_LIMIT,
            retired: false,
        };
        Ok(())
    }

    pub fn genesis(master: Hash) -> Self {
        Self {
            master: MasterUsage {
                master_key_id: ByteArray::new(master),
                used: 0,
                limit: MASTER_LIMIT,
                retired: false,
            },
            spent_bundles: BTreeMap::new(),
            retired_masters: BTreeMap::new(),
            signed_genesis: false,
            crls: BTreeMap::new(),
            ceremonies: BTreeMap::new(),
            rotation_seq: BTreeMap::new(),
            vetkd_epoch_used: BTreeMap::new(),
            vetkd_epoch_capacity: BTreeMap::new(),
            vetkd_policy: None,
            rootance_issuer_urls: true,
        }
    }
    /// Returns the total authorized single-use perturbation slot capacity for `epoch` (`R2-VK-03`, `V04`).
    pub fn vetkd_epoch_pool_capacity(&self, epoch: u64) -> u64 {
        self.vetkd_epoch_capacity
            .get(&epoch)
            .copied()
            .unwrap_or(crate::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64)
    }
    /// Returns the remaining unallocated perturbation slots for `epoch` (`R2-VK-03`, `V04`).
    pub fn vetkd_epoch_remaining_slots(&self, epoch: u64) -> u64 {
        let used = self.vetkd_epoch_used.get(&epoch).copied().unwrap_or(0);
        self.vetkd_epoch_pool_capacity(epoch).saturating_sub(used)
    }
    pub fn validate(&self, master: Hash) -> Result<(), String> {
        self.vetkd_budget()?;
        if *self.master.master_key_id != master
            || self.master.limit != MASTER_LIMIT
            || self.master.used > MASTER_LIMIT
            || self.retired_masters.iter().any(|(id, m)| {
                m.master_key_id != *id
                    || !m.retired
                    || m.used > m.limit
                    || m.limit != MASTER_LIMIT
                    || id == &self.master.master_key_id
            })
            || self
                .spent_bundles
                .iter()
                .any(|(&(slot, _, epoch), ranges)| {
                    let mut next = 1;
                    !matches!(slot, 1 | 2)
                        || epoch == 0
                        || ranges.is_empty()
                        || ranges.len() > MAX_SPENT_RANGES
                        || ranges.iter().any(|(&start, &end)| {
                            let bad = start < next || end < start || end >= BUNDLE_END;
                            next = end.saturating_add(2);
                            bad
                        })
                })
            || self.crls.contains_key(&Slot::VetKd)
            || self
                .vetkd_epoch_used
                .iter()
                .any(|(&ep, &cnt)| ep == 0 || cnt == 0 || cnt > self.vetkd_epoch_pool_capacity(ep))
            || self.vetkd_epoch_capacity.iter().any(|(&ep, &cap)| {
                ep == 0
                    || cap < crate::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64
                    || cap > MASTER_LIMIT
            })
            || self
                .vetkd_epoch_used
                .values()
                .try_fold(0u64, |acc, &v| acc.checked_add(v))
                .is_none_or(|sum| sum > self.master.used)
            || !self.signed_genesis && !self.ceremonies.is_empty()
            || self.ceremonies.iter().any(|(&slot, s)| {
                s.sequence == 0
                    || s.active_epoch > s.sequence
                    || s.passed_rotation.as_ref().is_some_and(|p| {
                        s.active_epoch == 0
                            || p.target.slot != slot
                            || s.active_epoch.checked_add(1) != Some(p.target.epoch)
                            || p.target.sequence != s.sequence
                            || p.target.rotation.is_none()
                            || *p.receipt == [0; 32]
                    })
            })
        {
            return Err("invalid threshold accounting".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct OrderContext {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub chain_id: String,
    #[cbor(key = 3)]
    #[serde(with = "slot_wire")]
    pub key_slot: Slot,
    #[cbor(key = 4)]
    pub key_id: Id,
    #[cbor(key = 5)]
    pub call_id: u64,
    #[cbor(key = 6)]
    pub enqueued_height: u64,
    #[cbor(key = 7)]
    pub expires_at_height: u64,
    #[cbor(key = 8)]
    pub request_digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AttemptContext {
    #[cbor(key = 1)]
    pub order: OrderContext,
    #[cbor(key = 2)]
    pub exec_epoch: u64,
    #[cbor(key = 3)]
    pub roster_root: Id,
    #[cbor(key = 4)]
    pub attempt: u8,
    #[cbor(key = 5)]
    pub authorization_id: Id,
    #[cbor(key = 6)]
    pub policy_version: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BatchContext {
    #[cbor(key = 1)]
    pub attempt: AttemptContext,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub manifest_root: Id,
    #[cbor(key = 4)]
    pub batch_idx: u32,
    #[cbor(key = 5)]
    pub slot_indices: Vec<u8>,
    #[cbor(key = 6)]
    pub mpc_material_root: Id,
}

impl BatchContext {
    pub fn is_last(&self) -> bool {
        self.slot_indices.last().copied() == Some(rta_zk::threshold::SLOTS as u8 - 1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningDecision {
    #[cbor(key = 1)]
    pub batch: BatchContext,
    #[cbor(key = 2)]
    pub senders: Vec<u32>,
    #[cbor(key = 3)]
    pub participants: Vec<u32>,
    #[cbor(key = 4)]
    pub headers: Headers,
    #[cbor(key = 5)]
    pub ready_root: Id,
    #[cbor(key = 6)]
    pub previous_result_digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdDecision {
    #[cbor(key = 1)]
    pub attempt: AttemptContext,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub signers: Vec<u32>,
    #[cbor(key = 4)]
    pub pair_version_root: Id,
    #[cbor(key = 5)]
    pub use_index: u64,
    #[cbor(key = 6)]
    #[serde(default)]
    pub slot_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Manifest {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub holders: Vec<u32>,
    #[cbor(key = 3)]
    pub width: u8,
    #[cbor(key = 4)]
    pub slots_root: Id,
    #[cbor(key = 5)]
    pub bind_transcript_root: Id,
    #[cbor(key = 6)]
    pub prep_id: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DeliveryReady {
    #[cbor(key = 1)]
    pub headers: Headers,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningAttempt {
    #[cbor(key = 1)]
    pub batch: BatchContext,
    #[cbor(key = 2)]
    pub manifest: Manifest,
    #[cbor(key = 3)]
    pub senders: Vec<u32>,
    #[cbor(key = 4)]
    pub participants: Vec<u32>,
    #[cbor(key = 5)]
    pub lock: Option<SigningDecision>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PendingSyscallEntry {
    #[cbor(key = 1)]
    pub context: OrderContext,
    #[cbor(key = 2)]
    pub debited_account: AccountId,
    #[cbor(key = 3)]
    pub paid_gas: u64,
    #[cbor(key = 4)]
    pub next_attempt: u8,
    #[cbor(key = 5)]
    pub attempt_deadline: u64,
    #[cbor(key = 6)]
    pub previous: Id,
    #[cbor(key = 7)]
    pub signing: Option<SigningAttempt>,
    #[cbor(key = 8)]
    pub derivation: Option<VetKdDecision>,
    #[cbor(key = 9)]
    pub valid_through: u64,
    #[cbor(key = 10)]
    pub spec: Option<crate::orders::AuthorizedOrderSpec>,
    #[cbor(key = 11)]
    pub fee_digest: Id,
    #[cbor(key = 12)]
    pub crl: Option<crate::orders::CrlOrder>,
    #[cbor(key = 13)]
    pub self_test: Option<TestTarget>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_round: Option<u64>,
    /// Frozen SHA3-256 commitment over `NS_BEACON_BUF` entries for `beacon_round` at derivation
    /// enqueue time, bound into `OrderContext.request_digest` (`R2-TB-01`, `V07`).
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_seed_set_root: Option<Id>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vetkd_base_fee: Option<u64>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_hold: Option<RegisteredHold>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningReceipt {
    #[cbor(key = 1)]
    pub slot: u8,
    #[cbor(key = 2)]
    pub checks_root: Id,
    #[cbor(key = 3)]
    pub open_winner: Votes,
    #[cbor(key = 4)]
    pub signature: ByteBuf,
    #[cbor(key = 5)]
    pub release_ack: Votes,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdAggregatedReceipt {
    #[cbor(key = 1)]
    pub contributions_root: Id,
    #[cbor(key = 2)]
    pub aggregate: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub witnesses: Votes,
    /// Per-signer signed `MaskClaim.output_digest` certified by the witnesses (`V05`), preventing a
    /// Byzantine poisoner from answering a post-delivery challenge with an honest substitute share.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub output_digests: BTreeMap<u32, Id>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum Action {
    AuthorizeCommitteeSelfTest {
        #[cbor(key = 9)]
        grant: TestGrant,
    },
    BeginSigningAttempt {
        #[cbor(key = 1)]
        manifest: Manifest,
        #[cbor(key = 2)]
        votes: Votes,
    },
    LockSigningBatch {
        #[cbor(key = 3)]
        headers: Headers,
        #[cbor(key = 4)]
        ready: BTreeMap<u32, DeliveryReady>,
        #[cbor(key = 2)]
        votes: Votes,
    },
    RecordBatchRejection {
        #[cbor(key = 5)]
        checks_root: Id,
        #[cbor(key = 2)]
        votes: Votes,
    },
    AuthorizeVetKdAttempt {
        #[cbor(key = 6)]
        signers: Vec<u32>,
        #[cbor(key = 2)]
        votes: Votes,
    },
    CloseThresholdAttempt {
        #[cbor(key = 2)]
        votes: Votes,
    },
    DeliverSigningReceipt {
        #[cbor(key = 7)]
        signing: SigningReceipt,
    },
    DeliverVetKdReceipt {
        #[cbor(key = 8)]
        derivation: VetKdAggregatedReceipt,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Command {
    #[cbor(key = 1)]
    pub call_id: u64,
    #[cbor(key = 2)]
    pub action: Action,
}

/// Computes the signature-invariant `"ReadyRoot"` commitment over `(signer_id, &row.headers)`
/// (`RFC-004` §3.3), allowing `DeliveryReady.signature` to be detached into `SysOpWitnessEntry`
/// without altering `SigningDecision.ready_root` or `LockSelection` digests.
pub fn compute_ready_root(ready: &BTreeMap<u32, DeliveryReady>) -> Result<Hash, String> {
    let rows: Vec<(u32, &Headers)> = ready.iter().map(|(&id, row)| (id, &row.headers)).collect();
    hash("ReadyRoot", &rows)
}

/// Computes the vote-signature-invariant `"TestPassed"` receipt proof (`RFC-004` §3.3).
pub fn compute_test_passed_proof(
    test: &TestTarget,
    call_id: u64,
    h: u64,
    action: &Action,
) -> Result<Id, String> {
    match action {
        Action::DeliverSigningReceipt { signing: x } => {
            let open_ids: Vec<u32> = x.open_winner.keys().copied().collect();
            let ack_ids: Vec<u32> = x.release_ack.keys().copied().collect();
            Ok(Id::new(hash(
                "TestPassed",
                &(
                    test,
                    call_id,
                    h,
                    0u8,
                    x.slot,
                    x.checks_root,
                    &x.signature,
                    open_ids,
                    ack_ids,
                ),
            )?))
        }
        Action::DeliverVetKdReceipt { derivation: x } => {
            let witness_ids: Vec<u32> = x.witnesses.keys().copied().collect();
            Ok(Id::new(hash(
                "TestPassed",
                &(
                    test,
                    call_id,
                    h,
                    1u8,
                    x.contributions_root,
                    &x.aggregate,
                    &x.output_digests,
                    witness_ids,
                ),
            )?))
        }
        _ => Err("unexpected action for CommitteeTestPassed proof".into()),
    }
}

fn votes_to_sorted_ids(v: &Votes) -> Vec<u32> {
    v.keys().copied().collect()
}

fn reattach_votes(ids: &[u32], sigs: &[ByteBuf]) -> Result<Votes, String> {
    if ids.len() != sigs.len() {
        return Err("THRESHOLD_WITNESS_MISMATCH: voter_ids length differs from vote_sigs".into());
    }
    let mut out = Votes::new();
    for (&id, sig) in ids.iter().zip(sigs.iter()) {
        if out.insert(id, sig.clone()).is_some() {
            return Err("THRESHOLD_WITNESS_MISMATCH: duplicate voter_id in canonical command".into());
        }
    }
    Ok(out)
}

fn empty_votes_for_ids(ids: &[u32]) -> Votes {
    ids.iter().map(|&id| (id, ByteBuf::new())).collect()
}

/// Signature-stripped `TestGrant` stored inside [`CanonicalThresholdCommand`] (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalTestGrant {
    #[cbor(key = 1)]
    pub target: TestTarget,
    #[cbor(key = 2)]
    pub ciphertext: Option<crate::pq_vetkd::PqVetKdCiphertext>,
    #[cbor(key = 3)]
    pub voter_ids: Vec<u32>,
}

/// Signature-stripped `SigningReceipt` keeping the finalized X.509/CRL `signature` while moving
/// transient `open_winner` and `release_ack` quorum vote signatures into [`ThresholdActionWitness`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalSigningReceipt {
    #[cbor(key = 1)]
    pub slot: u8,
    #[cbor(key = 2)]
    pub checks_root: Id,
    #[cbor(key = 3)]
    pub open_winner_ids: Vec<u32>,
    #[cbor(key = 4)]
    pub signature: ByteBuf,
    #[cbor(key = 5)]
    pub release_ack_ids: Vec<u32>,
}

/// Signature-stripped `VetKdAggregatedReceipt` keeping `aggregate` and `output_digests` while
/// moving transient `witnesses` vote signatures into [`ThresholdActionWitness`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalVetKdReceipt {
    #[cbor(key = 1)]
    pub contributions_root: Id,
    #[cbor(key = 2)]
    pub aggregate: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub witness_ids: Vec<u32>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub output_digests: BTreeMap<u32, Id>,
}

/// Signature-stripped threshold state-machine action (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum CanonicalThresholdAction {
    AuthorizeCommitteeSelfTest {
        #[cbor(key = 9)]
        grant: CanonicalTestGrant,
    },
    BeginSigningAttempt {
        #[cbor(key = 1)]
        manifest: Manifest,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    LockSigningBatch {
        #[cbor(key = 3)]
        headers: Headers,
        #[cbor(key = 4)]
        ready_headers: BTreeMap<u32, Headers>,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    RecordBatchRejection {
        #[cbor(key = 5)]
        checks_root: Id,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    AuthorizeVetKdAttempt {
        #[cbor(key = 6)]
        signers: Vec<u32>,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    CloseThresholdAttempt {
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    DeliverSigningReceipt {
        #[cbor(key = 7)]
        signing: CanonicalSigningReceipt,
    },
    DeliverVetKdReceipt {
        #[cbor(key = 8)]
        derivation: CanonicalVetKdReceipt,
    },
}

/// Detached transient `ML-DSA-65` vote / ready signatures for a [`CanonicalThresholdCommand`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum ThresholdActionWitness {
    VotesOnly {
        #[cbor(key = 1)]
        vote_sigs: Vec<ByteBuf>,
    },
    LockSigningBatch {
        #[cbor(key = 1)]
        vote_sigs: Vec<ByteBuf>,
        #[cbor(key = 2)]
        ready_sigs: Vec<ByteBuf>,
    },
    DeliverSigningReceipt {
        #[cbor(key = 3)]
        open_winner_sigs: Vec<ByteBuf>,
        #[cbor(key = 4)]
        release_ack_sigs: Vec<ByteBuf>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalThresholdCommand {
    #[cbor(key = 1)]
    pub call_id: u64,
    #[cbor(key = 2)]
    pub action: CanonicalThresholdAction,
}

impl Command {
    pub fn split_witness(&self) -> (CanonicalThresholdCommand, ThresholdActionWitness) {
        let (action, witness) = match &self.action {
            Action::AuthorizeCommitteeSelfTest { grant } => (
                CanonicalThresholdAction::AuthorizeCommitteeSelfTest {
                    grant: CanonicalTestGrant {
                        target: grant.target.clone(),
                        ciphertext: grant.ciphertext.clone(),
                        voter_ids: votes_to_sorted_ids(&grant.votes),
                    },
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: grant.votes.values().cloned().collect(),
                },
            ),
            Action::BeginSigningAttempt { manifest, votes } => (
                CanonicalThresholdAction::BeginSigningAttempt {
                    manifest: manifest.clone(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::LockSigningBatch {
                headers,
                ready,
                votes,
            } => (
                CanonicalThresholdAction::LockSigningBatch {
                    headers: headers.clone(),
                    ready_headers: ready
                        .iter()
                        .map(|(&id, row)| (id, row.headers.clone()))
                        .collect(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::LockSigningBatch {
                    vote_sigs: votes.values().cloned().collect(),
                    ready_sigs: ready.values().map(|r| r.signature.clone()).collect(),
                },
            ),
            Action::RecordBatchRejection { checks_root, votes } => (
                CanonicalThresholdAction::RecordBatchRejection {
                    checks_root: *checks_root,
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::AuthorizeVetKdAttempt { signers, votes } => (
                CanonicalThresholdAction::AuthorizeVetKdAttempt {
                    signers: signers.clone(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::CloseThresholdAttempt { votes } => (
                CanonicalThresholdAction::CloseThresholdAttempt {
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::DeliverSigningReceipt { signing } => (
                CanonicalThresholdAction::DeliverSigningReceipt {
                    signing: CanonicalSigningReceipt {
                        slot: signing.slot,
                        checks_root: signing.checks_root,
                        open_winner_ids: votes_to_sorted_ids(&signing.open_winner),
                        signature: signing.signature.clone(),
                        release_ack_ids: votes_to_sorted_ids(&signing.release_ack),
                    },
                },
                ThresholdActionWitness::DeliverSigningReceipt {
                    open_winner_sigs: signing.open_winner.values().cloned().collect(),
                    release_ack_sigs: signing.release_ack.values().cloned().collect(),
                },
            ),
            Action::DeliverVetKdReceipt { derivation } => (
                CanonicalThresholdAction::DeliverVetKdReceipt {
                    derivation: CanonicalVetKdReceipt {
                        contributions_root: derivation.contributions_root,
                        aggregate: derivation.aggregate.clone(),
                        witness_ids: votes_to_sorted_ids(&derivation.witnesses),
                        output_digests: derivation.output_digests.clone(),
                    },
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: derivation.witnesses.values().cloned().collect(),
                },
            ),
        };
        (
            CanonicalThresholdCommand {
                call_id: self.call_id,
                action,
            },
            witness,
        )
    }
}

impl CanonicalThresholdCommand {
    pub fn reattach_witness(&self, w: &ThresholdActionWitness) -> Result<Command, String> {
        let action = match (&self.action, w) {
            (
                CanonicalThresholdAction::AuthorizeCommitteeSelfTest { grant },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::AuthorizeCommitteeSelfTest {
                grant: TestGrant {
                    target: grant.target.clone(),
                    ciphertext: grant.ciphertext.clone(),
                    votes: reattach_votes(&grant.voter_ids, vote_sigs)?,
                },
            },
            (
                CanonicalThresholdAction::BeginSigningAttempt {
                    manifest,
                    voter_ids,
                },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::BeginSigningAttempt {
                manifest: manifest.clone(),
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::LockSigningBatch {
                    headers,
                    ready_headers,
                    voter_ids,
                },
                ThresholdActionWitness::LockSigningBatch {
                    vote_sigs,
                    ready_sigs,
                },
            ) => {
                if ready_headers.len() != ready_sigs.len() {
                    return Err("THRESHOLD_WITNESS_MISMATCH: ready_sigs count mismatch".into());
                }
                let ready = ready_headers
                    .iter()
                    .zip(ready_sigs.iter())
                    .map(|((&id, hdrs), sig)| {
                        (
                            id,
                            DeliveryReady {
                                headers: hdrs.clone(),
                                signature: sig.clone(),
                            },
                        )
                    })
                    .collect();
                Action::LockSigningBatch {
                    headers: headers.clone(),
                    ready,
                    votes: reattach_votes(voter_ids, vote_sigs)?,
                }
            }
            (
                CanonicalThresholdAction::RecordBatchRejection {
                    checks_root,
                    voter_ids,
                },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::RecordBatchRejection {
                checks_root: *checks_root,
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::AuthorizeVetKdAttempt { signers, voter_ids },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::AuthorizeVetKdAttempt {
                signers: signers.clone(),
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::CloseThresholdAttempt { voter_ids },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::CloseThresholdAttempt {
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::DeliverSigningReceipt { signing },
                ThresholdActionWitness::DeliverSigningReceipt {
                    open_winner_sigs,
                    release_ack_sigs,
                },
            ) => Action::DeliverSigningReceipt {
                signing: SigningReceipt {
                    slot: signing.slot,
                    checks_root: signing.checks_root,
                    open_winner: reattach_votes(&signing.open_winner_ids, open_winner_sigs)?,
                    signature: signing.signature.clone(),
                    release_ack: reattach_votes(&signing.release_ack_ids, release_ack_sigs)?,
                },
            },
            (
                CanonicalThresholdAction::DeliverVetKdReceipt { derivation },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::DeliverVetKdReceipt {
                derivation: VetKdAggregatedReceipt {
                    contributions_root: derivation.contributions_root,
                    aggregate: derivation.aggregate.clone(),
                    witnesses: reattach_votes(&derivation.witness_ids, vote_sigs)?,
                    output_digests: derivation.output_digests.clone(),
                },
            },
            _ => return Err("THRESHOLD_WITNESS_MISMATCH: action/witness variant mismatch".into()),
        };
        Ok(Command {
            call_id: self.call_id,
            action,
        })
    }

    pub fn into_witness_free_command(&self) -> Command {
        let action = match &self.action {
            CanonicalThresholdAction::AuthorizeCommitteeSelfTest { grant } => {
                Action::AuthorizeCommitteeSelfTest {
                    grant: TestGrant {
                        target: grant.target.clone(),
                        ciphertext: grant.ciphertext.clone(),
                        votes: empty_votes_for_ids(&grant.voter_ids),
                    },
                }
            }
            CanonicalThresholdAction::BeginSigningAttempt {
                manifest,
                voter_ids,
            } => Action::BeginSigningAttempt {
                manifest: manifest.clone(),
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::LockSigningBatch {
                headers,
                ready_headers,
                voter_ids,
            } => Action::LockSigningBatch {
                headers: headers.clone(),
                ready: ready_headers
                    .iter()
                    .map(|(&id, hdrs)| {
                        (
                            id,
                            DeliveryReady {
                                headers: hdrs.clone(),
                                signature: ByteBuf::new(),
                            },
                        )
                    })
                    .collect(),
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::RecordBatchRejection {
                checks_root,
                voter_ids,
            } => Action::RecordBatchRejection {
                checks_root: *checks_root,
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::AuthorizeVetKdAttempt { signers, voter_ids } => {
                Action::AuthorizeVetKdAttempt {
                    signers: signers.clone(),
                    votes: empty_votes_for_ids(voter_ids),
                }
            }
            CanonicalThresholdAction::CloseThresholdAttempt { voter_ids } => {
                Action::CloseThresholdAttempt {
                    votes: empty_votes_for_ids(voter_ids),
                }
            }
            CanonicalThresholdAction::DeliverSigningReceipt { signing } => {
                Action::DeliverSigningReceipt {
                    signing: SigningReceipt {
                        slot: signing.slot,
                        checks_root: signing.checks_root,
                        open_winner: empty_votes_for_ids(&signing.open_winner_ids),
                        signature: signing.signature.clone(),
                        release_ack: empty_votes_for_ids(&signing.release_ack_ids),
                    },
                }
            }
            CanonicalThresholdAction::DeliverVetKdReceipt { derivation } => {
                Action::DeliverVetKdReceipt {
                    derivation: VetKdAggregatedReceipt {
                        contributions_root: derivation.contributions_root,
                        aggregate: derivation.aggregate.clone(),
                        witnesses: empty_votes_for_ids(&derivation.witness_ids),
                        output_digests: derivation.output_digests.clone(),
                    },
                }
            }
        };
        Command {
            call_id: self.call_id,
            action,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayOrder {
    #[cbor(key = 1)]
    pub request: crate::chain_kernel::SignedPasskeyTx,
    #[cbor(key = 2)]
    pub fee: Option<crate::chain_kernel::SignedPasskeyTx>,
}
pub struct Roster<'a> {
    pub state: &'a CommitteeEpochState,
    pub registrations: &'a BTreeMap<AccountId, L2SignerRegistration>,
}
impl Roster<'_> {
    pub fn root(&self) -> Result<Id, String> {
        let s = self.state;
        let t = s.threshold;
        let member_ids: Vec<u32> = s.members.keys().copied().collect();
        if s.epoch == 0
            || crate::committee::validate_committee_membership_for_slot(s.key_slot, &s.members, t)
                .is_err()
            || !s.share_commitments.keys().eq(s.members.keys())
        {
            return Err("invalid committee shape".into());
        }
        if s.key_slot == Slot::VetKd
            && (t > crate::pq_vetkd::MAX_VETKD_THRESHOLD
                || member_ids.len() > 31
                || crate::pq_vetkd::lagrange_mp12_at_zero(&member_ids).is_err())
        {
            return Err("invalid committee shape".into());
        }
        if s.key_slot != Slot::VetKd
            && (t > crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD || member_ids.len() > 22)
        {
            return Err("invalid committee shape".into());
        }
        let mut auth = BTreeSet::new();
        let mut kem = BTreeSet::new();
        let mut rows = Vec::new();
        for (i, account) in &s.members {
            let r = self
                .registrations
                .get(account)
                .ok_or("missing registration")?;
            let ek = s.transport_keys.get(i).unwrap_or(&r.kem_ek);
            if r.account != *account || !auth.insert(&r.auth_pk) || !kem.insert(ek) {
                return Err("duplicate committee key".into());
            }
            rows.push((i, account, &r.auth_pk, ek, s.share_commitments[i]));
        }
        Ok(ByteArray::new(hash(
            "Roster",
            &(s.key_slot.tag_byte(), s.epoch, t, rows),
        )?))
    }
    fn member(&self, i: u32) -> Result<&[u8; PK_BYTES], String> {
        self.state
            .members
            .get(&i)
            .and_then(|a| self.registrations.get(a))
            .filter(|r| r.active)
            .map(|r| &*r.auth_pk)
            .ok_or_else(|| "inactive or unknown member".into())
    }
    fn group(&self, ids: &[u32], exact: bool) -> Result<(), String> {
        let t = self.state.threshold;
        if ids.len() < t || (exact && ids.len() != t) || ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("invalid signer set".into());
        }
        for &id in ids {
            self.member(id)?;
        }
        Ok(())
    }
    pub(crate) fn check(
        &self,
        domain: &str,
        digest: Hash,
        votes: &Votes,
        allowed: Option<&[u32]>,
        all: bool,
    ) -> Result<(), String> {
        self.check_with_mode(domain, digest, votes, allowed, all, false)
    }

    pub(crate) fn check_with_mode(
        &self,
        domain: &str,
        digest: Hash,
        votes: &Votes,
        allowed: Option<&[u32]>,
        all: bool,
        witness_free: bool,
    ) -> Result<(), String> {
        if votes.len() < self.state.threshold
            || (all && allowed.is_none_or(|a| a.len() != votes.len()))
        {
            return Err("insufficient votes".into());
        }
        for (&i, sig) in votes {
            if allowed.is_some_and(|a| !a.contains(&i)) {
                return Err("ineligible vote".into());
            }
            let pk = self.member(i)?;
            if !witness_free {
                verify_threshold_vote(i, domain, &digest, sig, pk)?;
            }
        }
        Ok(())
    }
    pub fn pair_root(&self) -> Result<Id, String> {
        pair_version_root(self.state)
    }
}

pub(crate) fn pair_version_root(s: &CommitteeEpochState) -> Result<Id, String> {
    let n = s.members.len();
    let expected_pairs = n.saturating_mul(n.saturating_sub(1)) / 2;
    if s.key_slot != Slot::VetKd
        || n < 2
        || !s
            .pair_versions
            .keys()
            .eq(s.pairwise_seed_commitments.keys())
        || s.pair_versions.values().any(|&v| v == 0)
        || s.pairwise_seed_commitments.len() != expected_pairs
        || s.pairwise_seed_commitments
            .values()
            .any(|x| rta_zk::poseidon::bytes_to_digest(x).is_err())
        || s.pairwise_seed_commitments
            .keys()
            .any(|&(a, b)| a == 0 || a >= b || !s.members.contains_key(&a) || !s.members.contains_key(&b))
    {
        return Err("incomplete pair commitments".into());
    }
    Ok(ByteArray::new(hash(
        "PairVersions",
        &(s.epoch, &s.pair_versions, &s.pairwise_seed_commitments),
    )?))
}

impl Call {
    /// Paid vetKD calls retain the larger of the enqueue floor and the
    /// per-attempt charge. Successful delivery never uses this refund path.
    pub fn refundable_gas(&self) -> Result<u64, String> {
        let spent = match self {
            Self::VetKdDerive {
                execution: Some(e), ..
            } if e.self_test.is_none() && e.beacon_round.is_none() => u64::from(e.next_attempt)
                .checked_mul(crate::chain_kernel::GAS_COST_PQ_VETKD / 5)
                .ok_or("vetKD charge overflow")?
                .max(e.vetkd_base_fee.unwrap_or(0)),
            _ => 0,
        };
        self.paid_gas()
            .checked_sub(spent)
            .ok_or_else(|| "invalid threshold prepayment".into())
    }
    pub fn execution(&self) -> Option<&PendingSyscallEntry> {
        match self {
            Self::VetKdDerive { execution, .. } | Self::ThresholdX509Sign { execution, .. } => {
                execution.as_ref()
            }
        }
    }
    pub(crate) fn execution_mut(&mut self) -> &mut Option<PendingSyscallEntry> {
        match self {
            Self::VetKdDerive { execution, .. } | Self::ThresholdX509Sign { execution, .. } => {
                execution
            }
        }
    }
    pub fn order_digest(
        &self,
        ctx: &OrderContext,
        debited: AccountId,
        spec: &Option<crate::orders::AuthorizedOrderSpec>,
        valid_through: u64,
        fee_digest: Id,
    ) -> Result<Id, String> {
        let mut body = self.clone();
        *body.execution_mut() = None;
        Ok(ByteArray::new(hash(
            "Request",
            &(
                VERSION,
                &ctx.chain_id,
                ctx.key_slot.tag_byte(),
                ctx.key_id,
                ctx.expires_at_height,
                debited,
                body,
                spec,
                valid_through,
                fee_digest,
            ),
        )?))
    }
    pub(crate) fn enqueue(
        &mut self,
        chain: &str,
        usage: &Accounting,
        ica: &[u8; PK_BYTES],
        spec: Option<crate::orders::AuthorizedOrderSpec>,
        valid_through: u64,
        fee: (AccountId, Id),
    ) -> Result<(), String> {
        let (key_slot, key_id) = match self {
            Self::VetKdDerive { .. } => {
                if usage.master.retired || usage.master.used >= usage.master.limit {
                    return Err("MASTER_EXHAUSTED".into());
                }
                (Slot::VetKd, usage.master.master_key_id)
            }
            Self::ThresholdX509Sign { .. } => (
                Slot::Ica,
                ByteArray::new(hash("IssuerKey", &Bytes::new(ica))?),
            ),
        };
        let (payer, fee_digest) = fee;
        let mut context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot,
            key_id,
            call_id: self.call_id(),
            enqueued_height: self.enqueued_height(),
            expires_at_height: self
                .enqueued_height()
                .checked_add(TTL)
                .ok_or("threshold deadline overflow")?,
            request_digest: ByteArray::new([0; 32]),
        };
        context.request_digest =
            self.order_digest(&context, payer, &spec, valid_through, fee_digest)?;
        *self.execution_mut() = Some(PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: self.paid_gas(),
            next_attempt: 0,
            attempt_deadline: 0,
            previous: ByteArray::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through,
            spec,
            fee_digest,
            crl: None,
            self_test: None,
            beacon_round: None,
            beacon_seed_set_root: None,
            registered_hold: None,
            vetkd_base_fee: if key_slot == Slot::VetKd {
                usage.vetkd_base_fee(self.enqueued_height())
            } else {
                None
            },
        });
        Ok(())
    }
    pub(crate) fn enqueue_strong_beacon(
        chain: &str,
        call_id: u64,
        h: u64,
        round: u64,
        seed_set_root: [u8; 32],
        usage: &Accounting,
    ) -> Result<Self, String> {
        if round == 0 {
            return Err("invalid zero StrongBeacon round".into());
        }
        if usage.master.retired || usage.master.used >= usage.master.limit {
            return Err("MASTER_EXHAUSTED".into());
        }
        let payer = AccountId::GATEWAY_PROPOSER;
        let enforced_scope = crate::pq_vetkd::VetKdIdentityScope::BeaconRound { round }
            .canonical_scope_for_chain(chain);
        let identity = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY.to_string();
        let (tpk, _tsk) =
            crate::pq_vetkd::derive_public_transport_keypair(chain, &enforced_scope, &identity);
        let key_id = usage.master.master_key_id;
        let seed_root_id = Id::new(seed_set_root);
        let context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot: Slot::VetKd,
            key_id,
            call_id,
            enqueued_height: h,
            expires_at_height: h.checked_add(TTL).ok_or("deadline overflow")?,
            request_digest: Id::new(hash(
                "StrongBeaconRequest",
                &(chain, call_id, h, key_id, round, seed_root_id),
            )?),
        };
        let e = PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: 0,
            next_attempt: 0,
            attempt_deadline: 0,
            previous: Id::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through: u64::MAX,
            spec: None,
            fee_digest: Id::new([0; 32]),
            crl: None,
            self_test: None,
            beacon_round: Some(round),
            beacon_seed_set_root: Some(seed_root_id),
            registered_hold: None,
            vetkd_base_fee: None,
        };
        Ok(Self::VetKdDerive {
            app_guard_deps: vec![],
            call_id,
            enqueued_height: h,
            caller_account: payer,
            enforced_scope,
            identity,
            ciphertext: None,
            tpk,
            paid_gas: 0,
            execution: Some(e),
        })
    }
    pub(crate) fn enqueue_crl(
        chain: &str,
        call_id: u64,
        h: u64,
        slot: Slot,
        key: &ByteBuf,
        order: crate::orders::CrlOrder,
    ) -> Result<Self, String> {
        let payer = AccountId::GATEWAY_PROPOSER;
        let key_id = Id::new(hash("IssuerKey", key)?);
        let context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot: slot,
            key_id,
            call_id,
            enqueued_height: h,
            expires_at_height: h.checked_add(TTL).ok_or("deadline overflow")?,
            request_digest: Id::new(hash(
                "CrlRequest",
                &(chain, call_id, h, slot.tag_byte(), key_id, &order),
            )?),
        };
        let e = PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: 0,
            next_attempt: 0,
            attempt_deadline: 0,
            previous: Id::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through: u64::MAX,
            spec: None,
            fee_digest: Id::new([0; 32]),
            crl: Some(order),
            self_test: None,
            beacon_round: None,
            beacon_seed_set_root: None,
            registered_hold: None,
            vetkd_base_fee: None,
        };
        Ok(Self::ThresholdX509Sign {
            call_id,
            enqueued_height: h,
            caller_account: payer,
            signer_quorum: vec![],
            serial_be: ByteBuf::new(),
            tbs_der: ByteBuf::new(),
            paid_gas: 0,
            execution: Some(e),
        })
    }
    pub fn validate_pending(
        &self,
        chain: &str,
        usage: &Accounting,
        ica: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        let e = self.execution().ok_or("missing protocol state")?;
        self.app_derivation(chain)?;
        let c = &e.context;
        let base_fee = if matches!(self, Self::VetKdDerive { .. })
            && e.self_test.is_none()
            && e.beacon_round.is_none()
        {
            usage.vetkd_base_fee(c.enqueued_height)
        } else {
            None
        };
        if e.vetkd_base_fee != base_fee
            || c.call_id == 0
            || c.call_id >= VETKD_BASE_SESSION_LIMIT
            || e.current().is_some() != (e.attempt_deadline != 0)
            || e.attempt_deadline > c.expires_at_height.min(e.valid_through)
            || (e.current().is_some() && e.attempt_deadline <= c.enqueued_height)
        {
            return Err("invalid pending position".into());
        }
        if let Some(s) = &e.signing {
            let b = &s.batch;
            let a = &b.attempt;
            let m = &s.manifest;
            if c.key_slot == Slot::VetKd {
                return Err("vetKD cannot contain a signing attempt".into());
            }
            let ordered = |ids: &[u32]| {
                ids.iter()
                    .all(|&id| id > 0 && id <= rta_zk::poseidon::MAX_HEADER_NODE_ID)
                    && ids.windows(2).all(|p| p[0] < p[1])
            };
            let material = if b.batch_idx == 0 {
                m.prep_id
            } else {
                Id::new(hash("NextMaterial", &(m.prep_id, b.batch_idx, e.previous))?)
            };
            let selected = s.lock.is_some() || b.batch_idx != 0;
            if a.order != *c
                || a.policy_version != VERSION
                || a.attempt.checked_add(1) != Some(e.next_attempt)
                || m.holders.len() < 2
                || m.holders.len() > crate::committee::MAX_COMMITTEE_MEMBERS
                || !ordered(&m.holders)
                || b.mpc_material_root != material
                || (selected
                    && (s.senders.len() < 2
                        || s.senders.len() > m.holders.len()
                        || s.participants.len() < s.senders.len()
                        || !ordered(&s.senders)
                        || !ordered(&s.participants)
                        || s.senders
                            .iter()
                            .chain(&s.participants)
                            .any(|i| !m.holders.contains(i))))
                || (!selected && (!s.senders.is_empty() || !s.participants.is_empty()))
                || b.bundle_id != m.bundle_id
                || !usage.bundle_spent(c, a.exec_epoch, b.bundle_id)
                || b.slot_indices != batch_slots(c.key_slot.tag_byte(), m.width, b.batch_idx)?
                || *b.manifest_root
                    != hash(
                        "BundleManifest",
                        &(&c.chain_id, a.exec_epoch, a.roster_root, m),
                    )?
                || s.lock.as_ref().is_some_and(|l| {
                    l.batch != *b
                        || l.senders != s.senders
                        || l.participants != s.participants
                        || !l.headers.keys().eq(l.senders.iter())
                        || l.previous_result_digest != e.previous
                })
            {
                return Err("invalid signing lock".into());
            }
        }
        if let Some(test) = &e.self_test {
            return self.validate_test(chain, usage, e, test);
        }
        if let Some(order) = &e.crl {
            if !usage.signed_genesis
                || e.valid_through != u64::MAX
                || self.caller_account() != AccountId::GATEWAY_PROPOSER
                || e.debited_account != self.caller_account()
                || *e.fee_digest != [0; 32]
                || c.version != VERSION
                || c.chain_id != chain
                || c.call_id != self.call_id()
                || c.enqueued_height != self.enqueued_height()
                || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
                || c.key_slot == Slot::VetKd
                || e.spec.is_some()
                || e.derivation.is_some()
                || !matches!(self,Self::ThresholdX509Sign{serial_be,tbs_der,paid_gas:0,..} if serial_be.is_empty()&&tbs_der.is_empty())
                || e.paid_gas != 0
                || e.next_attempt > 12
                || e.signing
                    .as_ref()
                    .is_some_and(|s| s.batch.attempt.order != *c)
                || *c.request_digest
                    != hash(
                        "CrlRequest",
                        &(
                            chain,
                            c.call_id,
                            c.enqueued_height,
                            c.key_slot.tag_byte(),
                            c.key_id,
                            order,
                        ),
                    )?
            {
                return Err("invalid CRL authorization".into());
            }
            return Ok(());
        }
        if let Some(round) = e.beacon_round {
            let expected_scope = crate::pq_vetkd::VetKdIdentityScope::BeaconRound { round }
                .canonical_scope_for_chain(chain);
            let expected_id = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY;
            let (expected_tpk, _tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                chain,
                &expected_scope,
                expected_id,
            );
            if round == 0
                || e.valid_through != u64::MAX
                || self.caller_account() != AccountId::GATEWAY_PROPOSER
                || e.debited_account != self.caller_account()
                || *e.fee_digest != [0; 32]
                || c.version != VERSION
                || c.chain_id != chain
                || c.call_id != self.call_id()
                || c.enqueued_height != self.enqueued_height()
                || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
                || c.key_slot != Slot::VetKd
                || c.key_id != usage.master.master_key_id
                || e.spec.is_some()
                || e.crl.is_some()
                || e.signing.is_some()
                || e.paid_gas != 0
                || e.next_attempt > 5
                || !matches!(
                    self,
                    Self::VetKdDerive {
                        enforced_scope,
                        identity,
                        ciphertext: None,
                        tpk,
                        paid_gas: 0,
                        ..
                    } if enforced_scope == &expected_scope
                        && identity == expected_id
                        && tpk == &expected_tpk
                )
                || *c.request_digest
                    != hash(
                        "StrongBeaconRequest",
                        &(
                            chain,
                            c.call_id,
                            c.enqueued_height,
                            c.key_id,
                            round,
                            e.beacon_seed_set_root
                                .unwrap_or_else(|| Id::new([0u8; 32])),
                        ),
                    )?
            {
                return Err("invalid StrongBeacon authorization".into());
            }
            if let Some(d) = &e.derivation {
                if d.use_index == 0
                    || d.use_index > usage.master.used
                    || d.attempt.order != *c
                    || d.attempt.attempt.checked_add(1) != Some(e.next_attempt)
                    || d.session_id != (c.call_id | ((d.attempt.attempt as u64) << 56))
                {
                    return Err("invalid derivation decision".into());
                }
            }
            return Ok(());
        }
        if c.version != VERSION
            || c.chain_id != chain
            || c.call_id != self.call_id()
            || c.call_id == 0
            || c.call_id >= VETKD_BASE_SESSION_LIMIT
            || c.enqueued_height != self.enqueued_height()
            || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
            || e.debited_account.is_system_reserved()
            || e.paid_gas != self.paid_gas()
            || e.attempt_deadline > c.expires_at_height
            || c.request_digest
                != self.order_digest(
                    c,
                    e.debited_account,
                    &e.spec,
                    e.valid_through,
                    e.fee_digest,
                )?
        {
            return Err("invalid order context".into());
        }
        match self {
            Self::VetKdDerive { .. } => {
                if c.key_slot != Slot::VetKd
                    || self.paid_gas() != crate::chain_kernel::GAS_COST_PQ_VETKD
                    || c.key_id != usage.master.master_key_id
                    || e.next_attempt > 5
                    || e.signing.is_some()
                    || e.spec.is_some()
                {
                    return Err("invalid vetKD order".into());
                }
                if let Some(d) = &e.derivation {
                    if d.use_index == 0
                        || d.use_index > usage.master.used
                        || d.attempt.order != *c
                        || d.attempt.attempt.checked_add(1) != Some(e.next_attempt)
                        || d.session_id != (c.call_id | ((d.attempt.attempt as u64) << 56))
                    {
                        return Err("invalid derivation decision".into());
                    }
                }
            }
            Self::ThresholdX509Sign {
                tbs_der, serial_be, ..
            } => {
                let spec = e.spec.as_ref().ok_or("missing order specification")?;
                if c.key_slot != Slot::Ica
                    || (spec.cdp.as_str(), spec.aia.as_str()) != usage.issuer_urls()
                    || *c.key_id != hash("IssuerKey", &Bytes::new(ica))?
                    || e.next_attempt > 12
                    || e.derivation.is_some()
                    || self.paid_gas() != crate::qvsp::certificate_gas(spec.validity_days)?
                    || (spec.org_claim_ref.is_some() && !usage.signed_genesis)
                    || (usage.signed_genesis
                        && !crate::orders::required_order_domains(
                            spec.profile,
                            &spec.dns_sans,
                            &spec.email_sans,
                            &spec.uri_sans,
                            spec.org_claim_ref.is_some(),
                        )?
                        .is_empty()
                        && (spec.caa_valid_through_secs < spec.issued_secs
                            || spec.caa_valid_through_secs - spec.issued_secs
                                > crate::pki_chain::CAA_MAX_AGE_SECS))
                    || spec.registration.serial_bytes != *serial_be
                    || crate::orders::build_canonical_order_tbs_v2(c, spec)? != **tbs_der
                {
                    return Err("invalid signing order".into());
                }
            }
        }
        Ok(())
    }
}

impl SigningAttempt {
    /// The rejection digest and manifest fix the only possible successor.
    pub fn next_batch(&self, previous: Id) -> Result<BatchContext, String> {
        let mut next = self.batch.clone();
        next.batch_idx = next.batch_idx.checked_add(1).ok_or("batch overflow")?;
        next.slot_indices = batch_slots(
            next.attempt.order.key_slot.tag_byte(),
            self.manifest.width,
            next.batch_idx,
        )?;
        next.mpc_material_root = Id::new(hash(
            "NextMaterial",
            &(self.manifest.prep_id, next.batch_idx, previous),
        )?);
        Ok(next)
    }

    /// Delivery coverage does not authorize an arbitrary subset of recipients.
    /// Members explicitly approve the exact proposed S, M and receipt root.
    pub fn selection_digest(
        &self,
        headers: &Headers,
        ready: &BTreeMap<u32, DeliveryReady>,
    ) -> Result<Hash, String> {
        hash(
            "LockSelection",
            &(
                &self.batch,
                headers,
                ready.keys().copied().collect::<Vec<_>>(),
                Id::new(compute_ready_root(ready)?),
            ),
        )
    }
}

impl Command {
    /// Full revalidation still occurs during proposal execution. This path has
    /// no access to the ledger outside the named order and its committee.
    pub fn preflight(
        &self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &Accounting,
        crl_tbs: Option<&[u8]>,
        master: &crate::pq_vetkd::PqVetKdMasterPublicKey,
    ) -> Result<(), String> {
        if self.call_id != call.call_id() {
            return Err("wrong order".into());
        }
        let mut pending = call.execution().ok_or("inactive order")?.clone();
        let mut staged = usage.clone();
        if let Some(rcpt) = pending.advance(h, call, r, &mut staged, &self.action, crl_tbs)? {
            let current_master = if r.state.key_slot == Slot::VetKd {
                master.for_epoch(r.state)?
            } else {
                std::borrow::Cow::Borrowed(master)
            };
            let master = current_master.as_ref();
            if let Some(t) = &pending.self_test {
                call.finish_test(t, &mut staged, master, h, &self.action)?;
            } else if let (
                Call::VetKdDerive {
                    enforced_scope,
                    identity,
                    tpk,
                    ..
                },
                Receipt::VetKdDerived {
                    aggregated_share, ..
                },
            ) = (call, &rcpt)
            {
                let (pub_tpk, pub_tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                    &pending.context.chain_id,
                    enforced_scope,
                    identity,
                );
                if tpk == &pub_tpk {
                    crate::pq_vetkd::client_recover_and_verify_identity_key(
                        master,
                        &pub_tsk,
                        enforced_scope,
                        identity,
                        aggregated_share,
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn pool_key(&self) -> (u64, u8) {
        match &self.action {
            Action::AuthorizeCommitteeSelfTest { grant } => {
                (self.call_id, grant.target.slot.tag_byte())
            }
            _ => (self.call_id, 0),
        }
    }
    pub fn priority(&self) -> u8 {
        match self.action {
            Action::DeliverSigningReceipt { .. } | Action::DeliverVetKdReceipt { .. } => 3,
            Action::RecordBatchRejection { .. } | Action::LockSigningBatch { .. } => 2,
            Action::CloseThresholdAttempt { .. } => 1,
            _ => 0,
        }
    }
}

impl PendingSyscallEntry {
    pub fn authorization(
        &self,
        r: &Roster<'_>,
        allocation: &impl serde::Serialize,
    ) -> Result<AttemptContext, String> {
        let root = r.root()?;
        let id = hash(
            "Authorization",
            &(
                &self.context,
                r.state.epoch,
                root,
                self.next_attempt,
                self.previous,
                allocation,
            ),
        )?;
        Ok(AttemptContext {
            order: self.context.clone(),
            exec_epoch: r.state.epoch,
            roster_root: root,
            attempt: self.next_attempt,
            authorization_id: ByteArray::new(id),
            policy_version: VERSION,
        })
    }
    pub fn current(&self) -> Option<&AttemptContext> {
        self.signing
            .as_ref()
            .map(|s| &s.batch.attempt)
            .or_else(|| self.derivation.as_ref().map(|d| &d.attempt))
    }
    pub fn close(&mut self) -> Result<(), String> {
        if self.current().is_none() {
            return Err("no open attempt".into());
        }
        self.previous = ByteArray::new(hash("Closed", &self)?);
        self.signing = None;
        self.derivation = None;
        self.attempt_deadline = 0;
        Ok(())
    }
    /// Apply to a staged ledger only. The block executor discards all staged
    /// changes on any error, including same-block contention for the last use.
    pub(crate) fn advance(
        &mut self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &mut Accounting,
        action: &Action,
        crl_tbs: Option<&[u8]>,
    ) -> Result<Option<Receipt>, String> {
        self.advance_with_mode(h, call, r, usage, action, crl_tbs, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn advance_with_mode(
        &mut self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &mut Accounting,
        action: &Action,
        crl_tbs: Option<&[u8]>,
        witness_free: bool,
    ) -> Result<Option<Receipt>, String> {
        let c = &self.context;
        if h <= c.enqueued_height
            || h > c.expires_at_height
            || h > self.valid_through
            || r.state.key_slot != c.key_slot
        {
            return Err("order not executable".into());
        }
        if let Some(a) = self.current() {
            if a.exec_epoch != r.state.epoch
                || a.roster_root != r.root()?
                || h > self.attempt_deadline
            {
                return Err("stale attempt".into());
            }
        }
        if let Some(test) = &self.self_test {
            if test.epoch != r.state.epoch
                || test.roster_root != r.root()?
                || test.slot != c.key_slot
            {
                return Err("mismatched self-test roster".into());
            }
        } else {
            usage.require_active(Some(r.state), c.key_slot)?;
        }
        match action {
            Action::AuthorizeCommitteeSelfTest { .. } => {
                return Err("self-test grant must allocate a new order".into())
            }
            Action::AuthorizeVetKdAttempt { signers, votes } => {
                if c.key_slot != Slot::VetKd
                    || self.current().is_some()
                    || self.next_attempt >= 5
                    || h >= c.expires_at_height.min(self.valid_through)
                    || usage.master.retired
                    || usage.master.master_key_id != c.key_id
                    || usage.master.used >= usage.master.limit
                {
                    return Err("vetKD authorization refused".into());
                }
                let pairs = r.pair_root()?;
                let a = self.authorization(r, &(signers, pairs))?;
                r.group(signers, true)?;
                r.check_with_mode(
                    "AuthorizeVetKdAttempt",
                    *a.authorization_id,
                    votes,
                    None,
                    false,
                    witness_free,
                )?;
                let exec_epoch = a.exec_epoch;
                let slot_id = *usage.vetkd_epoch_used.get(&exec_epoch).unwrap_or(&0);
                // `V04` / `R2-VK-03`: Reject authorization BEFORE mutating `master.used` or
                // `vetkd_epoch_used` if the epoch's offline perturbation slot capacity is exhausted!
                let capacity = usage.vetkd_epoch_pool_capacity(exec_epoch);
                if slot_id >= capacity {
                    return Err(format!(
                        "VETKD_PERTURBATION_POOL_EXHAUSTED: epoch={exec_epoch} slot_id={slot_id} >= capacity={capacity}; replenish pool or rotate epoch"
                    ));
                }
                let next = usage
                    .master
                    .used
                    .checked_add(1)
                    .ok_or("master usage overflow")?;
                let next_epoch_used = slot_id
                    .checked_add(1)
                    .ok_or("epoch perturbation slot usage overflow")?;
                let deadline = h
                    .checked_add(ATTEMPT_TTL)
                    .ok_or("attempt deadline overflow")?
                    .min(c.expires_at_height)
                    .min(self.valid_through);
                usage.authorize_hold(self)?;
                self.derivation = Some(VetKdDecision {
                    session_id: c.call_id | ((self.next_attempt as u64) << 56),
                    attempt: a,
                    signers: signers.clone(),
                    pair_version_root: pairs,
                    use_index: next,
                    slot_id,
                });
                usage.master.used = next;
                usage.vetkd_epoch_used.insert(exec_epoch, next_epoch_used);
                self.next_attempt += 1;
                self.attempt_deadline = deadline;
            }
            Action::BeginSigningAttempt { manifest: m, votes } => {
                if c.key_slot == Slot::VetKd
                    || self.current().is_some()
                    || self.next_attempt >= 12
                    || h >= c.expires_at_height.min(self.valid_through)
                    || *c.key_id != hash("IssuerKey", &r.state.public_key_bytes)?
                {
                    return Err("signing authorization refused".into());
                }
                let a = self.authorization(r, m)?;
                r.group(&m.holders, false)?;
                r.check_with_mode(
                    "BeginSigningAttempt",
                    *a.authorization_id,
                    votes,
                    Some(&m.holders),
                    false,
                    witness_free,
                )?;
                let slots = batch_slots(c.key_slot.tag_byte(), m.width, 0)?;
                let root = ByteArray::new(hash(
                    "BundleManifest",
                    &(&a.order.chain_id, a.exec_epoch, a.roster_root, m),
                )?);
                let deadline = h
                    .checked_add(ATTEMPT_TTL)
                    .ok_or("attempt deadline overflow")?
                    .min(c.expires_at_height)
                    .min(self.valid_through);
                usage.consume_bundle(c, a.exec_epoch, m.bundle_id)?;
                self.signing = Some(SigningAttempt {
                    batch: BatchContext {
                        attempt: a,
                        bundle_id: m.bundle_id,
                        manifest_root: root,
                        batch_idx: 0,
                        slot_indices: slots,
                        mpc_material_root: m.prep_id,
                    },
                    manifest: m.clone(),
                    senders: vec![],
                    participants: vec![],
                    lock: None,
                });
                self.next_attempt += 1;
                self.attempt_deadline = deadline;
            }
            Action::LockSigningBatch {
                headers,
                ready,
                votes,
            } => {
                let s = self.signing.as_mut().ok_or("no signing attempt")?;
                if s.lock.is_some() || h >= self.attempt_deadline {
                    return Err("batch already locked or expired".into());
                }
                let senders: Vec<_> = headers.keys().copied().collect();
                let participants: Vec<_> = ready.keys().copied().collect();
                r.group(&senders, true)?;
                r.group(&participants, false)?;
                if !senders
                    .iter()
                    .chain(&participants)
                    .all(|i| s.manifest.holders.contains(i))
                    || (!s.senders.is_empty()
                        && (s.senders != senders || s.participants != participants))
                {
                    return Err("incompatible participant set".into());
                }
                r.check_with_mode(
                    "LockSelection",
                    s.selection_digest(headers, ready)?,
                    votes,
                    Some(&participants),
                    true,
                    witness_free,
                )?;
                for (&id, row) in ready {
                    if row.headers.keys().any(|i| !s.manifest.holders.contains(i))
                        || headers.iter().any(|(i, d)| row.headers.get(i) != Some(d))
                    {
                        return Err("header coverage mismatch".into());
                    }
                    let pk = r.member(id)?;
                    if !witness_free {
                        let digest = hash("DeliveryReady", &(&s.batch, id, &row.headers))?;
                        verify_threshold_vote(
                            id,
                            "DeliveryReady",
                            &digest,
                            &row.signature,
                            pk,
                        )?;
                    }
                }
                s.senders = senders.clone();
                s.participants = participants.clone();
                s.lock = Some(SigningDecision {
                    batch: s.batch.clone(),
                    senders,
                    participants,
                    headers: headers.clone(),
                    ready_root: ByteArray::new(compute_ready_root(ready)?),
                    previous_result_digest: self.previous,
                });
            }
            Action::RecordBatchRejection { checks_root, votes } => {
                let s = self.signing.as_mut().ok_or("no signing attempt")?;
                let d = s.lock.as_ref().ok_or("unlocked batch")?;
                r.group(&d.senders, true)?;
                let result = hash("BatchRejected", &(d, checks_root))?;
                r.check_with_mode(
                    "BatchRejected",
                    result,
                    votes,
                    Some(&s.participants),
                    true,
                    witness_free,
                )?;
                self.previous = ByteArray::new(result);
                s.lock = None;
                if h >= c.expires_at_height.min(self.valid_through) || s.batch.is_last() {
                    self.close()?;
                } else {
                    // Only a finalized unanimous rejection renews the per-batch
                    // budget. The original order and authorization still bound it.
                    self.attempt_deadline = h
                        .checked_add(ATTEMPT_TTL)
                        .ok_or("batch deadline overflow")?
                        .min(c.expires_at_height)
                        .min(self.valid_through);
                    s.batch = s.next_batch(self.previous)?;
                }
            }
            Action::CloseThresholdAttempt { votes } => {
                r.check_with_mode(
                    "CloseThresholdAttempt",
                    hash("CloseThresholdAttempt", &self)?,
                    votes,
                    None,
                    false,
                    witness_free,
                )?;
                self.close()?;
            }
            Action::DeliverSigningReceipt { signing: x } => {
                let s = self.signing.as_ref().ok_or("missing signing attempt")?;
                let d = s.lock.as_ref().ok_or("no lock")?;
                r.group(&d.senders, true)?;
                if !s.batch.slot_indices.contains(&x.slot) {
                    return Err("winner outside batch".into());
                }
                let decision = ByteArray::new(hash("SigningDecision", d)?);
                let open = hash("OpenWinner", &(decision, x.slot, x.checks_root))?;
                r.check_with_mode(
                    "OpenWinner",
                    open,
                    &x.open_winner,
                    Some(&s.participants),
                    true,
                    witness_free,
                )?;
                let Call::ThresholdX509Sign {
                    serial_be, tbs_der, ..
                } = call
                else {
                    return Err("wrong result type".into());
                };
                let tbs_der = if self.crl.is_some() {
                    crl_tbs.ok_or("CRL TBS not reconstructed")?
                } else {
                    tbs_der.as_slice()
                };
                let sig: &[u8; SIG_BYTES] = x
                    .signature
                    .as_ref()
                    .try_into()
                    .map_err(|_| "invalid signature length")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(
                    r.state
                        .public_key_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| "bad issuer key")?,
                )
                .map_err(|_| "bad issuer key")?;
                if !pk.verify(tbs_der, sig, call.signing_context()) {
                    return Err("FIPS 204 verification failed".into());
                }
                let ack = hash(
                    "ReleaseAck",
                    &(
                        decision,
                        x.slot,
                        Bytes::new(&Sha256::digest(tbs_der)),
                        Bytes::new(&Sha256::digest(sig)),
                    ),
                )?;
                r.check_with_mode(
                    "ReleaseAck",
                    ack,
                    &x.release_ack,
                    Some(&s.participants),
                    false,
                    witness_free,
                )?;
                if let Some(test) = &self.self_test {
                    return Ok(Some(Receipt::CommitteeTestPassed {
                        call_id: c.call_id,
                        completed_height: h,
                        proof: compute_test_passed_proof(test, c.call_id, h, action)?,
                    }));
                }
                if let Some(crl) = &self.crl {
                    if usage
                        .crls
                        .get(&c.key_slot)
                        .is_some_and(|old| crl.number <= old.number || crl.this_update < old.issued)
                    {
                        return Err("stale CRL".into());
                    }
                    usage.crls.insert(
                        c.key_slot,
                        crate::orders::CrlHead {
                            call_id: c.call_id,
                            number: crl.number,
                            issued: crl.this_update,
                            revocations: crl.revocations,
                        },
                    );
                    return Ok(Some(Receipt::CrlPublished {
                        call_id: c.call_id,
                        completed_height: h,
                        crl: crl.clone(),
                        signature: x.signature.clone(),
                    }));
                }
                return Ok(Some(Receipt::X509CertificateIssued {
                    call_id: c.call_id,
                    completed_height: h,
                    serial_hex: hex::encode(serial_be),
                    cert_der: ByteBuf::from(assemble_x509_certificate_der(tbs_der, sig)),
                    winning_slot: x.slot as usize,
                }));
            }
            Action::DeliverVetKdReceipt { derivation: x } => {
                let d = self.derivation.as_ref().ok_or("no vetKD decision")?;
                let Call::VetKdDerive {
                    enforced_scope,
                    identity,
                    ..
                } = call
                else {
                    return Err("wrong result type".into());
                };
                r.group(&d.signers, true)?;
                if d.use_index > usage.master.used || r.pair_root()? != d.pair_version_root {
                    return Err("invalid usage or pair root".into());
                }
                // `R2-VK-04`: Enforce exact `share_count == r.state.threshold` on settlement!
                x.aggregate.validate_for_threshold(r.state.threshold)?;
                if !x.output_digests.keys().copied().eq(d.signers.iter().copied()) {
                    return Err("vetKD receipt output_digests must match authorized signers".into());
                }
                let result = hash(
                    "VetKdAggregatedReceipt",
                    &(d, x.contributions_root, &x.output_digests, &x.aggregate),
                )?;
                r.check_with_mode(
                    "VetKdAggregatedReceipt",
                    result,
                    &x.witnesses,
                    None,
                    false,
                    witness_free,
                )?;
                let delivery_epoch = crate::chain_kernel::VetKdDeliveryEpoch {
                    master_key_id: c.key_id,
                    epoch: d.attempt.exec_epoch,
                    roster_root: d.attempt.roster_root,
                    threshold: r
                        .state
                        .threshold
                        .try_into()
                        .map_err(|_| "invalid threshold")?,
                    members: r
                        .state
                        .members
                        .len()
                        .try_into()
                        .map_err(|_| "invalid roster size")?,
                };
                delivery_epoch.validate()?;
                return Ok(Some(Receipt::VetKdDerived {
                    delivery_epoch: Some(delivery_epoch),
                    call_id: c.call_id,
                    completed_height: h,
                    enforced_scope: enforced_scope.clone(),
                    identity: identity.clone(),
                    aggregated_share: x.aggregate.clone(),
                }));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RotationConsent {
    #[cbor(key = 1)]
    pub transport: BTreeMap<u32, ByteBuf>,
    #[cbor(key = 2)]
    pub pairs: BTreeMap<(u32, u32), Id>,
    #[cbor(key = 3)]
    pub reserve_digest: Id,
    #[cbor(key = 4)]
    pub old_votes: Votes,
    #[cbor(key = 5)]
    pub joining_votes: Votes,
    #[cbor(key = 6)]
    pub pair_versions: BTreeMap<(u32, u32), u64>,
}

impl RotationConsent {
    /// Joining members sign the entire target, including every pair root.
    /// This supplies both endpoints' signatures for each individual pair.
    pub fn rotation_id(
        &self,
        chain: &str,
        seq: u64,
        current: &Roster<'_>,
        target: &BTreeMap<u32, AccountId>,
        threshold: usize,
    ) -> Result<Id, String> {
        let state = current.state;
        if target.len() < 2
            || threshold < 2
            || threshold > target.len()
            || !target.keys().eq(self.transport.keys())
            || seq == 0
        {
            return Err("invalid rotation shape".into());
        }
        if state.key_slot == Slot::VetKd
            && (threshold > crate::pq_vetkd::MAX_VETKD_THRESHOLD || target.len() > 31)
        {
            return Err("invalid rotation shape".into());
        }
        crate::committee::validate_committee_membership(target, threshold)?;
        let mut keys = BTreeSet::new();
        let mut transports = BTreeSet::new();
        let mut rows = Vec::new();
        for (&i, &acct) in target {
            let reg = current
                .registrations
                .get(&acct)
                .ok_or("unknown candidate")?;
            let key = &self.transport[&i];
            if !reg.active
                || !keys.insert(&reg.auth_pk)
                || !transports.insert(key)
                || key == &reg.kem_ek
                || state.transport_keys.values().any(|old| old == key)
            {
                return Err("invalid or reused candidate identity".into());
            }
            crate::committee::validate_ml_kem_768_ek(key)?;
            rows.push((i, acct, &reg.auth_pk, key));
        }
        if state.key_slot == Slot::VetKd {
            let expected_pairs = target.len().saturating_mul(target.len().saturating_sub(1)) / 2;
            if self.pairs.len() != expected_pairs
                || !self.pair_versions.keys().eq(self.pairs.keys())
                || self.pair_versions.values().any(|&v| v == 0)
                || self.pairs.iter().any(|(&(i, j), root)| {
                    i == 0
                        || i >= j
                        || !target.contains_key(&i)
                        || !target.contains_key(&j)
                        || rta_zk::poseidon::bytes_to_digest(root).is_err()
                        || state.pairwise_seed_commitments.get(&(i, j)) == Some(root)
                })
            {
                return Err("incomplete or repeated pair roots".into());
            }
        } else if !self.pairs.is_empty() || !self.pair_versions.is_empty() {
            return Err("unexpected pair roots".into());
        }
        let next = state.epoch.checked_add(1).ok_or("epoch overflow")?;
        Ok(Id::new(hash(
            "Rotation",
            &(
                VERSION,
                chain,
                state.key_slot.tag_byte(),
                &state.public_key_bytes,
                state.epoch,
                next,
                seq,
                current.root()?,
                rows,
                threshold,
                &self.pairs,
                &self.pair_versions,
                self.reserve_digest,
            ),
        )?))
    }
    pub fn verify(
        &self,
        chain: &str,
        seq: u64,
        current: &Roster<'_>,
        target: &BTreeMap<u32, AccountId>,
        threshold: usize,
    ) -> Result<Id, String> {
        let digest = self.rotation_id(chain, seq, current, target, threshold)?;
        current.check("Rotation", *digest, &self.old_votes, None, false)?;
        if !self.joining_votes.keys().eq(target.keys()) {
            return Err("missing target consent".into());
        }
        for (&i, signature) in &self.joining_votes {
            verify_threshold_vote(
                i,
                "JoinRotation",
                &digest,
                signature,
                &current.registrations[&target[&i]].auth_pk,
            )?;
        }
        Ok(digest)
    }
}
