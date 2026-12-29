//! Canonical public genesis document shared by the CLI, validators and signers.
//! Reading the document or checking its economics does not verify the ceremony votes.

use crate::{
    account_id::AccountId,
    chain_kernel::{
        derive_account_id, ChainLedgerSnapshot, CosePasskeyAlg, MainnetGenesisAllocation,
    },
    committee::{validate_ml_kem_768_ek, ThresholdKeySlot as Slot},
    ring::PK_BYTES,
    stable_codec::{from_compact_slice, to_canonical_compact_vec},
    state_delta::GenesisStaticAnchor,
    storage::STORAGE_SCHEMA_VERSION,
    threshold::{Id, Roster},
};
use cbor2::Cbor;
use fips204::{ml_dsa_65, traits::SerDes as _};
use rta_zk::threshold::{decode, hash, VERSION};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};

type Pk = ByteArray<PK_BYTES>;

/// The finalized block that Simplex `epoch` continues from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct EpochStart {
    #[cbor(key = 1)]
    pub epoch: u64,
    #[cbor(key = 2)]
    pub height: u64,
    /// Simplex digest of the block at `height`.
    #[cbor(key = 3)]
    pub digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PublicGenesis {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub schema: u32,
    #[cbor(key = 3)]
    pub anchor: GenesisStaticAnchor,
    #[cbor(key = 4)]
    pub snapshot: ByteBuf,
    #[cbor(key = 5)]
    pub validators: Vec<Pk>,
    #[cbor(key = 6)]
    pub attestors: BTreeMap<u32, Pk>,
    #[cbor(key = 7)]
    pub dkg_transcripts: BTreeMap<Slot, Id>,
    #[cbor(key = 8)]
    pub member_votes: BTreeMap<(Slot, u32), ByteBuf>,
    #[cbor(key = 9)]
    pub validator_votes: BTreeMap<u32, ByteBuf>,
    /// Optional Simplex epoch and public WOTS roots in sorted validator order.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landmark_wots: Option<(u64, Vec<Id>)>,
    /// Where the current Simplex epoch starts. Required for every epoch after 0.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_start: Option<EpochStart>,
}

impl PublicGenesis {
    /// Permanent identity of the network. It binds validator directories and committee members, so
    /// it leaves out `epoch_start`, which changes with every epoch.
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let body = (
            self.version,
            self.schema,
            &self.anchor,
            &self.snapshot,
            &self.validators,
            &self.attestors,
            &self.dkg_transcripts,
        );
        match &self.landmark_wots {
            Some(roster) => hash("Genesis", &(body, roster)),
            None => hash("Genesis", &body),
        }
    }

    /// Message of the `validator_votes`: the identity together with `epoch_start`, if present.
    pub fn validator_vote_digest(&self) -> Result<[u8; 32], String> {
        let digest = self.digest()?;
        match &self.epoch_start {
            Some(start) => hash("GenesisEpochStart", &(Id::new(digest), start)),
            None => Ok(digest),
        }
    }

    /// Decode the same bounded canonical envelope used for signing.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let g: Self = decode(bytes, 8 * 1024 * 1024)?;
        if g.version != VERSION || g.schema != STORAGE_SCHEMA_VERSION {
            return Err("unsupported public genesis version or storage schema".into());
        }
        Ok(g)
    }

    pub fn ledger_snapshot(&self) -> Result<ChainLedgerSnapshot, String> {
        let snap: ChainLedgerSnapshot = from_compact_slice(&self.snapshot)?;
        if self.anchor.chain_id.is_empty()
            || snap.chain_id != self.anchor.chain_id
            || snap.height != 0
            || !snap.threshold_accounting.signed_genesis
            || to_canonical_compact_vec(&snap)? != self.snapshot.as_slice()
        {
            return Err("invalid or noncanonical public genesis snapshot".into());
        }
        if self.validators.is_empty() || self.validators.windows(2).any(|w| w[0] >= w[1]) {
            return Err("PUBLIC_GENESIS_INVALID_VALIDATORS: validator keys must be non-empty and strictly ascending".into());
        }
        let mut derived_l1 = BTreeSet::new();
        for pk in &self.validators {
            ml_dsa_65::PublicKey::try_from_bytes(**pk)
                .map_err(|_| "PUBLIC_GENESIS_INVALID_VALIDATOR_PK: malformed ML-DSA-65 public key")?;
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_slice(), 0);
            if !derived_l1.insert(acct) {
                return Err("PUBLIC_GENESIS_COLLIDING_VALIDATOR_ACCOUNTS".into());
            }
        }
        let expected_roster: Vec<AccountId> = derived_l1.into_iter().collect();
        if snap.beacon_l1_validators != expected_roster {
            return Err(
                "PUBLIC_GENESIS_L1_ROSTER_MISMATCH: snapshot.beacon_l1_validators must match PublicGenesis.validators"
                    .into(),
            );
        }
        Ok(snap)
    }

    /// Validates both the outer `PublicGenesis` ceremony structure (64 Simplex validators bound to
    /// `beacon_l1_validators`, 3 active epoch-1 threshold committees with distinct keys and DKG
    /// transcript anchors, RANDAO commitments) and all mainnet ledger economic rules against `alloc`.
    /// Ceremony vote signatures are verified separately by `PublicGenesis::load` and signers.
    pub fn validate_mainnet_economics(
        &self,
        alloc: &MainnetGenesisAllocation,
    ) -> Result<ChainLedgerSnapshot, String> {
        let snap = self.ledger_snapshot()?;
        if self.validators.len() != 64 {
            return Err(format!(
                "MAINNET_GENESIS_VALIDATOR_COUNT: expected 64 Simplex validators, got {}",
                self.validators.len()
            ));
        }
        if self.epoch_start.is_some() {
            return Err(
                "MAINNET_GENESIS_EPOCH_START_FORBIDDEN: unsealed height-0 genesis cannot set epoch_start"
                    .into(),
            );
        }
        if let Some((epoch, roots)) = &self.landmark_wots {
            if *epoch > (u64::MAX >> rta_zk::WOTS_SLOT_TREE_DEPTH)
                || roots.len() != self.validators.len()
                || roots.iter().collect::<BTreeSet<_>>().len() != roots.len()
            {
                return Err("MAINNET_GENESIS_INVALID_WOTS_ROSTER".into());
            }
        }
        snap.validate_mainnet_genesis_economics(alloc)?;
        if snap.committee_epochs.len() != 3
            || !(2..=crate::pq_tkd::MAX_TKD_THRESHOLD).contains(&self.anchor.tkd_mpk.threshold)
            || self.anchor.tkd_mpk.threshold > self.anchor.tkd_mpk.num_parties
            || self.anchor.tkd_mpk.num_parties > 31
        {
            return Err(
                "MAINNET_GENESIS_MISSING_COMMITTEES: PublicGenesis requires Root, Ica, and Tkd committees"
                    .into(),
            );
        }
        snap.threshold_accounting
            .validate(self.anchor.tkd_mpk.master_key_id()?)?;
        let accounts: BTreeMap<_, _> = snap.accounts.iter().map(|a| (a.account_id, a)).collect();
        for val_id in &snap.beacon_l1_validators {
            if accounts.get(val_id).is_none_or(|a| {
                a.randao_nonce() != 0 || a.randao_commit() == [0u8; 32]
            }) {
                return Err(format!(
                    "MAINNET_GENESIS_MISSING_RANDAO_COMMIT: validator {val_id} lacks initial RANDAO commitment"
                ));
            }
        }
        let mut roles: BTreeSet<Pk> = self.validators.iter().copied().collect();
        for pk in self.attestors.values() {
            ml_dsa_65::PublicKey::try_from_bytes(**pk)
                .map_err(|_| "MAINNET_GENESIS_INVALID_ATTESTOR_PK")?;
            if !roles.insert(*pk) {
                return Err("MAINNET_GENESIS_SHARED_ROLE_IDENTITY: attestor reuses a validator or peer key".into());
            }
        }
        let regs: BTreeMap<_, _> = snap.l2_signers.iter().cloned().collect();
        let committees: BTreeMap<_, _> = snap
            .committee_epochs
            .iter()
            .map(|(s, c)| (*s, c))
            .collect();
        let mut transport_keys = BTreeSet::new();
        for slot in [Slot::Root, Slot::Ica, Slot::Tkd] {
            let state = *committees
                .get(&slot)
                .ok_or("MAINNET_GENESIS_MISSING_COMMITTEES")?;
            if state.key_slot != slot
                || state.epoch != 1
                || state.pending_reshare.is_some()
                || (!state.transport_keys.is_empty()
                    && !state.transport_keys.keys().eq(state.members.keys()))
                || (slot != Slot::Tkd
                    && (!state.pairwise_seed_commitments.is_empty()
                        || !state.pair_versions.is_empty()))
                || !state.active_signing_disputes.is_empty()
                || self.dkg_transcripts.get(&slot).is_none_or(|x| **x == [0; 32])
            {
                return Err(format!(
                    "MAINNET_GENESIS_INVALID_CEREMONY: invalid {slot:?} committee or missing DKG transcript"
                ));
            }
            let roster = Roster {
                state,
                registrations: &regs,
            };
            roster.root()?;
            if slot == Slot::Tkd {
                roster.pair_root()?;
                if state.public_key_bytes.as_slice()
                    != cbor2::to_canonical_vec(&self.anchor.tkd_mpk).map_err(|e| e.to_string())?
                {
                    return Err("MAINNET_GENESIS_TKD_MPK_MISMATCH".into());
                }
            } else {
                let raw_ca: [u8; PK_BYTES] = state
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "MAINNET_GENESIS_INVALID_CA_KEY")?;
                ml_dsa_65::PublicKey::try_from_bytes(raw_ca)
                    .map_err(|_| "MAINNET_GENESIS_INVALID_CA_KEY")?;
            }
            for (&node, &id) in &state.members {
                let r = regs
                    .get(&id)
                    .ok_or("MAINNET_GENESIS_UNREGISTERED_COMMITTEE_MEMBER")?;
                if !roles.insert(r.auth_pk) {
                    return Err(
                        "MAINNET_GENESIS_SHARED_ROLE_IDENTITY: signer auth_pk reused across roles"
                            .into(),
                    );
                }
                let transport = state.transport_keys.get(&node).unwrap_or(&r.kem_ek);
                validate_ml_kem_768_ek(transport)?;
                if !transport_keys.insert(transport) {
                    return Err("MAINNET_GENESIS_REUSED_TRANSPORT_KEY".into());
                }
            }
        }
        Ok(snap)
    }
}
