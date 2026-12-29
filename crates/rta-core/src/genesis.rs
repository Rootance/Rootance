//! Canonical public genesis document shared by the CLI, validators and signers.
//! Reading the document or checking its economics does not verify the ceremony votes.

use crate::{
    chain_kernel::ChainLedgerSnapshot,
    committee::ThresholdKeySlot as Slot,
    ring::PK_BYTES,
    stable_codec::{from_compact_slice, to_canonical_compact_vec},
    state_delta::GenesisStaticAnchor,
    storage::STORAGE_SCHEMA_VERSION,
    threshold::Id,
};
use cbor2::Cbor;
use rta_zk::threshold::{decode, hash, VERSION};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;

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
        Ok(snap)
    }
}
