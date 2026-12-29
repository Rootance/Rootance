//! A status proof binds a value to a state root. This separate packet
//! supplies the inputs needed to connect that root to a Simplex certificate.
use crate::{
    consensus_node::{
        digest_bytes, verify_finalized_ancestry, FinalizedSimplexEntry, SimplexBlock,
    },
    mldsa_scheme::{MlDsa65Certificate, MlDsa65SimplexScheme},
};
use cbor2::Cbor;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{certificate::Roster as _, sha256::Digest as Sha256Digest};
use rta_core::{
    block::{FinalizedBlockSummary, FinalizedPublicBlock, ServiceStakedPosSeal},
    chain_kernel::ThresholdSyscallReceipt,
    fast_plane::ConsensusBlockSignature,
    stable_codec::{StableCodec, ThresholdSyscallReceiptRepr},
    threshold::Id,
};
use serde_bytes::ByteBuf;

pub const MAX_FINALITY_PACKET: usize = 8 * 1024 * 1024;
#[derive(Cbor)]
pub struct FinalityPacket {
    #[cbor(key = 1)]
    version: u8,
    #[cbor(key = 2)]
    block: SimplexBlock,
    #[cbor(key = 3)]
    summary: FinalizedBlockSummary,
    #[cbor(key = 4)]
    certified_digest: Id,
    #[cbor(key = 5)]
    certificate: ByteBuf,
    #[cbor(key = 6)]
    seal: ServiceStakedPosSeal,
    #[cbor(key = 7)]
    tx_root: Id,
    #[cbor(key = 8)]
    pending_root: Id,
    #[cbor(key = 9)]
    receipts_root: Id,
    #[cbor(key = 10)]
    receipts: Vec<ThresholdSyscallReceiptRepr>,
    #[cbor(key = 11)]
    fast_plane: ConsensusBlockSignature,
}

impl FinalityPacket {
    pub fn build(entry: &FinalizedSimplexEntry) -> Result<Self, String> {
        let l = &entry.ledger_block;
        if !l.gateway_fees.is_empty() {
            return Err("unexpected local settlement".into());
        }
        Ok(Self {
            version: rta_zk::threshold::VERSION,
            block: entry.simplex_block.clone(),
            summary: l.to_summary(""),
            certified_digest: Id::new(digest_bytes(&entry.certified_digest)),
            certificate: entry.encoded_certificate.clone().into(),
            seal: l.pos_seal.clone(),
            tx_root: Id::new(l.tx_merkle_root),
            pending_root: Id::new(l.pending_syscalls_root),
            receipts_root: Id::new(l.receipts_root),
            receipts: l
                .delivered_receipts
                .iter()
                .map(StableCodec::to_repr)
                .collect::<Result<_, _>>()?,
            fast_plane: l.fast_plane_finality_sig.clone(),
        })
    }

    pub fn encode(entry: &FinalizedSimplexEntry) -> Result<Vec<u8>, String> {
        Self::encode_wire(entry, rta_core::wire_codec::WireFormat::Cbor)
    }

    pub fn encode_wire(
        entry: &FinalizedSimplexEntry,
        format: rta_core::wire_codec::WireFormat,
    ) -> Result<Vec<u8>, String> {
        let packet = Self::build(entry)?;
        let bytes = format.encode(&packet)?;
        if format == rta_core::wire_codec::WireFormat::Cbor && bytes.len() > MAX_FINALITY_PACKET {
            return Err("finality packet exceeds limit".into());
        }
        Ok(bytes)
    }

    /// This verifies historical inclusion. Live actions still require fresh
    /// reports, a monotone checkpoint and current state proofs.
    pub fn verify(
        bytes: &[u8],
        scheme: &MlDsa65SimplexScheme,
        chain: &str,
        height: u64,
        suffix: &[SimplexBlock],
    ) -> Result<FinalizedSimplexEntry, String> {
        let packet: Self = rta_zk::threshold::decode(bytes, MAX_FINALITY_PACKET)?;
        packet.verify_decoded(scheme, chain, height, suffix)
    }

    pub fn verify_wire(
        format: rta_core::wire_codec::WireFormat,
        bytes: &[u8],
        scheme: &MlDsa65SimplexScheme,
        chain: &str,
        height: u64,
        suffix: &[SimplexBlock],
    ) -> Result<FinalizedSimplexEntry, String> {
        let packet: Self = match format {
            rta_core::wire_codec::WireFormat::Cbor => {
                rta_zk::threshold::decode(bytes, MAX_FINALITY_PACKET)?
            }
            rta_core::wire_codec::WireFormat::Json => format.decode(bytes)?,
        };
        packet.verify_decoded(scheme, chain, height, suffix)
    }

    pub fn verify_decoded(
        self,
        scheme: &MlDsa65SimplexScheme,
        chain: &str,
        height: u64,
        suffix: &[SimplexBlock],
    ) -> Result<FinalizedSimplexEntry, String> {
        let packet = self;
        let b = packet.block;
        let s = packet.summary;
        if packet.version != rta_zk::threshold::VERSION
            || s.chain_id != chain
            || s.height != height
            || b.height != height
            || s.receipt_count != packet.receipts.len()
            || s.tx_count != b.tx_count()
        {
            return Err("mismatched finality context".into());
        }
        let participants = scheme.participants();
        for block in std::iter::once(&b).chain(suffix) {
            if !participants
                .iter()
                .any(|v| v.as_array() == &*block.proposer_pk)
            {
                return Err("unregistered proposer".into());
            }
        }
        let certificate =
            MlDsa65Certificate::decode_cfg(packet.certificate.to_vec(), &participants.len())
                .map_err(|_| "invalid certificate encoding")?;
        if certificate.encode().as_ref() != packet.certificate.as_slice() {
            return Err("noncanonical certificate".into());
        }
        let parse = |s: &str| -> Result<[u8; 32], String> {
            let mut out = [0; 32];
            hex::decode_to_slice(s, &mut out).map_err(|_| "bad header digest")?;
            Ok(out)
        };
        let ledger_block = FinalizedPublicBlock {
            chain_id: s.chain_id.clone(),
            prev_block_hash: parse(&s.prev_block_hash_hex)?,
            state_root: parse(&s.state_root_hex)?,
            block_mmb_root: parse(&s.block_mmb_root_hex)?,
            ct_mmb_root: parse(&s.ct_mmb_root_hex)?,
            block_state_root: *b.expected_block_state_root,
            tx_merkle_root: *packet.tx_root,
            pending_syscalls_root: *packet.pending_root,
            receipts_root: *packet.receipts_root,
            pos_seal: packet.seal,
            fast_plane_finality_sig: packet.fast_plane,
            delivered_receipts: packet
                .receipts
                .into_iter()
                .map(ThresholdSyscallReceipt::from_repr)
                .collect::<Result<_, _>>()?,
            txs: b.reconstruct_txs()?,
            system_ops: b.reconstruct_system_ops()?,
            system_ops_root: parse(&s.system_ops_root_hex)?,
            gateway_fees: Vec::new(),
            block_entropy: *b.block_entropy,
            height: s.height,
            tx_count: s.tx_count,
            gas_minted: s.gas_minted,
            gas_consumed: s.gas_consumed,
            gas_mint_rate_urta: s.gas_mint_rate_urta,
            reserve_rate_urta: s.reserve_rate_urta,
            total_gas_supply: s.total_gas_supply,
            gas_mint_burned_urta: s.gas_mint_burned_urta,
            archive_overflow_burned_urta: s.archive_overflow_burned_urta,
            insurance_overflow_burned_urta: s.insurance_overflow_burned_urta,
            burned_urta: s.burned_urta,
            burn_recycled_urta: s.burn_recycled_urta,
            validator_pool_urta: s.validator_pool_urta,
            signer_pool_urta: s.signer_pool_urta,
            archive_pool_urta: s.archive_pool_urta,
            treasury_pool_urta: s.treasury_pool_urta,
            insurance_pool_urta: s.insurance_pool_urta,
            total_supply_urta: s.total_supply_urta,
            cumulative_burned_urta: s.cumulative_burned_urta,
            timestamp_unix_ms: s.timestamp_unix_ms,
            gas_refunded: s.gas_refunded,
            emission_slots: s.emission_slots,
        };
        if ledger_block.to_summary("") != s {
            return Err("inconsistent header fields".into());
        }
        let entry = FinalizedSimplexEntry {
            epoch: b.epoch,
            view: b.view,
            height: b.height,
            digest: b.digest(),
            certified_digest: Sha256Digest::from(*packet.certified_digest),
            simplex_block: b,
            ledger_block,
            certificate,
            encoded_certificate: packet.certificate.into_vec(),
        };
        if !verify_finalized_ancestry(scheme, &entry, suffix) {
            return Err("unverified finalization or missing ancestry".into());
        }
        Ok(entry)
    }
}

/// Verify historical inclusion against caller-pinned keys. No network access
/// or validator signing material is needed. Never echo unverified JSON.
pub fn verify_status_bundle(j: &serde_json::Value) -> Result<serde_json::Value, String> {
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey};
    use commonware_utils::{ordered::Set, TryCollect};
    use rta_core::state_delta::{
        decode_state_db_entry, receipt_state_key, syscall_state_key, DecodedStateEntry,
    };
    let raw = |v: &serde_json::Value| {
        hex::decode(v.as_str().ok_or("missing hex")?).map_err(|_| "invalid hex")
    };
    let keys = j["keys"].as_array().ok_or("missing pins")?;
    if keys.len() != 64 && !(j["dev"] == true && (4..64).contains(&keys.len())) {
        return Err("invalid validator count".into());
    }
    let keys: Set<_> = keys
        .iter()
        .map(|v| {
            MlDsa65PublicKey::from_bytes(raw(v)?.try_into().map_err(|_| "invalid PK length")?)
                .map_err(|_| "invalid PK")
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .try_collect()
        .map_err(|_| "duplicate validator")?;
    let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), keys);
    let suffix = j["suffix"].as_array().ok_or("missing ancestry")?;
    if suffix.len() > 32 {
        return Err("oversized ancestry".into());
    }
    let path = suffix
        .iter()
        .map(|s| rta_zk::threshold::decode(&raw(s)?, 4 * 1024 * 1024))
        .collect::<Result<Vec<SimplexBlock>, String>>()?;
    let chain = j["chain"]
        .as_str()
        .filter(|c| !c.is_empty())
        .ok_or("missing chain")?;
    let id = j["id"]
        .as_u64()
        .filter(|i| (1..1 << 56).contains(i))
        .ok_or("invalid call id")?;
    let h = j["height"].as_u64().ok_or("missing height")?;
    let entry = FinalityPacket::verify(&raw(&j["packet"])?, &scheme, chain, h, &path)?;
    let proof: crate::storage_engine::VerifiableStateProof =
        rta_zk::threshold::decode(&raw(&j["proof"])?, 2 * 1024 * 1024)?;
    let key = match j["kind"].as_str() {
        Some("pending") => syscall_state_key(id),
        Some("receipt") => receipt_state_key(id),
        _ => return Err("invalid status type".into()),
    };
    let value = proof
        .verify(&key, &Sha256Digest::from(entry.ledger_block.state_root))?
        .ok_or("missing proven value")?;
    if value != raw(&j["value"])? {
        return Err("inconsistent proven value".into());
    }
    match decode_state_db_entry(&key, value)? {
        DecodedStateEntry::PendingSyscall(c)
            if c.call_id() == id
                && c.execution().is_some_and(|e| {
                    e.context.chain_id == chain
                        && e.context.enqueued_height <= h
                        && h < e.context.expires_at_height
                }) => {}
        DecodedStateEntry::CompletedReceipt(r)
            if r.call_id() == id && r.completed_height() <= h => {}
        _ => return Err("wrong order value".into()),
    }
    Ok(
        serde_json::json!({"verified":true,"chain_id":chain,"call_id":id,"anchor_height":h,
        "type":j["kind"],"encoded_value_hex":hex::encode(value)}),
    )
}
