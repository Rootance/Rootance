//! Worker side of the ephemeral `StrongBeacon` batch keygen and per-round reveals (`Phase 4A`).
//!
//! Every L2 member deals its own `(s_{r,j}, e_{r,j})` with OS randomness
//! ([`qtn_core::beacon_pke::beacon_deal_batch`]), seals each member's shares to that member's
//! `ML-KEM-768` transport key, and only ever stores its OWN aggregated share
//! ([`BeaconMemberBatchVault`]), encrypted at rest under a key derived from its vault auth seed.
//! The driver only relays sealed shares and public contributions.
//!
//! The local driver provisions recipients and holds worker passphrases. Each worker independently
//! verifies the certified freeze, batch and local share commitment before releasing its share.

use crate::mldsa_scheme::MlDsa65PrivateKey;
use crate::signer_vault::SignerVaultData;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768 as kem;
use fips203::traits::{Decaps, Encaps, SerDes as _};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _};
use qtn_core::beacon_pke::{
    assemble_beacon_round_pks, beacon_batch_manifest_with_transcript, beacon_deal_batch,
    sign_beacon_batch_manifest, verify_and_sign_packed_round_reveal, verify_beacon_dealer_share,
    verify_packed_round_share, BeaconBatchParams, BeaconDealerProof, BeaconMemberBatchVault,
    BeaconMerkleProof, BeaconPkBatchManifest, BeaconRevealShare, BEACON_DEALER_MASK_COUNT,
    BEACON_PKE_MAX_BATCH_ROUNDS, BEACON_PKE_VEC_PACKED_BYTES,
};
use qtn_core::shamir::NodeId;
use rand::RngExt as _;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Largest sealed per-member dealing accepted (`128` real rounds + `7` sacrificial masking rounds
/// of `8,832 B` plus KEM/AEAD overhead).
pub const MAX_SEALED_DEALING_BYTES: usize = (BEACON_PKE_MAX_BATCH_ROUNDS as usize
    + BEACON_DEALER_MASK_COUNT)
    * 2
    * BEACON_PKE_VEC_PACKED_BYTES
    + (BEACON_PKE_MAX_BATCH_ROUNDS as usize + 1) * qtn_core::beacon_pke::BEACON_BIND_BYTES
    + kem::CT_LEN
    + 12
    + 16;

/// This member's public identity: `ML-DSA-65` auth key (signs manifests / reveals) and
/// `ML-KEM-768` transport key (receives sealed shares).
pub fn identity(
    data: &SignerVaultData,
) -> Result<(ByteArray<{ qtn_core::ring::PK_BYTES }>, ByteBuf), String> {
    let (pk, _) = ml_dsa_65::KG::keygen_from_seed(&data.auth_sk_seed);
    if data.kem_ek.len() != kem::EK_LEN {
        return Err("worker has no transport key".into());
    }
    Ok((ByteArray::new(pk.into_bytes()), data.kem_ek.clone()))
}

fn params_digest(chain_id: &str, params: &BeaconBatchParams) -> Result<[u8; 32], String> {
    let raw = cbor2::to_canonical_vec(params).map_err(|e| e.to_string())?;
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-BATCH-PARAMS-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(&raw);
    Ok(h.finalize().into())
}

const RECEIPT_CONTEXT: &[u8] = b"QTN-BEACON-ACCEPT-SIG-V1";

fn acceptance_digest(
    chain_id: &str,
    params: &BeaconBatchParams,
    node: NodeId,
    roots: BeaconReceiptRoots,
    images: &[ByteArray<32>],
) -> Result<[u8; 32], String> {
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-ACCEPT-V1|");
    h.update(params_digest(chain_id, params)?);
    h.update(node.to_be_bytes());
    h.update(roots.batch_pk);
    h.update(roots.transcript);
    h.update(roots.share);
    for digest in images {
        h.update(digest.as_ref());
    }
    Ok(h.finalize().into())
}

pub(crate) fn sign_acceptance(
    chain_id: &str,
    params: &BeaconBatchParams,
    data: &SignerVaultData,
    roots: BeaconReceiptRoots,
    dir: &Path,
) -> Result<(ByteBuf, Vec<ByteBuf>), String> {
    use fips204::traits::Signer as _;
    let _lock = lock_vault_dir(dir)?;
    let LoadedBatchHeader::Sharded(hdr) = load_batch_header(chain_id, dir, data, params.batch_id)?
    else {
        return Err("missing verified beacon header".into());
    };
    if hdr.first_live_round.is_some()
        || *hdr.share_root != roots.share
        || hdr.verified_batch_pk_root.as_deref() != Some(&roots.batch_pk)
        || hdr.verified_transcript_root.as_deref() != Some(&roots.transcript)
        || hdr.verified_params_digest.as_deref() != Some(&params_digest(chain_id, params)?)
    {
        return Err("beacon receipt no longer current".into());
    }
    let key = vault_key(chain_id, data, hdr.batch_id)?;
    let mut images = Vec::new();
    for round in hdr.start_round..hdr.end_round {
        let share = read_round_file(chain_id, dir, &key, &hdr, round)?;
        verify_packed_round_share(
            hdr.node_id,
            hdr.batch_id,
            hdr.start_round,
            hdr.end_round,
            &hdr.share_root,
            round,
            &share.packed_se,
            &share.proof,
        )?;
        images.push(qtn_core::beacon_pke::beacon_member_image(
            chain_id,
            hdr.batch_id,
            &share.packed_se,
        )?);
    }
    let hashes: Vec<_> = images
        .iter()
        .map(|raw| qtn_core::beacon_pke::image_digest(raw))
        .collect();
    let digest = acceptance_digest(chain_id, params, data.node_id, roots, &hashes)?;
    let (_, key) = ml_dsa_65::KG::keygen_from_seed(&data.auth_sk_seed);
    let signature = key
        .try_sign(&digest, RECEIPT_CONTEXT)
        .map_err(|e| e.to_string())?;
    Ok((signature.to_vec().into(), images))
}

const CHECK_CONTEXT: &[u8] = b"QTN-BEACON-CHECK-RECEIPT-V1";

fn check_digest(challenge: &[u8; 32], id: NodeId, checks: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(CHECK_CONTEXT);
    h.update(challenge);
    h.update(id.to_be_bytes());
    h.update(checks);
    h.finalize().into()
}

/// Each round mask can answer exactly one challenge. Pin the complete
/// acceptance transcript durably before publishing any masked response.
pub(crate) fn bind_member(
    chain: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    manifest: &BeaconPkBatchManifest,
    receipts: &BTreeMap<NodeId, ByteBuf>,
    auth_pks: &BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
) -> Result<(ByteBuf, ByteBuf), String> {
    use fips204::traits::Signer as _;
    use qtn_core::beacon_pke::{beacon_binding_challenge, beacon_member_check};
    params.validate()?;
    if !manifest.member_checks.is_empty()
        || !manifest.has_complete_images()
        || manifest.batch_id != params.batch_id
        || manifest.epoch != params.epoch
        || manifest.threshold != params.threshold
        || manifest.start_round != params.start_round
        || manifest.round_count()? != params.count
        || data.epoch != params.epoch
    {
        return Err("unexpected beacon check challenge".into());
    }
    let _lock = lock_vault_dir(dir)?;
    let LoadedBatchHeader::Sharded(mut hdr) = load_batch_header(chain, dir, data, params.batch_id)?
    else {
        return Err("missing verified beacon header".into());
    };
    if hdr.first_live_round.is_some()
        || load_pending_erasures(dir)?.is_some()
        || manifest.member_share_roots.get(&data.node_id) != Some(&hdr.share_root)
        || hdr.verified_batch_pk_root != Some(manifest.batch_pk_root)
        || hdr.verified_transcript_root != manifest.dealer_transcript_root
        || hdr.verified_params_digest.as_deref() != Some(&params_digest(chain, params)?)
    {
        return Err("beacon binding differs from accepted dealing".into());
    }
    verify_acceptance_receipts(chain, params, manifest, receipts, auth_pks)?;
    let challenge = beacon_binding_challenge(chain, manifest)?;
    match hdr.check_challenge {
        Some(prior) if *prior == challenge => sync_dir(dir)?,
        Some(_) => return Err("conflicting beacon check challenge".into()),
        None if hdr.signed => return Err("already signed unbound beacon batch".into()),
        None => {
            hdr.check_challenge = Some(challenge.into());
            write_batch_header(chain, dir, data, &hdr)?;
        }
    }
    let mut checks = Vec::new();
    let key = vault_key(chain, data, hdr.batch_id)?;
    for round in hdr.start_round..hdr.end_round {
        let share = read_round_file(chain, dir, &key, &hdr, round)?;
        verify_packed_round_share(
            hdr.node_id,
            hdr.batch_id,
            hdr.start_round,
            hdr.end_round,
            &hdr.share_root,
            round,
            &share.packed_se,
            &share.proof,
        )?;
        checks.extend_from_slice(&beacon_member_check(&challenge, round, &share.packed_se)?);
    }
    let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&data.auth_sk_seed);
    let sig = sk
        .try_sign(
            &check_digest(&challenge, data.node_id, &checks),
            CHECK_CONTEXT,
        )
        .map_err(|e| e.to_string())?;
    Ok((checks.into(), sig.to_vec().into()))
}

pub fn verify_acceptance_receipts(
    chain_id: &str,
    params: &BeaconBatchParams,
    manifest: &BeaconPkBatchManifest,
    receipts: &BTreeMap<NodeId, ByteBuf>,
    auth_pks: &BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
) -> Result<(), String> {
    use fips204::traits::Verifier as _;
    if !receipts.keys().eq(params.members.iter())
        || !manifest.member_share_roots.keys().eq(receipts.keys())
    {
        return Err("incomplete beacon acceptance receipts".into());
    }
    let transcript = *manifest
        .dealer_transcript_root
        .ok_or("missing beacon transcript")?;
    let bound = !manifest.member_checks.is_empty();
    // Authenticate every input to the common challenge first. A changed
    // root invalidates all check signatures, including honest members' rows.
    let mut responses = Vec::with_capacity(receipts.len());
    for (&id, signature) in receipts {
        const SIZE: usize = qtn_core::ring::SIG_BYTES;
        if signature.len() != (if bound { 2 * SIZE } else { SIZE }) {
            return Err("invalid receipt length".into());
        }
        let roots = BeaconReceiptRoots {
            share: *manifest.member_share_roots[&id],
            transcript,
            batch_pk: *manifest.batch_pk_root,
        };
        let hashes = manifest
            .member_image_digests
            .get(&id)
            .ok_or("missing beacon images")?;
        let digest = acceptance_digest(chain_id, params, id, roots, hashes)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(
            *auth_pks.get(&id).ok_or("missing beacon member key")?,
        )
        .map_err(|_| "invalid beacon member key")?;
        let sig = signature[..SIZE]
            .try_into()
            .map_err(|_| "invalid receipt length")?;
        if !pk.verify(&digest, &sig, RECEIPT_CONTEXT) {
            return Err(format!(
                "invalid beacon acceptance receipt from member {id}"
            ));
        }
        if bound {
            responses.push((id, pk, &signature[SIZE..]));
        }
    }
    if bound {
        qtn_core::beacon_pke::verify_beacon_member_checks(manifest)?;
        let challenge = qtn_core::beacon_pke::beacon_binding_challenge(chain_id, manifest)?;
        for (id, pk, signature) in responses {
            let sig = signature.try_into().map_err(|_| "invalid check signature length")?;
            let check = check_digest(&challenge, id, &manifest.member_checks[&id]);
            if !pk.verify(&check, &sig, CHECK_CONTEXT) {
                return Err(format!("invalid beacon check receipt from member {id}"));
            }
        }
    }
    Ok(())
}

fn share_aad(digest: &[u8; 32], dealer: NodeId, recipient: NodeId) -> Vec<u8> {
    let mut aad = b"QTN-BEACON-SEALED-SHARE-V1|".to_vec();
    aad.extend_from_slice(digest);
    aad.extend_from_slice(&dealer.to_be_bytes());
    aad.extend_from_slice(&recipient.to_be_bytes());
    aad
}

fn share_cipher(
    aad: &[u8],
    shared_secret: &[u8],
    kem_ct: &[u8],
) -> Result<ChaCha20Poly1305, String> {
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-SEALED-SHARE-KEY-V1|");
    h.update(aad);
    h.update(shared_secret);
    h.update(kem_ct);
    let key = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
    ChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| "share AEAD key init failed".into())
}

fn seal_share(recipient_ek: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let ek = kem::EncapsKey::try_from_bytes(
        recipient_ek
            .try_into()
            .map_err(|_| "wrong transport key size")?,
    )
    .map_err(|_| "invalid transport key")?;
    let (ss, ct) = ek.try_encaps().map_err(|_| "share encapsulation failed")?;
    let ss = Zeroizing::new(ss.into_bytes());
    let mut out = ct.into_bytes().to_vec();
    let nonce: [u8; 12] = qtn_core::ring::os_seeded_rng().random();
    let sealed = share_cipher(aad, ss.as_slice(), &out)?
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "share encryption failed")?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open_share(dk: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if !(kem::CT_LEN + 28..=MAX_SEALED_DEALING_BYTES).contains(&sealed.len()) {
        return Err("wrong sealed share size".into());
    }
    let dk = kem::DecapsKey::try_from_bytes(dk.try_into().map_err(|_| "wrong transport key size")?)
        .map_err(|_| "invalid local transport key")?;
    let ct = kem::CipherText::try_from_bytes(
        sealed[..kem::CT_LEN]
            .try_into()
            .map_err(|_| "invalid KEM ciphertext")?,
    )
    .map_err(|_| "invalid KEM ciphertext")?;
    let ss = Zeroizing::new(
        dk.try_decaps(&ct)
            .map_err(|_| "share decapsulation failed")?
            .into_bytes(),
    );
    let nonce: [u8; 12] = sealed[kem::CT_LEN..kem::CT_LEN + 12]
        .try_into()
        .map_err(|_| "invalid share nonce")?;
    share_cipher(aad, ss.as_slice(), &sealed[..kem::CT_LEN])?
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &sealed[kem::CT_LEN + 12..],
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "sealed share failed authentication".into())
}

fn dealer_contribution_digest(
    chain_id: &str,
    params_digest: &[u8; 32],
    dealer: NodeId,
    pk_contributions: &[ByteBuf],
    dealer_proof: &BeaconDealerProof,
) -> Result<[u8; 32], String> {
    let proof_raw = cbor2::to_canonical_vec(dealer_proof).map_err(|e| e.to_string())?;
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-DEALER-CONTRIB-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(params_digest);
    h.update(dealer.to_be_bytes());
    h.update((pk_contributions.len() as u32).to_be_bytes());
    for pk in pk_contributions {
        h.update((pk.len() as u32).to_be_bytes());
        h.update(pk.as_slice());
    }
    h.update((proof_raw.len() as u64).to_be_bytes());
    h.update(&proof_raw);
    Ok(h.finalize().into())
}

pub fn sign_dealer_contribution(
    chain_id: &str,
    params_digest: &[u8; 32],
    dealer: NodeId,
    pk_contributions: &[ByteBuf],
    dealer_proof: &BeaconDealerProof,
    auth_sk_seed: &[u8; 32],
) -> Result<ByteBuf, String> {
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Signer};
    let digest = dealer_contribution_digest(
        chain_id,
        params_digest,
        dealer,
        pk_contributions,
        dealer_proof,
    )?;
    let sk = MlDsa65PrivateKey::from_seed_bytes(*auth_sk_seed);
    let priv_key = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes())
        .map_err(|_| "invalid local ML-DSA-65 private key".to_string())?;
    let sig = priv_key
        .try_sign(&digest, b"QTN-BEACON-DEALER-SIG-V1")
        .map_err(|_| "failed to sign beacon dealer contribution".to_string())?;
    Ok(ByteBuf::from(sig.to_vec()))
}

pub fn verify_dealer_contribution_signature(
    chain_id: &str,
    params_digest: &[u8; 32],
    dealer: NodeId,
    pk_contributions: &[ByteBuf],
    dealer_proof: &BeaconDealerProof,
    signature: &[u8],
    dealer_auth_pk: &[u8; qtn_core::ring::PK_BYTES],
) -> Result<(), String> {
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = signature
        .try_into()
        .map_err(|_| format!("invalid beacon dealer {dealer} ML-DSA-65 signature length"))?;
    let pub_key = ml_dsa_65::PublicKey::try_from_bytes(*dealer_auth_pk)
        .map_err(|_| format!("invalid beacon dealer {dealer} ML-DSA-65 public key"))?;
    let digest = dealer_contribution_digest(
        chain_id,
        params_digest,
        dealer,
        pk_contributions,
        dealer_proof,
    )?;
    if !pub_key.verify(&digest, &sig_arr, b"QTN-BEACON-DEALER-SIG-V1") {
        return Err(format!(
            "beacon dealer {dealer} ML-DSA-65 contribution signature verification failed"
        ));
    }
    Ok(())
}

/// Deals this member's contribution, signs `(pk_contributions, dealer_proof)` under this member's
/// `ML-DSA-65` identity (`P1-6`), and seals every member's real + sacrificial mask shares to its
/// L1-authenticated transport key (`P1-3`, `P1-6`).
pub fn deal(
    chain_id: &str,
    data: &SignerVaultData,
    params: &BeaconBatchParams,
    recipients: &BTreeMap<NodeId, ByteBuf>,
) -> Result<
    (
        Vec<ByteBuf>,
        BeaconDealerProof,
        ByteBuf,
        BTreeMap<NodeId, ByteBuf>,
    ),
    String,
> {
    params.validate()?;
    if params.epoch != data.epoch {
        return Err(format!(
            "beacon dealing epoch mismatch: params={} local={}",
            params.epoch, data.epoch
        ));
    }
    if !params.members.contains(&data.node_id) || !recipients.keys().eq(params.members.iter()) {
        return Err("beacon dealing roster mismatch".into());
    }
    let digest = params_digest(chain_id, params)?;
    let mut rng = qtn_core::ring::os_seeded_rng();
    let dealing = beacon_deal_batch(chain_id, params, &mut rng)?;
    let pads = &dealing.pad_shares;
    let dealer_sig = sign_dealer_contribution(
        chain_id,
        &digest,
        data.node_id,
        &dealing.pk_contributions,
        &dealing.dealer_proof,
        &data.auth_sk_seed,
    )?;
    let mut sealed = BTreeMap::new();
    for (id, share) in &dealing.shares {
        let mask_share = dealing
            .mask_shares
            .get(id)
            .ok_or("missing beacon dealer mask share")?;
        let mut combined = Zeroizing::new(Vec::with_capacity(
            share.len() + mask_share.len() + pads[id].len(),
        ));
        combined.extend_from_slice(share.as_slice());
        combined.extend_from_slice(mask_share.as_slice());
        combined.extend_from_slice(&pads[id]);
        let aad = share_aad(&digest, data.node_id, *id);
        sealed.insert(
            *id,
            ByteBuf::from(seal_share(&recipients[id], &aad, &combined)?),
        );
    }
    Ok((
        dealing.pk_contributions,
        dealing.dealer_proof,
        dealer_sig,
        sealed,
    ))
}

fn vault_key(chain_id: &str, data: &SignerVaultData, batch_id: u64) -> Result<Zeroizing<[u8; 32]>, String> {
    if data.kem_dk.len() != kem::DK_LEN {
        return Err("worker has no epoch transport secret key".into());
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-VAULT-KEY-V2|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(data.auth_sk_seed.as_slice());
    // Bind the epoch-scoped `ML-KEM-768` secret key so rotating `kem_dk` at epoch rotation
    // cryptographically erases any leftover ephemeral beacon vault files automatically.
    h.update(data.kem_dk.as_slice());
    h.update(data.node_id.to_be_bytes());
    h.update(batch_id.to_be_bytes());
    Ok(Zeroizing::new(h.finalize().into()))
}

fn vault_aad(chain_id: &str, node_id: NodeId, batch_id: u64) -> Vec<u8> {
    let mut aad = b"QTN-BEACON-VAULT-V2|".to_vec();
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&batch_id.to_be_bytes());
    aad
}

fn round_vault_aad(chain_id: &str, node_id: NodeId, batch_id: u64, round: u64) -> Vec<u8> {
    let mut aad = b"QTN-BEACON-ROUND-SHARE-V2|".to_vec();
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&batch_id.to_be_bytes());
    aad.extend_from_slice(&round.to_be_bytes());
    aad
}

fn round_vault_aad_for(
    chain_id: &str,
    node_id: NodeId,
    batch_id: u64,
    round: u64,
    share_root: Option<&[u8; 32]>,
) -> Vec<u8> {
    match share_root {
        Some(root) => {
            let mut aad = b"QTN-BEACON-ROUND-SHARE-V3|".to_vec();
            aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
            aad.extend_from_slice(chain_id.as_bytes());
            aad.extend_from_slice(&node_id.to_be_bytes());
            aad.extend_from_slice(&batch_id.to_be_bytes());
            aad.extend_from_slice(&round.to_be_bytes());
            aad.extend_from_slice(root);
            aad
        }
        None => round_vault_aad(chain_id, node_id, batch_id, round),
    }
}

fn round_share_tag(share_root: &[u8; 32]) -> [u8; 8] {
    share_root[..8].try_into().unwrap()
}

fn vault_path(dir: &Path, batch_id: u64) -> PathBuf {
    dir.join(format!("batch-{batch_id}.vault"))
}

fn round_share_path(dir: &Path, batch_id: u64, round: u64) -> PathBuf {
    dir.join(format!("batch-{batch_id}.r{round}.share"))
}

fn tagged_round_share_path(dir: &Path, batch_id: u64, tag: &[u8; 8], round: u64) -> PathBuf {
    dir.join(format!(
        "batch-{batch_id}.g{}.r{round}.share",
        hex::encode(tag)
    ))
}

fn header_round_share_path(
    dir: &Path,
    batch_id: u64,
    round_tag: Option<&[u8; 8]>,
    round: u64,
) -> PathBuf {
    match round_tag {
        Some(tag) => tagged_round_share_path(dir, batch_id, tag, round),
        None => round_share_path(dir, batch_id, round),
    }
}

fn pending_erase_path(dir: &Path) -> PathBuf {
    dir.join("pending-erase.cbor")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, cbor2::Cbor)]
enum PendingEraseTarget {
    BatchHeader {
        #[cbor(key = 1)]
        batch_id: u64,
    },
    RoundShare {
        #[cbor(key = 1)]
        batch_id: u64,
        #[cbor(key = 2)]
        round: u64,
    },
    TaggedRoundShare {
        #[cbor(key = 1)]
        batch_id: u64,
        #[cbor(key = 2)]
        round: u64,
        #[cbor(key = 3)]
        round_tag: ByteArray<8>,
    },
}

impl PendingEraseTarget {
    fn batch_id(self) -> u64 {
        match self {
            Self::BatchHeader { batch_id }
            | Self::RoundShare { batch_id, .. }
            | Self::TaggedRoundShare { batch_id, .. } => batch_id,
        }
    }

    fn resolve_path(self, dir: &Path) -> PathBuf {
        match self {
            Self::BatchHeader { batch_id } => vault_path(dir, batch_id),
            Self::RoundShare { batch_id, round } => round_share_path(dir, batch_id, round),
            Self::TaggedRoundShare {
                batch_id,
                round,
                round_tag,
            } => tagged_round_share_path(dir, batch_id, &round_tag, round),
        }
    }

    fn label(self) -> String {
        match self {
            Self::BatchHeader { batch_id } => format!("batch-{batch_id}.vault"),
            Self::RoundShare { batch_id, round } => format!("batch-{batch_id}.r{round}.share"),
            Self::TaggedRoundShare {
                batch_id,
                round,
                round_tag,
            } => format!(
                "batch-{batch_id}.g{}.r{round}.share",
                hex::encode(*round_tag)
            ),
        }
    }
}

#[derive(Default, cbor2::Cbor)]
struct PendingErasuresRepr {
    #[cbor(key = 2)]
    targets: BTreeSet<PendingEraseTarget>,
    #[cbor(key = 3)]
    #[serde(default)]
    needs_dir_sync: bool,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retire_before: Option<u64>,
}

fn load_pending_erasures(dir: &Path) -> Result<Option<PendingErasuresRepr>, String> {
    match std::fs::read(pending_erase_path(dir)) {
        Ok(bytes) => cbor2::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("BEACON_PENDING_ERASURE_CORRUPT: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("BEACON_PENDING_ERASURE_READ_FAILED: {e}")),
    }
}

#[cfg(test)]
std::thread_local! {
    static SYNC_DIR_TEST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FAIL_SYNC_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static ABORT_AFTER_UNLINK_BEFORE_SYNC_DIR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    #[cfg(test)]
    {
        SYNC_DIR_TEST_CALLS.set(SYNC_DIR_TEST_CALLS.get() + 1);
        if let Some(left) = FAIL_SYNC_AFTER.get() {
            FAIL_SYNC_AFTER.set(left.checked_sub(1));
            if left == 0 {
                return Err("beacon vault dir fsync: injected test failure".into());
            }
        }
    }
    #[cfg(unix)]
    {
        let d = std::fs::File::open(dir)
            .map_err(|e| format!("beacon vault dir open for fsync: {e}"))?;
        d.sync_all()
            .map_err(|e| format!("beacon vault dir fsync: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn write_erasure_intent(
    dir: &Path,
    targets: &BTreeSet<PendingEraseTarget>,
    retire_before: Option<u64>,
) -> Result<(), String> {
    let path = pending_erase_path(dir);
    let raw = cbor2::to_canonical_vec(&PendingErasuresRepr {
        targets: targets.clone(),
        needs_dir_sync: true,
        retire_before,
    })
    .map_err(|e| format!("BEACON_PENDING_ERASURE_ENCODE_FAILED: {e}"))?;
    let tmp = dir.join(format!("pending-erase.cbor.tmp-{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("BEACON_PENDING_ERASURE_WRITE_FAILED: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("BEACON_PENDING_ERASURE_CHMOD_FAILED: {e}"))?;
    }
    f.write_all(&raw)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("BEACON_PENDING_ERASURE_WRITE_FAILED: {e}"))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("BEACON_PENDING_ERASURE_RENAME_FAILED: {e}"))?;
    sync_dir(dir)
}

struct EraseReport {
    current_batch_error: Option<String>,
    other_batch_error: Option<String>,
}

impl EraseReport {
    fn require_current_batch(self, batch_id: u64) -> Result<(), String> {
        if let Some(err) = self.other_batch_error {
            eprintln!("[signer] beacon batch {batch_id} deferred cleanup for another batch: {err}");
        }
        self.current_batch_error.map_or(Ok(()), Err)
    }
}

/// All callers hold the directory lock across header publication, WAL replay and deletion.
/// Returned unlink/inspect errors remain in the durable WAL and are split between `current_batch`
/// and independent other batches so an unrelated batch's cleanup glitch never blocks revealing
/// an active batch (`P1-2`). Reference or durability (`sync_dir` / journal) errors fail closed.
fn erase_share_files(
    chain: &str,
    dir: &Path,
    data: &SignerVaultData,
    targets: impl IntoIterator<Item = PendingEraseTarget>,
    current_batch: u64,
    retire_before: Option<u64>,
) -> Result<EraseReport, String> {
    let journal = load_pending_erasures(dir)?;
    let retire_before = retire_before.max(journal.as_ref().and_then(|j| j.retire_before));
    let mut candidates: BTreeSet<_> = targets.into_iter().collect();
    if let Some(intent) = &journal {
        candidates.extend(&intent.targets);
    }
    let mut headers = BTreeMap::new();
    let mut deletions = BTreeSet::new();
    let mut deferred = BTreeSet::new();
    let mut current_batch_error = None;
    let mut other_batch_error = None;
    let mut record_err = |batch_id: u64, msg: String| {
        if batch_id == current_batch {
            current_batch_error.get_or_insert(msg);
        } else {
            other_batch_error.get_or_insert(msg);
        }
    };
    for target in candidates {
        let id = target.batch_id();
        match std::fs::symlink_metadata(target.resolve_path(dir)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                record_err(id, format!("stat {}: {e}", target.label()));
                deferred.insert(target);
                continue;
            }
        }
        if id == current_batch || retire_before.is_none_or(|floor| id >= floor) {
            // Inspect only the owner of each queued path. An unreadable header defers
            // this batch while independent batches can still make progress.
            let header = headers.entry(id).or_insert_with(|| {
                match std::fs::symlink_metadata(vault_path(dir, id)) {
                    Ok(_) => load_batch_header(chain, dir, data, id).map(Some),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(format!("stat beacon header {id}: {e}")),
                }
            });
            match header {
                Ok(Some(header)) if header.references(target) => {
                    // Older journals have no finalized-round or retired-batch watermark.
                    // Leave an ambiguous intent for another batch to its next verified operation.
                    if id != current_batch {
                        deferred.insert(target);
                    }
                    continue;
                }
                Err(e) => {
                    record_err(id, format!("inspect beacon batch {id}: {e}"));
                    deferred.insert(target);
                    continue;
                }
                _ => {}
            }
        }
        deletions.insert(target);
    }
    let keep_journal = !deferred.is_empty();
    let mut intent_targets = deferred;
    intent_targets.extend(&deletions);
    if intent_targets.is_empty() && journal.is_none() {
        return Ok(EraseReport {
            current_batch_error,
            other_batch_error,
        });
    }

    if !intent_targets.is_empty() {
        // A previous rename may have succeeded while its directory fsync failed. Re-establish
        // that barrier even when the intent visible on retry already contains exactly this set.
        let intent = if journal.as_ref().is_some_and(|j| {
            j.needs_dir_sync && j.targets == intent_targets && j.retire_before == retire_before
        }) {
            sync_dir(dir)
        } else {
            write_erasure_intent(dir, &intent_targets, retire_before)
        };
        intent.map_err(|e| format!("BEACON_SHARE_ERASURE_FAILED: {e}"))?;
    }
    for target in deletions {
        match std::fs::remove_file(target.resolve_path(dir)) {
            Ok(()) => {
                #[cfg(test)]
                if ABORT_AFTER_UNLINK_BEFORE_SYNC_DIR.replace(false) {
                    return Err("BEACON_TEST_SIMULATED_CRASH_AFTER_UNLINK".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                record_err(
                    target.batch_id(),
                    format!("BEACON_SHARE_ERASURE_FAILED ({}): {e}", target.label()),
                );
            }
        }
    }
    sync_dir(dir)?;
    if current_batch_error.is_none() && other_batch_error.is_none() && !keep_journal {
        std::fs::remove_file(pending_erase_path(dir))
            .map_err(|e| format!("BEACON_PENDING_ERASURE_CLEAR_FAILED: {e}"))?;
        sync_dir(dir)?;
    }
    Ok(EraseReport {
        current_batch_error,
        other_batch_error,
    })
}

#[derive(cbor2::Cbor)]
struct ShardedBatchHeaderRepr {
    #[cbor(key = 1)]
    version: u8,
    #[cbor(key = 2)]
    node_id: NodeId,
    #[cbor(key = 3)]
    batch_id: u64,
    #[cbor(key = 4)]
    start_round: u64,
    #[cbor(key = 5)]
    end_round: u64,
    #[cbor(key = 6)]
    share_root: ByteArray<32>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_batch_pk_root: Option<ByteArray<32>>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_transcript_root: Option<ByteArray<32>>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_params_digest: Option<ByteArray<32>>,
    #[cbor(key = 10)]
    #[serde(default)]
    signed: bool,
    /// Transcript-scoped copy-on-write tag (`share_root[..8]`, `P2-3`) isolating per-round share
    /// files (`batch-{id}.g{hex}.r{round}.share`) so a partial conflicting write can never clobber
    /// or mix with an earlier committed batch header.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    round_tag: Option<ByteArray<8>>,
    /// Present after the first finalized reveal, including a reveal at `start_round`.
    /// The recorded round stays available for retries.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_live_round: Option<u64>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed_manifest_digest: Option<ByteArray<32>>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check_challenge: Option<ByteArray<32>>,
}

impl ShardedBatchHeaderRepr {
    fn live_start(&self) -> u64 {
        self.first_live_round.unwrap_or(self.start_round)
    }

    fn references(&self, target: PendingEraseTarget) -> bool {
        let (round, tag) = match target {
            PendingEraseTarget::BatchHeader { .. } => return true,
            PendingEraseTarget::RoundShare { round, .. } => (round, None),
            PendingEraseTarget::TaggedRoundShare {
                round, round_tag, ..
            } => (round, Some(round_tag)),
        };
        tag == self.round_tag && (self.live_start()..self.end_round).contains(&round)
    }
}

#[derive(cbor2::Cbor)]
struct ShardedRoundShareRepr {
    #[cbor(key = 1)]
    round: u64,
    #[cbor(key = 2)]
    packed_se: ByteBuf,
    #[cbor(key = 3)]
    proof: BeaconMerkleProof,
}

impl Drop for ShardedRoundShareRepr {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.packed_se.as_mut_slice().zeroize();
    }
}

fn write_encrypted_0600_opts(
    dir: &Path,
    final_path: &Path,
    key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
    sync_parent_dir: bool,
) -> Result<(), String> {
    let nonce: [u8; 12] = qtn_core::ring::os_seeded_rng().random();
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| "beacon vault key")?;
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(
                (&nonce).into(),
                Payload { msg: plain, aad },
            )
            .map_err(|_| "beacon vault encryption failed")?,
    );
    let file_name = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("beacon.vault");
    let tmp = dir.join(format!("{file_name}.tmp-{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("beacon vault write: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "beacon vault chmod failed".to_string())?;
    }
    f.write_all(&out)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("beacon vault write: {e}"))?;
    std::fs::rename(&tmp, final_path).map_err(|e| format!("beacon vault rename: {e}"))?;
    if sync_parent_dir {
        // Persist the directory entry on Unix filesystems before returning so power loss
        // cannot revert committed batch/signature files.
        sync_dir(dir)?;
    }
    Ok(())
}

fn write_encrypted_0600(
    dir: &Path,
    final_path: &Path,
    key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
) -> Result<(), String> {
    write_encrypted_0600_opts(dir, final_path, key, aad, plain, true)
}

fn read_decrypted_file(
    path: &Path,
    key: &[u8; 32],
    aad: &[u8],
    missing_msg: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = std::fs::read(path).map_err(|_| missing_msg.to_string())?;
    if raw.len() < 12 + 16 {
        return Err("beacon vault corrupt".into());
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| "beacon vault key")?;
    cipher
        .decrypt(
            raw[..12].try_into().map_err(|_| "beacon vault corrupt")?,
            Payload {
                msg: &raw[12..],
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "beacon vault failed authentication".into())
}

/// Serialize file transactions across worker restarts and concurrent local callers. The lock
/// file is permanent, so replacing the encrypted header never changes the locked inode.
fn lock_vault_dir(dir: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let lock = options
        .open(dir.join("batch.lock"))
        .map_err(|e| format!("beacon vault lock: {e}"))?;
    lock.lock().map_err(|e| format!("lock beacon vault: {e}"))?;
    Ok(lock)
}

fn reconcile_batch_files(
    chain: &str,
    dir: &Path,
    data: &SignerVaultData,
    header: &ShardedBatchHeaderRepr,
    retire_before: Option<u64>,
) -> Result<EraseReport, String> {
    let mut stale = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("read beacon directory: {e}"))? {
        let name = entry
            .map_err(|e| format!("read beacon directory entry: {e}"))?
            .file_name();
        if let Some((id, target)) = name.to_str().and_then(parse_batch_artifact) {
            if retire_before.is_some_and(|floor| id < floor)
                || (id == header.batch_id && !header.references(target))
            {
                stale.push(target);
            }
        }
    }
    erase_share_files(chain, dir, data, stale, header.batch_id, retire_before)
}

fn write_batch_header(
    chain: &str,
    dir: &Path,
    data: &SignerVaultData,
    header: &ShardedBatchHeaderRepr,
) -> Result<(), String> {
    let raw = cbor2::to_canonical_vec(header).map_err(|e| format!("BEACON_HEADER_CBOR: {e}"))?;
    let key = vault_key(chain, data, header.batch_id)?;
    let aad = vault_aad(chain, data.node_id, header.batch_id);
    write_encrypted_0600(dir, &vault_path(dir, header.batch_id), &key, &aad, &raw)
}

#[cfg(test)]
fn store_vault(
    chain_id: &str,
    dir: &Path,
    data: &SignerVaultData,
    vault: &BeaconMemberBatchVault,
    verified_meta: Option<([u8; 32], [u8; 32], [u8; 32])>,
    retire_before: Option<u64>,
) -> Result<(), String> {
    let header = persist_batch(chain_id, dir, data, vault, verified_meta, None)?;
    reconcile_batch_files(chain_id, dir, data, &header, retire_before)?
        .require_current_batch(header.batch_id)
}

fn persist_batch(
    chain_id: &str,
    dir: &Path,
    data: &SignerVaultData,
    vault: &BeaconMemberBatchVault,
    mut verified_meta: Option<([u8; 32], [u8; 32], [u8; 32])>,
    revealed_round: Option<u64>,
) -> Result<ShardedBatchHeaderRepr, String> {
    let new_share_root = vault.share_root();
    let new_round_tag = round_share_tag(&new_share_root);
    let mut preserve_signed = false;
    let mut signed_manifest_digest = None;
    let mut check_challenge = None;
    let mut repair_root_only = false;
    let first_available = vault.remaining_rounds().next().unwrap_or(vault.end_round);
    let mut first_live_round =
        revealed_round.max((first_available > vault.start_round).then_some(first_available));
    match std::fs::metadata(vault_path(dir, vault.batch_id)) {
        Ok(_) => {
            // `P2-4`: Never swallow read/decryption errors on an existing batch header — a corrupt
            // or unreadable `batch-{id}.vault` could already be signed and MUST NOT be overwritten.
            match load_batch_header(chain_id, dir, data, vault.batch_id).map_err(|e| {
                format!(
                    "refusing to overwrite unreadable beacon batch {}: {e}",
                    vault.batch_id
                )
            })? {
                LoadedBatchHeader::Sharded(existing) => {
                    let same_shares = *existing.share_root == new_share_root
                        && existing.start_round == vault.start_round
                        && existing.end_round == vault.end_round;
                    // First reveal converts a monolithic vault into a header that pins only
                    // this member's shares. A verified replay may repair those bytes. It
                    // cannot retroactively certify a dealer transcript or make the batch signable.
                    if same_shares
                        && existing.first_live_round.is_some()
                        && !existing.signed
                        && existing.verified_batch_pk_root.is_none()
                        && existing.verified_transcript_root.is_none()
                        && existing.verified_params_digest.is_none()
                    {
                        repair_root_only = verified_meta.is_some();
                        verified_meta = None;
                    }
                    let same_transcript = same_shares
                        && existing.verified_batch_pk_root.map(|x| *x)
                            == verified_meta.map(|(pk_root, _, _)| pk_root)
                        && existing.verified_transcript_root.map(|x| *x)
                            == verified_meta.map(|(_, tr_root, _)| tr_root)
                        && existing.verified_params_digest.map(|x| *x)
                            == verified_meta.map(|(_, _, p_dig)| p_dig);
                    if existing.signed && !same_transcript {
                        return Err(format!(
                            "refusing to overwrite already-signed beacon batch {} with conflicting transcript",
                            vault.batch_id
                        ));
                    }
                    if existing.check_challenge.is_some() && !same_transcript {
                        return Err("refusing to overwrite check-bound beacon batch".into());
                    }
                    check_challenge = existing.check_challenge;
                    if existing.first_live_round.is_some() && !same_transcript {
                        return Err(format!(
                            "refusing to overwrite already-revealed beacon batch {} with conflicting transcript",
                            vault.batch_id
                        ));
                    }
                    preserve_signed = existing.signed && same_transcript;
                    if preserve_signed {
                        signed_manifest_digest = existing.signed_manifest_digest;
                    }
                    if same_transcript {
                        first_live_round = first_live_round.max(existing.first_live_round);
                    }
                    if same_transcript
                        && existing.round_tag.as_deref() == Some(&new_round_tag)
                        && existing.first_live_round == first_live_round
                        && validate_round_files(chain_id, dir, data, &existing).is_ok()
                    {
                        sync_dir(dir)?;
                        return Ok(existing);
                    }
                }
                LoadedBatchHeader::Legacy(existing) => {
                    if existing.share_root() != new_share_root
                        || existing.start_round != vault.start_round
                        || existing.end_round != vault.end_round
                    {
                        return Err(format!(
                            "refusing to overwrite legacy beacon batch {} with conflicting transcript",
                            vault.batch_id
                        ));
                    }
                    let remaining = existing
                        .remaining_rounds()
                        .next()
                        .unwrap_or(existing.end_round);
                    first_live_round = first_live_round
                        .max((remaining > existing.start_round).then_some(remaining));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "refusing to overwrite unreadable beacon batch {}: {e}",
                vault.batch_id
            ));
        }
    }

    let key = vault_key(chain_id, data, vault.batch_id)?;
    for (round, packed_se, proof) in vault.export_packed_rounds()? {
        if round < first_live_round.unwrap_or(vault.start_round) {
            continue;
        }

        let repr = ShardedRoundShareRepr {
            round,
            packed_se: ByteBuf::from(packed_se.to_vec()),
            proof,
        };
        let plain = Zeroizing::new(
            cbor2::to_canonical_vec(&repr).map_err(|e| format!("BEACON_ROUND_CBOR: {e}"))?,
        );
        let r_aad = round_vault_aad_for(
            chain_id,
            data.node_id,
            vault.batch_id,
            round,
            Some(&new_share_root),
        );
        let r_path = tagged_round_share_path(dir, vault.batch_id, &new_round_tag, round);
        // `P2-3` / `P2-5`: Write transcript-isolated CoW round files (`f.sync_all` per file) and
        // atomically switch the active set via the `batch-{id}.vault` rename + single `sync_dir`.
        write_encrypted_0600_opts(dir, &r_path, &key, &r_aad, &plain, false)?;
    }

    let hdr = ShardedBatchHeaderRepr {
        version: 4,
        node_id: vault.node_id,
        batch_id: vault.batch_id,
        start_round: vault.start_round,
        end_round: vault.end_round,
        share_root: ByteArray::new(new_share_root),
        verified_batch_pk_root: verified_meta.map(|(pk_root, _, _)| ByteArray::new(pk_root)),
        verified_transcript_root: verified_meta.map(|(_, tr_root, _)| ByteArray::new(tr_root)),
        verified_params_digest: verified_meta.map(|(_, _, p_dig)| ByteArray::new(p_dig)),
        signed: preserve_signed,
        signed_manifest_digest,
        check_challenge,
        round_tag: Some(ByteArray::new(new_round_tag)),
        first_live_round,
    };
    if repair_root_only {
        validate_round_files(chain_id, dir, data, &hdr)?;
    }
    write_batch_header(chain_id, dir, data, &hdr)?;
    Ok(hdr)
}

enum LoadedBatchHeader {
    Sharded(ShardedBatchHeaderRepr),
    Legacy(Box<BeaconMemberBatchVault>),
}

impl LoadedBatchHeader {
    fn references(&self, target: PendingEraseTarget) -> bool {
        match self {
            Self::Sharded(header) => header.references(target),
            Self::Legacy(_) => matches!(target, PendingEraseTarget::BatchHeader { .. }),
        }
    }
}

fn load_batch_header(
    chain_id: &str,
    dir: &Path,
    data: &SignerVaultData,
    batch_id: u64,
) -> Result<LoadedBatchHeader, String> {
    let key = vault_key(chain_id, data, batch_id)?;
    let aad = vault_aad(chain_id, data.node_id, batch_id);
    let plain = read_decrypted_file(
        &vault_path(dir, batch_id),
        &key,
        &aad,
        &format!("no beacon share for batch {batch_id}"),
    )?;
    if let Ok(hdr) = cbor2::from_slice::<ShardedBatchHeaderRepr>(&plain) {
        if matches!(hdr.version, 2..=4) {
            if hdr.node_id != data.node_id
                || hdr.batch_id != batch_id
                || hdr.start_round >= hdr.end_round
                || hdr.end_round - hdr.start_round > BEACON_PKE_MAX_BATCH_ROUNDS
                || !(hdr.start_round..=hdr.end_round).contains(&hdr.live_start())
                || (hdr.version >= 4 && hdr.round_tag.is_none())
            {
                return Err("beacon vault belongs to another member or batch".into());
            }
            return Ok(LoadedBatchHeader::Sharded(hdr));
        }
    }
    let vault = BeaconMemberBatchVault::from_bytes(&plain)?;
    if vault.node_id != data.node_id || vault.batch_id != batch_id {
        return Err("beacon vault belongs to another member or batch".into());
    }
    Ok(LoadedBatchHeader::Legacy(Box::new(vault)))
}

fn parse_batch_artifact(file_name: &str) -> Option<(u64, PendingEraseTarget)> {
    let rest = file_name.strip_prefix("batch-")?;
    if let Some(id_str) = rest.strip_suffix(".vault") {
        let batch_id = id_str.parse::<u64>().ok()?;
        return Some((batch_id, PendingEraseTarget::BatchHeader { batch_id }));
    }
    if let Some((id_str, after_g)) = rest.split_once(".g") {
        let batch_id = id_str.parse::<u64>().ok()?;
        let (tag_hex, tail) = after_g.split_once(".r")?;
        let round_str = tail.strip_suffix(".share")?;
        let mut tag = [0u8; 8];
        if tag_hex.len() != 16 || hex::decode_to_slice(tag_hex, &mut tag).is_err() {
            return None;
        }
        let round = round_str.parse::<u64>().ok()?;
        return Some((
            batch_id,
            PendingEraseTarget::TaggedRoundShare {
                batch_id,
                round,
                round_tag: ByteArray::new(tag),
            },
        ));
    }
    let (id_str, tail) = rest.split_once(".r")?;
    let round_str = tail.strip_suffix(".share")?;
    let batch_id = id_str.parse::<u64>().ok()?;
    let round = round_str.parse::<u64>().ok()?;
    Some((batch_id, PendingEraseTarget::RoundShare { batch_id, round }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BeaconReceiptRoots {
    pub share: [u8; 32],
    pub transcript: [u8; 32],
    pub batch_pk: [u8; 32],
}

/// Publication and current-batch erasure are separate durability boundaries.
pub(crate) struct BeaconPublication {
    pub roots: BeaconReceiptRoots,
    pub cleanup: Result<(), String>,
    pub revealed: bool,
}

/// Streaming per-dealer acceptance session (`P1-4`, `P1-6`, `P1-7`), keeping each worker RPC frame
/// `< 4.5 MiB` (`4x` below `MAX_JOB = 18 MiB`) and peak dealer-proof verification RAM `O(1)`
/// even for large committees (`13-of-19`, `21-of-31`, `43-of-64`).
pub struct StagedBeaconAccept {
    params: BeaconBatchParams,
    params_digest: [u8; 32],
    active_batch_id: Option<u64>,
    verified_auth_pks: BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
    transcript_hasher: Sha3_256,
    contributions: BTreeMap<NodeId, Vec<ByteBuf>>,
    opened_shares: Vec<Zeroizing<Vec<u8>>>,
}

impl StagedBeaconAccept {
    pub fn batch_id(&self) -> u64 {
        self.params.batch_id
    }

    pub fn params(&self) -> &BeaconBatchParams {
        &self.params
    }

    pub fn active_batch_id(&self) -> Option<u64> {
        self.active_batch_id
    }

    pub fn verified_auth_pks(&self) -> &BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]> {
        &self.verified_auth_pks
    }

    pub fn begin(
        chain_id: &str,
        local_epoch: u64,
        params: BeaconBatchParams,
        active_batch_id: Option<u64>,
        verified_auth_pks: BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
    ) -> Result<Self, String> {
        params.validate()?;
        if params.epoch != local_epoch {
            return Err(format!(
                "beacon accept epoch mismatch: params={} local={local_epoch}",
                params.epoch
            ));
        }
        if !verified_auth_pks.keys().eq(params.members.iter()) {
            return Err("unauthenticated beacon committee auth_pks".into());
        }
        if active_batch_id.is_some_and(|aid| params.batch_id <= aid) {
            return Err(format!(
                "refusing to overwrite active or past beacon batch {} (active={:?})",
                params.batch_id, active_batch_id
            ));
        }
        let p_digest = params_digest(chain_id, &params)?;
        let params_raw = cbor2::to_canonical_vec(&params).map_err(|e| e.to_string())?;
        let mut transcript_hasher = Sha3_256::new();
        transcript_hasher.update(b"QTN-BEACON-DEALER-TRANSCRIPT-V2|");
        transcript_hasher.update((chain_id.len() as u32).to_be_bytes());
        transcript_hasher.update(chain_id.as_bytes());
        transcript_hasher.update((params_raw.len() as u32).to_be_bytes());
        transcript_hasher.update(&params_raw);
        let cap = params.members.len();
        Ok(Self {
            params,
            params_digest: p_digest,
            active_batch_id,
            verified_auth_pks,
            transcript_hasher,
            contributions: BTreeMap::new(),
            opened_shares: Vec::with_capacity(cap),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn accept_dealer(
        &mut self,
        chain_id: &str,
        data: &SignerVaultData,
        batch_id: u64,
        dealer: NodeId,
        sealed_share: &[u8],
        pk_contributions: Vec<ByteBuf>,
        dealer_proof: &BeaconDealerProof,
        dealer_signature: &[u8],
    ) -> Result<u32, String> {
        if batch_id != self.params.batch_id {
            return Err("mismatched beacon accept batch_id".into());
        }
        if data.epoch != self.params.epoch {
            return Err("worker epoch changed during beacon acceptance".into());
        }
        let expected_dealer = *self
            .params
            .members
            .get(self.opened_shares.len())
            .ok_or("unexpected extra beacon dealer")?;
        if dealer != expected_dealer {
            return Err(format!(
                "out-of-order beacon dealer: got {dealer}, expected {expected_dealer}"
            ));
        }
        let dealer_auth_pk = self
            .verified_auth_pks
            .get(&dealer)
            .ok_or("missing L1-authenticated dealer auth_pk")?;
        verify_dealer_contribution_signature(
            chain_id,
            &self.params_digest,
            dealer,
            &pk_contributions,
            dealer_proof,
            dealer_signature,
            dealer_auth_pk,
        )?;
        let combined = open_share(
            &data.kem_dk,
            &share_aad(&self.params_digest, dealer, data.node_id),
            sealed_share,
        )?;
        let pair_len = 2 * BEACON_PKE_VEC_PACKED_BYTES;
        let real_len = (self.params.count as usize) * pair_len;
        let mask_len = BEACON_DEALER_MASK_COUNT * pair_len;
        let pad_len = self.params.count as usize * qtn_core::beacon_pke::BEACON_BIND_BYTES;
        if combined.len() != real_len + mask_len + pad_len + qtn_core::beacon_pke::BEACON_BIND_BYTES
        {
            return Err("invalid opened beacon share length".into());
        }
        let (real_share, extra) = combined.split_at(real_len);
        let (mask_share, pads) = extra.split_at(mask_len);
        verify_beacon_dealer_share(
            chain_id,
            &self.params,
            data.node_id,
            real_share,
            mask_share,
            pads,
            &pk_contributions,
            dealer_proof,
        )
        .map_err(|e| format!("dealer {dealer} failed Feldman verification: {e}"))?;

        let proof_raw = cbor2::to_canonical_vec(dealer_proof).map_err(|e| e.to_string())?;
        self.transcript_hasher.update(dealer.to_be_bytes());
        self.transcript_hasher
            .update((pk_contributions.len() as u32).to_be_bytes());
        for pk in &pk_contributions {
            self.transcript_hasher
                .update((pk.len() as u32).to_be_bytes());
            self.transcript_hasher.update(pk.as_slice());
        }
        self.transcript_hasher
            .update((proof_raw.len() as u64).to_be_bytes());
        self.transcript_hasher.update(&proof_raw);

        self.contributions.insert(dealer, pk_contributions);
        let mut input = Zeroizing::new(Vec::with_capacity(real_len + pad_len));
        input.extend_from_slice(real_share);
        input.extend_from_slice(&pads[..pad_len]);
        self.opened_shares.push(input);
        Ok(self.opened_shares.len() as u32)
    }

    /// Persist or repair the member shares and return the roots of this verified stream.
    /// Repairing a revealed legacy batch retains its original scope and reveal floor.
    pub fn finish(
        self,
        chain_id: &str,
        data: &SignerVaultData,
        dir: &Path,
    ) -> Result<([u8; 32], [u8; 32]), String> {
        let publication = self.publish(chain_id, data, dir)?;
        publication.cleanup?;
        Ok((publication.roots.share, publication.roots.transcript))
    }

    pub(crate) fn publish(
        self,
        chain_id: &str,
        data: &SignerVaultData,
        dir: &Path,
    ) -> Result<BeaconPublication, String> {
        if self.opened_shares.len() != self.params.members.len() {
            return Err("beacon dealings incomplete".into());
        }
        let (_, verified_batch_pk_root, _) =
            assemble_beacon_round_pks(&self.params, &self.contributions)?;
        let verified_transcript_root: [u8; 32] = self.transcript_hasher.finalize().into();
        let bufs: Vec<&[u8]> = self.opened_shares.iter().map(|b| b.as_slice()).collect();
        let vault = BeaconMemberBatchVault::aggregate(&self.params, data.node_id, &bufs)?;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|e| format!("beacon vault dir: {e}"))?;
        let _lock = lock_vault_dir(dir)?;
        let header = persist_batch(
            chain_id,
            dir,
            data,
            &vault,
            Some((
                verified_batch_pk_root,
                verified_transcript_root,
                self.params_digest,
            )),
            None,
        )?;
        let cleanup = reconcile_batch_files(chain_id, dir, data, &header, self.active_batch_id)
            .and_then(|report| report.require_current_batch(header.batch_id));
        Ok(BeaconPublication {
            roots: BeaconReceiptRoots {
                share: vault.share_root(),
                transcript: verified_transcript_root,
                batch_pk: verified_batch_pk_root,
            },
            cleanup,
            revealed: header.first_live_round.is_some(),
        })
    }
}

/// Recovers `(share_root, verified_transcript_root)` from an already-persisted batch header on
/// disk when a worker reconnects after finishing disk persistence for `BeaconAcceptFinish`
/// (`P2-7`). Verifies `params_digest`, round bounds, completeness of all round share files, and
/// parent directory durability before returning.
pub fn recover_persisted_accept(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
) -> Result<([u8; 32], [u8; 32]), String> {
    recover_persisted_accept_at_head(chain_id, data, dir, params, None)
}

fn recover_persisted_accept_at_head(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    verified_active: Option<u64>,
) -> Result<([u8; 32], [u8; 32]), String> {
    let roots = recover_persisted_receipt(chain_id, data, dir, params, verified_active, None)?;
    Ok((roots.share, roots.transcript))
}

/// The worker supplies the active ID only after confirming it against a finalized head.
pub(crate) fn recover_persisted_receipt(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    verified_active: Option<u64>,
    expected: Option<BeaconReceiptRoots>,
) -> Result<BeaconReceiptRoots, String> {
    params.validate()?;
    if verified_active.is_some_and(|id| params.batch_id <= id) {
        return Err("beacon accept recovery requires a pending batch".into());
    }
    if params.epoch != data.epoch {
        return Err(format!(
            "beacon accept recovery epoch mismatch: params={} local={}",
            params.epoch, data.epoch
        ));
    }
    let _lock = lock_vault_dir(dir)?;
    let hdr = match load_batch_header(chain_id, dir, data, params.batch_id)? {
        LoadedBatchHeader::Sharded(hdr) => hdr,
        LoadedBatchHeader::Legacy(_) => {
            return Err("legacy beacon batch header cannot recover streamed acceptance".into());
        }
    };
    let expected_p_digest = params_digest(chain_id, params)?;
    let (Some(verified_pk_root), Some(verified_tr_root), Some(verified_p_dig)) = (
        hdr.verified_batch_pk_root,
        hdr.verified_transcript_root,
        hdr.verified_params_digest,
    ) else {
        return Err("beacon batch header lacks verified dealer commitment".into());
    };
    let expected_end = params
        .start_round
        .checked_add(params.count)
        .ok_or("beacon batch round overflow")?;
    if *verified_p_dig != expected_p_digest
        || hdr.start_round != params.start_round
        || hdr.end_round != expected_end
    {
        return Err("persisted beacon batch header differs from requested params".into());
    }
    if hdr.first_live_round.is_some() {
        return Err(
            "cannot recover a pending acceptance for an already-revealed beacon batch".into(),
        );
    }
    let roots = BeaconReceiptRoots {
        share: *hdr.share_root,
        transcript: *verified_tr_root,
        batch_pk: *verified_pk_root,
    };
    if expected.is_some_and(|published| published != roots) {
        return Err("persisted beacon batch differs from the published acceptance".into());
    }
    validate_round_files(chain_id, dir, data, &hdr)?;
    sync_dir(dir)?;
    reconcile_batch_files(chain_id, dir, data, &hdr, verified_active)?
        .require_current_batch(hdr.batch_id)?;
    Ok(roots)
}

/// Opens this member's shares from every dealer, verifies every dealer's `ML-DSA-65` signature
/// and zero-knowledge proof (`P1-3`, `P1-4`, `P1-6` — empty `dealer_outputs` or unauthenticated
/// signatures are strictly rejected), aggregates and persists per-round sharded shares together
/// with `(verified_batch_pk_root, verified_transcript_root)`, and returns `(share_root, verified_transcript_root)`.
#[allow(clippy::too_many_arguments)]
pub fn accept_verified(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    sealed: &BTreeMap<NodeId, ByteBuf>,
    dealer_outputs: &BTreeMap<NodeId, (Vec<ByteBuf>, BeaconDealerProof)>,
    dealer_signatures: &BTreeMap<NodeId, ByteBuf>,
    verified_auth_pks: &BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
    active_batch_id: Option<u64>,
) -> Result<([u8; 32], [u8; 32]), String> {
    params.validate()?;
    if !sealed.keys().eq(params.members.iter()) {
        return Err("beacon dealings incomplete".into());
    }
    if !dealer_outputs.keys().eq(params.members.iter())
        || !dealer_signatures.keys().eq(params.members.iter())
    {
        return Err("beacon dealer proofs incomplete".into());
    }
    let mut staged = StagedBeaconAccept::begin(
        chain_id,
        data.epoch,
        params.clone(),
        active_batch_id,
        verified_auth_pks.clone(),
    )?;
    for &dealer in &params.members {
        let (ref pk_contribs, ref proof) = dealer_outputs[&dealer];
        staged.accept_dealer(
            chain_id,
            data,
            params.batch_id,
            dealer,
            &sealed[&dealer],
            pk_contribs.clone(),
            proof,
            &dealer_signatures[&dealer],
        )?;
    }
    staged.finish(chain_id, data, dir)
}

/// Signs `manifest` ONLY if it matches the persisted verified `(params_digest, batch_pk_root,
/// dealer_transcript_root, share_root)` from `accept_verified` / `StagedBeaconAccept` (`P1-4`),
/// and marks `batch-{batch_id}.vault` as `signed = true` so no late conflicting `BeaconAcceptFinish`
/// can overwrite the signed batch (`P1-7`).
pub(crate) fn sign(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    images: &BTreeMap<NodeId, Vec<ByteBuf>>,
    manifest: &BeaconPkBatchManifest,
    receipts: &BTreeMap<NodeId, ByteBuf>,
    auth_pks: &BTreeMap<NodeId, [u8; qtn_core::ring::PK_BYTES]>,
) -> Result<ByteBuf, String> {
    if params.epoch != data.epoch || manifest.epoch != data.epoch {
        return Err("beacon sign epoch mismatch".into());
    }
    let _lock = lock_vault_dir(dir)?;
    let mut hdr = match load_batch_header(chain_id, dir, data, params.batch_id)? {
        LoadedBatchHeader::Sharded(hdr) => hdr,
        LoadedBatchHeader::Legacy(_) => {
            return Err("legacy beacon batch header lacks verified dealer commitment".into());
        }
    };
    let expected_p_digest = params_digest(chain_id, params)?;
    let (Some(verified_pk_root), Some(verified_tr_root), Some(verified_p_dig)) = (
        hdr.verified_batch_pk_root,
        hdr.verified_transcript_root,
        hdr.verified_params_digest,
    ) else {
        return Err("beacon batch header lacks verified dealer commitment".into());
    };
    if *verified_p_dig != expected_p_digest {
        return Err("beacon sign params differ from accepted dealing".into());
    }
    if manifest.member_share_roots.get(&data.node_id).map(|r| **r) != Some(*hdr.share_root) {
        return Err("manifest does not commit to this member's share".into());
    }
    let mut expected = beacon_batch_manifest_with_transcript(
        params,
        *verified_pk_root,
        manifest.member_share_roots.clone(),
        Some(*verified_tr_root),
    )?;
    expected.member_image_digests =
        qtn_core::beacon_pke::verify_beacon_member_images(params, images, &verified_pk_root)?;
    expected.member_checks.clone_from(&manifest.member_checks);
    if &expected != manifest {
        return Err("manifest does not match the verified dealt batch".into());
    }
    let digest = manifest.signing_digest(chain_id)?;
    if hdr.signed && hdr.signed_manifest_digest.as_deref() != Some(&digest) {
        return Err("conflicting or unpinned signed beacon manifest".into());
    }
    if hdr.first_live_round.is_some() {
        return Err("cannot sign an already revealed batch".into());
    }
    if load_pending_erasures(dir)?.is_some() {
        return Err("beacon cleanup still pending".into());
    }
    verify_acceptance_receipts(chain_id, params, manifest, receipts, auth_pks)?;
    let challenge = qtn_core::beacon_pke::beacon_binding_challenge(chain_id, manifest)?;
    if manifest.member_checks.is_empty() || hdr.check_challenge.as_deref() != Some(&challenge) {
        return Err("missing pinned beacon checks".into());
    }
    validate_round_files(chain_id, dir, data, &hdr)?;
    if !hdr.signed {
        hdr.signed = true;
        hdr.signed_manifest_digest = Some(digest.into());
        write_batch_header(chain_id, dir, data, &hdr)?;
    } else {
        // `P2-3`: If an earlier signing attempt succeeded at `rename` but failed at `sync_dir`,
        // ensure the directory entry for `signed = true` is durably persisted before releasing
        // the signature on retry.
        sync_dir(dir)?;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(data.auth_sk_seed.as_slice());
    sign_beacon_batch_manifest(chain_id, manifest, &seed)
}

fn read_round_file(
    chain: &str,
    dir: &Path,
    key: &[u8; 32],
    header: &ShardedBatchHeaderRepr,
    round: u64,
) -> Result<ShardedRoundShareRepr, String> {
    let path = header_round_share_path(dir, header.batch_id, header.round_tag.as_deref(), round);
    let aad = round_vault_aad_for(
        chain,
        header.node_id,
        header.batch_id,
        round,
        header.round_tag.is_some().then_some(&*header.share_root),
    );
    let plain = read_decrypted_file(
        &path,
        key,
        &aad,
        &format!("BEACON_SHARE_MISSING_ROUND: {round}"),
    )?;
    let share: ShardedRoundShareRepr =
        cbor2::from_slice(&plain).map_err(|e| format!("beacon round share corrupt: {e}"))?;
    if share.round != round {
        return Err("beacon round share mismatch".into());
    }
    Ok(share)
}

fn validate_round_files(
    chain: &str,
    dir: &Path,
    data: &SignerVaultData,
    header: &ShardedBatchHeaderRepr,
) -> Result<(), String> {
    let key = vault_key(chain, data, header.batch_id)?;
    for round in header.live_start()..header.end_round {
        let share = read_round_file(chain, dir, &key, header, round)?;
        verify_packed_round_share(
            header.node_id,
            header.batch_id,
            header.start_round,
            header.end_round,
            &header.share_root,
            round,
            &share.packed_se,
            &share.proof,
        )?;
    }
    Ok(())
}

/// Reveals this member's share of `round` (called only once L1 proves `round` frozen at
/// `latest_strong_beacon_round + 1 == round`), strictly erasing all finalized past round shares
/// `< round` (`P2-11`) while keeping `round` idempotently revealable until L1 advances past `round`.
pub fn reveal(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    batch_id: u64,
    round: u64,
    expected_root: &[u8; 32],
) -> Result<BeaconRevealShare, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(data.auth_sk_seed.as_slice());
    let _lock = lock_vault_dir(dir)?;
    match load_batch_header(chain_id, dir, data, batch_id)? {
        LoadedBatchHeader::Sharded(mut hdr) => {
            if *hdr.share_root != *expected_root {
                return Err("local beacon share differs from finalized commitment".into());
            }
            if round < hdr.live_start() || round >= hdr.end_round {
                return Err(format!("BEACON_SHARE_MISSING_ROUND: {round}"));
            }
            if hdr.first_live_round != Some(round) {
                hdr.first_live_round = Some(round);
                write_batch_header(chain_id, dir, data, &hdr)
                    .map_err(|e| format!("BEACON_SHARE_ERASURE_FAILED: {e}"))?;
            } else {
                // A previous rename can be visible even when syncing its directory failed.
                sync_dir(dir).map_err(|e| format!("BEACON_SHARE_ERASURE_FAILED: {e}"))?;
            }
            reconcile_batch_files(chain_id, dir, data, &hdr, Some(batch_id))?
                .require_current_batch(batch_id)?;
            let key = vault_key(chain_id, data, batch_id)?;
            let repr = read_round_file(chain_id, dir, &key, &hdr, round)?;
            verify_and_sign_packed_round_reveal(
                chain_id,
                hdr.node_id,
                hdr.batch_id,
                hdr.start_round,
                hdr.end_round,
                &hdr.share_root,
                round,
                &repr.packed_se,
                repr.proof.clone(),
                &seed,
            )
        }
        LoadedBatchHeader::Legacy(mut vault) => {
            if vault.share_root() != *expected_root {
                return Err("local beacon share differs from finalized commitment".into());
            }
            let share = vault.reveal_round(chain_id, round, &seed)?;
            for past in vault.start_round..round {
                vault.discard_round(past);
            }
            let hdr = persist_batch(chain_id, dir, data, &vault, None, Some(round))?;
            reconcile_batch_files(chain_id, dir, data, &hdr, Some(batch_id))?
                .require_current_batch(batch_id)?;
            Ok(share)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use fips203::traits::KeyGen as _;

    /// Two real dealer messages, replayable verbatim into fresh verifier sessions.
    pub(crate) fn verified_test_dealing<'a>(
        chain: &'a str,
        member: &'a SignerVaultData,
    ) -> impl Fn() -> StagedBeaconAccept + 'a {
        let peer =
            SignerVaultData::generate_fresh_vetkd(2, 1, Zeroizing::new(vec![]), BTreeMap::new());
        let params = BeaconBatchParams {
            batch_id: 9,
            epoch: 1,
            start_round: 10,
            count: 3,
            threshold: 2,
            members: vec![1, 2],
        };
        let (a1, k1) = identity(member).unwrap();
        let (a2, k2) = identity(&peer).unwrap();
        let recipients = BTreeMap::from([(1, k1), (2, k2)]);
        let keys = BTreeMap::from([(1, *a1), (2, *a2)]);
        let deals = [
            deal(chain, member, &params, &recipients).unwrap(),
            deal(chain, &peer, &params, &recipients).unwrap(),
        ];
        move || {
            let mut session =
                StagedBeaconAccept::begin(chain, 1, params.clone(), None, keys.clone()).unwrap();
            for (&dealer, (pks, proof, sig, sealed)) in params.members.iter().zip(&deals) {
                session
                    .accept_dealer(
                        chain,
                        member,
                        params.batch_id,
                        dealer,
                        &sealed[&1],
                        pks.clone(),
                        proof,
                        sig,
                    )
                    .unwrap();
            }
            session
        }
    }

    #[test]
    fn legacy_first_reveal_repairs_live_shards_from_verified_dealing() {
        let chain = "legacy-reveal-repair";
        let dir =
            std::env::temp_dir().join(format!("qtn-beacon-old-repair-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let member =
            SignerVaultData::generate_fresh_vetkd(1, 1, Zeroizing::new(vec![]), BTreeMap::new());
        let dealing = verified_test_dealing(chain, &member);
        let stream = dealing();
        let params = stream.params().clone();
        let shares: Vec<_> = stream.opened_shares.iter().map(|s| s.as_slice()).collect();
        let vault = BeaconMemberBatchVault::aggregate(&params, 1, &shares).unwrap();
        let root = vault.share_root();
        let id = params.batch_id;
        write_encrypted_0600(
            &dir,
            &vault_path(&dir, id),
            &vault_key(chain, &member, id).unwrap(),
            &vault_aad(chain, 1, id),
            &vault.to_bytes().unwrap(),
        )
        .unwrap();
        reveal(chain, &member, &dir, id, 10, &root).unwrap();
        let file = |round| tagged_round_share_path(&dir, id, &round_share_tag(&root), round);
        std::fs::remove_file(file(11)).unwrap();
        std::fs::write(file(12), b"incomplete shard").unwrap();
        assert_eq!(stream.finish(chain, &member, &dir).unwrap().0, root);
        let LoadedBatchHeader::Sharded(header) =
            load_batch_header(chain, &dir, &member, id).unwrap()
        else {
            panic!("missing migrated header");
        };
        validate_round_files(chain, &dir, &member, &header).unwrap();
        assert_eq!(header.first_live_round, Some(10));
        assert!(
            !header.signed
                && header.verified_batch_pk_root.is_none()
                && header.verified_transcript_root.is_none()
                && header.verified_params_digest.is_none()
        );
        assert!(recover_persisted_accept(chain, &member, &dir, &params).is_err());
        reveal(chain, &member, &dir, id, 11, &root).unwrap();
        std::fs::remove_file(file(12)).unwrap();
        dealing().finish(chain, &member, &dir).unwrap();
        assert!(!file(10).exists());
        assert!(reveal(chain, &member, &dir, id, 10, &root).is_err());
        reveal(chain, &member, &dir, id, 12, &root).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn storage_batch(
        id: u64,
        start_round: u64,
        count: u64,
        transcript: u8,
    ) -> (
        BeaconBatchParams,
        BeaconMemberBatchVault,
        ([u8; 32], [u8; 32], [u8; 32]),
    ) {
        let params = BeaconBatchParams {
            batch_id: id,
            epoch: 1,
            start_round,
            count,
            threshold: 2,
            members: vec![1, 2, 3],
        };
        let (manifest, _, mut shares) = qtn_core::beacon_pke::run_beacon_batch_keygen(
            "file-test",
            id,
            1,
            start_round,
            count,
            2,
            &params.members,
            &mut qtn_core::ring::os_seeded_rng(),
        )
        .unwrap();
        let digest = params_digest("file-test", &params).unwrap();
        (
            params,
            shares.remove(&1).unwrap(),
            (*manifest.batch_pk_root, [transcript; 32], digest),
        )
    }

    #[test]
    fn first_reveal_pins_unsigned_batch_through_directory_retry_and_share_repair() {
        let chain = "file-test";
        let dir =
            std::env::temp_dir().join(format!("qtn-beacon-first-reveal-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let member = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(Vec::new()),
            BTreeMap::new(),
        );
        let (params, batch, meta) = storage_batch(8, 10, 1, 1);
        let (_, late, late_meta) = storage_batch(8, 10, 1, 2);
        store_vault(chain, &dir, &member, &batch, Some(meta), None).unwrap();
        // The first rename is visible. A retry must establish its directory barrier
        // before returning the share, even when there are no earlier rounds to unlink.
        for _ in 0..2 {
            FAIL_SYNC_AFTER.set(Some(0));
            let err = reveal(chain, &member, &dir, 8, 10, &batch.share_root()).unwrap_err();
            assert!(err.contains("injected test failure"), "{err}");
        }
        reveal(chain, &member, &dir, 8, 10, &batch.share_root()).unwrap();
        let file = tagged_round_share_path(&dir, 8, &round_share_tag(&batch.share_root()), 10);
        std::fs::remove_file(file).unwrap();
        store_vault(chain, &dir, &member, &batch, Some(meta), None).unwrap();
        let LoadedBatchHeader::Sharded(header) =
            load_batch_header(chain, &dir, &member, 8).unwrap()
        else {
            panic!("expected a sharded batch");
        };
        assert!(!header.signed);
        assert_eq!(header.first_live_round, Some(10));
        assert!(recover_persisted_accept(chain, &member, &dir, &params).is_err());
        let err = store_vault(chain, &dir, &member, &late, Some(late_meta), None).unwrap_err();
        assert!(err.contains("already-revealed"), "{err}");
        reveal(chain, &member, &dir, 8, 10, &batch.share_root()).unwrap();

        // The original single-file format takes the same durable transition on its first reveal.
        let (_, legacy, _) = storage_batch(9, 20, 2, 1);
        let (_, late, late_meta) = storage_batch(9, 20, 2, 2);
        write_encrypted_0600(
            &dir,
            &vault_path(&dir, 9),
            &vault_key(chain, &member, 9).unwrap(),
            &vault_aad(chain, member.node_id, 9),
            &legacy.to_bytes().unwrap(),
        )
        .unwrap();
        reveal(chain, &member, &dir, 9, 20, &legacy.share_root()).unwrap();
        assert!(
            store_vault(chain, &dir, &member, &late, Some(late_meta), None)
                .unwrap_err()
                .contains("already-revealed")
        );
        reveal(chain, &member, &dir, 9, 21, &legacy.share_root()).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn beacon_file_recovery_defers_unreadable_header_and_keeps_retirement_floor() {
        let chain = "file-test";
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-floor-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let member = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(Vec::new()),
            BTreeMap::new(),
        );
        let (params, a, ma) = storage_batch(8, 10, 3, 1);
        let (_, b, mb) = storage_batch(8, 10, 3, 2);
        let (_, c, mc) = storage_batch(9, 10, 3, 3);
        let r10 = tagged_round_share_path(&dir, 8, &round_share_tag(&a.share_root()), 10);
        let held = dir.join("held");
        store_vault(chain, &dir, &member, &a, Some(ma), None).unwrap();
        std::fs::rename(&r10, &held).unwrap();
        std::fs::create_dir(&r10).unwrap();
        assert!(store_vault(chain, &dir, &member, &b, Some(mb), None).is_err());
        assert!(pending_erase_path(&dir).is_file());
        std::fs::remove_dir(&r10).unwrap();
        std::fs::rename(&held, &r10).unwrap();

        // A is published again before its old deletion intent can be retired.
        FAIL_SYNC_AFTER.set(Some(0));
        assert!(store_vault(chain, &dir, &member, &a, Some(ma), None).is_err());
        let header = vault_path(&dir, 8);
        std::fs::rename(&header, &held).unwrap();
        std::fs::create_dir(&header).unwrap();
        store_vault(chain, &dir, &member, &c, Some(mc), Some(8)).unwrap();
        assert!(r10.is_file() && pending_erase_path(&dir).is_file());
        std::fs::remove_dir(&header).unwrap();
        std::fs::rename(&held, &header).unwrap();
        assert_eq!(
            recover_persisted_accept(chain, &member, &dir, &params)
                .unwrap()
                .0,
            a.share_root()
        );
        reveal(chain, &member, &dir, 8, 10, &a.share_root()).unwrap();

        // A finalized past-round deletion must survive work on another retained batch.
        std::fs::rename(&r10, &held).unwrap();
        std::fs::create_dir(&r10).unwrap();
        assert!(reveal(chain, &member, &dir, 8, 11, &a.share_root()).is_err());
        std::fs::remove_dir(&r10).unwrap();
        std::fs::rename(&held, &r10).unwrap();
        store_vault(chain, &dir, &member, &c, Some(mc), Some(8)).unwrap();
        assert!(!r10.exists() && !pending_erase_path(&dir).exists());
        store_vault(chain, &dir, &member, &a, Some(ma), None).unwrap();
        assert!(!r10.exists());
        assert!(reveal(chain, &member, &dir, 8, 10, &a.share_root()).is_err());
        reveal(chain, &member, &dir, 8, 11, &a.share_root()).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn beacon_file_reconnect_validates_every_round_and_removes_old_generation() {
        let chain = "file-test";
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-reconnect-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let member = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(Vec::new()),
            BTreeMap::new(),
        );
        let (_, a, ma) = storage_batch(8, 10, 3, 1);
        let (params, b, mb) = storage_batch(8, 10, 3, 2);
        let (_, retired, retired_meta) = storage_batch(6, 10, 3, 3);
        let (_, active, active_meta) = storage_batch(7, 10, 3, 4);
        store_vault(chain, &dir, &member, &retired, Some(retired_meta), None).unwrap();
        store_vault(chain, &dir, &member, &active, Some(active_meta), None).unwrap();
        store_vault(chain, &dir, &member, &a, Some(ma), None).unwrap();
        FAIL_SYNC_AFTER.set(Some(0));
        assert!(store_vault(chain, &dir, &member, &b, Some(mb), Some(7)).is_err());
        let old = tagged_round_share_path(&dir, 8, &round_share_tag(&a.share_root()), 10);
        assert!(old.exists() && vault_path(&dir, 6).exists());
        assert_eq!(
            recover_persisted_accept_at_head(chain, &member, &dir, &params, Some(7)).unwrap(),
            (b.share_root(), mb.1)
        );
        assert!(!old.exists() && !vault_path(&dir, 6).exists());
        reveal(chain, &member, &dir, 7, 10, &active.share_root()).unwrap();
        let last = tagged_round_share_path(&dir, 8, &round_share_tag(&b.share_root()), 12);
        std::fs::write(&last, []).unwrap();
        assert!(recover_persisted_accept(chain, &member, &dir, &params).is_err());
        // A well-formed, authenticated file must also match the header's share commitment.
        let (_, packed, proof) = a.export_packed_rounds().unwrap().pop().unwrap();
        let repr = ShardedRoundShareRepr {
            round: 12,
            packed_se: ByteBuf::from(packed.to_vec()),
            proof,
        };
        let raw = Zeroizing::new(cbor2::to_canonical_vec(&repr).unwrap());
        write_encrypted_0600(
            &dir,
            &last,
            &vault_key(chain, &member, 8).unwrap(),
            &round_vault_aad_for(chain, 1, 8, 12, Some(&b.share_root())),
            &raw,
        )
        .unwrap();
        assert!(recover_persisted_accept(chain, &member, &dir, &params)
            .unwrap_err()
            .contains("COMMITMENT_MISMATCH"));
        store_vault(chain, &dir, &member, &b, Some(mb), None).unwrap();
        assert!(recover_persisted_accept(chain, &member, &dir, &params).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sealed_share_roundtrip_and_binding() {
        let (ek, dk) = kem::KG::keygen_from_seed([7u8; 32], [9u8; 32]);
        let digest = [3u8; 32];
        let aad = share_aad(&digest, 1, 2);
        let sealed = seal_share(&ek.into_bytes(), &aad, b"share bytes").unwrap();
        let dk = dk.into_bytes();
        assert_eq!(
            open_share(&dk, &aad, &sealed).unwrap().as_slice(),
            b"share bytes"
        );
        // A share sealed for (dealer 1 -> member 2) does not open as (dealer 3 -> member 2).
        assert!(open_share(&dk, &share_aad(&digest, 3, 2), &sealed).is_err());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open_share(&dk, &aad, &tampered).is_err());
    }

    #[test]
    fn accept_binds_verified_transcript_on_sign_enforces_strict_erasure_and_kem_dk_rotation() {
        use qtn_core::committee::ThresholdKeySlot;

        let chain_id = "qtn-signer-beacon-vault-test";
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-vault-test-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        let make_member = |node_id: NodeId, seed_byte: u8| {
            let (ek, dk) = kem::KG::keygen_from_seed([seed_byte; 32], [seed_byte + 1; 32]);
            SignerVaultData {
                node_id,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                auth_sk_seed: ByteArray::new([seed_byte + 2; 32]),
                kem_ek: ByteBuf::from(ek.into_bytes().to_vec()),
                kem_dk: ByteBuf::from(dk.into_bytes().to_vec()),
                share_coeffs: Vec::new(),
                blind_coeffs: Vec::new(),
                share_salt: ByteArray::new([0u8; 32]),
                pairwise_seeds: BTreeMap::new(),
                offline: None,
                vetkd_mp12_payload: None,
            }
        };
        let mut m1 = make_member(1, 0x11);
        let m2 = make_member(2, 0x22);
        let recipients = BTreeMap::from([(1, m1.kem_ek.clone()), (2, m2.kem_ek.clone())]);
        let verified_auth_pks = BTreeMap::from([
            (
                1,
                *MlDsa65PrivateKey::from_seed_bytes(*m1.auth_sk_seed).raw_pk_bytes(),
            ),
            (
                2,
                *MlDsa65PrivateKey::from_seed_bytes(*m2.auth_sk_seed).raw_pk_bytes(),
            ),
        ]);

        let deal_for_m1 = |batch_id: u64, start_round: u64| {
            let params = BeaconBatchParams {
                batch_id,
                epoch: 1,
                start_round,
                count: 2,
                threshold: 2,
                members: vec![1, 2],
            };
            let (pk1, prf1, sig1, s1) = deal(chain_id, &m1, &params, &recipients).unwrap();
            let (pk2, prf2, sig2, s2) = deal(chain_id, &m2, &params, &recipients).unwrap();
            let sealed_m1 = BTreeMap::from([(1, s1[&1].clone()), (2, s2[&1].clone())]);
            let sealed_m2 = BTreeMap::from([(1, s1[&2].clone()), (2, s2[&2].clone())]);
            let outputs = BTreeMap::from([(1, (pk1, prf1)), (2, (pk2, prf2))]);
            let sigs = BTreeMap::from([(1, sig1), (2, sig2)]);
            (params, sealed_m1, sealed_m2, outputs, sigs)
        };

        // `P1-6`: Wrong epoch MUST be rejected by `deal` and `accept_verified`!
        let mut wrong_epoch_params = BeaconBatchParams {
            batch_id: 1,
            epoch: 2,
            start_round: 1,
            count: 2,
            threshold: 2,
            members: vec![1, 2],
        };
        assert!(deal(chain_id, &m1, &wrong_epoch_params, &recipients)
            .unwrap_err()
            .contains("epoch mismatch"));
        wrong_epoch_params.epoch = 1;

        // 0. `P1-4` & `P1-6`: Empty `dealer_outputs` or forged `dealer_signatures` MUST be rejected!
        let (p1, s1_m1, s1_m2, o1, sigs1) = deal_for_m1(1, 1);
        assert!(
            accept_verified(
                chain_id,
                &m1,
                &dir,
                &p1,
                &s1_m1,
                &BTreeMap::new(),
                &sigs1,
                &verified_auth_pks,
                None,
            )
            .unwrap_err()
            .contains("beacon dealer proofs incomplete")
        );
        let mut forged_sigs = sigs1.clone();
        forged_sigs.get_mut(&2).unwrap().as_mut_slice()[0] ^= 0x01;
        assert!(
            accept_verified(
                chain_id,
                &m1,
                &dir,
                &p1,
                &s1_m1,
                &o1,
                &forged_sigs,
                &verified_auth_pks,
                None,
            )
            .unwrap_err()
            .contains("signature verification failed")
        );

        // 1. Accept batch 1 (cold start, no active batch yet); check 0600 permissions & sign binding.
        let (root1, tr1) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p1,
            &s1_m1,
            &o1,
            &sigs1,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        let dir2 = dir.join("m2");
        let (root1_m2, tr1_m2) = accept_verified(
            chain_id,
            &m2,
            &dir2,
            &p1,
            &s1_m2,
            &o1,
            &sigs1,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        assert_eq!(tr1, tr1_m2);
        let contribs1: BTreeMap<NodeId, Vec<ByteBuf>> =
            o1.iter().map(|(&id, (pks, _))| (id, pks.clone())).collect();
        let (_, pk_root1, _) = assemble_beacon_round_pks(&p1, &contribs1).unwrap();
        let roots_map = BTreeMap::from([(1, ByteArray::new(root1)), (2, ByteArray::new(root1_m2))]);
        let mut good_manifest =
            beacon_batch_manifest_with_transcript(&p1, pk_root1, roots_map.clone(), Some(tr1))
                .unwrap();
        let receipt = |data, share, path: &Path| {
            sign_acceptance(
                chain_id,
                &p1,
                data,
                BeaconReceiptRoots {
                    share,
                    transcript: tr1,
                    batch_pk: pk_root1,
                },
                path,
            )
            .unwrap()
        };
        let (sig1, imgs1) = receipt(&m1, root1, &dir);
        let (sig2, imgs2) = receipt(&m2, root1_m2, &dir2);
        let mut receipts = BTreeMap::from([(1, sig1), (2, sig2)]);
        let images = BTreeMap::from([(1, imgs1), (2, imgs2)]);
        good_manifest.member_image_digests =
            qtn_core::beacon_pke::verify_beacon_member_images(&p1, &images, &pk_root1).unwrap();

        let mut rows = BTreeMap::new();
        let mut sigs = BTreeMap::new();
        for (id, data, path) in [(1, &m1, &dir), (2, &m2, &dir2)] {
            let (row, sig) = bind_member(
                chain_id,
                data,
                path,
                &p1,
                &good_manifest,
                &receipts,
                &verified_auth_pks,
            )
            .unwrap();
            rows.insert(id, row);
            sigs.insert(id, sig);
        }
        for (&id, sig) in &sigs {
            receipts.get_mut(&id).unwrap().extend_from_slice(sig);
        }
        good_manifest.member_checks = rows;
        let mut changed_receipt = receipts.clone();
        changed_receipt.get_mut(&2).unwrap()[qtn_core::ring::SIG_BYTES] ^= 1;
        assert_eq!(
            verify_acceptance_receipts(chain_id, &p1, &good_manifest, &changed_receipt, &verified_auth_pks)
                .unwrap_err(),
            "invalid beacon check receipt from member 2"
        );
        let sign_manifest = |contributions: &_, manifest: &_| {
            sign(
                chain_id,
                &m1,
                &dir,
                &p1,
                contributions,
                manifest,
                &receipts,
                &verified_auth_pks,
            )
        };
        let mut conflict = good_manifest.clone();
        conflict.member_share_roots.insert(2, [0xAB; 32].into());
        assert!(sign_manifest(&images, &conflict)
            .unwrap_err()
            .contains("invalid beacon acceptance"));
        sign_manifest(&images, &good_manifest).unwrap();
        assert!(sign_manifest(&images, &conflict)
            .unwrap_err()
            .contains("conflicting"));
        let syncs = SYNC_DIR_TEST_CALLS.get();
        sign_manifest(&images, &good_manifest).unwrap();
        assert!(SYNC_DIR_TEST_CALLS.get() > syncs);
        // `P1-4`: Swapping `batch_pk_root`, `dealer_transcript_root`, or `contributions` at `sign`
        // MUST be rejected against the persisted verified batch header!
        let mut wrong_tr_manifest = good_manifest.clone();
        wrong_tr_manifest.dealer_transcript_root = Some(ByteArray::new([0xAA; 32]));
        assert!(sign_manifest(&images, &wrong_tr_manifest).is_err());

        let mut wrong_pk_manifest = good_manifest.clone();
        wrong_pk_manifest.batch_pk_root = ByteArray::new([0xBB; 32]);
        assert!(sign_manifest(&images, &wrong_pk_manifest).is_err());

        let (_, s_alt_m1, _, o_alt, sigs_alt) = deal_for_m1(1, 1);
        let alt_contribs: BTreeMap<NodeId, Vec<ByteBuf>> = o_alt
            .iter()
            .map(|(&id, (pks, _))| (id, pks.clone()))
            .collect();
        assert!(sign_manifest(&alt_contribs, &good_manifest)
            .unwrap_err()
            .contains("beacon share images differ from accepted public keys"));

        // `P1-7`: Once `sign` has signed batch 1, a delayed/conflicting `accept_verified` for
        // `batch_id = 1` with a different dealing MUST be refused without clobbering `batch-1.vault`!
        assert!(
            accept_verified(
                chain_id,
                &m1,
                &dir,
                &p1,
                &s_alt_m1,
                &o_alt,
                &sigs_alt,
                &verified_auth_pks,
                None,
            )
            .unwrap_err()
            .contains("refusing to overwrite already-signed beacon batch")
        );

        let v1_path = vault_path(&dir, 1);
        let r1_1_path = tagged_round_share_path(&dir, 1, &round_share_tag(&root1), 1);
        let r1_2_path = tagged_round_share_path(&dir, 1, &round_share_tag(&root1), 2);
        assert!(v1_path.is_file());
        assert!(r1_1_path.is_file());
        assert!(r1_2_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&v1_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "beacon share vault must be chmod 0600");
            let rmode = std::fs::metadata(&r1_1_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(rmode, 0o600, "per-round beacon share file must be chmod 0600");
        }
        assert!(reveal(chain_id, &m1, &dir, 1, 1, &[0; 32]).is_err());
        reveal(chain_id, &m1, &dir, 1, 1, &root1).unwrap();
        // Revealing round 1 again (e.g. crash retry before L1 finalizes round 1) remains idempotent!
        reveal(chain_id, &m1, &dir, 1, 1, &root1).unwrap();

        // 2. Refuse to overwrite active batch 1.
        assert!(
            accept_verified(
                chain_id,
                &m1,
                &dir,
                &p1,
                &s1_m1,
                &o1,
                &sigs1,
                &verified_auth_pks,
                Some(1),
            )
            .unwrap_err()
            .contains("refusing to overwrite active or past beacon batch")
        );

        // 3. Accept batch 3 while batch 1 is STILL active on-chain (e.g. batch 2 skipped):
        //    batch-1.vault MUST NOT be deleted, and revealing round 2 physically erases round 1!
        let (p3, s3_m1, _, o3, sigs3) = deal_for_m1(3, 3);
        let (root3, _) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p3,
            &s3_m1,
            &o3,
            &sigs3,
            &verified_auth_pks,
            Some(1),
        )
        .unwrap();
        assert!(
            v1_path.is_file(),
            "active on-chain batch-1.vault must be preserved when accepting batch 3"
        );

        // `P2-2`: A corrupt `pending-erase.cbor` MUST fail explicitly rather than silently dropping
        // erasure retries!
        std::fs::write(pending_erase_path(&dir), b"corrupt-cbor").unwrap();
        assert!(reveal(chain_id, &m1, &dir, 1, 2, &root1)
            .unwrap_err()
            .contains("BEACON_PENDING_ERASURE_CORRUPT"));
        std::fs::remove_file(pending_erase_path(&dir)).unwrap();

        // `P2-11`: If `dir` is read-only so unlinking round 1 fails, `reveal` MUST fail
        // instead of silently returning round 2's share, and succeed once permissions are restored!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let err = reveal(chain_id, &m1, &dir, 1, 2, &root1).unwrap_err();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                err.contains("BEACON_SHARE_ERASURE_FAILED"),
                "expected strict erasure error on read-only dir, got: {err}"
            );
            assert!(
                r1_1_path.exists(),
                "round 1 share still present before retry"
            );
        }

        reveal(chain_id, &m1, &dir, 1, 2, &root1).unwrap();
        assert!(
            !r1_1_path.exists(),
            "revealing round 2 must physically erase finalized past round 1"
        );
        assert!(r1_2_path.is_file());

        // `P2-2` & `P2-5`: Inject a `sync_dir` failure right after unlinking past round 3 share —
        // attempt 1 MUST fail, and retry (when round 3 is already `NotFound`!) MUST still invoke
        // `sync_dir(dir)` once before succeeding!
        let r3_3_path = tagged_round_share_path(&dir, 3, &round_share_tag(&root3), 3);
        {
            assert!(!pending_erase_path(&dir).exists());
            assert!(r3_3_path.is_file());
            // Persist the reveal floor and publish the WAL, then fail the post-unlink barrier.
            FAIL_SYNC_AFTER.set(Some(2));
            let sync_fail_err = reveal(chain_id, &m1, &dir, 3, 4, &root3).unwrap_err();
            assert!(
                sync_fail_err.contains("injected test failure"),
                "expected injected sync_dir failure, got: {sync_fail_err}"
            );
            assert!(
                !r3_3_path.exists(),
                "round 3 file already unlinked before sync_dir failed"
            );
            let syncs_before_retry = SYNC_DIR_TEST_CALLS.get();
            reveal(chain_id, &m1, &dir, 3, 4, &root3).unwrap();
            let syncs_after_retry = SYNC_DIR_TEST_CALLS.get();
            assert!(
                syncs_after_retry > syncs_before_retry,
                "P2-5: retry after sync_dir failure must still fsync parent dir even when files are NotFound (before={syncs_before_retry}, after={syncs_after_retry})"
            );
            assert!(!pending_erase_path(&dir).exists());
        }

        assert!(sign_manifest(&images, &good_manifest).is_err());

        // The finalized reveal already removed the entire superseded batch.
        assert!(!vault_path(&dir, 1).exists());
        assert!(!r1_2_path.exists());
        // The next batch writes the header with one directory sync and no further pruning.
        let (p4, s4_m1, _, o4, sigs4) = deal_for_m1(4, 5);
        let syncs_before_b4 = SYNC_DIR_TEST_CALLS.get();
        let (root4, _) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4,
            &s4_m1,
            &o4,
            &sigs4,
            &verified_auth_pks,
            Some(3),
        )
        .unwrap();
        let syncs_after_b4 = SYNC_DIR_TEST_CALLS.get();
        assert!(
            syncs_after_b4 - syncs_before_b4 == 1,
            "expected only the header sync after the reveal already pruned batch 1, got {}",
            syncs_after_b4 - syncs_before_b4
        );
        let r4_5_path = tagged_round_share_path(&dir, 4, &round_share_tag(&root4), 5);
        // Idempotent retry of batch 4 with identical transcript skips rewriting round files.
        let r5_mtime_before = std::fs::metadata(&r4_5_path)
            .unwrap()
            .modified()
            .unwrap();
        let syncs_before_idem = SYNC_DIR_TEST_CALLS.get();
        let (root4_idem, _) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4,
            &s4_m1,
            &o4,
            &sigs4,
            &verified_auth_pks,
            Some(3),
        )
        .unwrap();
        let syncs_after_idem = SYNC_DIR_TEST_CALLS.get();
        assert_eq!(root4_idem, root4);
        assert_eq!(
            std::fs::metadata(&r4_5_path)
                .unwrap()
                .modified()
                .unwrap(),
            r5_mtime_before,
            "P2-5: idempotent accept_verified must not rewrite identical round files"
        );
        assert_eq!(
            syncs_after_idem - syncs_before_idem,
            1,
            "P2-5: idempotent accept_verified must still call sync_dir once"
        );
        assert!(!v1_path.exists(), "superseded batch-1.vault should now be pruned");
        assert!(
            !r1_2_path.exists(),
            "superseded batch-1 round share files should now be pruned"
        );
        assert!(vault_path(&dir, 3).is_file());
        assert!(vault_path(&dir, 4).is_file());

        // 4a. `P2-3`: Copy-on-write isolation — simulate a conflicting unsigned candidate B
        //     partially writing round 5 under a different tag before aborting; retrying A AND
        //     revealing A's rounds MUST succeed cleanly without mixing transcripts!
        {
            let (p4_b, s4_b_m1, _, o4_b, sigs4_b) = deal_for_m1(4, 5);
            let rogue_tag = [0xEEu8; 8];
            let rogue_r5 = tagged_round_share_path(&dir, 4, &rogue_tag, 5);
            std::fs::write(&rogue_r5, b"partial-candidate-b-round-5").unwrap();
            let (root4_retry, _) = accept_verified(
                chain_id,
                &m1,
                &dir,
                &p4,
                &s4_m1,
                &o4,
                &sigs4,
                &verified_auth_pks,
                Some(3),
            )
            .unwrap();
            assert_eq!(root4_retry, root4);
            assert_eq!(recover_persisted_accept(chain_id, &m1, &dir, &p4).unwrap().0, root4);
            let (root4_b, _) = accept_verified(
                chain_id,
                &m1,
                &dir,
                &p4_b,
                &s4_b_m1,
                &o4_b,
                &sigs4_b,
                &verified_auth_pks,
                Some(3),
            )
            .unwrap();
            assert_ne!(root4_b, root4);
            assert!(
                !r4_5_path.exists(),
                "P2-3: replacing unsigned batch 4 with candidate B must unlink candidate A's tagged round files"
            );
            assert_eq!(recover_persisted_accept(chain_id, &m1, &dir, &p4_b).unwrap().0, root4_b);
            let _ = std::fs::remove_file(&rogue_r5);
            let (root4_restored, _) = accept_verified(
                chain_id,
                &m1,
                &dir,
                &p4,
                &s4_m1,
                &o4,
                &sigs4,
                &verified_auth_pks,
                Some(3),
            )
            .unwrap();
            assert_eq!(root4_restored, root4);
            // This streamed request was admitted against batch 3 before batch 4's first reveal.
            let mut late = StagedBeaconAccept::begin(
                chain_id, m1.epoch, p4_b.clone(), Some(3), verified_auth_pks.clone(),
            )
            .unwrap();
            for &dealer in &p4_b.members {
                let (keys, proof) = &o4_b[&dealer];
                late.accept_dealer(
                    chain_id, &m1, 4, dealer, &s4_b_m1[&dealer], keys.clone(), proof,
                    &sigs4_b[&dealer],
                )
                .unwrap();
            }
            reveal(chain_id, &m1, &dir, 4, 5, &root4).unwrap();
            let error = late.finish(chain_id, &m1, &dir).unwrap_err();
            assert!(error.contains("already-revealed"), "{error}");
            reveal(chain_id, &m1, &dir, 4, 5, &root4).unwrap();
        }

        // 4b. `P2-4`: A corrupt/unreadable existing vault header MUST fail closed instead of being
        //     silently skipped and overwritten!
        let saved_v4 = std::fs::read(vault_path(&dir, 4)).unwrap();
        std::fs::write(vault_path(&dir, 4), b"corrupted-batch-header").unwrap();
        let corrupt_err = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4,
            &s4_m1,
            &o4,
            &sigs4,
            &verified_auth_pks,
            Some(3),
        )
        .unwrap_err();
        assert!(
            corrupt_err.contains("refusing to overwrite unreadable beacon batch 4"),
            "expected fail-closed overwrite refusal on corrupt header, got: {corrupt_err}"
        );
        std::fs::write(vault_path(&dir, 4), saved_v4).unwrap();

        // 5. Rotating epoch `kem_dk` cryptographically erases leftover vault files.
        m1.kem_dk[0] ^= 0xFF;
        assert!(reveal(chain_id, &m1, &dir, 4, 5, &root4)
            .unwrap_err()
            .contains("failed authentication"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_p1_1_p2_4_p2_5_p2_7_reactivation_sync_failure_crash_and_recovery() {
        use qtn_core::committee::ThresholdKeySlot;

        let chain_id = "qtn-signer-beacon-regression-test";
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-reg-test-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        let make_member = |node_id: NodeId, seed_byte: u8| {
            let (ek, dk) = kem::KG::keygen_from_seed([seed_byte; 32], [seed_byte + 1; 32]);
            SignerVaultData {
                node_id,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                auth_sk_seed: ByteArray::new([seed_byte + 2; 32]),
                kem_ek: ByteBuf::from(ek.into_bytes().to_vec()),
                kem_dk: ByteBuf::from(dk.into_bytes().to_vec()),
                share_coeffs: Vec::new(),
                blind_coeffs: Vec::new(),
                share_salt: ByteArray::new([0u8; 32]),
                pairwise_seeds: BTreeMap::new(),
                offline: None,
                vetkd_mp12_payload: None,
            }
        };
        let m1 = make_member(1, 0x31);
        let m2 = make_member(2, 0x42);
        let recipients = BTreeMap::from([(1, m1.kem_ek.clone()), (2, m2.kem_ek.clone())]);
        let verified_auth_pks = BTreeMap::from([
            (
                1,
                *crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*m1.auth_sk_seed)
                    .raw_pk_bytes(),
            ),
            (
                2,
                *crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*m2.auth_sk_seed)
                    .raw_pk_bytes(),
            ),
        ]);
        let deal_for_m1 = |batch_id: u64, start_round: u64| {
            let params = BeaconBatchParams {
                batch_id,
                epoch: 1,
                start_round,
                count: 2,
                threshold: 2,
                members: vec![1, 2],
            };
            let (p1, pf1, sig1, s1) =
                deal(chain_id, &m1, &params, &recipients).expect("member 1 deal");
            let (p2, pf2, sig2, s2) =
                deal(chain_id, &m2, &params, &recipients).expect("member 2 deal");
            let sealed_m1 = BTreeMap::from([(1, s1[&1].clone()), (2, s2[&1].clone())]);
            let outputs = BTreeMap::from([(1, (p1, pf1)), (2, (p2, pf2))]);
            let sigs = BTreeMap::from([(1, sig1), (2, sig2)]);
            (params, sealed_m1, outputs, sigs)
        };

        // 1. `P1-1`: Candidate A -> B -> A where deleting A's round 10 share fails during A -> B
        //    and enters `pending-erase.cbor`. Switching back B -> A MUST exclude A's re-activated
        //    files from deletion so `reveal(batch 4, round 10)` succeeds!
        let (p4_a, s4_a, o4_a, sigs4_a) = deal_for_m1(4, 10);
        let (p4_b, s4_b, o4_b, sigs4_b) = deal_for_m1(4, 10);
        let (root_a, tr_a) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4_a,
            &s4_a,
            &o4_a,
            &sigs4_a,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        let tag_a = round_share_tag(&root_a);
        let r10_a = tagged_round_share_path(&dir, 4, &tag_a, 10);
        assert!(r10_a.is_file());
        // Replace `r10_a` with a non-empty directory so `remove_file(&r10_a)` fails during `A -> B`
        // and queues `TaggedRoundShare(4, 10, tag_a)` in `pending-erase.cbor`.
        std::fs::remove_file(&r10_a).unwrap();
        std::fs::create_dir(&r10_a).unwrap();
        std::fs::write(r10_a.join("lock"), b"busy").unwrap();
        let error = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4_b,
            &s4_b,
            &o4_b,
            &sigs4_b,
            &verified_auth_pks,
            None,
        )
        .unwrap_err();
        assert!(error.contains("BEACON_SHARE_ERASURE_FAILED"), "{error}");
        let LoadedBatchHeader::Sharded(published) = load_batch_header(chain_id, &dir, &m1, 4).unwrap() else {
            panic!("expected the newly published sharded batch");
        };
        let root_b = *published.share_root;
        let tag_b = round_share_tag(&root_b);
        let queued = load_pending_erasures(&dir).unwrap().unwrap().targets;
        assert!(
            queued.contains(&PendingEraseTarget::TaggedRoundShare {
                batch_id: 4,
                round: 10,
                round_tag: ByteArray::new(tag_a),
            }),
            "A -> B failure must queue A's round 10 in pending-erase.cbor"
        );
        // Remove the blocking directory so `B -> A` can re-write A's round 10 cleanly.
        std::fs::remove_dir_all(&r10_a).unwrap();
        let (root_a2, tr_a2) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4_a,
            &s4_a,
            &o4_a,
            &sigs4_a,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        assert_eq!((root_a2, tr_a2), (root_a, tr_a));
        assert!(
            r10_a.is_file(),
            "P1-1: deferred erasure queue MUST NOT delete re-activated A round 10 share"
        );
        assert!(
            !tagged_round_share_path(&dir, 4, &tag_b, 10).exists(),
            "P1-1: superseded B round 10 share must be cleaned up on B -> A"
        );
        let queued_after = load_pending_erasures(&dir).unwrap();
        assert!(
            queued_after.is_none(),
            "P1-1: re-activated A target must be purged from pending-erase.cbor"
        );
        assert_eq!(recover_persisted_accept(chain_id, &m1, &dir, &p4_a).unwrap().0, root_a);

        // 2a. `P2-4` (V4 switch): `sync_dir` fails right after header rename `A -> B`; retry hits
        //     `idempotent_complete` fast-path and MUST still clean up A's old tagged round files!
        FAIL_SYNC_AFTER.set(Some(0));
        let err = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4_b,
            &s4_b,
            &o4_b,
            &sigs4_b,
            &verified_auth_pks,
            None,
        )
        .unwrap_err();
        assert!(err.contains("injected test failure"), "got: {err}");
        // Old A round files are still on disk before the retry runs.
        assert!(r10_a.is_file());
        let (root_b_retry, _) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p4_b,
            &s4_b,
            &o4_b,
            &sigs4_b,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        assert_eq!(root_b_retry, root_b);
        assert!(
            !r10_a.exists() && !tagged_round_share_path(&dir, 4, &tag_a, 11).exists(),
            "P2-4: fast-path retry after post-rename sync_dir failure must clean up old V4 shares"
        );
        reveal(chain_id, &m1, &dir, 4, 11, &root_b).unwrap();

        // 2b. `P2-4` (V3 -> V4 upgrade): write a V3 header (`round_tag: None`) + legacy round
        //     files for batch 5, fail `sync_dir` on upgrade rename, and verify fast-path retry
        //     removes the legacy V3 round files!
        let (p5, s5, o5, sigs5) = deal_for_m1(5, 10);
        let (root5, tr5) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p5,
            &s5,
            &o5,
            &sigs5,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        let tag5 = round_share_tag(&root5);
        // Simulate pre-upgrade V3 header (`version: 3, round_tag: None`) + legacy `.r10/.r11.share`.
        let LoadedBatchHeader::Sharded(mut v3_hdr) =
            load_batch_header(chain_id, &dir, &m1, 5).unwrap()
        else {
            panic!("expected sharded header");
        };
        v3_hdr.version = 3;
        v3_hdr.round_tag = None;
        let key5 = vault_key(chain_id, &m1, 5).unwrap();
        let aad5 = vault_aad(chain_id, m1.node_id, 5);
        let v3_plain = cbor2::to_canonical_vec(&v3_hdr).unwrap();
        write_encrypted_0600(&dir, &vault_path(&dir, 5), &key5, &aad5, &v3_plain).unwrap();
        let legacy_r10 = round_share_path(&dir, 5, 10);
        let legacy_r11 = round_share_path(&dir, 5, 11);
        std::fs::write(&legacy_r10, b"legacy-v3-r10").unwrap();
        std::fs::write(&legacy_r11, b"legacy-v3-r11").unwrap();
        let _ = std::fs::remove_file(tagged_round_share_path(&dir, 5, &tag5, 10));
        let _ = std::fs::remove_file(tagged_round_share_path(&dir, 5, &tag5, 11));
        // Fail `sync_dir` on the V3 -> V4 header rename!
        FAIL_SYNC_AFTER.set(Some(0));
        let err_v3 = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p5,
            &s5,
            &o5,
            &sigs5,
            &verified_auth_pks,
            None,
        )
        .unwrap_err();
        assert!(err_v3.contains("injected test failure"), "got: {err_v3}");
        assert!(legacy_r10.is_file() && legacy_r11.is_file());
        // Retry takes the fast-path and MUST remove legacy V3 round files!
        let (root5_retry, tr5_retry) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p5,
            &s5,
            &o5,
            &sigs5,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        assert_eq!((root5_retry, tr5_retry), (root5, tr5));
        assert!(
            !legacy_r10.exists() && !legacy_r11.exists(),
            "P2-4: V3 -> V4 fast-path retry after sync_dir failure must clean legacy V3 round files"
        );
        reveal(chain_id, &m1, &dir, 5, 11, &root5).unwrap();

        // 3. `P2-5`: Simulated sudden process crash (`SIGKILL` / `exit`) AFTER `unlink` and BEFORE
        //    `sync_dir`: the durable intent must force a directory sync on the next open.
        let (p6, s6, o6, sigs6) = deal_for_m1(6, 10);
        let (root6, _) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p6,
            &s6,
            &o6,
            &sigs6,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        let tag6 = round_share_tag(&root6);
        let r6_10 = tagged_round_share_path(&dir, 6, &tag6, 10);
        assert!(r6_10.is_file());
        FAIL_SYNC_AFTER.set(Some(1)); // Persist the reveal floor, then fail publishing the WAL.
        assert!(reveal(chain_id, &m1, &dir, 6, 11, &root6)
            .unwrap_err()
            .contains("injected"));
        assert!(
            r6_10.is_file(),
            "no unlink before the WAL directory barrier"
        );
        let before_unlink = SYNC_DIR_TEST_CALLS.get();
        ABORT_AFTER_UNLINK_BEFORE_SYNC_DIR.set(true);
        let crash_err = reveal(chain_id, &m1, &dir, 6, 11, &root6).unwrap_err();
        assert!(crash_err.contains("SIMULATED_CRASH_AFTER_UNLINK"));
        assert!(
            SYNC_DIR_TEST_CALLS.get() > before_unlink,
            "replay must first sync the visible intent"
        );
        // Revealing batch 6 also retires every older batch. Batch 5's header is the first
        // queued unlink, so the simulated crash lands before round 10 is removed.
        assert!(
            !vault_path(&dir, 5).exists(),
            "the first queued target was already unlinked before crash"
        );
        assert!(r6_10.is_file(), "the crash interrupted the remaining unlinks");
        assert!(load_pending_erasures(&dir).unwrap().unwrap().needs_dir_sync);
        let syncs_before_restart = SYNC_DIR_TEST_CALLS.get();
        reveal(chain_id, &m1, &dir, 6, 11, &root6).unwrap();
        let syncs_after_restart = SYNC_DIR_TEST_CALLS.get();
        assert!(
            syncs_after_restart > syncs_before_restart,
            "P2-5: fresh-process retry after crash between unlink and sync_dir MUST call sync_dir (>= 1), got {}",
            syncs_after_restart - syncs_before_restart
        );
        assert!(
            !pending_erase_path(&dir).exists(),
            "P2-5: pending-erase.cbor must be cleared after durable sync_dir"
        );
        assert!(
            !r6_10.exists() && !tagged_round_share_path(&dir, 5, &tag5, 11).exists(),
            "P2-5: the restart must finish every journaled unlink, including retired batch 5"
        );

        // 4. `P2-7`: `recover_persisted_accept` recovers persisted `(share_root, transcript_root)`
        //    after worker reconnect, syncing `dir`, and rejects mismatched params or missing shares!
        let (p7, s7, o7, sigs7) = deal_for_m1(7, 10);
        let (root7, tr7) = accept_verified(
            chain_id,
            &m1,
            &dir,
            &p7,
            &s7,
            &o7,
            &sigs7,
            &verified_auth_pks,
            None,
        )
        .unwrap();
        let syncs_before_rec = SYNC_DIR_TEST_CALLS.get();
        let (rec_root7, rec_tr7) = recover_persisted_accept(chain_id, &m1, &dir, &p7).unwrap();
        let syncs_after_rec = SYNC_DIR_TEST_CALLS.get();
        assert_eq!((rec_root7, rec_tr7), (root7, tr7));
        assert!(syncs_after_rec > syncs_before_rec);
        // Accepting candidate 7 without a finalized active batch cannot retire batch 6.
        reveal(chain_id, &m1, &dir, 6, 11, &root6).unwrap();
        let mut wrong_params = p7.clone();
        wrong_params.start_round = 11;
        assert!(recover_persisted_accept(chain_id, &m1, &dir, &wrong_params).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn beacon_batch_isolation_reveal_reconnect_and_start_round_switch() {
        let chain = "file-test";
        let dir = std::env::temp_dir().join(format!(
            "qtn-beacon-iso-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let member = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(Vec::new()),
            BTreeMap::new(),
        );
        // 1. `P1-3A`: Replacing unsigned candidate A (`start_round = 12`) with candidate B
        //    (`start_round = 10`) on the same `batch_id = 10` MUST NOT inherit `first_live = 12`!
        let (_, b10_a, m10_a) = storage_batch(10, 12, 3, 1);
        let (p10_b, b10_b, m10_b) = storage_batch(10, 10, 3, 2);
        store_vault(chain, &dir, &member, &b10_a, Some(m10_a), None).unwrap();
        store_vault(chain, &dir, &member, &b10_b, Some(m10_b), None).unwrap();
        assert_eq!(
            recover_persisted_accept(chain, &member, &dir, &p10_b)
                .unwrap()
                .0,
            b10_b.share_root(),
            "P1-3A: B must persist rounds 10..13 with live_start == 10 so reconnect succeeds"
        );
        reveal(chain, &member, &dir, 10, 10, &b10_b.share_root()).unwrap();
        assert!(store_vault(chain, &dir, &member, &b10_a, Some(m10_a), None)
            .unwrap_err()
            .contains("already-revealed"));

        // 2. `P1-3B`: Once an unsigned (t-of-n non-signer) batch 10 advances `first_live_round`
        //    via `reveal(round 11)`, overwriting it with a conflicting transcript MUST be refused!
        reveal(chain, &member, &dir, 10, 11, &b10_b.share_root()).unwrap();
        let overwrite_err =
            store_vault(chain, &dir, &member, &b10_a, Some(m10_a), None).unwrap_err();
        assert!(
            overwrite_err.contains("refusing to overwrite already-revealed beacon batch 10"),
            "P1-3B: expected already-revealed overwrite refusal, got: {overwrite_err}"
        );

        // 3. `P1-2` & `P2-4`: A stuck unlink or unreadable header on future candidate batch 11
        //    MUST NOT block `reveal` on active batch 10 OR `recover_persisted_accept_at_head` on
        //    independent candidate batch 12!
        let (_, b11_a, m11_a) = storage_batch(11, 20, 3, 3);
        let (p11_b, b11_b, m11_b) = storage_batch(11, 20, 3, 4);
        let (p12, b12, m12) = storage_batch(12, 30, 3, 5);
        store_vault(chain, &dir, &member, &b11_a, Some(m11_a), None).unwrap();
        let stuck_11 = tagged_round_share_path(&dir, 11, &round_share_tag(&b11_a.share_root()), 20);
        std::fs::remove_file(&stuck_11).unwrap();
        std::fs::create_dir(&stuck_11).unwrap();
        std::fs::write(stuck_11.join("hold"), b"busy").unwrap();
        // Switch batch 11 `A -> B`: queues `stuck_11` in `pending-erase.cbor`.
        assert!(store_vault(chain, &dir, &member, &b11_b, Some(m11_b), None).is_err());
        let error =
            recover_persisted_accept_at_head(chain, &member, &dir, &p11_b, Some(10)).unwrap_err();
        assert!(error.contains("BEACON_SHARE_ERASURE_FAILED"), "{error}");
        assert!(pending_erase_path(&dir).is_file());
        // Corrupt `batch-11.vault` as well so batch 11's header is unreadable!
        let hdr11 = vault_path(&dir, 11);
        let saved_hdr11 = std::fs::read(&hdr11).unwrap();
        std::fs::write(&hdr11, b"corrupt-future-candidate-11").unwrap();

        // Active batch 10 MUST still reveal round 12 cleanly (erasing batch 10's round 11 while
        // keeping batch 11's deferred cleanup in `pending-erase.cbor`)!
        reveal(chain, &member, &dir, 10, 12, &b10_b.share_root()).unwrap();
        assert!(
            !tagged_round_share_path(&dir, 10, &round_share_tag(&b10_b.share_root()), 11).exists(),
            "P1-2: batch 10 round 11 must be erased even while batch 11 cleanup is deferred"
        );
        assert!(pending_erase_path(&dir).is_file());

        // Independent candidate batch 12 MUST recover on reconnect even while batch 11 cleanup is
        // deferred (matching `store_vault`'s non-fatal cleanup policy)!
        store_vault(chain, &dir, &member, &b12, Some(m12), Some(10)).unwrap();
        assert_eq!(
            recover_persisted_accept_at_head(chain, &member, &dir, &p12, Some(10))
                .unwrap()
                .0,
            b12.share_root(),
            "P2-4: reconnect recovery of batch 12 must not fail over unrelated batch 11 cleanup"
        );

        // Restoring batch 11 header & removing blocking dir lets subsequent reconciliation clear WAL.
        std::fs::write(&hdr11, saved_hdr11).unwrap();
        std::fs::remove_dir_all(&stuck_11).unwrap();
        assert_eq!(
            recover_persisted_accept_at_head(chain, &member, &dir, &p11_b, Some(10)).unwrap(),
            (b11_b.share_root(), m11_b.1)
        );
        assert_eq!(
            recover_persisted_accept_at_head(chain, &member, &dir, &p12, Some(10))
                .unwrap()
                .0,
            b12.share_root()
        );
        assert!(!pending_erase_path(&dir).exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
