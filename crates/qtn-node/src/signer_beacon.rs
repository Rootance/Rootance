//! Worker side of the ephemeral `StrongBeacon` batch keygen and per-round reveals (`Phase 4A`).
//!
//! Every L2 member deals its own `(s_{r,j}, e_{r,j})` with OS randomness
//! ([`qtn_core::beacon_pke::beacon_deal_batch`]), seals each member's shares to that member's
//! `ML-KEM-768` transport key, and only ever stores its OWN aggregated share
//! ([`BeaconMemberBatchVault`]), encrypted at rest under a key derived from its vault auth seed.
//! The driver only relays sealed shares and public contributions.
//!
//! Trust caveat: recipients' transport keys and the reveal timing come from the driver, which in
//! the current deployment model already spawns the workers and holds their passphrases. A worker
//! does not independently verify that a round's collection window has closed before revealing.

use crate::signer_vault::SignerVaultData;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768 as kem;
use fips203::traits::{Decaps, Encaps, SerDes as _};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _};
use qtn_core::beacon_pke::{
    assemble_beacon_round_pks, beacon_batch_manifest, beacon_deal_batch,
    sign_beacon_batch_manifest, BeaconBatchParams, BeaconMemberBatchVault, BeaconPkBatchManifest,
    BeaconRevealShare,
};
use qtn_core::shamir::NodeId;
use rand::RngExt as _;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Largest sealed per-member dealing accepted (`128` rounds of `8,832 B` plus KEM/AEAD overhead).
const MAX_SEALED_DEALING_BYTES: usize =
    128 * 2 * qtn_core::beacon_pke::BEACON_PKE_VEC_PACKED_BYTES + kem::CT_LEN + 12 + 16;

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

/// Deals this member's contribution and seals every member's shares to its transport key.
pub fn deal(
    chain_id: &str,
    data: &SignerVaultData,
    params: &BeaconBatchParams,
    recipients: &BTreeMap<NodeId, ByteBuf>,
) -> Result<(Vec<ByteBuf>, BTreeMap<NodeId, ByteBuf>), String> {
    params.validate()?;
    if !params.members.contains(&data.node_id) || !recipients.keys().eq(params.members.iter()) {
        return Err("beacon dealing roster mismatch".into());
    }
    let digest = params_digest(chain_id, params)?;
    let mut rng = qtn_core::ring::os_seeded_rng();
    let dealing = beacon_deal_batch(chain_id, params, &mut rng)?;
    let mut sealed = BTreeMap::new();
    for (id, share) in &dealing.shares {
        let aad = share_aad(&digest, data.node_id, *id);
        sealed.insert(
            *id,
            ByteBuf::from(seal_share(&recipients[id], &aad, share)?),
        );
    }
    Ok((dealing.pk_contributions, sealed))
}

fn vault_key(data: &SignerVaultData, batch_id: u64) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-VAULT-KEY-V1|");
    h.update(data.auth_sk_seed.as_slice());
    h.update(data.node_id.to_be_bytes());
    h.update(batch_id.to_be_bytes());
    Zeroizing::new(h.finalize().into())
}

fn vault_path(dir: &Path, batch_id: u64) -> PathBuf {
    dir.join(format!("batch-{batch_id}.vault"))
}

fn store_vault(
    dir: &Path,
    data: &SignerVaultData,
    vault: &BeaconMemberBatchVault,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("beacon vault dir: {e}"))?;
    let plain = vault.to_bytes()?;
    let key = vault_key(data, vault.batch_id);
    let nonce: [u8; 12] = qtn_core::ring::os_seeded_rng().random();
    let cipher =
        ChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| "beacon vault key")?;
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain.as_slice(),
                    aad: b"QTN-BEACON-VAULT-V1|",
                },
            )
            .map_err(|_| "beacon vault encryption failed")?,
    );
    let path = vault_path(dir, vault.batch_id);
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp).map_err(|e| format!("beacon vault write: {e}"))?;
    f.write_all(&out)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("beacon vault write: {e}"))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("beacon vault rename: {e}"))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn load_vault(
    dir: &Path,
    data: &SignerVaultData,
    batch_id: u64,
) -> Result<BeaconMemberBatchVault, String> {
    let raw = std::fs::read(vault_path(dir, batch_id))
        .map_err(|_| format!("no beacon share for batch {batch_id}"))?;
    if raw.len() < 12 + 16 {
        return Err("beacon vault corrupt".into());
    }
    let key = vault_key(data, batch_id);
    let cipher =
        ChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| "beacon vault key")?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                raw[..12].try_into().map_err(|_| "beacon vault corrupt")?,
                Payload {
                    msg: &raw[12..],
                    aad: b"QTN-BEACON-VAULT-V1|",
                },
            )
            .map_err(|_| "beacon vault failed authentication")?,
    );
    let vault = BeaconMemberBatchVault::from_bytes(&plain)?;
    if vault.node_id != data.node_id || vault.batch_id != batch_id {
        return Err("beacon vault belongs to another member or batch".into());
    }
    Ok(vault)
}

/// Opens this member's shares from every dealer, aggregates and persists them, and returns the
/// share-commitment root that goes into the manifest. Shares of batches two or more ids older
/// are erased.
pub fn accept(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    sealed: &BTreeMap<NodeId, ByteBuf>,
) -> Result<[u8; 32], String> {
    params.validate()?;
    if !sealed.keys().eq(params.members.iter()) {
        return Err("beacon dealings incomplete".into());
    }
    let digest = params_digest(chain_id, params)?;
    let mut opened = Vec::with_capacity(sealed.len());
    for (dealer, s) in sealed {
        opened.push(open_share(
            &data.kem_dk,
            &share_aad(&digest, *dealer, data.node_id),
            s,
        )?);
    }
    let bufs: Vec<&[u8]> = opened.iter().map(|b| b.as_slice()).collect();
    let vault = BeaconMemberBatchVault::aggregate(params, data.node_id, &bufs)?;
    store_vault(dir, data, &vault)?;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let old = name
                .to_str()
                .and_then(|n| n.strip_prefix("batch-"))
                .and_then(|n| n.strip_suffix(".vault"))
                .and_then(|n| n.parse::<u64>().ok());
            if old.is_some_and(|id| id.saturating_add(1) < params.batch_id) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    Ok(vault.share_root())
}

/// Signs `manifest` only if it is exactly the manifest for `params`, this member's own share
/// root, and the `batch_pk_root` this member recomputes from every public contribution.
pub fn sign(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    contributions: &BTreeMap<NodeId, Vec<ByteBuf>>,
    manifest: &BeaconPkBatchManifest,
) -> Result<ByteBuf, String> {
    let vault = load_vault(dir, data, params.batch_id)?;
    if manifest.member_share_roots.get(&data.node_id).map(|r| **r) != Some(vault.share_root()) {
        return Err("manifest does not commit to this member's share".into());
    }
    let (_, batch_pk_root, _) = assemble_beacon_round_pks(params, contributions)?;
    let expected =
        beacon_batch_manifest(params, batch_pk_root, manifest.member_share_roots.clone())?;
    if &expected != manifest {
        return Err("manifest does not match the dealt batch".into());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(data.auth_sk_seed.as_slice());
    sign_beacon_batch_manifest(chain_id, manifest, &seed)
}

/// Reveals this member's share of `round` (the driver calls it only once the round is frozen).
pub fn reveal(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    batch_id: u64,
    round: u64,
) -> Result<BeaconRevealShare, String> {
    let vault = load_vault(dir, data, batch_id)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(data.auth_sk_seed.as_slice());
    vault.reveal_round(chain_id, round, &seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::traits::KeyGen as _;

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
}
