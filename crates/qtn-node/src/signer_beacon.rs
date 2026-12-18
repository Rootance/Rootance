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

fn vault_path(dir: &Path, batch_id: u64) -> PathBuf {
    dir.join(format!("batch-{batch_id}.vault"))
}

fn store_vault(
    chain_id: &str,
    dir: &Path,
    data: &SignerVaultData,
    vault: &BeaconMemberBatchVault,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("beacon vault dir: {e}"))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| format!("beacon vault dir: {e}"))?;

    let plain = vault.to_bytes()?;
    let key = vault_key(chain_id, data, vault.batch_id)?;
    let aad = vault_aad(chain_id, data.node_id, vault.batch_id);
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
                    aad: &aad,
                },
            )
            .map_err(|_| "beacon vault encryption failed")?,
    );
    let path = vault_path(dir, vault.batch_id);
    let tmp = dir.join(format!(
        "batch-{}.vault.tmp-{}",
        vault.batch_id,
        std::process::id()
    ));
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
            .map_err(|e| format!("beacon vault chmod: {e}"))?;
    }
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
    chain_id: &str,
    dir: &Path,
    data: &SignerVaultData,
    batch_id: u64,
) -> Result<BeaconMemberBatchVault, String> {
    let raw = std::fs::read(vault_path(dir, batch_id))
        .map_err(|_| format!("no beacon share for batch {batch_id}"))?;
    if raw.len() < 12 + 16 {
        return Err("beacon vault corrupt".into());
    }
    let key = vault_key(chain_id, data, batch_id)?;
    let aad = vault_aad(chain_id, data.node_id, batch_id);
    let cipher =
        ChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| "beacon vault key")?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                raw[..12].try_into().map_err(|_| "beacon vault corrupt")?,
                Payload {
                    msg: &raw[12..],
                    aad: &aad,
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
/// share-commitment root that goes into the manifest.
///
/// Refuses to overwrite an already-active or past batch (`params.batch_id <= active_batch_id`),
/// and only erases shares strictly superseded on-chain (`< active_batch_id`, or `id + 1 < new`
/// when no batch is active yet) so an active on-chain batch's vault is never deleted prematurely.
pub fn accept(
    chain_id: &str,
    data: &SignerVaultData,
    dir: &Path,
    params: &BeaconBatchParams,
    sealed: &BTreeMap<NodeId, ByteBuf>,
    active_batch_id: Option<u64>,
) -> Result<[u8; 32], String> {
    params.validate()?;
    if active_batch_id.is_some_and(|aid| params.batch_id <= aid) {
        return Err(format!(
            "refusing to overwrite active or past beacon batch {} (active={:?})",
            params.batch_id, active_batch_id
        ));
    }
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
    store_vault(chain_id, dir, data, &vault)?;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let old = name
                .to_str()
                .and_then(|n| n.strip_prefix("batch-"))
                .and_then(|n| n.strip_suffix(".vault"))
                .and_then(|n| n.parse::<u64>().ok());
            let should_delete = match (old, active_batch_id) {
                (Some(id), Some(aid)) => id < aid && id != params.batch_id,
                (Some(id), None) => id.saturating_add(1) < params.batch_id,
                (None, _) => false,
            };
            if should_delete {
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
    let vault = load_vault(chain_id, dir, data, params.batch_id)?;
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
    expected_root: &[u8; 32],
) -> Result<BeaconRevealShare, String> {
    let vault = load_vault(chain_id, dir, data, batch_id)?;
    if vault.share_root() != *expected_root {
        return Err("local beacon share differs from finalized commitment".into());
    }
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

    #[test]
    fn accept_preserves_active_batch_enforces_0600_and_binds_kem_dk_erasure() {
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

        let deal_for_m1 = |batch_id: u64, start_round: u64| {
            let params = BeaconBatchParams {
                batch_id,
                epoch: 1,
                start_round,
                count: 2,
                threshold: 2,
                members: vec![1, 2],
            };
            let (_, s1) = deal(chain_id, &m1, &params, &recipients).unwrap();
            let (_, s2) = deal(chain_id, &m2, &params, &recipients).unwrap();
            let sealed = BTreeMap::from([(1, s1[&1].clone()), (2, s2[&1].clone())]);
            (params, sealed)
        };

        // 1. Accept batch 1 (cold start, no active batch yet); check 0600 permissions & reveal.
        let (p1, s1) = deal_for_m1(1, 1);
        let root1 = accept(chain_id, &m1, &dir, &p1, &s1, None).unwrap();
        let v1_path = vault_path(&dir, 1);
        assert!(v1_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&v1_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "beacon share vault must be chmod 0600");
        }
        assert!(reveal(chain_id, &m1, &dir, 1, 1, &[0; 32]).is_err());
        reveal(chain_id, &m1, &dir, 1, 1, &root1).unwrap();

        // 2. Refuse to overwrite active batch 1.
        assert!(accept(chain_id, &m1, &dir, &p1, &s1, Some(1))
            .unwrap_err()
            .contains("refusing to overwrite active or past beacon batch"));

        // 3. Accept batch 3 while batch 1 is STILL active on-chain (e.g. batch 2 skipped):
        //    batch-1.vault MUST NOT be deleted!
        let (p3, s3) = deal_for_m1(3, 3);
        accept(chain_id, &m1, &dir, &p3, &s3, Some(1)).unwrap();
        assert!(
            v1_path.is_file(),
            "active on-chain batch-1.vault must be preserved when accepting batch 3"
        );
        reveal(chain_id, &m1, &dir, 1, 2, &root1).unwrap();

        // 4. Once on-chain active batch advances to 3, accepting batch 4 prunes superseded batch 1.
        let (p4, s4) = deal_for_m1(4, 5);
        let root4 = accept(chain_id, &m1, &dir, &p4, &s4, Some(3)).unwrap();
        assert!(!v1_path.exists(), "superseded batch-1.vault should now be pruned");
        assert!(vault_path(&dir, 3).is_file());
        assert!(vault_path(&dir, 4).is_file());

        // 5. Rotating epoch `kem_dk` cryptographically erases leftover vault files.
        m1.kem_dk[0] ^= 0xFF;
        assert!(reveal(chain_id, &m1, &dir, 4, 5, &root4)
            .unwrap_err()
            .contains("failed authentication"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
