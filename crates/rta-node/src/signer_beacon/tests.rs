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
    let (manifest, _, mut shares) = rta_core::beacon_pke::run_beacon_batch_keygen(
        "file-test",
        id,
        1,
        start_round,
        count,
        2,
        &params.members,
        &mut rta_core::ring::os_seeded_rng(),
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
        rta_core::clock::unix_now_ms()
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
        rta_core::clock::unix_now_ms()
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
    use rta_core::committee::ThresholdKeySlot;

    let chain_id = "rta-signer-beacon-vault-test";
    let dir = std::env::temp_dir().join(format!(
        "qtn-beacon-vault-test-{}-{}",
        std::process::id(),
        rta_core::clock::unix_now_ms()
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
        rta_core::beacon_pke::verify_beacon_member_images(&p1, &images, &pk_root1).unwrap();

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
    changed_receipt.get_mut(&2).unwrap()[rta_core::ring::SIG_BYTES] ^= 1;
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
    use rta_core::committee::ThresholdKeySlot;

    let chain_id = "rta-signer-beacon-regression-test";
    let dir = std::env::temp_dir().join(format!(
        "qtn-beacon-reg-test-{}-{}",
        std::process::id(),
        rta_core::clock::unix_now_ms()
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
        rta_core::clock::unix_now_ms()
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
