use super::*;

/// Lightweight 16 GB-safe V3 end-to-end Byzantine chaos suite (`W5.1`):
/// - **Scenario 1 (`f` Silent / Crashed L2 Signers -> 1-Retry Automatic Exclusion & `0` False Slashing)**:
///   `f = 2` silent signers in a `3-of-5` committee (`ML-DSA-65` + Module-MP12 `PQ-vetKD`) trigger
///   `ExcludeSilent` on attempt 0, automatically switch to the live `3-of-5` quorum on retry #1,
///   emit valid `ML-DSA-65` signatures & offline-decryptable `PQ-vetKD` identity keys, and inflict
///   **`0` false slashing** on any signer.
/// - **Scenario 2 (`f` Active Byzantine Signers -> `0` Secret Leakage & 100% Accurate On-Chain Slashing)**:
///   (a) Active AEAD broadcast equivocation (`EchoTranscriptHasher` divergence) freezes BEFORE
///       `OpenWinner` (`0` `z` opened) and attributes `ThresholdDisputeEvidence::Equivocation`;
///   (b) Active MPC share poisoning is caught privately inside the in-MPC carry-envelope / SPDZ
///       MAC gate (`0` `z` opened) and attributes `ThresholdDisputeEvidence::InvalidShare`;
///   (c) Poisoned Module-MP12 `PQ-vetKD` encrypted share is rejected by `VetKdExtractShareAir`
///       and slashed 50% on-chain via `ReportThresholdFraud(InvalidVetKdShareProof)` while all
///       honest bonds stay 100% untouched;
///   (d) Track A Standalone MTC missing a 2nd independent Mirror Cosigner is deterministically
///       rejected by the clock-anchored 12-step `verify_mtc_certificate` verifier.
/// - **Scenario 3 (`commonware_storage::faulty` Torn-Write & Power-Loss Restart)**:
///   Dual-track (`Track A log=1` + `Track B log=0x8001`) `QtnStorageEngine` + 128-byte
///   `IsolatedSignerVault` `fixed::Journal` WAL survive partial writes (`PartialWriteMode::Subset`)
///   and Window-A crash recovery with 100% state/MMB/`C2SP mtc-tlog` tile consistency and zero
///   `ML-DSA-65` bundle or `PQ-vetKD` session reuse.
#[test]
fn v3_lightweight_byzantine_chaos_silent_exclusion_active_slashing_and_faulty_mtc_wal_recovery()
{
    use crate::mtc_tiled_store::{MtcMirrorCosignerNode, MtcPendingLogBatch, MtcTiledLogStore};
    use crate::signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, SignerVaultData};
    use crate::storage_engine::{
        ArchiveMode, FinalizedBlockArchive, QtnStorageEngine, StorageProfile,
    };
    use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
    use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Verifier as DsaVerifier};
    use rta_core::{
        chain_kernel::{
            compute_kernel_vetkd_scope, sign_passkey_tx_for_chain, MIN_L2_SIGNER_BOND_UQTN,
        },
        committee::compute_vetkd_share_commitment,
        mtc_plants::{
            build_tbs_certificate_log_entry, build_unsigned_mtc_ca_certificate_der,
            encode_mtc_serial, sign_cosigned_subtree_mldsa44,
            verify_mtc_certificate, CertLifecycleStatus, CosignedSubtree, CtCertRecord,
            MtcCaCertificateParams, MtcCaTrack, MtcCosignature, MtcCosignerPolicy,
            MtcCosignerSigAlg, MtcLeafCertParams, MtcLogEntry, MtcVerifierContext,
            MtcVerifyError, TbsCertLogEntryParams, TrustAnchorId, DER_ALG_ID_ML_DSA_65,
            MTC_MIN_SERIAL, QTN_DEFAULT_PEN, TRACK_A_MAX_CERT_LIFETIME_SECS,
            TRACK_A_MAX_SERIAL, TRACK_A_SHORTLIVED_LIFETIME_SECS, TRACK_B_INITIAL_LOG_NUMBER,
        },
        p2p_node::sign_threshold_vote,
        pq_vetkd::{
            client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
            protocol::{Contribution, Session, ShareInput},
            run_pq_vetkd_dkg_with_ids,
        },
        shamir::PairwisePrfBook,
        stash::PRESIG_BUNDLE_SLOTS_V3,
        threshold::{Accounting, Action, Command, Id, Roster, Votes},
        threshold_history::{EvidenceRecord, FraudEvidence},
        x509::DistinguishedName,
    };
    use rta_mpc::{
        aead_channel::verify_broadcast_equivocation_evidence, run_aead_online_sign_attempt,
        run_aead_online_sign_with_fault_isolation, run_profile_p2_dkg_for_ids,
        OnlineFaultInjection, ProfileP2NoncePreprocessor, SignAttemptOutcome,
        ThresholdDisputeEvidence,
    };
    use rta_zk::{threshold::hash, vetkd_air::pair};
    use rand::RngExt;
    use std::collections::BTreeSet;
    use zeroize::Zeroizing;

    let mut rng = ChaCha20Rng::seed_from_u64(0x5150_2026);
    let committee_ids = [1u32, 2, 3, 4, 5]; // 3-of-5 (`f = 2`, lightweight `< 200 MB` RAM)
    let dkg =
        run_profile_p2_dkg_for_ids("qtn-v3-chaos-3of5", 2, 3, &committee_ids, &mut rng)
            .unwrap();
    let pre = ProfileP2NoncePreprocessor::new(2);
    let mut bundles = Vec::with_capacity(8);
    for b_id in 501..=508u64 {
        let out = pre
            .generate_bundle_with_commitments(
                b_id,
                &dkg.transcript,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
                &mut rng,
            )
            .unwrap();
        bundles.push((out.public_bundle, out.replica_shares));
    }

    // =====================================================================
    // Scenario 1A: `f = 2` Silent L2 Signers (`{1, 2}`) during Threshold
    // Signing -> Automatic 1-Retry `ExcludeSilent` + `0` False Slashing!
    // =====================================================================
    let msg = b"v3-chaos-threshold-x509-tbs";
    let ctx = b"qtn-v3-chaos";
    let silent_faults = OnlineFaultInjection {
        silent_nodes: BTreeSet::from([1u32, 2u32]),
        ..Default::default()
    };
    let (sign_outcome, excluded_silent) = run_aead_online_sign_with_fault_isolation(
        "qtn-v3-chaos",
        1,
        &dkg.transcript,
        &dkg.replicas,
        &bundles[0..3],
        &committee_ids,
        msg,
        ctx,
        &silent_faults,
        Duration::from_millis(80),
        Duration::ZERO,
    )
    .unwrap();
    assert_eq!(
        excluded_silent,
        BTreeSet::from([1u32, 2u32]),
        "both silent nodes {{1, 2}} must be excluded within 1 retry without slashing"
    );
    let SignAttemptOutcome::Signed(comb_sig, rep) = sign_outcome else {
        panic!("expected Signed after 1 retry excluding silent peers, got {sign_outcome:?}");
    };
    assert_eq!(rep.opened_z_slots, 1);
    let group_pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();
    assert!(group_pk.verify(msg, &comb_sig.signature, ctx));

    // =====================================================================
    // Scenario 2A & 2B: Active Broadcast Equivocation & Active Share
    // Poisoning -> `0` Secret / Rejected-`z` Leakage & Exact Attribution!
    // =====================================================================
    let active_quorum = [3u32, 4, 5];
    let mut ident_seeds = BTreeMap::new();
    let mut pks_for_verify = BTreeMap::new();
    for &id in &active_quorum {
        let s_auth = [id as u8 + 0x40; 32];
        let s_kem = [id as u8 + 0x50; 64];
        let ident =
            rta_mpc::aead_channel::MpcPeerPrivateIdentity::from_seeds(id, &s_auth, &s_kem);
        pks_for_verify.insert(id, ident.auth_pk);
        ident_seeds.insert(id, (s_auth, s_kem));
    }
    let equiv_fault = OnlineFaultInjection {
        equivocating_nodes: BTreeSet::from([4u32]),
        ..Default::default()
    };
    let mut equiv_evidence = None;
    for (attempt_idx, (pub_b, sh_b)) in bundles[3..7].iter().enumerate() {
        let equiv_idents: BTreeMap<_, _> = active_quorum
            .iter()
            .map(|&id| {
                let (sa, sk) = ident_seeds[&id];
                (
                    id,
                    rta_mpc::aead_channel::MpcPeerPrivateIdentity::from_seeds(id, &sa, &sk),
                )
            })
            .collect();
        let (equiv_out, equiv_wal) =
            rta_mpc::online::run_aead_online_sign_attempt_with_identities(
                "qtn-v3-chaos",
                1,
                attempt_idx as u8,
                &dkg.transcript,
                &dkg.replicas,
                pub_b,
                sh_b,
                &active_quorum,
                Some(equiv_idents),
                msg,
                ctx,
                &equiv_fault,
                Duration::from_millis(200),
                Duration::ZERO,
            )
            .unwrap();
        // Zero `OpenWinnerSlot` WAL event -> `0` winning or rejected `z` shares ever opened!
        assert!(equiv_wal.values().all(|events| !events
            .iter()
            .any(|ev| matches!(ev, rta_mpc::OnlineWalEvent::OpenWinnerSlot { .. }))));
        match equiv_out {
            SignAttemptOutcome::AllSlotsRejected { .. } => continue,
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                culprit,
                frame_a,
                frame_b,
            }) => {
                equiv_evidence = Some((culprit, frame_a, frame_b));
                break;
            }
            other => panic!("expected Equivocation dispute evidence, got {other:?}"),
        }
    }
    let (eq_culprit, frame_a, frame_b) =
        equiv_evidence.expect("expected Equivocation across 4 independent 16-slot bundles");
    assert_eq!(eq_culprit, 4);
    assert_ne!(frame_a.payload_sha3, frame_b.payload_sha3);
    assert_eq!(
        verify_broadcast_equivocation_evidence(&frame_a, &frame_b, &pks_for_verify),
        Some(4)
    );

    let poison_fault = OnlineFaultInjection {
        share_poisoning_nodes: BTreeSet::from([5u32]),
        ..Default::default()
    };
    let (poison_out, poison_wal) = run_aead_online_sign_attempt(
        "qtn-v3-chaos",
        1,
        0,
        &dkg.transcript,
        &dkg.replicas,
        &bundles[7].0,
        &bundles[7].1,
        &active_quorum,
        msg,
        ctx,
        &poison_fault,
        Duration::from_millis(200),
        Duration::ZERO,
    )
    .unwrap();
    assert!(poison_wal.values().all(|events| !events
        .iter()
        .any(|ev| matches!(ev, rta_mpc::OnlineWalEvent::OpenWinnerSlot { .. }))));
    let SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::InvalidShare {
        culprit: poison_culprit,
        ..
    }) = poison_out
    else {
        panic!("expected InvalidShare dispute evidence, got {poison_out:?}");
    };
    assert_eq!(poison_culprit, 5);

    // =====================================================================
    // Scenario 1B & 2C: Module-MP12 `PQ-vetKD` `3-of-5` Silent-Peer Retry
    // (`0` False Slashing) + Poisoned Share On-Chain `ReportThresholdFraud`
    // (`50%` Culprit Slashing, `100%` Honest Bond Preservation)!
    // =====================================================================
    let chain_id = "qtn-v3-vetkd-chaos";
    let ts = 1_785_000_000_000u64;
    let mut books: BTreeMap<NodeId, PairwisePrfBook> = committee_ids
        .iter()
        .map(|&id| {
            (
                id,
                PairwisePrfBook {
                    peer_seeds: BTreeMap::new(),
                },
            )
        })
        .collect();
    for (idx, &a) in committee_ids.iter().enumerate() {
        for &b in &committee_ids[idx + 1..] {
            let seed: [u8; 32] = rng.random();
            books.get_mut(&a).unwrap().peer_seeds.insert(b, seed);
            books.get_mut(&b).unwrap().peer_seeds.insert(a, seed);
        }
    }
    let (master, vetkd_reps) =
        run_pq_vetkd_dkg_with_ids(1, 3, &committee_ids, 4, &books, &mut rng).unwrap();
    let master_id = Id::new(master.master_key_id().unwrap());
    let mut genesis = QtnGenesisTemplate::deterministic(chain_id, 91, ts, BTreeMap::new());
    let mut leader = genesis
        .instantiate_chain(&genesis.genesis_snapshot)
        .unwrap();
    genesis.vetkd_mpk = Arc::new(master.clone());
    leader.vetkd_mpk = master.clone();
    leader.threshold_accounting = Accounting::genesis(*master_id);

    let mut auth = BTreeMap::new();
    let mut secrets = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut versions = BTreeMap::new();
    let mut pairs = BTreeMap::new();
    for &id in &committee_ids {
        let seed = (0xA0 + id) as u8;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let pk_b = pk.into_bytes();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
        leader
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: MIN_L2_SIGNER_BOND_UQTN,
                add_liquid_uqtn: 5_000_000,
                credential: PasskeyCredential {
                    webauthn_rp_id_sha256: None,
                    cred_id: "pass".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_b.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        leader.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
        let ek = rta_zk::kem_delivery::ml_kem_768_keygen_from_seed([seed; 32], [seed; 32]).0;
        leader.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk_b),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("node-{id}"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(id, acct);
        auth.insert(id, pk_b);
        secrets.insert(id, Zeroizing::new(sk.into_bytes()));
        roots.insert(
            id,
            Id::new(compute_vetkd_share_commitment(1, id, &vetkd_reps[&id]).unwrap()),
        );
        for &j in &committee_ids {
            if j < id {
                versions.insert((j, id), 1);
                let p_ctx = hash(
                    "PairRoot",
                    &(21u8, chain_id, 3u8, master_id, 1u64, j, id, 1u64),
                )
                .unwrap();
                pairs.insert(
                    (j, id),
                    Id::new(pair::derive(&p_ctx, books[&id].peer_seed(j).unwrap())),
                );
            }
        }
    }
    leader
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 3,
            public_key_bytes: cbor2::to_canonical_vec(&master).unwrap().into(),
            members: members.clone(),
            share_commitments: roots.clone(),
            pending_reshare: None,
            pair_versions: versions.clone(),
            pairwise_seed_commitments: pairs.clone(),
            active_signing_disputes: BTreeMap::new(),
            transport_keys: BTreeMap::new(),
        })
        .unwrap();
    genesis.set_genesis_state_from_chain(&mut leader);
    let mut follower = genesis
        .instantiate_chain(&genesis.genesis_snapshot)
        .unwrap();

    let caller_id = 3u32;
    let caller = members[&caller_id];
    let caller_sk = ml_dsa_65::PrivateKey::try_from_bytes(*secrets[&caller_id]).unwrap();
    let scope = compute_kernel_vetkd_scope("dmsg-vault");
    let identity = format!("{caller}:chaos-secret");
    let ct = pq_vetkd_encrypt(&master, &scope, &identity, b"v3-offline-ibe-ok", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let sign_tx = |nonce, payload| {
        sign_passkey_tx_for_chain(
            chain_id,
            caller,
            "pass",
            nonce,
            payload,
            Some(&caller_sk),
            None,
        )
    };
    let b1 = leader
        .execute_simplex_block(
            caller,
            1,
            ts + 2_000,
            1,
            [1; 32],
            vec![],
            vec![
                sign_tx(
                    1,
                    SystemPrimitivePayload::BurnQtnForGas {
                        recipient: caller,
                        gas_amount: 120,
                        max_burn_uqtn: 5_000_000,
                    },
                ),
                sign_tx(
                    2,
                    SystemPrimitivePayload::CallAppVaultDerive {
                        identity_suffix: "chaos-secret".into(),
                        ciphertext: ct.clone(),
                        tpk: tpk.clone(),
                    },
                ),
            ],
        )
        .unwrap();
    follower.replay_simplex_block(&b1).unwrap();

    // Attempt 0 authorizes `{1, 2, 3}` (`session_id == 1`, `use_index == 1`), then `{1, 2}` go
    // offline/silent and deliver 0 shares -> honest live quorum `{3, 4, 5}` closes Attempt 0 via
    // `CloseThresholdAttempt` with 0 slashing on `{1, 2}`, and re-authorizes Attempt 1 on live
    // quorum `{3, 4, 5}` under fresh `retry_sid = 1 | (1 << 56)` (`A06`)!
    let silent_vetkd: BTreeSet<u32> = BTreeSet::from([1, 2]);
    let initial_try = vec![1u32, 2, 3];
    assert!(
        initial_try.iter().any(|id| silent_vetkd.contains(id)),
        "initial attempt encounters silent L2 signers"
    );
    let live_vetkd_quorum: Vec<u32> = committee_ids
        .iter()
        .copied()
        .filter(|id| !silent_vetkd.contains(id))
        .take(3)
        .collect();
    assert_eq!(live_vetkd_quorum, vec![3, 4, 5]);
    let retry_sid = 1u64 | (1u64 << 56);

    let vote_for_group = |group: &[u32], purpose: &str, digest: &[u8; 32]| -> Votes {
        group
            .iter()
            .map(|&id| {
                (
                    id,
                    sign_threshold_vote(id, purpose, digest, &secrets[&id]).unwrap(),
                )
            })
            .collect()
    };

    // Block #2: Finalize Attempt 0 on `{1, 2, 3}` (`session_id = 1`, `use_index = 1`).
    let auth_attempt_0 = {
        let roster = Roster {
            state: &leader.committee_epochs[&ThresholdKeySlot::VetKd],
            registrations: &leader.l2_signers,
        };
        leader.pending_syscalls[0]
            .execution()
            .unwrap()
            .authorization(&roster, &(&initial_try, roster.pair_root().unwrap()))
            .unwrap()
    };
    let b2_attempt0 = leader
        .execute_simplex_block(
            caller,
            2,
            ts + 4_000,
            2,
            [2; 32],
            vec![SystemOp::Threshold {
                command: Command {
                    call_id: 1,
                    action: Action::AuthorizeVetKdAttempt {
                        signers: initial_try.clone(),
                        votes: vote_for_group(
                            &initial_try,
                            "AuthorizeVetKdAttempt",
                            &auth_attempt_0.authorization_id,
                        ),
                    },
                },
            }],
            vec![],
        )
        .unwrap();
    follower.replay_simplex_block(&b2_attempt0).unwrap();
    let d_attempt0 = leader.pending_syscalls[0]
        .execution()
        .unwrap()
        .derivation
        .as_ref()
        .unwrap();
    assert_eq!(d_attempt0.session_id, 1);
    assert_eq!(d_attempt0.use_index, 1);

    // Nodes `{1, 2}` go silent (deliver no shares); live quorum `{3, 4, 5}` closes Attempt 0
    // on-chain via `CloseThresholdAttempt` without falsely slashing `{1, 2}`!
    let close_digest = hash(
        "CloseThresholdAttempt",
        leader.pending_syscalls[0].execution().unwrap(),
    )
    .unwrap();
    let b3_close = leader
        .execute_simplex_block(
            caller,
            3,
            ts + 6_000,
            3,
            [3; 32],
            vec![SystemOp::Threshold {
                command: Command {
                    call_id: 1,
                    action: Action::CloseThresholdAttempt {
                        votes: vote_for_group(
                            &live_vetkd_quorum,
                            "CloseThresholdAttempt",
                            &close_digest,
                        ),
                    },
                },
            }],
            vec![],
        )
        .unwrap();
    follower.replay_simplex_block(&b3_close).unwrap();

    // Block #4: Re-authorize Attempt 1 on live quorum `{3, 4, 5}` -> active `retry_sid`!
    let auth_entry = {
        let roster = Roster {
            state: &leader.committee_epochs[&ThresholdKeySlot::VetKd],
            registrations: &leader.l2_signers,
        };
        leader.pending_syscalls[0]
            .execution()
            .unwrap()
            .authorization(&roster, &(&live_vetkd_quorum, roster.pair_root().unwrap()))
            .unwrap()
    };
    let b4 = leader
        .execute_simplex_block(
            caller,
            4,
            ts + 8_000,
            4,
            [4; 32],
            vec![SystemOp::Threshold {
                command: Command {
                    call_id: 1,
                    action: Action::AuthorizeVetKdAttempt {
                        signers: live_vetkd_quorum.clone(),
                        votes: vote_for_group(
                            &live_vetkd_quorum,
                            "AuthorizeVetKdAttempt",
                            &auth_entry.authorization_id,
                        ),
                    },
                },
            }],
            vec![],
        )
        .unwrap();
    follower.replay_simplex_block(&b4).unwrap();
    // Verify silent nodes `{1, 2}` suffered 0 false slashing across Attempt 0 close + Attempt 1 retry!
    for silent_id in [1u32, 2u32] {
        assert_eq!(
            leader.accounts[&members[&silent_id]].locked_bond_uqtn,
            MIN_L2_SIGNER_BOND_UQTN
        );
    }

    let exec = leader.pending_syscalls[0].execution().unwrap();
    let d = exec.derivation.as_ref().unwrap().clone();
    assert_eq!(
        d.session_id, retry_sid,
        "Attempt 1 must actively derive under shifted retry session_id (1 | 1<<56)"
    );
    assert_eq!(d.use_index, 2);
    let session = Session {
        chain: chain_id,
        epoch: 1,
        sid: d.session_id,
        use_index: d.use_index,
        slot_id: d.slot_id,
        decision: hash("VetKdDecision", &d).unwrap(),
        request: *exec.context.request_digest,
        signers: &d.signers,
        master: &master,
        scope: &scope,
        identity: &identity,
        ct: Some(&ct),
        tpk: &tpk,
        versions: &versions,
    };
    let (delta_z_packed, _) = rta_core::pq_vetkd::run_quorum_distributed_sample_g(
        &vetkd_reps,
        &live_vetkd_quorum,
        d.session_id,
        d.slot_id,
        &scope,
        &identity,
        &mut rng,
    )
    .unwrap();
    let mut contributions = Vec::with_capacity(3);
    for &id in &live_vetkd_quorum {
        contributions.push(
            session
                .contribute(&vetkd_reps[&id], &delta_z_packed, &secrets[&id])
                .unwrap(),
        );
    }
    let roots_ba: BTreeMap<u32, ByteArray<32>> =
        roots.iter().map(|(&k, v)| (k, ByteArray::new(**v))).collect();
    let agg_honest = session
        .aggregate(&contributions, &auth, &roots_ba)
        .unwrap();
    assert_eq!(
        client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg_honest).unwrap(),
        b"v3-offline-ibe-ok"
    );

    // Faulty signer `#4` alters its dispute-proved `PQ-vetKD` share & signs the modified header:
    let mut poisoned_c: Contribution = session
        .prove_dispute_contribution(&vetkd_reps[&4], &delta_z_packed, &secrets[&4], &mut rng)
        .unwrap();
    assert_eq!(poisoned_c.node, 4);
    poisoned_c.output.v_sum_packed.as_mut()[0] ^= 0x01;
    let forged_msg = poisoned_c
        .claim()
        .unwrap()
        .message(session.decision, d.session_id, d.use_index)
        .unwrap();
    poisoned_c.signature =
        sign_threshold_vote(4, "VetKdShare", &forged_msg, &secrets[&4]).unwrap();
    let mut bad_batch = contributions.clone();
    bad_batch[1] = poisoned_c.clone();
    assert!(
        session.aggregate(&bad_batch, &auth, &roots_ba).is_err(),
        "aggregator must reject altered PQ-vetKD encrypted share"
    );

    // Submit `ReportThresholdFraud(InvalidVetKdShareProof)` on-chain -> 50% slash on `#4` ONLY!
    let share_input = ShareInput::from_call(&leader.pending_syscalls[0], &d).unwrap();
    let anchor = *leader
        .threshold_history
        .iter()
        .find(|(_, e)| matches!(&e.body, EvidenceRecord::Derivation { derivation, .. } if derivation == &d))
        .unwrap()
        .0;
    let fraud_wire = cbor2::to_canonical_vec(&FraudEvidence::InvalidVetKdShareProof {
        anchor,
        input: share_input,
        contribution: poisoned_c,
    })
    .unwrap();
    let culprit_acct = members[&4];
    let b5 = leader
        .execute_simplex_block(
            caller,
            5,
            ts + 10_000,
            5,
            [5; 32],
            vec![],
            vec![sign_tx(
                3,
                SystemPrimitivePayload::ReportThresholdFraud {
                    header_evidence: ByteBuf::from(fraud_wire),
                },
            )],
        )
        .unwrap();
    follower.replay_simplex_block(&b5).unwrap();
    assert_eq!(
        leader.accounts[&culprit_acct].locked_bond_uqtn,
        MIN_L2_SIGNER_BOND_UQTN / 2,
        "poisoned PQ-vetKD signer #4 must be slashed by exactly 50% on-chain"
    );
    for honest_id in [1u32, 2, 3, 5] {
        assert_eq!(
            leader.accounts[&members[&honest_id]].locked_bond_uqtn,
            MIN_L2_SIGNER_BOND_UQTN,
            "honest / silent L2 signer #{honest_id} bond must stay 100% untouched"
        );
    }

    // =====================================================================
    // Scenario 2D: Track A Standalone MTC Missing 2nd Independent Mirror
    // Cosigner -> Rejected by Clock-Anchored 12-Step `verify_mtc_certificate`!
    // =====================================================================
    let base_t = 1_785_000_000u64;
    let ca_a_id = MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN);
    let (ca_pk, ca_sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&[0xC1; 32]);
    let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
        ca_id: ca_a_id.clone(),
        cosigner_alg: MtcCosignerSigAlg::MlDsa44,
        cosigner_public_key: ca_pk.into_bytes().to_vec(),
        serial_number: 1,
        not_before_unix: base_t - 86_400,
        not_after_unix: base_t + 365 * 86_400,
        min_serial: MTC_MIN_SERIAL,
        max_serial: TRACK_A_MAX_SERIAL,
    })
    .unwrap();
    let mut mirror_1 = MtcMirrorCosignerNode::from_seed(
        TrustAnchorId::from_arcs(&[56_556, 1]).unwrap(),
        "eu-mirror-org",
        [0xD1; 32],
    );
    let mirror_2 = MtcMirrorCosignerNode::from_seed(
        TrustAnchorId::from_arcs(&[56_557, 1]).unwrap(),
        "us-mirror-org",
        [0xD2; 32],
    );
    let (leaf_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xE1; 32]);
    let dn = DistinguishedName {
        country: String::new(),
        organization: String::new(),
        common_name: "chaos.mtc.example".into(),
    }
    .to_der();
    let (tbs_e, spki_der) = build_tbs_certificate_log_entry(
        &MtcLeafCertParams::track_a_tls_server_mldsa65(
            ca_a_id.clone(),
            dn,
            &leaf_pk.into_bytes(),
            vec!["chaos.mtc.example".into()],
            Vec::new(),
            base_t,
            base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS - 1,
        ),
    )
    .unwrap();
    let mut mtc_store = MtcTiledLogStore::default_in_memory();
    let mut batch = MtcPendingLogBatch::new();
    batch.push(MtcCaTrack::TrackAPublicWebPki, MtcLogEntry::tbs_cert(tbs_e));
    mtc_store.commit_pending_batch(&batch).unwrap();
    let log_snap = mtc_store
        .current_log(MtcCaTrack::TrackAPublicWebPki)
        .clone();
    // Mint checkpoint with ONLY 1 Mirror Cosigner (Byzantine/missing 2nd Mirror Cosigner):
    mtc_store
        .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
        .mint_checkpoint(base_t + 5, |target| {
            let ca_sig = MtcCosignature {
                cosigner_id: ca_a_id.clone(),
                signature: ByteBuf::from(
                    sign_cosigned_subtree_mldsa44(
                        &ca_sk,
                        &CosignedSubtree {
                            cosigner_id: ca_a_id.clone(),
                            ..target.clone()
                        },
                    )
                    .unwrap(),
                ),
            };
            let m1_sig = mirror_1.sync_audit_and_cosign(&log_snap, target)?;
            Ok(vec![ca_sig, m1_sig])
        })
        .unwrap();
    let mtc_ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        MtcCaTrack::TrackAPublicWebPki,
        MtcCosignerPolicy::track_a_cqrp(),
        TRACK_A_MAX_CERT_LIFETIME_SECS,
        vec![mirror_1.trusted_key(), mirror_2.trusted_key()],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    // Publishing / promoting a Track A Landmark MUST also fail closed when missing the 2nd
    // independent Mirror Cosigner (`M06`, `A06`)!
    let lm_err = mtc_store
        .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
        .allocate_landmark(base_t + 10, TRACK_A_MAX_CERT_LIFETIME_SECS, &mtc_ctx)
        .unwrap_err();
    assert!(
        lm_err.contains("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM"),
        "got: {lm_err}"
    );
    let under_cosigned_der = mtc_store
        .build_standalone_cert_der(MtcCaTrack::TrackAPublicWebPki, 1, 0, &spki_der)
        .unwrap();
    assert!(matches!(
        verify_mtc_certificate(&under_cosigned_der, &mtc_ctx, base_t + 10),
        Err(MtcVerifyError::InsufficientCosignerQuorum {
            ca_cosigner_ok: true,
            verified_mirror_orgs: 1,
            required_mirror_orgs: 2
        })
    ));

    // =====================================================================
    // Scenario 3: `commonware_storage::faulty` Torn-Write & Power-Loss
    // Restart across Dual-Track `MtcTiledLogStore` + `QtnStorageEngine` +
    // 128 B `IsolatedSignerVault` (`ML-DSA-65` + `VetKdSession` WAL)!
    // =====================================================================
    let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x73; 32]).public_key();
    let proposer = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0);
    let sim_template = QtnGenesisTemplate::deterministic(
        "qtn-v3-faulty-dual-mtc",
        0x5353_2026,
        1_785_000_000_000,
        BTreeMap::from([(val_pk, proposer)]),
    );
    let sim_genesis_digest: [u8; 32] =
        sim_template.genesis_digest().as_ref().try_into().unwrap();
    let profile = StorageProfile::Simulation {
        archive_mode: ArchiveMode::ValidatorPrunable {
            retention_blocks: 8,
        },
        prune_interval_blocks: 2,
    };
    let entry_a = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
            track: MtcCaTrack::TrackAPublicWebPki,
            not_before_unix: base_t,
            not_after_unix: base_t + 7 * 86_400 - 1,
            common_name: "faulty-a.qtn.network".into(),
            dns_sans: vec!["faulty-a.qtn.network".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0xA1; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );
    let entry_b = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: MtcCaTrack::TrackBSovereignAgent.ca_id(QTN_DEFAULT_PEN),
            track: MtcCaTrack::TrackBSovereignAgent,
            not_before_unix: base_t,
            not_after_unix: base_t + 30 * 86_400 - 1,
            common_name: String::new(),
            dns_sans: vec![],
            ip_sans: vec![],
            uri_sans: vec![format!("rta://{proposer}/vault")],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0xB2; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );
    let entry_uncommitted = MtcLogEntry::new_tbs_cert(
        (TbsCertLogEntryParams {
            issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
            track: MtcCaTrack::TrackAPublicWebPki,
            not_before_unix: base_t,
            not_after_unix: base_t + 7 * 86_400 - 1,
            common_name: "torn-a2.qtn.network".into(),
            dns_sans: vec!["torn-a2.qtn.network".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: [0xC3; 32],
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap(),
    );

    let fault_cfg = FaultConfig::default().write(WriteConfig {
        failure_rate: probability!(0.0),
        retention_rate: probability!(0.35),
        mode: PartialWriteMode::Subset,
    });
    let det_cfg = deterministic::Config::default()
        .with_seed(0x5153_2026)
        .with_storage_fault_config(fault_cfg);
    let ((b1_state_root, b1_ct_root), ckpt) =
        deterministic::Runner::new(det_cfg).start_and_recover(|context| {
            let sim_template = sim_template.clone();
            let entry_a = entry_a.clone();
            let entry_b = entry_b.clone();
            let entry_uncommitted = entry_uncommitted.clone();
            async move {
                let mut store = QtnStorageEngine::open(
                    context.child("v3_store_1"),
                    "v3-chaos-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();
                let mut chain = sim_template
                    .instantiate_chain(&sim_template.genesis_snapshot)
                    .unwrap();
                store
                    .seed_genesis_if_empty(&chain, sim_genesis_digest)
                    .await
                    .unwrap();

                let vault_data = SignerVaultData::generate_fresh(
                    3,
                    ThresholdKeySlot::Ica,
                    1,
                    vec![7; L * 256],
                    vec![],
                    BTreeMap::new(),
                );
                let mut vault = IsolatedSignerVault::create_with_rounds(
                    context.child("v3_vault_1"),
                    "v3-chaos-signer",
                    vault_data,
                    b"v3-pass",
                    40,
                )
                .await
                .unwrap();
                vault.consume_bundle(9001).await.unwrap();
                vault.consume_vetkd_session(77_001).await.unwrap();

                let serial_a = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
                let serial_b = encode_mtc_serial(TRACK_B_INITIAL_LOG_NUMBER, 0)
                    .unwrap()
                    .to_be_bytes()
                    .to_vec();
                let key_a = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                    &chain.ica_ski,
                    QTN_DEFAULT_PEN,
                    &serial_a,
                );
                let key_b = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                    &chain.ica_ski,
                    QTN_DEFAULT_PEN,
                    &serial_b,
                );
                let prep1 = chain
                    .prepare_simplex_block(
                        proposer,
                        1,
                        1_785_000_002_000,
                        1,
                        [0x11; 32],
                        vec![
                            SystemOp::AppendMtcLogEntry {
                                track: MtcCaTrack::TrackAPublicWebPki,
                                expected_log_number: 1,
                                expected_index: 0,
                                entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
                                record_key: ByteArray::new(key_a),
                                height: 1,
                                record: CtCertRecord {
                                    serial_bytes: serial_a.into(),
                                    subject_dn: "CN=faulty-a.qtn.network".into(),
                                    spki_sha256: ByteArray::new([0xA1; 32]),
                                    logged_at_height: 1,
                                    updated_at_height: 1,
                                    expires_at_height: 1 + (7 * 86_400) / 2,
                                    status: CertLifecycleStatus::Active,
                                    expires_at_unix_secs: 0,
                                },
                                owner: proposer,
                            },
                            SystemOp::AppendMtcLogEntry {
                                track: MtcCaTrack::TrackBSovereignAgent,
                                expected_log_number: TRACK_B_INITIAL_LOG_NUMBER,
                                expected_index: 0,
                                entry_tls: ByteBuf::from(entry_b.encode().unwrap()),
                                record_key: ByteArray::new(key_b),
                                height: 1,
                                record: CtCertRecord {
                                    serial_bytes: serial_b.into(),
                                    subject_dn: "CN=vault-agent".into(),
                                    spki_sha256: ByteArray::new([0xB2; 32]),
                                    logged_at_height: 1,
                                    updated_at_height: 1,
                                    expires_at_height: 1 + (30 * 86_400) / 2,
                                    status: CertLifecycleStatus::Active,
                                    expires_at_unix_secs: 0,
                                },
                                owner: proposer,
                            },
                        ],
                        vec![],
                    )
                    .unwrap();
                let (tok1, c1) = store
                    .prepare_speculative_block(sim_genesis_digest, 1, prep1.state_delta())
                    .await
                    .unwrap();
                let (blk1, delta1) = chain
                    .finalize_prepared_simplex_block(prep1, Some(c1))
                    .unwrap();
                store
                    .register_speculative_block(tok1, [0xE1; 32], blk1.header_hash())
                    .unwrap();
                let sum1 = store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk1,
                            simplex_digest: [0xE1; 32],
                            simplex_block: b"v3-blk-1",
                            certificate: b"v3-cert-1",
                            certified_digest: [0xE1; 32],
                        },
                        &delta1,
                    )
                    .await
                    .unwrap();

                // Inject Window-A crash on Block #2 + unsynced WAL frame right before power loss:
                let serial_a2 = encode_mtc_serial(1, 1).unwrap().to_be_bytes().to_vec();
                let key_a2 = rta_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                    &chain.ica_ski,
                    QTN_DEFAULT_PEN,
                    &serial_a2,
                );
                let prep2 = chain
                    .prepare_simplex_block(
                        proposer,
                        2,
                        1_785_000_004_000,
                        2,
                        [0x22; 32],
                        vec![SystemOp::AppendMtcLogEntry {
                            track: MtcCaTrack::TrackAPublicWebPki,
                            expected_log_number: 1,
                            expected_index: 1,
                            entry_tls: ByteBuf::from(entry_uncommitted.encode().unwrap()),
                            record_key: ByteArray::new(key_a2),
                            height: 2,
                            record: CtCertRecord {
                                serial_bytes: serial_a2.into(),
                                subject_dn: "CN=torn-a2.qtn.network".into(),
                                spki_sha256: ByteArray::new([0xC3; 32]),
                                logged_at_height: 2,
                                updated_at_height: 2,
                                expires_at_height: 2 + (7 * 86_400) / 2,
                                status: CertLifecycleStatus::Active,
                                expires_at_unix_secs: 0,
                            },
                            owner: proposer,
                        }],
                        vec![],
                    )
                    .unwrap();
                let (_, c2) = store
                    .prepare_speculative_block([0xE1; 32], 2, prep2.state_delta())
                    .await
                    .unwrap();
                let (blk2, delta2) = chain
                    .finalize_prepared_simplex_block(prep2, Some(c2))
                    .unwrap();
                store
                    .simulate_window_a_partial_commit(
                        FinalizedBlockArchive {
                            ledger_block: &blk2,
                            simplex_digest: [0xE2; 32],
                            simplex_block: b"v3-blk-2",
                            certificate: b"v3-cert-2",
                            certified_digest: [0xE2; 32],
                        },
                        &delta2,
                    )
                    .await
                    .unwrap();
                vault
                    .append_unsynced_frame_for_fault_test(
                        ConsumedNonceFrame::mldsa_bundle_slot(
                            ThresholdKeySlot::Ica,
                            1,
                            9999,
                            0,
                            [0x55; 7],
                        ),
                    )
                    .await
                    .expect("unsynced WAL frame append before simulated power loss");
                (sum1.state_root, blk1.ct_mmb_root)
            }
        });

    deterministic::Runner::from(ckpt).start(|context| {
        *context.storage_fault_config().write() = FaultConfig::default();
        let sim_template = sim_template.clone();
        async move {
            let reopened = QtnStorageEngine::open(
                context.child("v3_store_2"),
                "v3-chaos-val",
                commonware_parallel::Sequential,
                profile,
            )
            .await
            .unwrap();
            assert_eq!(reopened.committed_height(), 1);
            assert_eq!(reopened.ct_mmb_leaves(), 2);
            assert_eq!(reopened.state_root(), b1_state_root);
            assert_eq!(
                <[u8; 32]>::from(reopened.ct_mmb_root().unwrap()),
                b1_ct_root
            );

            // Both Track A (`log=1`) and Track B (`log=0x8001`) MTC proofs & C2SP tiles survived!
            let pa = reopened
                .prove_mtc_inclusion_anchored(MtcCaTrack::TrackAPublicWebPki, 0)
                .await
                .unwrap();
            let pb = reopened
                .prove_mtc_inclusion_anchored(MtcCaTrack::TrackBSovereignAgent, 0)
                .await
                .unwrap();
            assert_eq!(pa.verify_against_ct_root(&b1_ct_root).unwrap(), entry_a);
            assert_eq!(pb.verify_against_ct_root(&b1_ct_root).unwrap(), entry_b);
            let (_, _, tile_a) = reopened
                .serve_mtc_http_resource(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    "tile/entries/000.p/1",
                    base_t + 10,
                )
                .unwrap();
            let (_, _, tile_b) = reopened
                .serve_mtc_http_resource(
                    MtcCaTrack::TrackBSovereignAgent,
                    TRACK_B_INITIAL_LOG_NUMBER,
                    "tile/entries/000.p/1",
                    base_t + 10,
                )
                .unwrap();
            assert_eq!(&tile_a[2..], entry_a.encode().unwrap().as_slice());
            assert_eq!(&tile_b[2..], entry_b.encode().unwrap().as_slice());

            let mut chain = sim_template
                .instantiate_chain(&sim_template.genesis_snapshot)
                .unwrap();
            let anchor = reopened.restore_chain_state(&mut chain).await.unwrap().unwrap();
            assert_eq!(anchor.height, 1);
            assert_eq!(chain.cert_registry.root(), b1_ct_root);

            let mut vault = IsolatedSignerVault::open_with_rounds(
                context.child("v3_vault_2"),
                "v3-chaos-signer",
                b"v3-pass",
                40,
            )
            .await
            .unwrap();
            assert!(vault.is_bundle_consumed(9001));
            assert!(vault.is_vetkd_session_consumed(77_001));
            assert!(vault.consume_bundle(9001).await.is_err());
            assert!(vault.consume_vetkd_session(77_001).await.is_err());
        }
    });
}
