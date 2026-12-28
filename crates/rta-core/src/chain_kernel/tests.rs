use super::*;

pub(crate) fn test_account_template() -> AccountState {
    PasskeyAccountState {
        account_id: AccountId::from_u128(1 << 40),
        credentials: BTreeMap::new(),
        pq_lock: true,
        key_epoch: 1,
        tx_nonce: 0,
        locked_bond_uqtn: 0,
        delegated_uqtn: 0,
        unbonding_uqtn: 0,
        unbond_unlock_height: 0,
        liquid_uqtn: 0,
        minted_gas: 0,
        received_gas: 0,
        guardian_account: None,
        guardian_policy_ref: None,
        pending_recovery: None,
        recovery_frozen_until_unix_ms: 0,
        is_l2_signer: false,
        randao_nonce: 0,
        randao_commit: ByteArray::new([0u8; 32]),
        unbond_unlock_unix_ms: 0,
        stake_sheet: None,
        locked_governance_gas: 0,
        locked_storage_gas: 0,
        inline_pq_auth_anchor: None,
    }
}

#[test]
fn handover_reserve_expires_and_never_holds_surplus() {
    let mut acct = test_account_template();
    acct.unbond_unlock_height = 17;
    acct.unbond_unlock_unix_ms = 50;
    acct.unbonding_uqtn = MIN_L2_SIGNER_BOND_UQTN + 1;
    acct.locked_bond_uqtn = MIN_L2_SIGNER_BOND_UQTN - 7;
    let reserve = Chain::handover_reserve;
    assert_eq!(reserve(&acct, true, false, u64::MAX, 17), 7);
    assert_eq!(reserve(&acct, true, false, 0, 17 + EPOCH_BLOCKS), 0);
    assert_eq!(reserve(&acct, true, true, 50, u64::MAX), 7);
    assert_eq!(reserve(&acct, true, true, 50 + EPOCH_BLOCKS * SLOT_MS, 0), 0);
    assert_eq!(reserve(&acct, false, true, 50, 0), 0);
    acct.locked_bond_uqtn += 7;
    assert_eq!(reserve(&acct, true, true, 50, 0), 0);
}

#[test]
fn block_rewards_index_tracks_edits_and_undo_with_100k_accounts() {
    use std::{hint::black_box, time::Instant};
    let template = test_account_template();
    let mut accounts: IndexedAccounts = (0..100_000u128)
        .map(|i| {
            let id = AccountId::from_u128((1 << 40) + i);
            (
                id,
                AccountState {
                    account_id: id,
                    ..template.clone()
                },
            )
        })
        .collect();
    let id = template.account_id;
    accounts.get_mut(&id).unwrap().locked_bond_uqtn = 42;
    accounts.get_mut(&id).unwrap().is_l2_signer = true;
    assert_eq!(accounts.active_len(), 1);
    let mut overlay = OverlayMap::new(&accounts);
    overlay.get_mut(&id).unwrap().locked_bond_uqtn = 0;
    let undo = accounts.apply_reversible(overlay.detach());
    assert_eq!(accounts.active_len(), 0);
    accounts.apply(undo);
    assert_eq!(accounts.active_len(), 1);
    let t = Instant::now();
    for _ in 0..10 {
        assert_eq!(
            black_box(
                accounts
                    .values()
                    .map(crate::rewards::validator_weight)
                    .sum::<u64>()
            ),
            42
        );
        assert_eq!(
            black_box(
                accounts
                    .values()
                    .map(crate::rewards::signer_weight)
                    .sum::<u64>()
            ),
            42
        );
    }
    let scan = t.elapsed() / 10;
    let base = crate::rewards::StakingRewardLedger::default();
    let t = Instant::now();
    for _ in 0..1000 {
        let mut rewards = crate::mtc_plants::RewardLedgerOverlay::new(&base);
        let touched = rewards
            .distribute_block_tracking(&accounts, 35, 40)
            .unwrap();
        assert!(touched.contains(&id));
    }
    eprintln!(
        "100k accounts / 1 staker: two scans {scan:?}, indexed distribution {:?}",
        t.elapsed() / 1000
    );
}

#[test]
fn block_canonical_transaction_ids_cover_all_payloads() {
    use SystemPrimitivePayload as P;
    let id = AccountId::from_u128(1 << 40);
    let hash = ByteArray::new([3; 32]);
    let cred = PasskeyCredential {
        webauthn_rp_id_sha256: None,
        cred_id: "fixture".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: vec![5; PK_BYTES].into(),
    };
    let tpk = PqTransportPublicKey {
        rho_tpk: hash,
        b_tpk_packed: ByteBuf::from(vec![7; 128]).into(),
    };
    let ct = PqTkdCiphertext {
        version: 1,
        canister_scope: "scope".into(),
        identity: "id".into(),
        kem_packed: vec![1].into(),
        encrypted_payload: vec![2].into(),
        aead_tag: ByteArray::new([3; 16]),
        beacon_master_key_id: None,
    };
    let att = DAcmeReplicaAttestation {
        validator_id: 1,
        domain: "example.test".into(),
        caa_authorized: true,
        challenge_verified: true,
        spki_sha256: hash,
        signature: vec![5; 3309].into(),
        issued_at_height: 2,
        expires_at_height: 8,
        requester_account: Some(id),
        nonce: 4,
        caa_checked_unix_secs: 1000,
    };
    let fixtures = vec![
        P::RotateOrAddPasskey {
            new_cred: cred.clone(),
            enable_pq_lock: true,
        },
        P::RevokePasskey {
            cred_id: "example.test".into(),
        },
        P::SetGuardianRecovery {
            guardian_policy_ref: None,
            guardian_account: Some(id),
        },
        P::RegisterAccount {
            new_account_id: id,
            initial_cred: cred.clone(),
            derivation_nonce: 42,
            initial_pop: vec![1, 2, 3].into(),
            pq_lock: true,
            initial_bond_uqtn: 42,
            initial_liquid_uqtn: 42,
        },
        P::TransferQtn {
            to: id,
            amount_uqtn: 42,
        },
        P::BondStake { amount_uqtn: 42 },
        P::BondL2SignerStake { amount_uqtn: 42 },
        P::InitiateL2Unbond { amount_uqtn: 42 },
        P::RedelegateStake {
            validator_account: id,
            new_validator_account: AccountId::from_u128(2 << 40),
            amount_uqtn: 42,
        },
        P::BurnQtnForGas {
            recipient: id,
            gas_amount: 42,
            max_burn_uqtn: 42,
        },
        P::TransferGas { to: id, amount: 42 },
        P::DelegateStake {
            validator_account: id,
            amount_uqtn: 42,
        },
        P::UndelegateStake {
            validator_account: id,
            amount_uqtn: 42,
        },
        P::SetReserveGasRateVote {
            reserve_rate_uqtn: 42,
        },
        P::InitiateUnbond { amount_uqtn: 42 },
        P::ClaimUnbonded,
        P::ClaimStakingRewards,
        P::CallAppVaultDerive {
            identity_suffix: "example.test".into(),
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        P::CallTimelockDerive {
            unlock_height: 42,
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        P::DeriveTkdIdentityKey {
            app_read_deps: vec![],
            scope: TkdIdentityScope::AccountPrivate { owner: id },
            sub_identity: "example.test".into(),
            tpk: tpk.clone(),
            dacme_attestations: vec![att.clone()],
        },
        P::RegisterMtcCert {
            root_track: RootTrack::PublicCqrpCompliant,
            identity_uri: "example.test".into(),
            spki_sha256: hash,
            dacme_attestations: vec![att.clone()],
            shortlived: true,
            spki_der: Some(vec![1, 2, 3].into()),
        },
        P::RevokeCert {
            serial_be: vec![1, 2, 3].into(),
            reason_code: 42,
            revocation_utc: "example.test".into(),
        },
        P::RequestThresholdX509Cert {
            org_claim_ref: None,
            validity_days_override: None,
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec!["test".into()],
            email_sans: vec!["test".into()],
            common_name: "example.test".into(),
            dns_sans: vec!["test".into()],
            subject_pk: ByteArray::new([2; PK_BYTES]),
            dacme_attestations: vec![att.clone()],
            shortlived: true,
        },
        P::RegisterL2Signer {
            auth_pk: ByteArray::new([2; PK_BYTES]),
            kem_ek: vec![1, 2, 3].into(),
            endpoint_hint: "example.test".into(),
        },
        P::ProposeCommitteeRotation {
            consent: Default::default(),
            key_slot: ThresholdKeySlot::Ica,
            target_members: Default::default(),
            new_threshold: 42,
        },
        P::SubmitReshareDealing {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            dealer_id: 42,
            subshare_commitments: Default::default(),
            ciphertext_digests: Default::default(),
            deal_proof: vec![1, 2, 3].into(),
        },
        P::FileReshareComplaint {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            dealer_id: 42,
            receiver_id: 42,
        },
        P::RespondReshareComplaint {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            receiver_id: 42,
            kem_seed_m: hash,
            ciphertext_bytes: vec![1, 2, 3].into(),
        },
        P::AdvanceResharePhase {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
        },
        P::CommitResharedEpoch {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            receiver_id: 42,
            new_share_commitment: hash,
            acc_proof: vec![1, 2, 3].into(),
        },
        P::ActivateResharedEpoch {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            test_msg_sig: vec![1, 2, 3].into(),
        },
        P::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            culprit_account: id,
            evidence: vec![1, 2, 3].into(),
        },
        P::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            signer_set: Default::default(),
            tbs_der: vec![1, 2, 3].into(),
            w1_encoded: vec![1, 2, 3].into(),
            nonce_commitments: Default::default(),
            signed_bundles: Default::default(),
        },
        P::RespondSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            node_id: 42,
            pairwise_opening: WirePairwiseMaskOpening {
                node_id: 1,
                bundle_id: 2,
                slot_idx: 3,
                pairwise_z: Default::default(),
                replica_cose_sign1: vec![4].into(),
            },
            sign_dispute_proof: vec![1, 2, 3].into(),
        },
        P::ReportThresholdFraud {
            header_evidence: vec![1, 2, 3].into(),
        },
        P::AuthorizeThresholdFee {
            order_digest: hash,
            max_gas: 42,
            valid_until: 42,
        },
        P::FinalizeSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
        },
        P::SubmitBeaconSeed {
            beacon_round: 42,
            ciphertext: ct.clone(),
        },
        P::ReplenishTkdPerturbationPool {
            epoch: 42,
            new_capacity: 42,
            new_share_commitments: Default::default(),
            votes: Default::default(),
        },
        P::ChallengeDeliveredTkd {
            delivery_anchor: hash,
        },
        P::SubmitTkdDisputeProof {
            delivery_anchor: hash,
            share_input: crate::pq_tkd::protocol::ShareInput {
                context: hash,
                scope: "scope".into(),
                identity: "id".into(),
                tpk: tpk.clone(),
            },
            contribution: crate::pq_tkd::protocol::Contribution {
                node: 1,
                output: crate::pq_tkd::AggregatedEncryptedTkdShare {
                    u_sum_packed: ByteBuf::new(),
                    v_sum_packed: ByteBuf::new(),
                    share_count: 1,
                },
                commitments: vec![hash],
                proof: vec![2].into(),
                signature: vec![3].into(),
                anchor_opening: crate::pq_tkd::TkdAnchorSlotOpeningV3 {
                    yr_packed: ByteBuf::new(),
                    zr_packed: ByteBuf::new(),
                    epoch_pad_commitment: hash,
                    slot_id: 1,
                    perturb_commitment: hash,
                    v_off_packed: ByteBuf::new(),
                    slot_merkle_siblings: vec![],
                    slot_index: 1,
                    total_slots: 2,
                    slots_root: hash,
                },
                delta_z_packed: ByteBuf::new(),
            },
        },
        P::FinalizeTkdChallenge {
            delivery_anchor: hash,
            refund_proof: Default::default(),
        },
        P::AnchorTimestampDigest { digest: hash },
        P::SetInlinePqAuthAnchor {
            inline_anchor: crate::records::InlinePqAuthAnchor::new(
                1,
                [7; 32],
                [8; 32],
                crate::pq_tkd::ENVELOPE_FORMAT,
                crate::pq_tkd::EXACT_SUITE,
                vec!["https://m.example.test/v1".into()],
            )
            .unwrap(),
        },
        P::BatchRegisterAccounts {
            reg_items: vec![AccountRegistrationItem {
                new_account_id: id,
                initial_cred: cred.clone(),
                derivation_nonce: 42,
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: 10,
                initial_received_gas: 3,
                inline_pq_auth_anchor: Some(
                    crate::records::InlinePqAuthAnchor::new(
                        1,
                        [7; 32],
                        [8; 32],
                        crate::pq_tkd::ENVELOPE_FORMAT,
                        crate::pq_tkd::EXACT_SUITE,
                        vec![],
                    )
                    .unwrap(),
                ),
            }],
            reg_initial_pops: vec![vec![1, 2, 3].into()],
        },
    ];
    for payload in fixtures {
        if let P::SubmitTkdDisputeProof {
            share_input,
            contribution,
            ..
        } = &payload
        {
            assert_eq!(
                hash_ordered_threshold_value("TkdShareInput", share_input),
                *share_input.digest().unwrap()
            );
            assert_eq!(
                cbor2::to_vec(contribution).unwrap(),
                cbor2::to_canonical_vec(contribution).unwrap()
            );
            let refund = TkdInvalidDeliveryProof {
                share_input: share_input.clone(),
                delivered_aggregate: contribution.output.clone(),
                tsk_cbor: vec![9].into(),
            };
            assert_eq!(
                cbor2::to_vec(&refund).unwrap(),
                cbor2::to_canonical_vec(&refund).unwrap()
            );
        }
        let tx = SignedPasskeyTx {
            chain_id: "test".into(),
            sender: id,
            cred_id: "cred".into(),
            nonce: 9,
            payload,
            record_witness: None,
            signature: vec![6; 3309].into(),
        };
        let (entry, _) = tx.split_witness();
        assert_eq!(entry.tx_id(), tx.signing_digest());
        assert_eq!(
            entry.tx_id(),
            entry.into_witness_free_tx().unwrap().signing_digest()
        );
    }
    let consent = crate::threshold::RotationConsent {
        transport: BTreeMap::from([(256, vec![7].into()), (24, vec![8].into())]),
        pairs: BTreeMap::from([((1, 256), hash), ((24, 1), hash)]),
        reserve_digest: hash,
        old_votes: Default::default(),
        joining_votes: Default::default(),
        pair_versions: BTreeMap::from([((1, 256), 10), ((24, 1), 12)]),
    };
    assert_eq!(
        hash_ordered_threshold_value("RotationConsent", &consent),
        rta_zk::threshold::hash("RotationConsent", &consent).unwrap()
    );
    for profile in [
        crate::x509::CertProfile::RootCa { path_len: 2 },
        crate::x509::CertProfile::IntermediateCa { path_len: 3 },
        crate::x509::CertProfile::EndEntityTlsServer,
        crate::x509::CertProfile::EndEntityTlsClient,
        crate::x509::CertProfile::EndEntityMtlsDual,
        crate::x509::CertProfile::EndEntitySmime,
    ] {
        let tuple = (profile, vec!["urn:test"], vec!["test@example.org"]);
        assert_eq!(
            cbor2::to_vec(&tuple).unwrap(),
            cbor2::to_canonical_vec(&tuple).unwrap()
        );
    }
}
