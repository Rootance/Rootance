use super::*;

pub(crate) fn test_account_template() -> AccountState {
    PasskeyAccountState {
        account_id: AccountId::from_u128(1 << 40),
        credentials: BTreeMap::new(),
        pq_lock: true,
        key_epoch: 1,
        tx_nonce: 0,
        inline_pq_auth_anchor: None,
        liquid_urta: 0,
        minted_gas: 0,
        received_gas: 0,
        locked_storage_gas: 0,
        locked_governance_gas: 0,
        stake: None,
        vesting: None,
        recovery: None,
        validator_consensus: None,
    }
}

#[test]
fn handover_reserve_expires_and_never_holds_surplus() {
    use crate::stake::{AccountStakeState, UnbondSource, UnbondTranche};
    let mut acct = test_account_template();
    let mut stake = AccountStakeState::default();
    stake.l2_signer_bond_urta = MIN_L2_SIGNER_BOND_URTA - 7;
    stake.unbonding.push(UnbondTranche {
        source: UnbondSource::L2SignerSelf,
        amount_urta: MIN_L2_SIGNER_BOND_URTA + 1,
        unlock_height: 17,
        unlock_unix_ms: 50,
    });
    acct.stake = Some(Box::new(stake));
    let reserve = Chain::handover_reserve;
    assert_eq!(reserve(&acct, true, false, u64::MAX, 17), 7);
    assert_eq!(reserve(&acct, true, false, 0, 17 + EPOCH_BLOCKS), 0);
    assert_eq!(reserve(&acct, true, true, 50, u64::MAX), 7);
    assert_eq!(reserve(&acct, true, true, 50 + EPOCH_BLOCKS * SLOT_MS, 0), 0);
    assert_eq!(reserve(&acct, false, true, 50, 0), 0);
    acct.stake.as_mut().unwrap().l2_signer_bond_urta += 7;
    assert_eq!(reserve(&acct, true, true, 50, 0), 0);
}

#[test]
fn handover_reserve_expires_per_l2_tranche() {
    use crate::stake::{AccountStakeState, StakeTime, UnbondSource};
    let mut acct = test_account_template();
    let mut stake = AccountStakeState {
        l2_signer_bond_urta: MIN_L2_SIGNER_BOND_URTA - 10,
        ..Default::default()
    };
    for (day, amount) in [(1, 7), (4, 3)] {
        let now = StakeTime {
            height: day * EPOCH_BLOCKS,
            timestamp_ms: day * EPOCH_BLOCKS * SLOT_MS,
            clocked: true,
        };
        stake
            .queue(UnbondSource::L2SignerSelf, amount, now)
            .unwrap();
    }
    acct.stake = Some(Box::new(stake));
    let reserve = Chain::handover_reserve;
    let expiry = 30 * EPOCH_BLOCKS;
    assert_eq!(reserve(&acct, true, true, expiry * SLOT_MS - 1, 0), 10);
    assert_eq!(reserve(&acct, true, true, expiry * SLOT_MS, 0), 0);
    assert_eq!(reserve(&acct, true, false, 0, expiry), 0);

    // If the later tranche alone covers the gap, it must not lock the older one.
    acct.stake.as_mut().unwrap().l2_signer_bond_urta += 8;
    let now = StakeTime {
        height: 32 * EPOCH_BLOCKS,
        timestamp_ms: 32 * EPOCH_BLOCKS * SLOT_MS,
        clocked: true,
    };
    let keep = reserve(&acct, true, true, now.timestamp_ms, now.height);
    assert_eq!(keep, 2);
    let stake = acct.stake.as_mut().unwrap();
    assert_eq!(stake.preview_claim(now, keep).unwrap(), 8);
    assert_eq!(stake.claim(now, keep).unwrap(), 8);
    assert_eq!(stake.unbonding.len(), 1);
    assert_eq!(stake.unbonding[0].unlock_height, now.height);
}

#[test]
fn handover_reserve_locks_latest_grace_tranche_first_when_overlapping() {
    use crate::stake::{AccountStakeState, StakeTime, UnbondSource, DAY_MS};
    let reserve = Chain::handover_reserve;

    // Clocked overlap: older surplus tranche queued near end of UTC day 1 (`2d - 1s`,
    // unlocks `30d - 1s`, grace expires `31d - 1s`) and full minimum-bond exit queued on
    // UTC day 2 (`2d + 12h`, unlocks `30.5d`, grace expires `31.5d`).
    let mut acct = test_account_template();
    let mut stake = AccountStakeState::default();
    let t1 = StakeTime {
        height: 2 * EPOCH_BLOCKS - 1,
        timestamp_ms: 2 * DAY_MS - 1_000,
        clocked: true,
    };
    let t2 = StakeTime {
        height: 2 * EPOCH_BLOCKS + EPOCH_BLOCKS / 2,
        timestamp_ms: 2 * DAY_MS + DAY_MS / 2,
        clocked: true,
    };
    stake
        .queue(UnbondSource::L2SignerSelf, 7_000_000, t1)
        .unwrap();
    stake
        .queue(UnbondSource::L2SignerSelf, MIN_L2_SIGNER_BOND_URTA, t2)
        .unwrap();
    assert_eq!(stake.unbonding.len(), 2);
    let newer_unlock_ms = stake.unbonding[1].unlock_unix_ms;
    acct.stake = Some(Box::new(stake));

    // At `30.6d`, both tranches are matured AND both are inside their 1-day handover grace window.
    // Claiming MUST retain `MIN_L2_SIGNER_BOND_URTA` in the newer (`31.5d`-grace) tranche and
    // release the older `7 RTA` surplus tranche, so handover backing survives past `31d`!
    let claim_time = StakeTime {
        height: 30 * EPOCH_BLOCKS + (EPOCH_BLOCKS * 3) / 5,
        timestamp_ms: 30 * DAY_MS + (DAY_MS * 3) / 5,
        clocked: true,
    };
    let keep = reserve(&acct, true, true, claim_time.timestamp_ms, claim_time.height);
    assert_eq!(keep, MIN_L2_SIGNER_BOND_URTA);
    {
        let st = acct.stake.as_mut().unwrap();
        assert_eq!(st.preview_claim(claim_time, keep).unwrap(), 7_000_000);
        assert_eq!(st.claim(claim_time, keep).unwrap(), 7_000_000);
        assert_eq!(st.unbonding.len(), 1);
        assert_eq!(st.unbonding[0].amount_urta, MIN_L2_SIGNER_BOND_URTA);
        assert_eq!(st.unbonding[0].unlock_unix_ms, newer_unlock_ms);
    }

    // At `31.0d` (after the older tranche's grace expired, 12h before the newer tranche's grace
    // expires at `31.5d`), the full minimum-bond reserve MUST still be active and locked!
    let after_older_grace = StakeTime {
        height: 31 * EPOCH_BLOCKS,
        timestamp_ms: 31 * DAY_MS,
        clocked: true,
    };
    let keep_after = reserve(
        &acct,
        true,
        true,
        after_older_grace.timestamp_ms,
        after_older_grace.height,
    );
    assert_eq!(keep_after, MIN_L2_SIGNER_BOND_URTA);
    assert_eq!(
        acct.stake
            .as_mut()
            .unwrap()
            .claim(after_older_grace, keep_after)
            .unwrap_err(),
        "TKD_HANDOVER_BOND_LOCKED"
    );

    // Once `31.5d` arrives, the newer tranche's own 1-day grace expires and releases cleanly.
    let after_newer_grace = StakeTime {
        height: 31 * EPOCH_BLOCKS + EPOCH_BLOCKS / 2,
        timestamp_ms: newer_unlock_ms + DAY_MS,
        clocked: true,
    };
    assert_eq!(
        reserve(
            &acct,
            true,
            true,
            after_newer_grace.timestamp_ms,
            after_newer_grace.height
        ),
        0
    );
    assert_eq!(
        acct.stake
            .as_mut()
            .unwrap()
            .claim(after_newer_grace, 0)
            .unwrap(),
        MIN_L2_SIGNER_BOND_URTA
    );
    assert!(acct.stake.as_ref().unwrap().unbonding.is_empty());

    // Clockless (`clocked: false`) height-axis check with equal timestamps:
    let mut clockless_acct = test_account_template();
    let mut clockless_stake = AccountStakeState::default();
    clockless_stake
        .queue(
            UnbondSource::L2SignerSelf,
            5,
            StakeTime {
                height: 2 * EPOCH_BLOCKS - 1,
                timestamp_ms: 0,
                clocked: false,
            },
        )
        .unwrap();
    clockless_stake
        .queue(
            UnbondSource::L2SignerSelf,
            MIN_L2_SIGNER_BOND_URTA,
            StakeTime {
                height: 2 * EPOCH_BLOCKS + EPOCH_BLOCKS / 2,
                timestamp_ms: 0,
                clocked: false,
            },
        )
        .unwrap();
    assert_eq!(clockless_stake.unbonding.len(), 2);
    let newer_h = clockless_stake.unbonding[1].unlock_height;
    clockless_acct.stake = Some(Box::new(clockless_stake));
    let h_overlap = StakeTime {
        height: newer_h + 1,
        timestamp_ms: 0,
        clocked: false,
    };
    let h_keep = reserve(&clockless_acct, true, false, 0, h_overlap.height);
    assert_eq!(h_keep, MIN_L2_SIGNER_BOND_URTA);
    assert_eq!(
        clockless_acct
            .stake
            .as_mut()
            .unwrap()
            .claim(h_overlap, h_keep)
            .unwrap(),
        5
    );
    assert_eq!(
        reserve(
            &clockless_acct,
            true,
            false,
            0,
            2 * EPOCH_BLOCKS - 1 + L2_SIGNER_UNBOND_COOLDOWN_BLOCKS + EPOCH_BLOCKS
        ),
        MIN_L2_SIGNER_BOND_URTA
    );
}

#[test]
fn l2_slash_with_zero_slashed_amount_still_disables_l2_reward_active() {
    use crate::stake::{AccountStakeState, StakeHeader, StakeTime};
    let culprit = AccountId::from_u128(1 << 40);
    let ins = AccountId::INSURANCE_POOL;
    let mut acct = AccountState {
        account_id: culprit,
        ..test_account_template()
    };
    let mut stake = AccountStakeState::default();
    // Active committee member with 0 remaining slashable L2 bond (e.g., exited L2 bond or genesis slot):
    // slashing jails the signer with `slash_urta == 0` and must still clear `l2_reward_active`.
    stake.l2_reward_active = true;
    acct.stake = Some(Box::new(stake));

    let base_accts = BTreeMap::from([
        (culprit, acct),
        (ins, AccountState::empty_system_pool(ins)),
    ]);
    let base_l2 = BTreeMap::from([(
        culprit,
        L2SignerRegistration {
            account: culprit,
            auth_pk: ByteArray::new([0u8; PK_BYTES]),
            kem_ek: ByteBuf::new(),
            endpoint_hint: "127.0.0.1:9100".into(),
            registered_height: 0,
            active: true,
            key_lock_until_height: 0,
        },
    )]);
    let base_rows = BTreeMap::new();
    let mut accounts = OverlayMap::new(&base_accts);
    let mut l2_signers = OverlayMap::new(&base_l2);
    let mut rows = OverlayMap::new(&base_rows);
    let mut header = StakeHeader::default();
    let mut slashed = 0;
    let mut burned = 0;

    let amt = Chain::slash_account_on_staged(
        &mut header,
        &mut rows,
        StakeTime {
            height: 1,
            timestamp_ms: 1_000,
            clocked: true,
        },
        true,
        &mut accounts,
        &mut l2_signers,
        ins,
        culprit,
        SLASH_BPS_COMPLAINT_FAULT,
        &mut slashed,
        &mut burned,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(amt, 0);
    assert!(!l2_signers[&culprit].active);
    assert!(!accounts[&culprit].l2_reward_active());
}

#[test]
fn block_rewards_f1_index_distributes_o1_with_100k_accounts() {
    use std::time::Instant;
    let template = test_account_template();
    let accounts: IndexedAccounts = (0..100_000u128)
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
    assert_eq!(accounts.len(), 100_000);
    let mut base = crate::rewards::StakingRewardLedger::default();
    base.header.reweight([0, 0], [42, 42]).unwrap();
    let t = Instant::now();
    for _ in 0..1000 {
        let mut rewards = crate::mtc_plants::RewardLedgerOverlay::new(&base);
        rewards.distribute_block(35, 40).unwrap();
    }
    eprintln!(
        "100k accounts / 1 staker: O(1) F1 index distribution {:?}",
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
            initial_bond_urta: 42,
            initial_liquid_urta: 42,
        },
        P::TransferRta {
            to: id,
            amount_urta: 42,
        },
        P::BondStake { amount_urta: 42 },
        P::BondL2SignerStake { amount_urta: 42 },
        P::InitiateL2Unbond { amount_urta: 42 },
        P::RedelegateStake {
            validator_account: id,
            new_validator_account: AccountId::from_u128(2 << 40),
            amount_urta: 42,
            max_commission_bps: 1_000,
        },
        P::BurnRtaForGas {
            recipient: id,
            gas_amount: 42,
            max_burn_urta: 42,
        },
        P::TransferGas { to: id, amount: 42 },
        P::SetValidatorCommission { commission_bps: 500 },
        P::ActivateAccount {
            act_cred: cred.clone(),
            act_derivation_nonce: 42,
            act_pq_lock: true,
            act_gas_amount: 10,
            act_max_burn_urta: 500_000,
        },
        P::DelegateStake {
            validator_account: id,
            amount_urta: 42,
            max_commission_bps: 1_000,
        },
        P::UndelegateStake {
            validator_account: id,
            amount_urta: 42,
        },
        P::SetReserveGasRateVote {
            reserve_rate_urta: 42,
        },
        P::InitiateUnbond { amount_urta: 42 },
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
            max_gas: 640,
        },
        P::RegisterL2Signer {
            auth_pk: ByteArray::new([2; PK_BYTES]),
            kem_ek: vec![1, 2, 3].into(),
            endpoint_hint: "example.test".into(),
            liveness_sig: Some(vec![7, 8, 9].into()),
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
                initial_bond_urta: 0,
                initial_liquid_urta: 10,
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
