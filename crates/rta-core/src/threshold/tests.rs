use super::*;
use crate::p2p_node::sign_threshold_vote;
use fips204::traits::KeyGen;
use zeroize::Zeroizing;
type Keys = BTreeMap<u32, Zeroizing<[u8; 4032]>>;
fn members(
    slot: Slot,
) -> (
    CommitteeEpochState,
    BTreeMap<AccountId, L2SignerRegistration>,
    Keys,
) {
    let mut registrations = BTreeMap::new();
    let mut keys = Keys::new();
    let mut members = BTreeMap::new();
    let mut shares = Headers::new();
    let mut pairs = BTreeMap::new();
    for id in 1..=13 {
        let account = AccountId::from_bytes([id as u8; 16]);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        keys.insert(id, Zeroizing::new(sk.into_bytes()));
        registrations.insert(
            account,
            L2SignerRegistration {
                account,
                auth_pk: ByteArray::new(pk.into_bytes()),
                kem_ek: ByteBuf::from(vec![id as u8; 1184]),
                endpoint_hint: String::new(),
                registered_height: 1,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(id, account);
        let share_com = rta_zk::compute_share_commitment(
            slot.tag_byte(),
            slot.share_profile(),
            1,
            id,
            &vec![(id as u64) % rta_zk::Q_MLDSA; slot.share_profile().num_coeffs()],
            &[id as u8; 32],
        )
        .unwrap();
        shares.insert(id, ByteArray::new(share_com));
        for j in 1..id {
            let mut ctx = [0u8; 32];
            ctx[0] = slot.tag_byte();
            ctx[1..5].copy_from_slice(&j.to_le_bytes());
            ctx[5..9].copy_from_slice(&id.to_le_bytes());
            let pair_root =
                rta_zk::vetkd_air::pair::derive(&ctx, &[(j * 13 + id) as u8; 32]);
            pairs.insert((j, id), ByteArray::new(pair_root));
        }
    }
    (
        CommitteeEpochState {
            key_slot: slot,
            epoch: 1,
            threshold: 9,
            public_key_bytes: ByteBuf::from(vec![44; 1952]),
            members,
            share_commitments: shares,
            pending_reshare: None,
            pair_versions: pairs.keys().map(|&k| (k, 1)).collect(),
            pairwise_seed_commitments: pairs,
            transport_keys: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        },
        registrations,
        keys,
    )
}
fn sign(domain: &str, d: &Hash, ids: &[u32], keys: &Keys) -> Votes {
    ids.iter()
        .map(|&i| (i, sign_threshold_vote(i, domain, d, &keys[&i]).unwrap()))
        .collect()
}
fn base_call() -> Call {
    Call::ThresholdX509Sign {
        call_id: 1,
        enqueued_height: 1,
        caller_account: AccountId::from_bytes([10; 16]),
        signer_quorum: vec![],
        serial_be: ByteBuf::from(vec![9; 16]),
        tbs_der: ByteBuf::from(vec![1, 2, 3]),
        paid_gas: 120,
        execution: None,
    }
}
#[test]
fn only_one_batch_can_lock_and_every_ready_row_must_cover_the_same_headers() {
    let (state, registrations, keys) = members(Slot::Ica);
    let r = Roster {
        state: &state,
        registrations: &registrations,
    };
    let holders: Vec<_> = (1..=13).collect();
    use crate::signing_batch::{SignedHeader, SlotLeaf};
    use crate::threshold_history::FraudEvidence;
    use rta_zk::delivery::Tree;
    let leaves: Vec<_> = (0..rta_zk::threshold::SLOTS as u8)
        .map(|slot| SlotLeaf {
            slot,
            w1: ByteArray::new([slot; crate::ring::W1_BYTES]),
            nonces: state.share_commitments.clone(),
        })
        .collect();
    let tree = Tree::new(
        "SigningSlots",
        &leaves
            .iter()
            .map(|l| cbor2::to_canonical_vec(l).unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let m = Manifest {
        bundle_id: 7,
        holders: holders.clone(),
        width: 2,
        slots_root: tree.root(),
        bind_transcript_root: ByteArray::new([4; 32]),
        prep_id: ByteArray::new([5; 32]),
    };
    let mut call = base_call();
    let mut usage = Accounting::genesis([12; 32]);
    call.enqueue(
        "test",
        &usage,
        &[44; 1952],
        None,
        151,
        (call.caller_account(), Id::new([22; 32])),
    )
    .unwrap();
    let mut e = call.execution().unwrap().clone();
    let a = e.authorization(&r, &m).unwrap();
    let action = Action::BeginSigningAttempt {
        manifest: m,
        votes: sign("BeginSigningAttempt", &a.authorization_id, &holders, &keys),
    };
    e.advance(2, &call, &r, &mut usage, &action, None).unwrap();
    let s = e.signing.as_ref().unwrap();
    // Two identity-signed conflicting headers are replayable evidence even
    // if the sender was excluded from the eventual lock.
    use crate::threshold_history::{
        EvidenceRecord, HeaderClaim, HeaderEvidence, History, Record,
    };
    let mut history = History::default();
    let members = Record::committee(2, &state, &registrations).unwrap();
    let batch = Record::new(
        2,
        EvidenceRecord::Batch {
            signing: s.clone(),
            roster: members.id,
            mu: ByteArray::new([42; 64]),
        },
    )
    .unwrap();
    let anchor = batch.id;
    history.put(members);
    history.put(batch);
    let claim = |v| {
        let mut header = HeaderClaim {
            commitments: vec![Id::new([3; 32]); 31],
            ciphertext_root: Id::new([v; 32]),
            proof_digest: Id::new([4; 32]),
            signature: ByteBuf::new(),
        };
        header.signature = sign_threshold_vote(
            13,
            "SignAndShareHeader",
            &header.digest(s, 13, &ByteArray::new([42; 64])).unwrap().1,
            &keys[&13],
        )
        .unwrap();
        header
    };
    let mut header = claim(3);
    header.commitments[0] = state.share_commitments[&13];
    header.commitments[1] = state.share_commitments[&13];
    header.commitments[16] = state.share_commitments[&13];
    let malformed = ByteBuf::from(vec![0; 64]);
    header.proof_digest = Id::new(hash("ShareProof", &malformed).unwrap());
    let signed = |h: &HeaderClaim| SignedHeader {
        sender: 13,
        commitments: h.commitments.clone(),
        ciphertext_root: h.ciphertext_root,
        signature: sign_threshold_vote(
            13,
            "SignAndShareHeader",
            &h.digest(s, 13, &ByteArray::new([42; 64])).unwrap().1,
            &keys[&13],
        )
        .unwrap(),
        proof: malformed.clone(),
    };
    let verify = |signed, corrupt_path| {
        let mut paths = vec![tree.path(0).unwrap(), tree.path(1).unwrap()];
        if corrupt_path {
            paths[1].clear();
        }
        let evidence = FraudEvidence::InvalidShareProof {
            anchor,
            signed,
            leaves: leaves[..2].to_vec(),
            paths,
        };
        FraudEvidence::verify(
            "test",
            8,
            &history,
            &cbor2::to_canonical_vec(&evidence).unwrap(),
        )
    };
    assert_eq!(
        verify(signed(&header), false).unwrap().culprit,
        state.members[&13]
    );
    for size in [
        rta_zk::threshold::MAX_PROOF,
        rta_zk::threshold::MAX_PROOF + 1,
    ] {
        let mut padded = signed(&header);
        padded.proof = ByteBuf::from(vec![0; size]);
        let mut claim = header.clone();
        claim.proof_digest = Id::new(hash("ShareProof", &padded.proof).unwrap());
        padded.signature = signed(&claim).signature;
        assert_eq!(verify(padded, false).unwrap().culprit, state.members[&13]);
    }
    // A missing proof is normal. A signed false defense for this precise
    // header is evidence, while a reporter changing the bytes is not.
    let mut optimistic = header.clone();
    optimistic.proof_digest = Id::new(hash("ShareProof", &ByteBuf::new()).unwrap());
    let mut empty = signed(&optimistic);
    empty.proof.clear();
    assert!(verify(empty.clone(), false).is_err());
    let mut defense = crate::signing_batch::ShareDefense {
        proof: malformed.clone(),
        signature: ByteBuf::new(),
    };
    let original = optimistic
        .digest(s, 13, &ByteArray::new([42; 64]))
        .unwrap()
        .1;
    defense.signature = sign_threshold_vote(
        13,
        "SignAndShareDefense",
        &defense.digest(original).unwrap(),
        &keys[&13],
    )
    .unwrap();
    let check_defense = |response| {
        let evidence = FraudEvidence::InvalidSigningDefense {
            anchor,
            signed: empty.clone(),
            defense: response,
            leaves: leaves[..2].to_vec(),
            paths: vec![tree.path(0).unwrap(), tree.path(1).unwrap()],
        };
        FraudEvidence::verify(
            "test",
            8,
            &history,
            &cbor2::to_canonical_vec(&evidence).unwrap(),
        )
    };
    assert_eq!(
        check_defense(defense.clone()).unwrap().culprit,
        state.members[&13]
    );
    defense.proof[0] ^= 1;
    assert!(check_defense(defense).is_err());
    let mut altered = signed(&header);
    altered.proof.pop();
    assert!(verify(altered, false).is_err());
    for pos in [0, 1, 16] {
        let mut wrong = header.clone();
        wrong.commitments[pos] = Id::new([4; 32]);
        assert!(verify(signed(&wrong), true).is_err());
        assert_eq!(
            verify(signed(&wrong), false).unwrap().culprit,
            state.members[&13]
        );
    }
    let mut report = HeaderEvidence {
        version: 21,
        batch_anchor: anchor,
        sender: 13,
        first: claim(4),
        second: Some(claim(5)),
        replay: None,
    };
    let wire = cbor2::to_canonical_vec(&report).unwrap();
    let verdict = HeaderEvidence::verify("test", 8, &history, &wire).unwrap();
    assert_eq!(verdict.culprit, state.members[&13]);
    assert!(HeaderEvidence::verify("other", 8, &history, &wire).is_err());
    report.second = Some(report.first.clone());
    assert!(HeaderEvidence::verify(
        "test",
        8,
        &history,
        &cbor2::to_canonical_vec(&report).unwrap()
    )
    .is_err());
    history.put(Record::new(8, EvidenceRecord::Slash { event: verdict.id }).unwrap());
    assert!(HeaderEvidence::verify("test", 9, &history, &wire).is_err());
    let all = state.share_commitments.clone();
    let mut ready = BTreeMap::new();
    for i in 1..=9 {
        let d = hash("DeliveryReady", &(&s.batch, i as u32, &all)).unwrap();
        ready.insert(
            i,
            DeliveryReady {
                headers: all.clone(),
                signature: sign_threshold_vote(i, "DeliveryReady", &d, &keys[&i]).unwrap(),
            },
        );
    }
    let selected = s.clone();
    let lock = |first: u32| {
        let headers = (first..first + 9).map(|i| (i, all[&i])).collect();
        let msg = selected.selection_digest(&headers, &ready).unwrap();
        let votes = sign("LockSelection", &msg, &holders[..9], &keys);
        Action::LockSigningBatch {
            headers,
            ready: ready.clone(),
            votes,
        }
    };
    let mut injected = lock(1);
    if let Action::LockSigningBatch { ready, .. } = &mut injected {
        let digest = hash("DeliveryReady", &(&selected.batch, 10u32, &all)).unwrap();
        ready.insert(
            10,
            DeliveryReady {
                headers: all.clone(),
                signature: sign_threshold_vote(10, "DeliveryReady", &digest, &keys[&10])
                    .unwrap(),
            },
        );
    }
    assert!(e
        .advance(3, &call, &r, &mut usage, &injected, None)
        .is_err());
    let mut wrong = lock(1);
    if let Action::LockSigningBatch { headers, .. } = &mut wrong {
        headers.insert(8, ByteArray::new([77; 32]));
    }
    assert!(e.advance(3, &call, &r, &mut usage, &wrong, None).is_err());
    e.advance(3, &call, &r, &mut usage, &lock(1), None).unwrap();
    assert!(e.advance(4, &call, &r, &mut usage, &lock(2), None).is_err());
    assert!(e.advance(4, &call, &r, &mut usage, &lock(1), None).is_err());
    {
        use crate::threshold_history::BroadcastFrame;
        let signing = e.signing.clone().unwrap();
        let decision =
            Id::new(hash("SigningDecision", signing.lock.as_ref().unwrap()).unwrap());
        let roster = Record::committee(2, &state, &registrations).unwrap().id;
        let locked = Record::new(
            3,
            EvidenceRecord::Batch {
                signing,
                roster,
                mu: ByteArray::new([42; 64]),
            },
        )
        .unwrap();
        let locked_id = locked.id;
        history.put(locked);
        let frame = |sender, value| {
            let mut f = BroadcastFrame {
                decision,
                sender,
                round: 9,
                payload_digest: Id::new([value; 32]),
                signature: ByteBuf::new(),
            };
            f.signature = sign_threshold_vote(
                sender,
                "SigningBroadcast",
                &f.digest().unwrap(),
                &keys[&sender],
            )
            .unwrap();
            f
        };
        let verify_pair = |anchor, first_frame, second_frame| {
            let report = FraudEvidence::MpcEquivocation {
                anchor,
                first_frame,
                second_frame,
            };
            FraudEvidence::verify(
                "test",
                8,
                &history,
                &cbor2::to_canonical_vec(&report).unwrap(),
            )
        };
        let v = verify_pair(locked_id, frame(1, 1), frame(1, 2)).unwrap();
        assert_eq!(v.culprit, state.members[&1]);
        assert_eq!(
            v.id,
            verify_pair(locked_id, frame(1, 2), frame(1, 1)).unwrap().id
        );
        assert!(verify_pair(anchor, frame(1, 1), frame(1, 2)).is_err());
        assert!(verify_pair(locked_id, frame(1, 1), frame(1, 1)).is_err());
        assert!(verify_pair(locked_id, frame(1, 1), frame(2, 2)).is_err());
        assert!(verify_pair(locked_id, frame(13, 1), frame(13, 2)).is_err());
        let mut forged = frame(1, 2);
        forged.signature[0] ^= 1;
        assert!(verify_pair(locked_id, frame(1, 1), forged).is_err());
    }
    let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
    let checks_root = ByteArray::new([25; 32]);
    let result = hash("BatchRejected", &(d, checks_root)).unwrap();
    let votes = sign("BatchRejected", &result, &holders[..9], &keys);
    e.advance(
        4,
        &call,
        &r,
        &mut usage,
        &Action::RecordBatchRejection { checks_root, votes },
        None,
    )
    .unwrap();
    assert_eq!(e.attempt_deadline, 4 + ATTEMPT_TTL);
    assert_eq!(e.signing.as_ref().unwrap().batch.slot_indices, vec![2, 3]);
    assert!(e.advance(5, &call, &r, &mut usage, &lock(2), None).is_err());
    e.close().unwrap();
    assert!(usage.bundle_spent(&e.context, state.epoch, 7));
    assert!(e.advance(6, &call, &r, &mut usage, &action, None).is_err());
}

#[test]
fn crl_and_self_test_restore_check_the_same_bundle_invariants() {
    let (state, regs, keys) = members(Slot::Ica);
    let mut usage = Accounting::genesis([44; 32]);
    usage.signed_genesis = true;
    usage.ceremonies.entry(Slot::Ica).or_default().active_epoch = state.epoch;
    let issuer = crate::pki_chain::QuantumTrustPkiBlockchain::genesis_dns().0;
    let crl =
        crate::orders::CrlOrder::prepare(&issuer, [42; 20], 1_750_000_000, 1, &[]).unwrap();
    let mut call =
        Call::enqueue_crl("test", 17, 10, Slot::Ica, &state.public_key_bytes, crl).unwrap();
    let r = Roster {
        state: &state,
        registrations: &regs,
    };
    let manifest = Manifest {
        bundle_id: 9,
        holders: (1..=9).collect(),
        width: 2,
        slots_root: Id::new([1; 32]),
        bind_transcript_root: Id::new([2; 32]),
        prep_id: Id::new([3; 32]),
    };
    let mut e = call.execution().unwrap().clone();
    let a = e.authorization(&r, &manifest).unwrap();
    let votes = sign(
        "BeginSigningAttempt",
        &a.authorization_id,
        &manifest.holders,
        &keys,
    );
    let before = usage.clone();
    e.advance(
        11,
        &call,
        &r,
        &mut usage,
        &Action::BeginSigningAttempt { manifest, votes },
        None,
    )
    .unwrap();
    *call.execution_mut() = Some(e.clone());
    let pk = state.public_key_bytes.as_slice().try_into().unwrap();
    call.validate_pending("test", &usage, pk).unwrap();
    assert!(call.validate_pending("test", &before, pk).is_err());
    for corruption in 0..4 {
        let mut bad = e.clone();
        let s = bad.signing.as_mut().unwrap();
        match corruption {
            0 => bad.attempt_deadline = bad.context.expires_at_height + 1,
            1 => s.batch.slot_indices.swap(0, 1),
            2 => s.manifest.bundle_id += 1,
            _ => s.participants = vec![1],
        }
        *call.execution_mut() = Some(bad);
        assert!(call.validate_pending("test", &usage, pk).is_err());
    }
}

#[test]
fn pre_rootance_accounting_keeps_its_canonical_encoding() {
    // Seven original fields. No URL selector was present in old signed snapshots.
    let mut wire = hex::decode("a701a4015820").unwrap();
    wire.extend_from_slice(&[44; 32]);
    wire.extend(hex::decode("0200031a0010000004f402a003a004a005f406a007a0").unwrap());
    let old: Accounting = cbor2::from_slice(&wire).unwrap();
    assert!(!old.rootance_issuer_urls);
    assert_eq!(cbor2::to_canonical_vec(&old).unwrap(), wire);
    let current = Accounting::genesis([44; 32]);
    assert!(current.rootance_issuer_urls);
    assert_ne!(current.issuer_urls(), old.issuer_urls());
}

#[test]
fn sparse_spending_and_retirement_survive_canonical_cbor() {
    let mut a = Accounting::genesis([44; 32]);
    let mut call = base_call();
    call.enqueue(
        "test",
        &a,
        &[33; PK_BYTES],
        None,
        151,
        (call.caller_account(), Id::new([22; 32])),
    )
    .unwrap();
    let c = &call.execution().unwrap().context;
    for id in [BUNDLE_END - 1, 3, 1, 2] {
        a.consume_bundle(c, 1, id).unwrap();
    }
    assert!(!a.can_allocate(c, 1, 2));
    assert!(a.can_allocate(c, 1, 4));
    assert!(!a.can_allocate(c, 1, BUNDLE_END));
    a.consume_bundle(c, 2, 2).unwrap();
    let ranges = &a.spent_bundles[&(c.key_slot.tag_byte(), c.key_id, 1)];
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[&1], 3);
    a.rotation_seq.insert(Slot::VetKd, 1);
    a.master.retired = true;
    a.replace_retired_master(Id::new([45; 32])).unwrap();
    a.master.retired = true;
    assert!(a.replace_retired_master(Id::new([44; 32])).is_err());
    let bytes = cbor2::to_canonical_vec(&a).unwrap();
    assert!(!bytes.windows(5).any(|w| w == b"VetKd"));
    let restored: Accounting = cbor2::from_slice(&bytes).unwrap();
    assert_eq!(restored, a);
    restored.validate([45; 32]).unwrap();
}

#[test]
fn release_needs_unanimous_open_and_threshold_ack_at_deadline() {
    release_with_context(false);
}

#[test]
fn signed_genesis_and_rotation_require_dedicated_test_and_frozen_roster() {
    release_with_context(true);
}

fn release_with_context(is_test: bool) {
    use crate::committee::{CommitteeEpochPhase, ReshareSession};
    use fips204::traits::Signer;
    let master = crate::pq_vetkd::PqVetKdMasterPublicKey {
        version: 3,
        rho_a: Id::new([11; 32]),
        b_packed: std::sync::Arc::new(ByteBuf::new()),
        mpk_digest: Id::new([0; 32]),
        threshold: 9,
        num_parties: 13,
        dealer_count: 5,
    };
    let (mut state, regs, keys) = members(Slot::Ica);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[91; 32]);
    let pk = pk.into_bytes();
    state.public_key_bytes = ByteBuf::from(pk.to_vec());
    let r = Roster {
        state: &state,
        registrations: &regs,
    };
    let mut usage = Accounting::genesis([44; 32]);
    let mut call = if is_test {
        usage.signed_genesis = true;
        assert!(usage.require_active(Some(&state), Slot::Ica).is_err());
        let target = TestTarget::next("test", &usage, &state, &regs, 1).unwrap();
        let mut grant = TestGrant {
            target,
            ciphertext: None,
            votes: Votes::new(),
        };
        let ids: Vec<_> = (1..=9).collect();
        grant.votes = sign(
            "AuthorizeCommitteeSelfTest",
            &grant.digest().unwrap(),
            &ids[..8],
            &keys,
        );
        assert!(grant
            .verify("test", 1, &usage, &state, &regs, &master)
            .is_err());
        grant.votes = sign(
            "AuthorizeCommitteeSelfTest",
            &grant.digest().unwrap(),
            &ids,
            &keys,
        );
        grant
            .verify("test", 1, &usage, &state, &regs, &master)
            .unwrap();
        assert!(grant
            .verify("foreign", 1, &usage, &state, &regs, &master)
            .is_err());
        let call = grant.enqueue("test", 1, 1, &mut usage).unwrap();
        assert!(grant
            .verify("test", 1, &usage, &state, &regs, &master)
            .is_err());
        call.validate_pending("test", &usage, &pk).unwrap();
        call
    } else {
        base_call()
    };
    if !is_test {
        call.enqueue(
            "test",
            &usage,
            &pk,
            None,
            151,
            (call.caller_account(), Id::new([22; 32])),
        )
        .unwrap();
    }
    let mut e = call.execution().unwrap().clone();
    let holders: Vec<_> = (1..=10).collect();
    let manifest = Manifest {
        bundle_id: 3,
        holders: holders.clone(),
        width: 2,
        slots_root: Id::new([1; 32]),
        bind_transcript_root: Id::new([2; 32]),
        prep_id: Id::new([3; 32]),
    };
    let a = e.authorization(&r, &manifest).unwrap();
    let votes = sign(
        "BeginSigningAttempt",
        &a.authorization_id,
        &holders[..9],
        &keys,
    );
    let begin = Action::BeginSigningAttempt { manifest, votes };
    let mut expired = e.clone();
    expired.valid_through = 121;
    assert!(expired
        .advance(121, &call, &r, &mut usage, &begin, None)
        .is_err());
    assert!(!usage.bundle_spent(&e.context, state.epoch, 3));
    e.advance(121, &call, &r, &mut usage, &begin, None).unwrap();
    if is_test {
        let mut staged = call.clone();
        *staged.execution_mut() = Some(e.clone());
        staged.validate_pending("test", &usage, &pk).unwrap();
        staged
            .execution_mut()
            .as_mut()
            .unwrap()
            .signing
            .as_mut()
            .unwrap()
            .batch
            .slot_indices
            .clear();
        assert!(staged.validate_pending("test", &usage, &pk).is_err());
    }
    for batch in 0..=u64::from(is_test) {
        let headers: Headers = (1..=9).map(|i| (i, Id::new([i as u8; 32]))).collect();
        let b = &e.signing.as_ref().unwrap().batch;
        let ready = holders
            .iter()
            .map(|&i| {
                let msg = hash("DeliveryReady", &(b, i, &headers)).unwrap();
                (
                    i,
                    DeliveryReady {
                        headers: headers.clone(),
                        signature: sign_threshold_vote(i, "DeliveryReady", &msg, &keys[&i])
                            .unwrap(),
                    },
                )
            })
            .collect();
        let selection = e
            .signing
            .as_ref()
            .unwrap()
            .selection_digest(&headers, &ready)
            .unwrap();
        let votes = sign("LockSelection", &selection, &holders, &keys);
        e.advance(
            122 + 2 * batch,
            &call,
            &r,
            &mut usage,
            &Action::LockSigningBatch {
                headers,
                ready,
                votes,
            },
            None,
        )
        .unwrap();
        if is_test && batch == 0 {
            let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
            let checks_root = Id::new([31; 32]);
            let result = hash("BatchRejected", &(d, checks_root)).unwrap();
            let votes = sign("BatchRejected", &result, &holders, &keys);
            let reject = Action::RecordBatchRejection { checks_root, votes };
            for width in [1, 2, 4, 8, 16] {
                let mut last = e.clone();
                let s = last.signing.as_mut().unwrap();
                s.manifest.width = width;
                for idx in 0..(16 / width) {
                    s.batch.batch_idx = idx as u32;
                    s.batch.slot_indices =
                        rta_zk::threshold::batch_slots(1, width, idx as u32).unwrap();
                    assert_eq!(s.batch.is_last(), (idx + 1) * width == 16);
                }
                let lock = s.lock.as_mut().unwrap();
                lock.batch = s.batch.clone();
                let digest = hash("BatchRejected", &(lock, checks_root)).unwrap();
                let votes = sign("BatchRejected", &digest, &holders, &keys);
                assert!(last.valid_through > 123 && last.context.expires_at_height > 123);
                last.advance(
                    123,
                    &call,
                    &r,
                    &mut usage,
                    &Action::RecordBatchRejection { checks_root, votes },
                    None,
                )
                .unwrap();
                assert!(last.signing.is_none());
            }
            let mut final_slot = e.clone();
            final_slot.valid_through = 123;
            final_slot
                .advance(123, &call, &r, &mut usage, &reject, None)
                .unwrap();
            assert!(final_slot.signing.is_none());
            e.advance(123, &call, &r, &mut usage, &reject, None)
                .unwrap();
        }
    }
    let winner = e.signing.as_ref().unwrap().batch.slot_indices[0];
    assert_eq!(winner, if is_test { 2 } else { 0 });
    let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
    let decision = Id::new(hash("SigningDecision", d).unwrap());
    let checks_root = Id::new([123; 32]);
    let open = hash("OpenWinner", &(decision, winner, checks_root)).unwrap();
    let Call::ThresholdX509Sign { tbs_der, .. } = &call else {
        panic!()
    };
    let sig = sk.try_sign(tbs_der, call.signing_context()).unwrap();
    let ack = hash(
        "ReleaseAck",
        &(
            decision,
            winner,
            Bytes::new(&Sha256::digest(tbs_der)),
            Bytes::new(&Sha256::digest(sig)),
        ),
    )
    .unwrap();
    let mut x = SigningReceipt {
        slot: winner,
        checks_root,
        signature: ByteBuf::from(sig.to_vec()),
        open_winner: sign("OpenWinner", &open, &holders, &keys),
        release_ack: sign("ReleaseAck", &ack, &holders[..9], &keys),
    };
    let mut submit = |h, signing| {
        e.advance(
            h,
            &call,
            &r,
            &mut usage,
            &Action::DeliverSigningReceipt { signing },
            None,
        )
    };
    let v = x.open_winner.remove(&10).unwrap();
    assert!(submit(150, x.clone()).is_err());
    x.open_winner.insert(10, v);
    let v = x.release_ack.remove(&9).unwrap();
    assert!(submit(150, x.clone()).is_err());
    x.release_ack.insert(9, v);
    x.signature[100] ^= 1;
    assert!(submit(150, x.clone()).is_err());
    x.signature[100] ^= 1;
    assert!(submit(152, x.clone()).is_err());
    if is_test {
        let mut wrong = x.clone();
        wrong.signature = ByteBuf::from(sk.try_sign(tbs_der, b"").unwrap().to_vec());
        assert_eq!(
            submit(151, wrong).unwrap_err(),
            "FIPS 204 verification failed"
        );
        let done = submit(151, x.clone()).unwrap().unwrap();
        let test = e.self_test.as_ref().unwrap();
        let action = Action::DeliverSigningReceipt { signing: x };
        assert_eq!(
            call.finish_test(test, &mut usage, &master, 151, &action)
                .unwrap(),
            done
        );
        usage.require_active(Some(&state), Slot::Ica).unwrap();
        assert!(TestTarget::next("test", &usage, &state, &regs, 152).is_err());

        let rotation = Id::new([99; 32]);
        state.pending_reshare = Some(ReshareSession {
            rotation_id: Some(rotation),
            target_epoch: 2,
            attempt: 1,
            target_threshold: 9,
            target_members: state.members.clone(),
            new_share_commitments: state.share_commitments.clone(),
            transport_keys: state
                .members
                .iter()
                .map(|(&i, a)| (i, regs[a].kem_ek.clone()))
                .collect(),
            phase: CommitteeEpochPhase::SelfTest {
                deadline_height: 500,
            },
            qualified_dealers: (1..=9).collect(),
            dealings: BTreeMap::new(),
            complaints: vec![],
            target_pairs: BTreeMap::new(),
            target_pair_versions: BTreeMap::new(),
            test_message_digest: Id::new([98; 32]),
        });
        let target = TestTarget::next("test", &usage, &state, &regs, 152).unwrap();
        assert_ne!(target.challenge, test.challenge);
        assert!(TestTarget::next("test", &usage, &state, &regs, 501).is_err());
        let next = TestGrant {
            target: target.clone(),
            ciphertext: None,
            votes: Votes::new(),
        }
        .enqueue("test", 152, 2, &mut usage)
        .unwrap();
        assert_eq!(
            target
                .resolve("test", &usage, &state, &regs, 153)
                .unwrap()
                .epoch,
            2
        );
        assert!(TestTarget::check_pass("test", &usage, &state, &regs, 153, &[0; 32]).is_err());
        // Model the activation guard after the receipt verification tested above.
        let Receipt::CommitteeTestPassed { proof, .. } = next
            .finish_test(&target, &mut usage, &master, 160, &action)
            .unwrap()
        else {
            panic!()
        };
        assert!(usage.active(Slot::Ica, 1));
        assert!(!usage.active(Slot::Ica, 2));
        TestTarget::check_pass("test", &usage, &state, &regs, 161, &proof[..]).unwrap();
        assert!(TestTarget::check_pass("test", &usage, &state, &regs, 161, &[0; 32]).is_err());
        state
            .pending_reshare
            .as_mut()
            .unwrap()
            .new_share_commitments
            .insert(1, Id::new([91; 32]));
        assert!(
            TestTarget::check_pass("test", &usage, &state, &regs, 161, &proof[..]).is_err()
        );
        return;
    }
    assert!(matches!(
        submit(151, x).unwrap(),
        Some(Receipt::X509CertificateIssued { .. })
    ));
}

#[test]
fn rotation_requires_active_quorum_complete_target_and_fresh_sequence() {
    let (state, regs, keys) = members(Slot::VetKd);
    let roster = Roster {
        state: &state,
        registrations: &regs,
    };
    let transport = (1..=13)
        .map(|i| {
            let (ek, _) = rta_zk::ml_kem_768_keygen_from_seed([i as u8; 32], [21; 32]);
            (i, ByteBuf::from(ek.to_vec()))
        })
        .collect();
    let pairs = state
        .pairwise_seed_commitments
        .keys()
        .map(|&k| {
            let ctx = hash("test-pair-rot", &k).unwrap();
            let seed = hash("test-pair-seed", &k).unwrap();
            (k, Id::new(rta_zk::vetkd_air::pair::derive(&ctx, &seed)))
        })
        .collect();
    let mut consent = RotationConsent {
        pair_versions: state.pair_versions.clone(),
        transport,
        pairs,
        reserve_digest: Id::new([4; 32]),
        old_votes: Votes::new(),
        joining_votes: Votes::new(),
    };
    let digest = consent
        .rotation_id("test", 1, &roster, &state.members, 9)
        .unwrap();
    let ids: Vec<_> = (1..=13).collect();
    consent.old_votes = sign("Rotation", &digest, &ids[..9], &keys);
    assert!(consent
        .verify("test", 1, &roster, &state.members, 9)
        .is_err());
    consent.joining_votes = sign("JoinRotation", &digest, &ids, &keys);
    assert_eq!(
        consent
            .verify("test", 1, &roster, &state.members, 9)
            .unwrap(),
        digest
    );
    assert!(consent
        .verify("test", 2, &roster, &state.members, 9)
        .is_err());
    consent.pairs.remove(&(1, 13));
    assert!(consent
        .verify("test", 1, &roster, &state.members, 9)
        .is_err());
}

#[test]
fn mask_evidence_requires_both_signed_headers_and_an_authenticated_session_opening() {
    use crate::{
        pq_vetkd::protocol::MaskClaim,
        threshold_history::{EvidenceRecord, FraudEvidence, History, Record},
    };
    let (state, regs, keys) = members(Slot::VetKd);
    let mut call = base_call();
    let usage = Accounting::genesis([31; 32]);
    call.enqueue(
        "test",
        &usage,
        &[44; 1952],
        None,
        151,
        (call.caller_account(), Id::new([22; 32])),
    )
    .unwrap();
    let mut e = call.execution().unwrap().clone();
    e.context.key_id = usage.master.master_key_id;
    e.context.key_slot = Slot::VetKd;
    let ids: Vec<u32> = (1..=9).collect();
    let roster = Roster {
        state: &state,
        registrations: &regs,
    };
    let pair_root = roster.pair_root().unwrap();
    let d = VetKdDecision {
        attempt: e.authorization(&roster, &(&ids, pair_root)).unwrap(),
        session_id: 1,
        use_index: 4,
        slot_id: 3,
        signers: ids,
        pair_version_root: pair_root,
    };
    let decision = hash("VetKdDecision", &d).unwrap();
    let make = |id, aux_tag, output| {
        let mut claim = MaskClaim {
            node: id,
            commitments: vec![state.share_commitments[&id], Id::new(aux_tag), Id::new([4; 32])],
            output_digest: Id::new(output),
            proof_digest: Id::new([2; 32]),
            signature: ByteBuf::new(),
            delta_z_digest: Id::new([6; 32]),
            is_dispute_proof: true,
        };
        claim.signature = sign_threshold_vote(
            id,
            "VetKdShare",
            &claim.message(decision, 1, 4).unwrap(),
            &keys[&id],
        )
        .unwrap();
        claim
    };
    let members_rec = Record::committee(2, &state, &regs).unwrap();
    let entry = Record::new(
        2,
        EvidenceRecord::Derivation {
            derivation: d,
            input_digest: Id::new([77; 32]),
            roster: members_rec.id,
        },
    )
    .unwrap();
    let anchor = entry.id;
    let mut history = History::default();
    history.put(members_rec);
    history.put(entry);

    // Wrong commitment length (!= 3) or wrong root commitment is rejected (`V07`).
    let mut bad_layout = make(2, [7; 32], [1; 32]);
    bad_layout.commitments.push(Id::new([8; 32]));
    let bad_wire = cbor2::to_canonical_vec(&FraudEvidence::VetKdShareEquivocation {
        anchor,
        left: make(2, [7; 32], [1; 32]),
        right: bad_layout,
    })
    .unwrap();
    assert!(FraudEvidence::verify("test", 3, &history, &bad_wire).is_err());

    let double = |aux_tag, output| {
        cbor2::to_canonical_vec(&FraudEvidence::VetKdShareEquivocation {
            anchor,
            left: make(2, [7; 32], [1; 32]),
            right: make(2, aux_tag, output),
        })
        .unwrap()
    };
    assert!(FraudEvidence::verify("test", 3, &history, &double([7; 32], [1; 32])).is_err());
    // A regenerated proof can change its auxiliary commitment while
    // authenticating the same semantic output. Only different outputs conflict.
    assert!(FraudEvidence::verify("test", 3, &history, &double([9; 32], [1; 32])).is_err());
    let divergent = double([9; 32], [3; 32]);
    let verdict = FraudEvidence::verify("test", 3, &history, &divergent).unwrap();
    assert_eq!(verdict.culprit, state.members[&2]);
    history.put(Record::new(3, EvidenceRecord::Slash { event: verdict.id }).unwrap());
    assert!(FraudEvidence::verify("test", 4, &history, &divergent).is_err());
}
#[test]
fn master_budget_is_global_and_spent_before_delivery() {
    let (state, registrations, keys) = members(Slot::VetKd);
    let r = Roster {
        state: &state,
        registrations: &registrations,
    };
    let mut usage = Accounting::genesis([12; 32]);
    usage.master.used = MASTER_LIMIT - 13;
    let mut counts = [0; 13];
    for first in 0..13 {
        let mut ids: Vec<_> = (0..9).map(|x| 1 + (first + x) % 13).collect();
        ids.sort();
        for &i in &ids {
            counts[(i - 1) as usize] += 1;
        }
        let mut call = base_call();
        call.enqueue(
            "test",
            &usage,
            &[44; 1952],
            None,
            151,
            (call.caller_account(), Id::new([22; 32])),
        )
        .unwrap();
        let mut e = call.execution().unwrap().clone();
        e.context.call_id = first as u64 + 1;
        e.context.key_id = usage.master.master_key_id;
        e.context.key_slot = Slot::VetKd;
        let a = e
            .authorization(&r, &(&ids, r.pair_root().unwrap()))
            .unwrap();
        let votes = sign("AuthorizeVetKdAttempt", &a.authorization_id, &ids, &keys);
        let cmd = Action::AuthorizeVetKdAttempt {
            signers: ids,
            votes,
        };
        let mut other = e.clone();
        e.advance(2, &call, &r, &mut usage, &cmd, None).unwrap();
        let d = e.derivation.as_ref().unwrap();
        assert_eq!(d.use_index, MASTER_LIMIT - 12 + first as u64);
        assert_eq!(d.session_id, first as u64 + 1);
        let before = usage.clone();
        e.close().unwrap();
        assert_eq!(before, usage);
        if first == 12 {
            assert!(other.advance(2, &call, &r, &mut usage, &cmd, None).is_err());
        }
    }
    assert_eq!(counts, [9; 13]);
    assert_eq!(usage.master.used, MASTER_LIMIT);
}
