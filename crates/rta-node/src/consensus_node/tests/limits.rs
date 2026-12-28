//! Memory limits in bytes, and what happens when storage fails.

use super::*;
use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
use rta_core::records::*;

/// A transaction with a signature of `bytes`. Its signature is not checked by the pool itself.
fn tx(template: &GenesisTemplate, id: u128, nonce: u64, bytes: usize) -> SignedPasskeyTx {
    let sender = AccountId::from_u128((1u128 << 64) + id);
    SignedPasskeyTx {
        chain_id: template.chain_id.clone(),
        sender,
        cred_id: "k".into(),
        nonce,
        payload: SystemPrimitivePayload::TransferGas {
            to: sender,
            amount: 1,
        },
        signature: ByteBuf::from(vec![0x5A; bytes]),
        record_witness: None,
    }
}

/// 16,384 transactions of up to 1 MiB each would take 16 GB.
#[test]
fn mempool_is_limited_in_bytes_in_total_and_per_sender() {
    let (template, schemes) = four_validator_setup(0xE4);
    let mut state = ConsensusState::new(template.clone(), schemes[0].clone());
    let large = 1_000_000;
    let mut accepted = Vec::new();
    for id in 0..100 {
        let tx = tx(&template, id, 1, large);
        match state.try_submit_tx(tx.clone()) {
            Ok(added) => {
                assert!(added);
                accepted.push(tx.signing_digest());
            }
            Err(e) => {
                assert_eq!(e, "MEMPOOL_FULL");
                break;
            }
        }
    }
    assert_eq!(accepted.len(), MAX_MEMPOOL_BYTES / (large + 1024));
    assert_eq!(state.mempool_len(), accepted.len());

    // What a micro-batch brings is limited just the same.
    let late = tx(&template, 200, 1, large);
    let entry = MempoolTxEntry::new(late.clone(), late.signing_digest(), None);
    assert_eq!(state.ingest_verified_micro_batch_entries(vec![entry]), 0);

    // Every removal gives its room back.
    for round in 0..3 {
        state.apply_proposal_pool_cleanup(ProposalPoolCleanup {
            deferred_digests: accepted.iter().take(5).copied().collect(),
            ..Default::default()
        });
        state.apply_proposal_pool_cleanup(ProposalPoolCleanup {
            permanently_rejected: accepted.iter().copied().collect(),
            ..Default::default()
        });
        assert_eq!(state.mempool_len(), 0);
        for (id, digest) in (0..).zip(&mut accepted) {
            let tx = tx(&template, id, round + 2, large);
            *digest = tx.signing_digest();
            assert_eq!(state.try_submit_tx(tx), Ok(true));
        }
        assert_eq!(state.try_submit_tx(late.clone()), Err("MEMPOOL_FULL"));
    }

    let mut state = ConsensusState::new(template.clone(), schemes[0].clone());
    assert_eq!(state.try_submit_tx(tx(&template, 1, 1, large)), Ok(true));
    let second = tx(&template, 1, 2, large);
    assert_eq!(state.try_submit_tx(second), Err("MEMPOOL_SENDER_FULL"));
    assert_eq!(state.try_submit_tx(tx(&template, 1, 2, 3_400)), Ok(true));
    assert_eq!(state.try_submit_tx(tx(&template, 2, 1, large)), Ok(true));
}

fn zero_gas_tx(
    template: &GenesisTemplate,
    id: u128,
    nonce: u64,
    collection: &str,
    action: RecordAction,
) -> SignedPasskeyTx {
    let mut tx = tx(template, id, nonce, 64);
    tx.payload = SystemPrimitivePayload::Records {
        request: Box::new(RecordRequest {
            target: CollectionRef {
                ns_owner: NamespaceOwner::gov(),
                collection_slug: collection.into(),
                expected_instance_id: 1,
                expected_policy_seq: 1,
            },
            action,
            projection: Default::default(),
            read_collections: vec![],
            max_debit_gas: 0,
        }),
    };
    assert!(tx.payload.is_zero_gas());
    tx
}

/// `id` reveals the ballot of `voter`.
fn reveal(template: &GenesisTemplate, id: u128, nonce: u64, voter: u128) -> SignedPasskeyTx {
    let command = GovernanceCommand::RevealGovernanceVote {
        proposal: ProposalRef {
            proposal_id: 1,
            action_digest: [7; 32].into(),
        },
        opening: BallotOpening {
            voter: AccountId::from_u128((1u128 << 64) + voter),
            role: VoteRole::Member,
            choice: VoteChoice::Yes,
            salt: [8; 32].into(),
        },
    };
    let command = Box::new(command);
    zero_gas_tx(
        template,
        id,
        nonce,
        "config",
        RecordAction::GovernanceV1 { command },
    )
}

fn reject(state: &mut ConsensusState, tx: &SignedPasskeyTx) {
    state.apply_proposal_pool_cleanup(ProposalPoolCleanup {
        permanently_rejected: BTreeSet::from([tx.signing_digest()]),
        ..Default::default()
    });
    assert!(!state.mempool.iter().any(|e| e.tx == *tx));
}

/// After the timelock anyone can open anyone's ballot. A reveal that never executes, because an
/// earlier nonce is missing, used to keep the voter's own reveal out of every mempool.
#[test]
fn a_stuck_reveal_does_not_block_the_same_reveal_of_another_sender() {
    let (template, schemes) = four_validator_setup(0xE5);
    let mut state = ConsensusState::new(template.clone(), schemes[0].clone());
    let (stuck, own) = (reveal(&template, 1, 7, 2), reveal(&template, 2, 1, 2));
    let other = reveal(&template, 1, 8, 3);
    for tx in [&stuck, &own, &other] {
        assert_eq!(state.try_submit_tx(tx.clone()), Ok(true));
    }
    // A sender still cannot fill the lane with reveals of one ballot.
    let again = reveal(&template, 1, 9, 2);
    assert_eq!(
        state.try_submit_tx(again.clone()),
        Err("MEMPOOL_DUPLICATE_REVEAL")
    );

    // Once one of them is final, the others can only fail.
    let mut superseded = state.mempool.superseded_reveals(std::slice::from_ref(&own));
    superseded.sort_unstable();
    let mut expected = vec![stuck.signing_digest(), own.signing_digest()];
    expected.sort_unstable();
    assert_eq!(superseded, expected);
    reject(&mut state, &stuck);
    assert_eq!(state.try_submit_tx(again), Ok(true));
}

#[test]
fn zero_gas_cooldown_does_not_hold_back_revocations_and_reveals() {
    let (template, schemes) = four_validator_setup(0xE6);
    let mut state = ConsensusState::new(template.clone(), schemes[0].clone());
    let revoke = |nonce| {
        let mut tx = tx(&template, 1, nonce, 64);
        tx.payload = SystemPrimitivePayload::RevokeCert {
            serial_be: vec![1; 16].into(),
            reason_code: 1,
            revocation_utc: String::new(),
        };
        tx
    };
    let delete = |nonce| zero_gas_tx(&template, 1, nonce, "a", RecordAction::DeleteAppCollection);
    // Losing a race against the same revocation or reveal is not an offense.
    for lost in [revoke(1), reveal(&template, 1, 1, 2)] {
        assert_eq!(state.try_submit_tx(lost.clone()), Ok(true));
        reject(&mut state, &lost);
    }
    assert_eq!(state.try_submit_tx(delete(1)), Ok(true));
    reject(&mut state, &delete(1));
    assert_eq!(
        state.try_submit_tx(delete(2)),
        Err("MEMPOOL_ZERO_GAS_COOLDOWN")
    );
    let paid = tx(&template, 1, 4, 64);
    for tx in [revoke(2), reveal(&template, 1, 3, 2), paid] {
        assert_eq!(state.try_submit_tx(tx), Ok(true));
    }
    state.canonical_chain.height += pools::ZERO_GAS_REJECT_COOLDOWN_BLOCKS;
    assert_eq!(state.try_submit_tx(delete(5)), Ok(true));
}

/// 512 full blocks would take 3.5 GB. The archive serves whatever memory has dropped.
#[test]
fn finalized_blocks_in_memory_are_limited_in_bytes() {
    deterministic::Runner::seeded(0x51AB_9940).start(|context| async move {
        let (template, schemes) = four_validator_setup(0xE8);
        let node = context.child("node");
        let (mut state, mut store) =
            open_node(node, "limited", &template, schemes[0].clone()).await;
        extend(&mut state, &mut store, &schemes, 0, 2).await;
        let size = |state: &ConsensusState, height| {
            let entry = state.finalized_entry_at(height).unwrap();
            let block = cbor2::serialized_size(&entry.simplex_block).unwrap() as usize;
            2 * (block + entry.encoded_certificate.len())
        };
        assert_eq!(state.finalized_entries().len(), 2);
        state.finalized_log.max_bytes = 4 * size(&state, 2);

        for view in 3..=12 {
            let (mut entry, delta) = finalize_next(&mut state, &mut store, &schemes, 0, view).await;
            store.commit_entry(&mut entry, &delta).await.unwrap();
            let kept = state.finalized_entries();
            let bytes: usize = kept.iter().map(|e| size(&state, e.height)).sum();
            assert!(bytes <= state.finalized_log.max_bytes);
            assert_eq!(kept.last().unwrap().height, view);
        }
        let kept = state.finalized_entries().len();
        assert!((2..=4).contains(&kept), "{kept} blocks kept");
        assert_eq!(state.finalized_count(), 12);
        assert!(state.finalized_info_at(1).is_none());
        assert!(store.get_block_record(1).await.unwrap().is_some());

        // The newest block stays whatever its size.
        state.finalized_log.max_bytes = 1;
        extend_by_one(&mut state, &mut store, &schemes, 13).await;
        assert_eq!(state.finalized_entries().len(), 1);
        assert!(state.finalized_entry_at(13).is_some());
    });
}

async fn extend_by_one(
    state: &mut ConsensusState,
    store: &mut SimStore,
    schemes: &[MlDsa65SimplexScheme],
    view: u64,
) {
    let (mut entry, delta) = finalize_next(state, store, schemes, 0, view).await;
    store.commit_entry(&mut entry, &delta).await.unwrap();
}

/// After a failed commit the storage task used to go on with the next block, while consensus
/// kept voting on a state that was not on disk.
#[test]
fn storage_failure_stops_the_validator_and_a_restart_continues() {
    deterministic::Runner::seeded(0x51AB_9941).start(|context| async move {
        let (template, schemes) = four_validator_setup(0xEC);
        let node = context.child("node");
        let (mut state, mut store) =
            open_node(node, "failing", &template, schemes[0].clone()).await;
        extend(&mut state, &mut store, &schemes, 0, 2).await;
        let root = store.state_root();
        let (entry, delta) = finalize_next(&mut state, &mut store, &schemes, 0, 3).await;

        let (archive, rx) = futures::channel::mpsc::unbounded();
        let state = Arc::new(Mutex::new(state));
        let committer = spawn_qmdb_committer(context.child("committer"), store, state, rx);
        let consensus = context
            .child("consensus")
            .spawn(|_| async { futures::future::pending::<()>().await });
        let mut stopped = Box::pin(first_to_stop(vec![
            ("consensus", consensus),
            ("storage", committer),
        ]));
        let height = |archive: ArchiveSender| async move {
            query_archive(Some(&archive), |tx| ArchiveRequest::Info(2, tx)).await
        };
        assert!(height(archive.clone()).await.is_some());
        assert!(futures::FutureExt::now_or_never(&mut stopped).is_none());

        context
            .storage()
            .set_config(FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.0),
                mode: PartialWriteMode::Subset,
            }));
        archive
            .unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta)))
            .unwrap();
        assert_eq!(stopped.await, "storage");
        assert!(height(archive).await.is_none());

        context.storage().set_config(FaultConfig::default());
        let node = context.child("restarted");
        let (mut state, mut store) =
            open_node(node, "failing", &template, schemes[0].clone()).await;
        assert_eq!((store.committed_height(), store.state_root()), (2, root));
        assert_eq!(state.canonical_chain.height, 2);
        extend(&mut state, &mut store, &schemes, 0, 2).await;
        assert_eq!(store.committed_height(), 4);
    });
}
