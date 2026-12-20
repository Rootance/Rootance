use super::*;

#[test]
fn dacme_large_roster_uses_one_signed_sampling_height_per_name() {
    use qtn_core::pki_chain::DAcmeReplicaAttestation;
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC0);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let mut keys = BTreeMap::new();
    for id in 1..=22 {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        chain.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    }
    let domain = "sample.example";
    let drawn = chain.dacme_subset_at(0, domain).unwrap();
    let outsider = *keys.keys().find(|id| !drawn.contains(id)).unwrap();
    let sign = |id, h| {
        DAcmeReplicaAttestation::sign_bound(
            id,
            domain.into(),
            true,
            true,
            [3; 32],
            who,
            h,
            20,
            4,
            &keys[&id],
        )
    };
    let mut quorum: Vec<_> = drawn
        .iter()
        .take(chain.dacme_quorum())
        .map(|&id| sign(id, 0))
        .collect();
    quorum.sort_by_key(|a| a.validator_id);
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            2_000,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(drawn, chain.dacme_subset_at(0, domain).unwrap());
    let count = |atts: &[DAcmeReplicaAttestation]| {
        chain
            .dacme_attestors_for(domain, &[3; 32], who, 2, atts)
            .len()
    };
    assert_eq!(count(&quorum), chain.dacme_quorum());
    quorum.push(sign(outsider, 0));
    assert_eq!(count(&quorum), 0);
    quorum.pop();
    quorum[0] = sign(quorum[0].validator_id, 1);
    assert_eq!(count(&quorum), 0);
    assert!(chain.dacme_subset_at(2, domain).is_err());
}

#[test]
fn dacme_checkpoints_cover_ttl_expansion_restore_and_expiry() {
    use qtn_core::chain_kernel::GatewayOperation;
    use qtn_core::pki_chain::{DAcmeReplicaAttestation, DACME_ATTESTATION_MAX_TTL_BLOCKS as TTL};
    use qtn_core::state_delta::{dacme_anchor_state_key, DACME_CHECKPOINT_BLOCKS as STEP};
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC1);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let genesis = qtn_core::clock::unix_now_ms() - (TTL + 512) * 2_000;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: genesis,
    };
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    let advance = |chain: &mut QuantumTrustChain, h| {
        chain
            .settle_gateway_operation(
                AccountId::GATEWAY_PROPOSER,
                GatewayOperation {
                    payer_account: who,
                    at_height: Some(h),
                    ..Default::default()
                },
            )
            .unwrap();
    };
    let mut keys = BTreeMap::new();
    let mut add = |c: &mut QuantumTrustChain, id| {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        c.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    };
    for id in 1..=13 {
        add(&mut chain, id);
    }
    let name = "ttl.example";
    advance(&mut chain, 1);
    let first = chain.dacme_subset_at(1, name).unwrap();
    assert_eq!(first.len(), 13);
    add(&mut chain, 14);
    assert_eq!(chain.dacme_quorum(), 10);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap().len(), 14);
    advance(&mut chain, STEP - 1);
    add(&mut chain, 15);
    add(&mut chain, 16);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap(), first);
    let ts = chain.last_block_timestamp_ms + 1;
    let staged = chain
        .prepare_simplex_block_speculative(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    let k = dacme_anchor_state_key(STEP);
    assert!(staged.state_delta().beacon_entries[&k].is_some());
    assert!(!chain.beacon_entries.contains_key(&k));
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    let drawn = chain.dacme_subset_at(STEP, name).unwrap();
    assert_eq!(drawn.len(), 15);
    let sign = |ids: &[u32], h| {
        ids.iter()
            .map(|&id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    name.into(),
                    true,
                    true,
                    [3; 32],
                    who,
                    h,
                    h + TTL,
                    3,
                    &keys[&id],
                )
            })
            .collect::<Vec<_>>()
    };
    let prior = sign(&first, 1);
    let atts = sign(&drawn, STEP);
    advance(&mut chain, 10 * STEP);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, chain.height + 1, &prior)
            .len(),
        13
    );
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let snapshot = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(snapshot).unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let entries = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, val)| Some((k, val?)));
    let static_anchor = chain.export_genesis_static_anchor();
    chain
        .restore_from_state_entries(&static_anchor, chain.last_block_header_hash, entries)
        .unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    assert!(
        chain
            .export_global_economics_state()
            .to_canonical_bytes()
            .unwrap()
            .len()
            < 512
    );
    advance(&mut chain, STEP + TTL - 1);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, STEP + TTL, &atts)
            .len(),
        15
    );
    assert!(chain
        .dacme_attestors_for(name, &[3; 32], who, STEP + TTL + 1, &atts)
        .is_empty());
    advance(&mut chain, 2 * STEP + TTL);
    assert!(!chain.beacon_entries.contains_key(&k));
    assert!(chain.dacme_subset_at(STEP, name).is_err());
}
