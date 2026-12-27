use super::*;

#[test]
fn tkd_directory_requires_a_pinned_finalized_key_and_fresh_height() {
    use rta_core::acme_server::{KeyedTkdDeriveHttpRequest, TkdDeriveHttpRequest};
    use rta_core::light_client::verify_tkd_legacy_key_json;
    use rta_core::pq_tkd::TransportKeyRef;
    let (mut chain, _) = build_headless_test_chain(5314);
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let mut bundle = build_standalone_tkd_directory_bundle(&chain);
    let key = chain.tkd_mpk.master_key_id().unwrap();
    let pin = chain.fast_consensus.pk.digest();
    let check = |body: &Value, height, digest| {
        verify_tkd_legacy_key_json(body, &chain.chain_id, height, &digest, &key)
    };
    assert_eq!(
        check(&bundle, chain.height, pin).unwrap().1.master_key_id(),
        key
    );
    assert!(check(&bundle, chain.height + 1, pin).is_err());
    assert!(check(&bundle, chain.height, [0; 32]).is_err());
    bundle["legacy_master_key_id"] = json!(hex::encode([1; 32]));
    assert!(check(&bundle, chain.height, pin).is_err());
    let request = KeyedTkdDeriveHttpRequest {
        master_key_id: hex::encode(key),
        scope: TkdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: 600,
        },
        identity_suffix: String::new(),
        transport: TransportKeyRef::PublicDeterministic,
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    assert!(bytes.len() < 300);
    let decoded: KeyedTkdDeriveHttpRequest = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.clone().resolve(&chain.chain_id, &[2; 32]).is_err());
    let legacy = decoded.resolve(&chain.chain_id, &key).unwrap();
    assert_eq!(
        legacy.transport_public_key,
        derive_public_transport_keypair(
            &chain.chain_id,
            &request.scope.canonical_scope_for_chain(&chain.chain_id),
            "public"
        )
        .0
    );
    let mut mixed = serde_json::to_value(legacy).unwrap();
    mixed["master_key_id"] = json!(hex::encode(key));
    assert!(serde_json::from_value::<TkdDeriveHttpRequest>(mixed.clone()).is_err());
    assert!(serde_json::from_value::<KeyedTkdDeriveHttpRequest>(mixed).is_err());
    let mut private = request;
    private.scope = TkdIdentityScope::AccountPrivate {
        owner: AccountId::from_bytes([4; 16]),
    };
    private.identity_suffix = "private".to_string();
    assert!(private.resolve(&chain.chain_id, &key).is_err());
}
