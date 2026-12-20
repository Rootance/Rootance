use super::*;

/// Structure-unaware mutations of a valid encoding: bit flips, byte overwrites, truncation,
/// insertion, slice duplication and hostile DER/CBOR length prefixes.
fn mutate(rng: &mut ChaCha20Rng, orig: &[u8]) -> Vec<u8> {
    let mut m = orig.to_vec();
    for _ in 0..rng.random_range(1..=4usize) {
        if m.is_empty() {
            m.push(rng.random());
            continue;
        }
        let i = rng.random_range(0..m.len());
        match rng.random_range(0..7u8) {
            0 => m[i] ^= 1 << rng.random_range(0..8u32),
            1 => m[i] = rng.random(),
            2 => m.truncate(i),
            3 => m.insert(i, rng.random()),
            4 => {
                let j = rng.random_range(i..m.len());
                let dup = m[i..=j].to_vec();
                m.splice(i..i, dup);
            }
            5 => m[i] = [0x80, 0x84, 0xFF, 0x00, 0x1B, 0xBF][rng.random_range(0..6usize)],
            _ => {
                m.truncate(i);
                m.extend([0x84, 0xFF, 0xFF, 0xFF, 0xFF]);
            }
        }
    }
    m
}

#[test]
fn test_parsers_survive_random_and_mutated_inputs() {
    use crate::csr::{parse_and_verify_mldsa65_csr, parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
    use crate::identity::classify_identity_uri;
    use crate::p2p_node::{build_dns_query, parse_caa_rdata, parse_dns_response};
    use crate::state_delta::{verify_standalone_v8_state_proof, V8LeafMerklePath, V8MerkleStep, V8StateProof};
    use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
    use crate::system_ops::SystemOp;
    use crate::time_util::parse_x509_time;
    use crate::x509::from_pem;
    const ROUNDS: usize = 1_500;
    let mut rng = ChaCha20Rng::seed_from_u64(0xF022_2026);
    let (chain, _) = boot_test_sovereign_chain();

    // 1. X.509 DER: a mutated certificate never verifies (and never panics the parser).
    let root_der = chain.root_cert_der.clone();
    let (_, root_pk) = parse_x509_cert_serial_and_pk(&root_der).unwrap();
    verify_and_extract_x509_cert_serial_and_pk(&root_der, &root_pk).unwrap();
    for _ in 0..ROUNDS {
        let m = mutate(&mut rng, &root_der);
        let _ = parse_x509_cert_serial_and_pk(&m);
        if verify_and_extract_x509_cert_serial_and_pk(&m, &root_pk).is_ok() {
            assert_eq!(m, root_der, "a mutated certificate verified");
        }
        assert!(parse_and_verify_mldsa65_csr(&m).is_err());
        let _ = from_pem(&String::from_utf8_lossy(&m));
    }
    for len in [0usize, 1, 2, 3, 64, 4096] {
        let noise: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        assert!(parse_and_verify_mldsa65_csr(&noise).is_err());
        assert!(parse_x509_cert_serial_and_pk(&noise).is_err());
    }

    // 2. CBOR: transactions, system operations, consensus signatures, Merkle proofs and the
    //    compact ledger snapshot decode-or-reject without panicking.
    let (pk, sk) = keygen_ml_dsa_65(&mut rng);
    let sender = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk.into_bytes(), 0);
    let tx = sign_passkey_tx(sender, "k", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&sk), None);
    let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
    let op_cbor = cbor2::to_canonical_vec(&SystemOp::SetCertOwner { serial_be: vec![1; 16].into(), owner: sender }).unwrap();
    let sig_cbor = cbor2::to_canonical_vec(&chain.finalized_chain.last().map(|b| b.fast_plane_finality_sig.clone())).unwrap();
    let snap_cbor = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
    for _ in 0..ROUNDS {
        if let Ok(t) = cbor2::from_slice::<crate::chain_kernel::SignedPasskeyTx>(&mutate(&mut rng, &tx_cbor)) {
            let _ = cbor2::to_canonical_vec(&t);
        }
        let _ = cbor2::from_slice::<SystemOp>(&mutate(&mut rng, &op_cbor));
        let _ = cbor2::from_slice::<Option<crate::fast_plane::ConsensusBlockSignature>>(&mutate(&mut rng, &sig_cbor));
        let _ = cbor2::from_slice::<V8StateProof>(&mutate(&mut rng, &[0xA3, 0x01, 0x00, 0x02, 0x01, 0x03, 0x80]));
    }
    for _ in 0..60 {
        let _ = from_compact_slice::<crate::chain_kernel::ChainLedgerSnapshot>(&mutate(&mut rng, &snap_cbor));
    }

    // 3. DNS wire format: responses, compression-pointer loops and CAA RDATA.
    let q = build_dns_query(0x1234, "example.com", 16).unwrap();
    let mut resp = q.clone();
    resp[2] |= 0x80; // QR
    resp[7] = 1; // ANCOUNT = 1
    resp.extend([0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x06, 0x05]);
    resp.extend(b"hello");
    let (_, parsed) = parse_dns_response(&resp, 0x1234, "example.com", 16).unwrap();
    assert_eq!(parsed.answers.len(), 1);
    let mut looped = q.clone();
    looped[2] |= 0x80;
    looped[7] = 1;
    let self_ptr = looped.len() as u8;
    looped.extend([0xC0, self_ptr, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x00]);
    assert!(parse_dns_response(&looped, 0x1234, "example.com", 16).is_err());
    for _ in 0..ROUNDS * 2 {
        let _ = parse_dns_response(&mutate(&mut rng, &resp), 0x1234, "example.com", 16);
        let _ = parse_caa_rdata(&mutate(&mut rng, b"\x00\x05issuequantumtrust.network"));
    }

    // 4. Text parsers and proof verification with hostile parameters.
    for _ in 0..ROUNDS {
        let len = rng.random_range(0..40usize);
        let bytes: Vec<u8> = (0..len).map(|_| rng.random_range(0x20..0x7Fu8)).collect();
        let text = String::from_utf8(bytes).unwrap();
        let _ = parse_x509_time(&text);
        let _ = classify_identity_uri(&text);
        let _ = text.parse::<AccountId>();
        let _ = parse_x509_time(&String::from_utf8_lossy(&mutate(&mut rng, b"270101000000Z")));
        let proof = V8StateProof::Inclusion(V8LeafMerklePath {
            key: serde_bytes::ByteArray::new([1; 32]),
            value: serde_bytes::ByteBuf::from(vec![3; 8]),
            leaf_index: rng.random(),
            leaf_count: rng.random(),
            steps: (0..rng.random_range(0..70usize))
                .map(|i| V8MerkleStep {
                    sibling: serde_bytes::ByteArray::new([7; 32]),
                    sibling_is_left: i % 2 == 0,
                })
                .collect(),
        });
        assert!(verify_standalone_v8_state_proof(&proof, &[1; 32], &[2; 32]).is_err());
    }
}
