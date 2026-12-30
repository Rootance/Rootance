//! Fast external integration test for `rta_node::mldsa_scheme` Groot Bruinderink-Pessl dual-sign
//! equality, memoization, and 256-byte `SampleInBall` XOF halting verification (`RTA-CN-UPGRADE` §3.3).

use commonware_cryptography::Signer as _;
use rta_core::ring::{sample_in_ball_within_xof_limit, SIG_BYTES};
use rta_node::mldsa_scheme::MlDsa65PrivateKey;

#[test]
fn mldsa_scheme_sign_twice_and_sample_in_ball_guard() {
    let sk = MlDsa65PrivateKey::from_seed_bytes([0x42; 32]);
    let pk = sk.public_key();
    let payload = b"rta-simplex-notarize-epoch-1-view-9";

    let sig1 = sk
        .try_sign_payload_checked(payload)
        .expect("honest dual-sign must succeed");
    let sig2 = sk
        .try_sign_payload_checked(payload)
        .expect("memoized dual-sign must succeed");
    assert_eq!(sig1.as_array(), sig2.as_array());
    assert!(!sk.is_faulted());
    assert!(pk.verify_raw_payload(payload, sig1.as_array()));

    // A single flipped bit in `z` must be rejected by `verify_raw_payload`:
    let mut bad_sig: [u8; SIG_BYTES] = *sig1.as_array();
    bad_sig[64] ^= 0x01;
    assert!(!pk.verify_raw_payload(payload, &bad_sig));
    assert!(sample_in_ball_within_xof_limit(
        sig1.as_array()[..48].try_into().unwrap()
    ));
}
