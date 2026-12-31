//! Adversarial One-Rule-Dropped Exploit Suite & `ProtocolMeter` Baseline (`RTA-CN-UPGRADE` §3.3).
//!
//! Inspired by `crypto-notes/notes/000001-threshold-ml-dsa` Table L:
//! Every single core security invariant in Rootance is paired with a real mathematical exploit that:
//! 1. **SUCCEEDS** (recovers secret key `s_1` / `sk_id`, leaks rejected `z`, or biases `StrongBeacon`)
//!    when that single rule is disabled via [`RuleMask::without`], proving the check is never dead code;
//! 2. **FAILS 100%** (zero secret leakage, zero forgery, zero bias) when [`RuleMask::ALL_ENABLED`] is active.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rta_core::beacon_pke::{beacon_pke_encrypt, run_beacon_batch_keygen, BeaconBatchParams};
use rta_core::pq_tkd::{
    __audit_derive_fo_aead_and_aad, __audit_encrypt_with_explicit_seed,
    __audit_repack_tweaked_first_coeff, __audit_tkd_ibe_decrypt_rule_dropped_no_fo,
    build_derived_identity_key, expand_mp12_public_matrices, hash_identity_to_syndrome_mp12,
    pack_poly_slice_mp12_30, signed_to_mp12, sub_mp12_fast, tkd_ibe_decrypt, NttPolyMp12, PolyMp12,
    TkdIbeCiphertextV3, TkdIbeMasterPublicKeyV3, MP12_N, Q_MP12, TKD_GADGET_DIGITS, TKD_K_MP12,
    TKD_M0_MP12, TKD_M1_MP12, TKD_SK_POLYS_MP12,
};
use rta_core::ring::{
    center_mod, compute_c_tilde, compute_mu, mod_q, poly_mul, sample_in_ball, try_sample_in_ball_bounded,
    NttPoly, Poly, GAMMA1, L, MAX_SAMPLE_IN_BALL_XOF_BYTES, Q, SIG_BYTES,
};
use rta_core::shamir::{lagrange_coefficients, NodeId};
use rta_mpc::aead_channel::{MpcPeerPrivateIdentity, MpcPeerPublicIdentity};
use rta_mpc::online::SignAttemptOutcome;
use rta_mpc::protocol_core::{
    compute_frozen_beacon_seed_set_root, unpack_sig_z, BeaconWorkerStateMachine,
    DeterministicMlDsaFaultGuard, DeterministicSignFault, OfflinePresigStateMachine,
    OnlineSignStateMachine, ProtocolOutput, RuleId, RuleMask, SansIoOnlineFaultConfig,
    TrapdoorDkgStateMachine,
};
use rta_testkit::dkg::run_profile_p2_dkg;
use rta_testkit::meter::{
    write_meter_benchmark_snapshot, ProtocolMeter, SimulatedWalDisk,
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

fn pow_mod_q(mut base: i64, mut exp: u32) -> i64 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc
}

/// Inverts a ring element `poly` in `R_Q = Z_Q[X]/(X^256 + 1)` via NTT pointwise Fermat inversion
/// whenever all 256 NTT evaluation slots are nonzero (`99.997%` of distinct challenge differences!).
fn try_invert_poly_in_rq(poly: &Poly) -> Option<NttPoly> {
    let hat = poly.ntt();
    let mut inv_slots = [0i32; 256];
    for i in 0..256 {
        let v = mod_q(hat.0[i] as i64);
        if v == 0 {
            return None;
        }
        inv_slots[i] = pow_mod_q(v as i64, (Q - 2) as u32) as i32;
    }
    Some(NttPoly(inv_slots))
}

fn build_peer_identities(
    roster: &[NodeId],
    rng: &mut ChaCha20Rng,
) -> (
    BTreeMap<NodeId, Arc<MpcPeerPrivateIdentity>>,
    BTreeMap<NodeId, MpcPeerPublicIdentity>,
) {
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    for &id in roster {
        let p = MpcPeerPrivateIdentity::generate_random(id, rng);
        pubs.insert(id, p.public_identity());
        privs.insert(id, Arc::new(p));
    }
    (privs, pubs)
}

fn generate_sans_io_offline_bundle(
    seed: u64,
    slots: usize,
) -> (
    rta_testkit::dkg::ProfileP2DkgOutput,
    rta_core::stash::PreSignatureBundlePublic,
    BTreeMap<NodeId, rta_core::stash::ReplicaNonceBundleShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let dkg = run_profile_p2_dkg("cn2-audit-key", 2, 3, 5, &mut rng).unwrap();
    let roster = vec![1, 2, 3, 4, 5];
    let mut parties = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    let mut raw_privs = BTreeMap::new();
    for &id in &roster {
        let p = MpcPeerPrivateIdentity::generate_random(id, &mut rng);
        pubs.insert(id, p.public_identity());
        raw_privs.insert(id, p);
    }
    for &id in &roster {
        let sm = OfflinePresigStateMachine::new(
            "rta-cn2-audit",
            1,
            1,
            slots,
            dkg.transcript.clone(),
            roster.clone(),
            raw_privs.remove(&id).unwrap(),
            pubs.clone(),
        )
        .unwrap();
        parties.insert(id, sm);
    }
    let mut meter = ProtocolMeter::new("offline-presig-fixture", [0x11; 32]);
    let res = meter.run(&mut parties);
    assert!(res.errors.is_empty(), "offline errors: {:?}", res.errors);

    let mut pub_bundle = None;
    let mut shares = BTreeMap::new();
    for (id, out) in res.outputs {
        let ProtocolOutput::OfflineBundle(b) = out else {
            panic!("unexpected protocol output");
        };
        if pub_bundle.is_none() {
            pub_bundle = Some(b.public_bundle);
        }
        shares.insert(id, b.local_share);
    }
    (dkg, pub_bundle.unwrap(), shares)
}

// ============================================================================
// EXPLOIT 1: `RULE_ECHO_BINDS_KEY_SLOT_AND_CTX` (`000001` `derived-keys.md`)
// ============================================================================

#[test]
fn rule_drop_1_echo_binds_key_slot_and_ctx_prevents_cross_context_key_recovery() {
    let (dkg, pub_bundle, nonce_shares) = generate_sans_io_offline_bundle(0xB201, 16);
    let signer_set = vec![1u32, 3, 5];
    let mut rng = ChaCha20Rng::seed_from_u64(0xA102);
    let (privs, pubs) = build_peer_identities(&signer_set, &mut rng);
    let signer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = signer_set
        .iter()
        .map(|&id| (id, pubs[&id].clone()))
        .collect();

    // Baseline honest signature on `(key_slot = 2, ctx_b = b"ctx-target")` to learn winning slot `w`:
    let ctx_b = b"ctx-target".to_vec();
    let (msg, honest_sig) = (0..16u8)
        .find_map(|m_try| {
            let cand_msg = format!("cross-slot-echo-audit-message-{m_try}").into_bytes();
            let mut honest_parties = BTreeMap::new();
            for &id in &signer_set {
                honest_parties.insert(
                    id,
                    OnlineSignStateMachine::new(
                        "rta-cn2-audit",
                        1,
                        1,
                        dkg.transcript.clone(),
                        dkg.replicas[&id].clone(),
                        pub_bundle.clone(),
                        nonce_shares[&id].clone(),
                        signer_set.clone(),
                        Arc::clone(&privs[&id]),
                        signer_pubs.clone(),
                        cand_msg.clone(),
                        ctx_b.clone(),
                    )
                    .unwrap(),
                );
            }
            let res =
                ProtocolMeter::new("online-honest-baseline", [0x21; 32]).run(&mut honest_parties);
            assert!(res.errors.is_empty());
            match res.outputs.get(&1) {
                Some(ProtocolOutput::OnlineSign(SignAttemptOutcome::Signed(sig, _))) => {
                    Some((cand_msg, sig.clone()))
                }
                _ => None,
            }
        })
        .expect("expected honest signature across 16-slot bundle");
    let win_slot = honest_sig.winning_slot;
    let z_honest = unpack_sig_z(&honest_sig.signature);
    let mu_b = compute_mu(&dkg.transcript.tr, &msg, &ctx_b);
    let c_b = sample_in_ball(&compute_c_tilde(&mu_b, &pub_bundle.slots_w1_encoded[win_slot]));

    // Pick a single-slot view pinned to `win_slot` (rebound to `slot_idx = 0`) and find an alternate
    // `ctx_a` whose challenge `c_a` on `win_slot` is accepted AND `c_a - c_b` is invertible in `R_Q`!
    let single_slot_comms: BTreeMap<NodeId, [u8; 32]> = nonce_shares
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                rta_core::stash::compute_slot_nonce_poseidon_commitment(
                    dkg.transcript.key_slot_tag,
                    pub_bundle.bundle_id,
                    id,
                    0,
                    &sh.y_shares[win_slot],
                    &sh.y_salts[win_slot],
                )
                .unwrap(),
            )
        })
        .collect();
    let single_slot_pub = rta_core::stash::PreSignatureBundlePublic {
        bundle_id: pub_bundle.bundle_id,
        bundle_width: 1,
        slots_w1_encoded: vec![pub_bundle.slots_w1_encoded[win_slot]],
        slots_w1_polys: vec![pub_bundle.slots_w1_polys[win_slot]],
        nonce_poseidon_commitments: vec![single_slot_comms],
    };
    let single_slot_nonces: BTreeMap<NodeId, rta_core::stash::ReplicaNonceBundleShare> = signer_set
        .iter()
        .map(|&id| {
            (
                id,
                rta_core::stash::ReplicaNonceBundleShare {
                    bundle_id: pub_bundle.bundle_id,
                    y_shares: vec![nonce_shares[&id].y_shares[win_slot]],
                    y_salts: vec![nonce_shares[&id].y_salts[win_slot]],
                },
            )
        })
        .collect();

    // Find `ctx_a` with invertible `dc = c_a - c_b`:
    let (ctx_a, dc_inv_ntt) = (0..128u8)
        .find_map(|tag| {
            let cand_ctx = vec![b'a', tag];
            let mu_a = compute_mu(&dkg.transcript.tr, &msg, &cand_ctx);
            let c_a = sample_in_ball(&compute_c_tilde(&mu_a, &single_slot_pub.slots_w1_encoded[0]));
            let dc = c_a.sub(&c_b);
            try_invert_poly_in_rq(&dc).map(|inv| (cand_ctx, inv))
        })
        .expect("99.997% of challenge differences are invertible in R_Q");

    // Compute true master secret `s_1 = sum_{i in S} lambda_i * s_1^{(i)} mod Q` to verify exploit recovery:
    let lambdas = lagrange_coefficients(&signer_set);
    let master_s1: [Poly; L] = core::array::from_fn(|j| {
        let mut acc = Poly::ZERO;
        for &id in &signer_set {
            acc = acc.add(&dkg.replicas[&id].s1_share[j].scale(lambdas[&id]));
        }
        acc.to_centered()
    });

    // --- HALF A: Rule DROPPED (`RuleId::EchoBindsKeySlotAndCtx` disabled) ---
    // Cross-subkey / cross-context bundle confusion (`000001` `derived-keys.md`):
    // The pre-signature bundle was committed for `key_slot = 2`. An adversary replays the SAME
    // pre-signature slot `(bundle_id, win_slot)` into a `key_slot = 1` ceremony under `ctx_a`
    // (key_slot-scoped WAL does not collide `key_slot = 1` with `key_slot = 2`!). Without
    // `EchoBindsKeySlotAndCtx` binding `key_slot_tag` & `ctx` to the bundle commitment and Echo
    // transcript, `(z_a - z_b) * (c_a - c_b)^{-1} mod Q` recovers 100% of master secret `s_1`!
    let dropped_mask = RuleMask::without(RuleId::EchoBindsKeySlotAndCtx);
    let mut alt_transcript = dkg.transcript.clone();
    alt_transcript.key_slot_tag = 1;

    let mut recovered_master_s1: Option<[Poly; L]> = None;
    for tag in 0..64u8 {
        let cand_ctx = if tag == 0 {
            ctx_a.clone()
        } else {
            vec![b'x', tag]
        };
        let mu_a = compute_mu(&alt_transcript.tr, &msg, &cand_ctx);
        let c_a = sample_in_ball(&compute_c_tilde(&mu_a, &single_slot_pub.slots_w1_encoded[0]));
        let Some(inv_ntt) = try_invert_poly_in_rq(&c_a.sub(&c_b)) else {
            continue;
        };

        let mut slot1_parties = BTreeMap::new();
        for &id in &signer_set {
            slot1_parties.insert(
                id,
                OnlineSignStateMachine::with_rules_and_faults(
                    "rta-cn2-audit",
                    1,
                    1,
                    alt_transcript.clone(),
                    dkg.replicas[&id].clone(),
                    single_slot_pub.clone(),
                    single_slot_nonces[&id].clone(),
                    signer_set.clone(),
                    Arc::clone(&privs[&id]),
                    signer_pubs.clone(),
                    msg.clone(),
                    cand_ctx.clone(),
                    dropped_mask,
                    SansIoOnlineFaultConfig::default(),
                    BTreeSet::new(),
                )
                .unwrap(),
            );
        }
        let cross_res = ProtocolMeter::new("online-cross-slot-dropped", [0x22; 32]).run(&mut slot1_parties);
        if let Some(ProtocolOutput::OnlineSign(SignAttemptOutcome::Signed(cross_sig, _))) =
            cross_res.outputs.get(&1)
        {
            let z_a = unpack_sig_z(&cross_sig.signature);
            let s1_rec: [Poly; L] = core::array::from_fn(|j| {
                z_a[j]
                    .sub(&z_honest[j])
                    .ntt()
                    .pointwise_mul(&inv_ntt)
                    .inv_ntt()
                    .to_centered()
            });
            recovered_master_s1 = Some(s1_rec);
            break;
        }
    }
    let _ = dc_inv_ntt;
    let s1_stolen = recovered_master_s1.expect(
        "adversary must recover master secret key s_1 when EchoBindsKeySlotAndCtx is dropped",
    );
    assert_eq!(
        s1_stolen, master_s1,
        "dropped RULE_ECHO_BINDS_KEY_SLOT_AND_CTX must recover exact master secret s_1"
    );

    // --- HALF B: ALL RULES ENABLED (`RuleMask::ALL_ENABLED`) ---
    // 1) Cross-`key_slot` bundle confusion (`key_slot = 1` on a `key_slot = 2` bundle) is blocked before Round 1:
    let mut guarded_cross_slot = BTreeMap::new();
    for &id in &signer_set {
        guarded_cross_slot.insert(
            id,
            OnlineSignStateMachine::new(
                "rta-cn2-audit",
                1,
                1,
                alt_transcript.clone(),
                dkg.replicas[&id].clone(),
                pub_bundle.clone(),
                nonce_shares[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg.clone(),
                ctx_a.clone(),
            )
            .unwrap(),
        );
    }
    let guarded_cross_res =
        ProtocolMeter::new("online-cross-slot-guarded", [0x22; 32]).run(&mut guarded_cross_slot);
    assert!(
        guarded_cross_res.outputs.is_empty()
            && guarded_cross_res
                .errors
                .values()
                .all(|e| e.contains("CROSS_KEY_SLOT_BUNDLE_CONFUSION_BLOCKED")),
        "with RULE_ECHO_BINDS_KEY_SLOT_AND_CTX enabled, cross-key-slot bundle replay MUST abort before Round 1!"
    );

    // 2) Mixed-context disagreement (`ctx_a` on Party 1 vs `ctx_b` on Parties 3 & 5) is blocked by Echo session binding:
    let mut guarded_mixed_ctx = BTreeMap::new();
    for &id in &signer_set {
        let ctx_use = if id == 1 { ctx_a.clone() } else { ctx_b.clone() };
        guarded_mixed_ctx.insert(
            id,
            OnlineSignStateMachine::new(
                "rta-cn2-audit",
                1,
                1,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                pub_bundle.clone(),
                nonce_shares[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg.clone(),
                ctx_use,
            )
            .unwrap(),
        );
    }
    let guarded_res =
        ProtocolMeter::new("online-mixed-guarded", [0x23; 32]).run(&mut guarded_mixed_ctx);
    assert!(
        guarded_res.outputs.is_empty()
            && !guarded_res.errors.is_empty()
            && guarded_res
                .errors
                .values()
                .all(|e| e.contains("HANDSHAKE_ENVELOPE_MISMATCH")),
        "with RULE_ECHO_BINDS_KEY_SLOT_AND_CTX enabled, mixed-context session MUST abort at Round-0 handshake before any secret share is sent!"
    );

    // 3) A nonce share with a missing slot is refused instead of panicking in the first step:
    let mut short_share = nonce_shares[&1].clone();
    short_share.y_salts.pop();
    let refused = OnlineSignStateMachine::new(
        "rta-cn2-audit",
        1,
        1,
        dkg.transcript.clone(),
        dkg.replicas[&1].clone(),
        pub_bundle.clone(),
        short_share,
        signer_set.clone(),
        Arc::clone(&privs[&1]),
        signer_pubs.clone(),
        msg.clone(),
        ctx_b.clone(),
    );
    assert!(refused.is_err());
}

// ============================================================================
// EXPLOIT 2: `RULE_CONSUME_WAL_BEFORE_OPEN` (Crash / VM-Snapshot Nonce Reuse)
// ============================================================================

#[test]
fn rule_drop_2_consume_wal_before_open_prevents_rollback_nonce_reuse() {
    let (dkg, pub_bundle, nonce_shares) = generate_sans_io_offline_bundle(0xB201, 16);
    let signer_set = vec![1u32, 2, 3];
    let mut rng = ChaCha20Rng::seed_from_u64(0xB202);
    let (privs, pubs) = build_peer_identities(&signer_set, &mut rng);
    let signer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = signer_set
        .iter()
        .map(|&id| (id, pubs[&id].clone()))
        .collect();

    // Compute exact global master secret `s_1 = sum_{i in S} lambda_i * s_1^{(i)} mod Q` to verify exploit recovery:
    let lambdas = lagrange_coefficients(&signer_set);
    let master_s1: [Poly; L] = core::array::from_fn(|j| {
        let mut acc = Poly::ZERO;
        for &id in &signer_set {
            acc = acc.add(&dkg.replicas[&id].s1_share[j].scale(lambdas[&id]));
        }
        acc.to_centered()
    });

    // --- HALF A: Rule DROPPED (`RuleId::ConsumeWalBeforeOpen` disabled) ---
    // On an untouched 16-slot bundle without durable WAL consumption tombstones, repeated VM
    // rollback / crash-restart signing requests collide on the same `winning_slot` in ~4 runs
    // (Birthday paradox) and <= 17 runs (Pigeonhole principle), recovering master secret `s_1`!
    let dropped_mask = RuleMask::without(RuleId::ConsumeWalBeforeOpen);
    let msg_1 = b"wal-rollback-victim-tx-0".to_vec();
    let mut seen_by_slot: BTreeMap<usize, (Poly, [Poly; L])> = BTreeMap::new();
    let mut recovered_master: Option<[Poly; L]> = None;

    for ctr in 0..24u32 {
        let cand_msg = format!("wal-rollback-victim-tx-{ctr}").into_bytes();
        let mut run_parties = BTreeMap::new();
        for &id in &signer_set {
            run_parties.insert(
                id,
                OnlineSignStateMachine::with_rules_and_faults(
                    "rta-cn2-audit",
                    1,
                    (ctr as u8).saturating_add(1),
                    dkg.transcript.clone(),
                    dkg.replicas[&id].clone(),
                    pub_bundle.clone(),
                    nonce_shares[&id].clone(),
                    signer_set.clone(),
                    Arc::clone(&privs[&id]),
                    signer_pubs.clone(),
                    cand_msg.clone(),
                    b"".to_vec(),
                    dropped_mask,
                    SansIoOnlineFaultConfig::default(),
                    BTreeSet::new(), // 0 durable WAL records persisted!
                )
                .unwrap(),
            );
        }
        // `with_unfsynced_release_attempt(true)` verifies `release_immediate()` succeeds without WAL fsync when dropped!
        let res = ProtocolMeter::new("wal-dropped", [0x31u8.wrapping_add(ctr as u8); 32])
            .with_unfsynced_release_attempt(true)
            .run(&mut run_parties);
        assert!(res.errors.is_empty());
        assert_eq!(res.wal_disk.total_fsyncs(), 0);
        let Some(ProtocolOutput::OnlineSign(SignAttemptOutcome::Signed(sig_cur, _))) =
            res.outputs.get(&1)
        else {
            continue;
        };
        let slot_w = sig_cur.winning_slot;
        let z_cur = unpack_sig_z(&sig_cur.signature);
        let mu_cur = compute_mu(&dkg.transcript.tr, &cand_msg, b"");
        let c_cur = sample_in_ball(&compute_c_tilde(&mu_cur, &pub_bundle.slots_w1_encoded[slot_w]));
        if let Some((c_prev, z_prev)) = seen_by_slot.get(&slot_w) {
            if let Some(dc_inv) = try_invert_poly_in_rq(&c_prev.sub(&c_cur)) {
                let rec: [Poly; L] = core::array::from_fn(|j| {
                    z_prev[j]
                        .sub(&z_cur[j])
                        .ntt()
                        .pointwise_mul(&dc_inv)
                        .inv_ntt()
                        .to_centered()
                });
                recovered_master = Some(rec);
                break;
            }
        } else {
            seen_by_slot.insert(slot_w, (c_cur, z_cur));
        }
    }
    assert_eq!(
        recovered_master.expect("rollback nonce reuse must recover master secret s_1 when WAL rule is dropped"),
        master_s1
    );

    // --- HALF B: ALL RULES ENABLED (`RuleMask::ALL_ENABLED`) ---
    // 1. Attempting to release network packets without fsyncing `WalFsyncReceipt` fails in `StepEffects`!
    let mut unfsynced_parties = BTreeMap::new();
    for &id in &signer_set {
        unfsynced_parties.insert(
            id,
            OnlineSignStateMachine::new(
                "rta-cn2-audit",
                1,
                1,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                pub_bundle.clone(),
                nonce_shares[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg_1.clone(),
                b"".to_vec(),
            )
            .unwrap(),
        );
    }
    let unfsynced_res = ProtocolMeter::new("wal-enforced-unfsynced", [0x33; 32])
        .with_unfsynced_release_attempt(true)
        .run(&mut unfsynced_parties);
    assert_eq!(unfsynced_res.errors.len(), 3);
    assert!(unfsynced_res.errors[&1].contains("CAUSAL_WAL_BARRIER_REQUIRED_BEFORE_SEND"));

    // 2. After an honest run fsyncs WAL, even if Party 1 suffers a VM snapshot rollback while
    //    Parties 2 & 3 preserve their durable WAL tombstones, a replay attempt is 100% blocked!
    let mut honest_parties = BTreeMap::new();
    for &id in &signer_set {
        honest_parties.insert(
            id,
            OnlineSignStateMachine::new(
                "rta-cn2-audit",
                1,
                1,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                pub_bundle.clone(),
                nonce_shares[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg_1.clone(),
                b"".to_vec(),
            )
            .unwrap(),
        );
    }
    let p1_vm_snapshot_before_run = honest_parties[&1].clone();
    let wal_res = ProtocolMeter::new("wal-enforced-run1", [0x34; 32]).run(&mut honest_parties);
    assert!(wal_res.errors.is_empty());
    assert!(wal_res.wal_disk.total_fsyncs() >= 6); // Reserve + OpenWinner across all 3 signers

    let mut replay_parties = BTreeMap::new();
    for &id in &signer_set {
        let durable = if id == 1 {
            // Party 1's VM + disk rolled back to pre-session snapshot!
            p1_vm_snapshot_before_run.durable_consumed_bundles().clone()
        } else {
            honest_parties[&id].durable_consumed_bundles().clone()
        };
        replay_parties.insert(
            id,
            OnlineSignStateMachine::with_rules_and_faults(
                "rta-cn2-audit",
                1,
                2,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                pub_bundle.clone(),
                nonce_shares[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                b"second-message-after-vm-rollback".to_vec(),
                b"".to_vec(),
                RuleMask::ALL_ENABLED,
                SansIoOnlineFaultConfig::default(),
                durable,
            )
            .unwrap(),
        );
    }
    let replay_res = ProtocolMeter::new("wal-enforced-replay", [0x35; 32]).run(&mut replay_parties);
    assert!(
        replay_res.outputs.is_empty()
            && replay_res.errors[&2].contains("WAL_NONCE_REUSE_BLOCKED")
            && replay_res.errors[&3].contains("WAL_NONCE_REUSE_BLOCKED"),
        "honest peers' durable WAL tombstones must block VM-snapshot rollback nonce reuse before Round 1"
    );
}

// ============================================================================
// EXPLOIT 3: `RULE_SPDZ_MAC_BEFORE_Z_RELEASE` (Rejected-Slot `z` Boundary Leak)
// ============================================================================

#[test]
fn rule_drop_3_spdz_mac_before_z_release_prevents_rejected_z_leakage() {
    let (dkg, pub_bundle, nonce_shares) = generate_sans_io_offline_bundle(0xC301, 16);
    let signer_set = vec![1u32, 3, 5];
    let mut rng = ChaCha20Rng::seed_from_u64(0xC302);
    let (privs, pubs) = build_peer_identities(&signer_set, &mut rng);
    let signer_pubs: BTreeMap<NodeId, MpcPeerPublicIdentity> = signer_set
        .iter()
        .map(|&id| (id, pubs[&id].clone()))
        .collect();

    // Find a slot `rej_slot` that honestly REJECTS (`||z||_inf >= GAMMA1 - BETA` or `r0` reject):
    let msg = b"spdz-mac-rejected-slot-probe".to_vec();
    let lambdas = lagrange_coefficients(&signer_set);
    let mu = compute_mu(&dkg.transcript.tr, &msg, b"");
    let rej_slot = (0..16usize)
        .find(|&s| {
            let c_poly = sample_in_ball(&compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[s]));
            let mut z_true = [Poly::ZERO; L];
            for &id in &signer_set {
                let cs1: [Poly; L] = core::array::from_fn(|j| {
                    poly_mul(&c_poly, &dkg.replicas[&id].s1_share[j]).scale(lambdas[&id])
                });
                let y_sh: [Poly; L] = core::array::from_fn(|j| {
                    nonce_shares[&id].y_shares[s][j].scale(lambdas[&id])
                });
                for j in 0..L {
                    z_true[j] = z_true[j].add(&y_sh[j]).add(&cs1[j]);
                }
            }
            z_true.iter().any(|p| p.inf_norm() >= GAMMA1 - 196)
        })
        .expect("at ~19.6% pass rate, >= 1 of 16 slots must reject `||z||_inf >= GAMMA1 - BETA`");

    let one_slot_comms: BTreeMap<NodeId, [u8; 32]> = nonce_shares
        .iter()
        .map(|(&id, sh)| {
            (
                id,
                rta_core::stash::compute_slot_nonce_poseidon_commitment(
                    dkg.transcript.key_slot_tag,
                    pub_bundle.bundle_id,
                    id,
                    0,
                    &sh.y_shares[rej_slot],
                    &sh.y_salts[rej_slot],
                )
                .unwrap(),
            )
        })
        .collect();
    let one_slot_pub = rta_core::stash::PreSignatureBundlePublic {
        bundle_id: pub_bundle.bundle_id,
        bundle_width: 1,
        slots_w1_encoded: vec![pub_bundle.slots_w1_encoded[rej_slot]],
        slots_w1_polys: vec![pub_bundle.slots_w1_polys[rej_slot]],
        nonce_poseidon_commitments: vec![one_slot_comms],
    };
    let one_slot_nonces: BTreeMap<NodeId, rta_core::stash::ReplicaNonceBundleShare> = signer_set
        .iter()
        .map(|&id| {
            (
                id,
                rta_core::stash::ReplicaNonceBundleShare {
                    bundle_id: pub_bundle.bundle_id,
                    y_shares: vec![nonce_shares[&id].y_shares[rej_slot]],
                    y_salts: vec![nonce_shares[&id].y_salts[rej_slot]],
                },
            )
        })
        .collect();

    // --- HALF A: Rule DROPPED (`RuleId::SpdzMacBeforeZRelease` disabled) ---
    // Malicious Peer 5 lies (`force_accept_bit_override = Some(1)`, `corrupt_mac_tag = true`)!
    let dropped_mask = RuleMask::without(RuleId::SpdzMacBeforeZRelease);
    let mut dropped_parties = BTreeMap::new();
    for &id in &signer_set {
        let fault = if id == 5 {
            SansIoOnlineFaultConfig {
                force_accept_bit_override: Some(1),
                corrupt_mac_tag: true,
                ..Default::default()
            }
        } else {
            SansIoOnlineFaultConfig::default()
        };
        dropped_parties.insert(
            id,
            OnlineSignStateMachine::with_rules_and_faults(
                "rta-cn2-audit",
                1,
                1,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                one_slot_pub.clone(),
                one_slot_nonces[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg.clone(),
                b"".to_vec(),
                dropped_mask,
                fault,
                BTreeSet::new(),
            )
            .unwrap(),
        );
    }
    let dropped_res = ProtocolMeter::new("spdz-dropped", [0x41; 32]).run(&mut dropped_parties);
    // Verify honest Parties 1 and 3 ACTUALLY TRANSMITTED `OpenWinner` (`aead_domain == Some(1)`) `z` frames!
    let leaked_open_winner_hops = dropped_res
        .recorded_hops
        .iter()
        .filter(|h| h.aead_domain == Some(1) && (h.from_party == 1 || h.from_party == 3))
        .count();
    assert!(
        leaked_open_winner_hops >= 2
            && dropped_res
                .errors
                .values()
                .any(|e| e.contains("OPENED_Z_EXCEEDED_GAMMA1_MINUS_BETA")),
        "when RULE_SPDZ_MAC_BEFORE_Z_RELEASE is dropped, honest peers leak rejected-slot `z` shares on Round 4!"
    );

    // --- HALF B: ALL RULES ENABLED (`RuleMask::ALL_ENABLED`) ---
    let mut guarded_parties = BTreeMap::new();
    for &id in &signer_set {
        let fault = if id == 5 {
            SansIoOnlineFaultConfig {
                force_accept_bit_override: Some(1),
                corrupt_mac_tag: true,
                ..Default::default()
            }
        } else {
            SansIoOnlineFaultConfig::default()
        };
        guarded_parties.insert(
            id,
            OnlineSignStateMachine::with_rules_and_faults(
                "rta-cn2-audit",
                1,
                1,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                one_slot_pub.clone(),
                one_slot_nonces[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg.clone(),
                b"".to_vec(),
                RuleMask::ALL_ENABLED,
                fault,
                BTreeSet::new(),
            )
            .unwrap(),
        );
    }
    let guarded_res = ProtocolMeter::new("spdz-guarded", [0x41; 32]).run(&mut guarded_parties);
    let guarded_open_winner_hops = guarded_res
        .recorded_hops
        .iter()
        .filter(|h| h.aead_domain == Some(1))
        .count();
    assert_eq!(
        guarded_open_winner_hops, 0,
        "with RULE_SPDZ_MAC_BEFORE_Z_RELEASE enabled, 0 OpenWinner packets may ever be sent!"
    );
    assert!(
        guarded_res.errors[&1].contains("PRE_OPEN_GF128_SPDZ_MAC_SACRIFICE_FAILED")
            && guarded_res.errors[&1].contains("DZK_GF128_DEGREE_F_RS_CHECK_FAILED")
            && guarded_res.errors[&3].contains("PRE_OPEN_GF128_SPDZ_MAC_SACRIFICE_FAILED")
            && guarded_res.errors[&3].contains("DZK_GF128_DEGREE_F_RS_CHECK_FAILED")
    );

    // Also verify consistent bit-sliced AND-gate wire tampering (`TS-01`) aborts in BGIN19 Round 1
    // sum-check strictly BEFORE any `OpenWinner` packet is emitted:
    let mut gate_tamper_parties = BTreeMap::new();
    for &id in &signer_set {
        let fault = if id == 5 {
            SansIoOnlineFaultConfig {
                corrupt_gate_output: true,
                ..Default::default()
            }
        } else {
            SansIoOnlineFaultConfig::default()
        };
        gate_tamper_parties.insert(
            id,
            OnlineSignStateMachine::with_rules_and_faults(
                "rta-cn2-audit",
                1,
                2,
                dkg.transcript.clone(),
                dkg.replicas[&id].clone(),
                one_slot_pub.clone(),
                one_slot_nonces[&id].clone(),
                signer_set.clone(),
                Arc::clone(&privs[&id]),
                signer_pubs.clone(),
                msg.clone(),
                b"".to_vec(),
                RuleMask::ALL_ENABLED,
                fault,
                BTreeSet::new(),
            )
            .unwrap(),
        );
    }
    let gate_res =
        ProtocolMeter::new("spdz-bgin19-gate-tamper", [0x42; 32]).run(&mut gate_tamper_parties);
    assert_eq!(
        gate_res
            .recorded_hops
            .iter()
            .filter(|h| h.aead_domain == Some(1))
            .count(),
        0,
        "BGIN19 dZK gate-tamper abort must emit 0 OpenWinner packets"
    );
    assert!(
        gate_res.errors[&1].contains("DZK_GF128_DEGREE_F_RS_CHECK_FAILED")
            && gate_res.errors[&3].contains("DZK_GF128_DEGREE_F_RS_CHECK_FAILED"),
        "unexpected BGIN19 gate-tamper errors: {:?}",
        gate_res.errors
    );
}

// ============================================================================
// EXPLOIT 4: `RULE_TKD_FO_REENCRYPT_CHECK` (Perturbed KEM Reaction Key Oracle)
// ============================================================================

#[test]
fn rule_drop_4_tkd_fo_reencrypt_check_prevents_kem_reaction_key_oracle() {
    // Construct a compact, valid Module-MP12 `(MPK, sk_id)` where `[A_0 | B] * sk_id == H_id(MPK, scope, id)`
    // using the exact gadget trapdoor identity (`G * g^{-1}(u) = u mod Q_MP12`) so the test executes in < 5 ms!
    let rho_a = [0x44u8; 32];
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let mut rng = ChaCha20Rng::seed_from_u64(0xD401);

    // Sample short trapdoor `R in [-2, 2]^{12 x 30}` and build `B = G - A_0 R mod Q_MP12`:
    let r_short: Vec<Vec<[i32; MP12_N]>> = (0..TKD_M0_MP12)
        .map(|_| {
            (0..TKD_M1_MP12)
                .map(|_| core::array::from_fn(|_| rng.random_range(-2i32..=2)))
                .collect()
        })
        .collect();
    let r_ntt: Vec<Vec<NttPolyMp12>> = (0..TKD_M0_MP12)
        .map(|l| {
            (0..TKD_M1_MP12)
                .map(|c| {
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_short[l][c][m] as i64)))
                        .ntt()
                })
                .collect()
        })
        .collect();

    let mut b_polys = vec![PolyMp12::ZERO; TKD_K_MP12 * TKD_M1_MP12];
    for row in 0..TKD_K_MP12 {
        for d in 0..TKD_GADGET_DIGITS {
            b_polys[row * TKD_M1_MP12 + row * TKD_GADGET_DIGITS + d].0[0] = 1u32 << (6 * d);
        }
        for col in 0..TKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..TKD_M0_MP12 {
                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            let prod = acc.inv_ntt();
            let dst = &mut b_polys[row * TKD_M1_MP12 + col];
            for m in 0..MP12_N {
                dst.0[m] = sub_mp12_fast(dst.0[m], prod.0[m]);
            }
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    let mpk_digest = rta_core::pq_tkd::compute_mpk_digest(&rho_a, &b_packed);
    let mpk = TkdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: Arc::new(ByteBuf::from(b_packed)),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold: 2,
        num_parties: 3,
        dealer_count: 2,
    };

    // Build a genuine bounded preimage `sk_signed = [R * z + p_0; z]` with known nonzero `sk_signed[0][0]`:
    // Pick a known kernel perturbation `(R * w, w)` with `w` short + base-64 gadget decomposition of `u_id - [A_0|B]*(p)`!
    let scope = "chain:rta-audit|acct:1";
    let identity = "alice@rootance.org";
    let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, scope, identity);
    // Exact base-64 decomposition `z in [0, 63]^{30}` satisfies `G * z = u_id`, so `[A_0 | B] * [R * z; z] == G * z == u_id`!
    // And `||R * z||_inf <= 30 * 256 * 2 * 63`? Even tighter: center base-64 digits in `[-32, 31]` -> `||z|| <= 32`,
    // `sigma(R*z) ~ sqrt(30*256) * sqrt(2) * 18 ~ 2,230 << TKD_BETA_SK = 480,000`!
    // Plus add `[R * b_tweak; b_tweak]` with `b_tweak` boosting `sk_signed[0][0]` to ~`40,000`!
    let mut z_digits = vec![[0i32; MP12_N]; TKD_M1_MP12];
    for row in 0..TKD_K_MP12 {
        for m in 0..MP12_N {
            let mut rem = u_id[row].0[m] as i64;
            for d in 0..TKD_GADGET_DIGITS {
                let mut dig = if d + 1 < TKD_GADGET_DIGITS {
                    (rem & 63) as i32
                } else {
                    rem as i32
                };
                if dig >= 32 && d + 1 < TKD_GADGET_DIGITS {
                    dig -= 64;
                }
                rem = (rem - dig as i64) >> 6;
                z_digits[row * TKD_GADGET_DIGITS + d][m] = dig;
            }
        }
    }
    let z_ntt: Vec<NttPolyMp12> = (0..TKD_M1_MP12)
        .map(|col| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(z_digits[col][m] as i64))).ntt()
        })
        .collect();
    let mut sk_box: Box<[[i32; MP12_N]; TKD_SK_POLYS_MP12]> =
        vec![[0i32; MP12_N]; TKD_SK_POLYS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for l in 0..TKD_M0_MP12 {
        let mut acc = NttPolyMp12::ZERO;
        for col in 0..TKD_M1_MP12 {
            acc.add_assign(&r_ntt[l][col].pointwise_mul(&z_ntt[col]));
        }
        let p = acc.inv_ntt();
        for m in 0..MP12_N {
            let raw = p.0[m];
            sk_box[l][m] = if raw > Q_MP12 / 2 {
                raw as i32 - Q_MP12 as i32
            } else {
                raw as i32
            };
        }
    }
    for col in 0..TKD_M1_MP12 {
        sk_box[TKD_M0_MP12 + col] = z_digits[col];
    }
    // Add exact `[A_0 | B]` nullspace vector `[R_{*, 0} * step; step * e_0]` (`[A_0 | B] * [R e_0; e_0] = A_0 R e_0 + (G - A_0 R) e_0 = G e_0`?
    // Wait: `G e_0 = [1, 0, ..]^T` is NOT in nullspace unless `G * delta_z == 0`!
    // What IS in the exact nullspace of `G`? `[64 * X^0, -1 * X^0, 0, 0, 0]` (`1 * 64 + 64 * (-1) == 0`)!!
    // Adding `step * (64 * e_0 - e_1)` to `z` changes `G * z` by `0`, so `[R * dz; dz]` is in `ker([A_0 | B])`
    // AND sets `sk_box[TKD_M0_MP12][0] += 64 * step` (`= +12,800`) while `sk_box[TKD_M0_MP12][1..256]` stay in `[-32, 31]` (`400x` smaller)!
    let step = 200i32;
    sk_box[TKD_M0_MP12][0] += 64 * step;
    sk_box[TKD_M0_MP12 + 1][0] -= step;
    for l in 0..TKD_M0_MP12 {
        for m in 0..MP12_N {
            sk_box[l][m] += 64 * step * r_short[l][0][m] - step * r_short[l][1][m];
        }
    }
    let target_poly = TKD_M0_MP12;
    let true_sk_target = sk_box[target_poly][0];
    assert!(true_sk_target > 10_000);

    let sk_id = build_derived_identity_key(&mpk, scope, identity, sk_box).unwrap();

    // Build reaction-oracle base ciphertext with `seed_m` having bit 0 = 0:
    let mut seed_m = [0x60u8; 32];
    seed_m[0] &= !1;
    let base_ct = __audit_encrypt_with_explicit_seed(&mpk, scope, identity, b"ok", &seed_m).unwrap();
    assert_eq!(tkd_ibe_decrypt(&mpk, &sk_id, &base_ct).unwrap(), b"ok");

    // Precompute AEAD encryption for `seed_m ^ 1` (ONLY bit 0 flipped to 1!):
    let mut seed_flipped = seed_m;
    seed_flipped[0] ^= 1;
    let (_, k_flip, n_flip, aad) =
        __audit_derive_fo_aead_and_aad(&mpk_digest, scope, identity, &seed_flipped);
    let mut probe_body = b"ORACLE_HIT".to_vec();
    let probe_tag = ChaCha20Poly1305::new((&k_flip).into())
        .encrypt_inout_detached((&n_flip).into(), &aad, probe_body.as_mut_slice().into())
        .unwrap();

    let make_probe_ct = |delta: i32| -> TkdIbeCiphertextV3 {
        let tweaked_kem =
            __audit_repack_tweaked_first_coeff(&base_ct.kem_packed, target_poly, delta).unwrap();
        TkdIbeCiphertextV3 {
            version: base_ct.version,
            canister_scope: base_ct.canister_scope.clone(),
            identity: base_ct.identity.clone(),
            kem_packed: ByteBuf::from(tweaked_kem),
            encrypted_payload: ByteBuf::from(probe_body.clone()),
            aead_tag: ByteArray::new(probe_tag.into()),
            beacon_master_key_id: None,
        }
    };

    // Binary-search `delta > 0` for the exact `Q_MP12 / 4` decision boundary `|delta * sk_target| ≈ Q_MP12 / 4`:
    let target_delta = ((Q_MP12 as i64 / 4) / (true_sk_target as i64)) as i32;
    let below_delta = (target_delta / 2).max(1);
    let above_delta = target_delta + (target_delta / 3).max(64);

    // --- HALF A: Rule DROPPED (`__audit_tkd_ibe_decrypt_rule_dropped_no_fo`) ---
    let res_below =
        __audit_tkd_ibe_decrypt_rule_dropped_no_fo(&mpk, &sk_id, &make_probe_ct(below_delta));
    let res_above =
        __audit_tkd_ibe_decrypt_rule_dropped_no_fo(&mpk, &sk_id, &make_probe_ct(above_delta));
    assert!(
        res_below.is_err() && res_above.as_deref() == Ok(b"ORACLE_HIT".as_slice()),
        "without RULE_TKD_FO_REENCRYPT_CHECK, perturbed KEM ciphertext MUST trigger key-dependent AEAD oracle!"
    );

    // Refine threshold via 14-step binary search to recover `true_sk_target` within `< 1.5%`!
    let (mut lo, mut hi) = (below_delta, above_delta);
    for _ in 0..14 {
        let mid = lo + (hi - lo) / 2;
        if __audit_tkd_ibe_decrypt_rule_dropped_no_fo(&mpk, &sk_id, &make_probe_ct(mid)).is_ok() {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    let estimated_sk = (Q_MP12 as i64 / 4) / (hi as i64);
    let rel_err_bps =
        ((estimated_sk - true_sk_target as i64).unsigned_abs() * 10_000) / (true_sk_target as u64);
    assert!(
        rel_err_bps < 150,
        "FO-dropped reaction oracle recovered sk[12][0]={estimated_sk} vs true={true_sk_target} (err={rel_err_bps} bps)"
    );

    // --- HALF B: ALL RULES ENABLED (`tkd_ibe_decrypt`) ---
    for &d in &[below_delta, hi, above_delta, -above_delta] {
        assert!(
            tkd_ibe_decrypt(&mpk, &sk_id, &make_probe_ct(d)).is_err(),
            "with RULE_TKD_FO_REENCRYPT_CHECK enabled, ALL perturbed ciphertexts must implicitly reject!"
        );
    }
}

// ============================================================================
// EXPLOIT 5: `RULE_SAMPLE_IN_BALL_256B_CAP` & `RULE_SIGN_TWICE_COMPARE`
// ============================================================================

#[test]
fn rule_drop_5_sample_in_ball_256b_and_sign_twice_prevents_fault_key_recovery() {
    let payload = b"simplex-notarize-epoch-1-view-77";
    let fault = DeterministicSignFault::FirstPassChallengeCoeffFault { coeff_idx: 7 };

    // --- HALF A: Rule DROPPED (`RuleId::SampleInBall256bAndSignTwice` disabled) ---
    // Single-pass transient challenge fault produces `(sig_faulty, z_faulty)` on the EXACT same
    // deterministic nonce `y` as `(sig_honest, z_honest)`, allowing 1-subtraction recovery of ALL 1,280
    // secret coefficients of `s_1` (`z_faulty - z_honest = X^7 * s_1` -> `s_1 = -X^{249} * (z_faulty - z_honest)`)!
    let mut unguarded = DeterministicMlDsaFaultGuard::from_seed(
        [0x77; 32],
        RuleMask::without(RuleId::SampleInBall256bAndSignTwice),
    );
    let (sig_faulty, _, _) = unguarded
        .try_sign_checked(payload, Some(fault))
        .expect("unguarded single-pass signer emits faulty signature!");
    let (sig_honest, _, _) = unguarded
        .try_sign_checked(payload, None)
        .expect("honest retry emits honest signature on same deterministic nonce y!");
    assert_ne!(sig_faulty, sig_honest);

    let z_faulty = unpack_sig_z(&sig_faulty);
    let z_honest = unpack_sig_z(&sig_honest);
    // In `R_Q = Z_Q[X]/(X^256 + 1)`, `(X^7)^{-1} == -X^{256 - 7} == -X^249`!
    let mut inv_x7 = Poly::ZERO;
    inv_x7.0[256 - 7] = mod_q(-1);
    let recovered_s1: [Poly; L] = core::array::from_fn(|j| {
        let diff = z_faulty[j].sub(&z_honest[j]);
        poly_mul(&inv_x7, &diff)
    });
    assert_eq!(
        &recovered_s1,
        unguarded.secret_s1(),
        "Groot Bruinderink-Pessl single-fault attack MUST recover all 1,280 secret coefficients of s_1!"
    );

    // --- HALF B: ALL RULES ENABLED (`RuleMask::ALL_ENABLED`) ---
    let mut guarded = DeterministicMlDsaFaultGuard::from_seed([0x77; 32], RuleMask::ALL_ENABLED);
    assert!(
        guarded.try_sign_checked(payload, Some(fault)).is_none(),
        "dual-sign + self-verify guard MUST suppress faulty signature!"
    );
    assert!(
        guarded.is_faulted(),
        "faulted deterministic signer MUST latch kill-switch permanently!"
    );
    assert!(
        guarded.try_sign_checked(payload, None).is_none(),
        "latched kill-switch MUST block subsequent retries on faulted hardware!"
    );

    // Also verify `SampleInBall` 256-byte XOF cap rejection on crafted signatures:
    let mut fresh_guarded =
        DeterministicMlDsaFaultGuard::from_seed([0x78; 32], RuleMask::ALL_ENABLED);
    let (valid_sig, _, _) = fresh_guarded.try_sign_checked(payload, None).unwrap();
    assert!(fresh_guarded.verify_payload(payload, &valid_sig));
    assert!(
        try_sample_in_ball_bounded(valid_sig[..48].try_into().unwrap(), 7).is_none()
            && try_sample_in_ball_bounded(valid_sig[..48].try_into().unwrap(), 32).is_none(),
        "bounded SampleInBall cap must reject both < 8B headers and in-loop streams exceeding max_xof_bytes"
    );
    let _ = (MAX_SAMPLE_IN_BALL_XOF_BYTES, SIG_BYTES, center_mod(0));
}

// ============================================================================
// EXPLOIT 6: `RULE_BEACON_COMMIT_BEFORE_SEED_SET` (Adaptive Last-Sender Bias)
// ============================================================================

#[test]
fn rule_drop_6_beacon_commit_before_seed_set_prevents_last_sender_bias() {
    let chain_id = "rta-cn2-beacon";
    let members = vec![1u32, 2, 3, 4];
    let mut rng = ChaCha20Rng::seed_from_u64(0xE601);
    let (base_manifest, mut round_pks, vaults) =
        run_beacon_batch_keygen(chain_id, 1, 1, 10, 2, 3, &members, &mut rng).unwrap();
    let (round_pk, round_pk_proof) = round_pks.remove(&10).unwrap();

    let params = BeaconBatchParams {
        batch_id: 1,
        epoch: 1,
        start_round: 10,
        count: 2,
        threshold: 3,
        members: members.clone(),
    };
    let mut auth_seeds = BTreeMap::new();
    let mut auth_pks = BTreeMap::new();
    for &id in &members {
        let seed = [0x90 + id as u8; 32];
        let ident = MpcPeerPrivateIdentity::from_seeds(id, &seed, &[0x33; 64]);
        auth_seeds.insert(id, seed);
        auth_pks.insert(id, ident.auth_pk);
    }

    // Freeze 3 honest L1 validator seed submissions at the end of the 30-slot collection window:
    let ct1 = beacon_pke_encrypt(chain_id, &round_pk, &[0x11; 32], &mut rng).unwrap();
    let ct2 = beacon_pke_encrypt(chain_id, &round_pk, &[0x22; 32], &mut rng).unwrap();
    let ct3_orig = beacon_pke_encrypt(chain_id, &round_pk, &[0x33; 32], &mut rng).unwrap();
    let frozen_submissions = vec![(101, ct1.clone()), (102, ct2.clone()), (103, ct3_orig)];
    let frozen_root = compute_frozen_beacon_seed_set_root(chain_id, 10, &frozen_submissions);
    let transcript_root = [0xAB; 32];

    // Adaptive last-sender (Validator 103) grinds a replacement seed AFTER window freeze to force
    // `strong_beacon_output[0] & 0x0F == 0x00` (4 bits of bias!):
    let mut biased_output_found = false;
    let mut winning_tampered_subs = None;
    for attempt in 0..64u8 {
        let mut ground_seed = [0xEEu8; 32];
        ground_seed[0] = attempt;
        let ct3_alt = beacon_pke_encrypt(chain_id, &round_pk, &ground_seed, &mut rng).unwrap();
        let tampered_subs = vec![(101, ct1.clone()), (102, ct2.clone()), (103, ct3_alt)];

        // --- HALF A: Rule DROPPED (`RuleId::BeaconCommitBeforeSeedSet` disabled) ---
        let mut dropped_workers = BTreeMap::new();
        for &id in &members {
            let mut sm = BeaconWorkerStateMachine::with_rule_mask(
                chain_id,
                params.clone(),
                *base_manifest.batch_pk_root,
                transcript_root,
                10,
                round_pk.clone(),
                round_pk_proof.clone(),
                frozen_root,
                frozen_submissions.clone(),
                &vaults[&id],
                auth_seeds[&id],
                auth_pks.clone(),
                RuleMask::without(RuleId::BeaconCommitBeforeSeedSet),
            )
            .unwrap();
            sm.replace_active_submissions_post_commit(tampered_subs.clone());
            dropped_workers.insert(id, sm);
        }
        let res = ProtocolMeter::new("beacon-dropped", [0x61; 32]).run(&mut dropped_workers);
        assert!(res.errors.is_empty(), "dropped errors: {:?}", res.errors);
        let Some(ProtocolOutput::BeaconRound {
            strong_beacon_output,
            ..
        }) = res.outputs.get(&1)
        else {
            panic!("expected beacon output");
        };
        if (strong_beacon_output[0] & 0x0F) == 0x00 {
            biased_output_found = true;
            winning_tampered_subs = Some(tampered_subs);
            break;
        }
    }
    assert!(
        biased_output_found,
        "without RULE_BEACON_COMMIT_BEFORE_SEED_SET, last submitter MUST succeed in grinding biased beacon output!"
    );

    // --- HALF B: ALL RULES ENABLED (`RuleMask::ALL_ENABLED`) ---
    let tampered_subs = winning_tampered_subs.unwrap();
    let mut guarded_workers = BTreeMap::new();
    for &id in &members {
        let mut sm = BeaconWorkerStateMachine::new(
            chain_id,
            params.clone(),
            *base_manifest.batch_pk_root,
            transcript_root,
            10,
            round_pk.clone(),
            round_pk_proof.clone(),
            frozen_root,
            frozen_submissions.clone(),
            &vaults[&id],
            auth_seeds[&id],
            auth_pks.clone(),
        )
        .unwrap();
        sm.replace_active_submissions_post_commit(tampered_subs.clone());
        guarded_workers.insert(id, sm);
    }
    let guarded_res = ProtocolMeter::new("beacon-guarded", [0x61; 32]).run(&mut guarded_workers);
    assert!(
        guarded_res.outputs.is_empty()
            && guarded_res
                .errors
                .values()
                .all(|e| e.contains("BEACON_SEED_SET_MODIFIED_AFTER_ROUND_FREEZE")),
        "with RULE_BEACON_COMMIT_BEFORE_SEED_SET enabled, post-freeze seed replacement MUST be rejected before reveal!"
    );
}

// ============================================================================
// `ProtocolMeter` Baseline Traffic & Dynamic `NodeId > 20` Trapdoor Reshare Snapshot
// ============================================================================

#[test]
fn protocol_meter_records_all_sans_io_ceremonies_and_exports_baseline_json() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xF701);
    let mut reports = Vec::new();

    // 1. Dynamic `NodeId > 20` (`[21, 25, 31, 42]`) Trapdoor DKG + MPK-invariant Reshare (`[22, 26, 35, 48]`):
    let roster_e1 = vec![21u32, 25, 31, 42];
    let mut privs_e1 = BTreeMap::new();
    let mut pubs_e1 = BTreeMap::new();
    for &id in &roster_e1 {
        let p = MpcPeerPrivateIdentity::generate_random(id, &mut rng);
        pubs_e1.insert(id, p.public_identity());
        privs_e1.insert(id, p);
    }
    let mut dkg_parties = BTreeMap::new();
    for &id in &roster_e1 {
        dkg_parties.insert(
            id,
            TrapdoorDkgStateMachine::new_dkg(
                "rta-meter-1",
                1,
                1,
                3,
                [0x5A; 32],
                roster_e1.clone(),
                privs_e1.remove(&id).unwrap(),
                pubs_e1.clone(),
                false,
            )
            .unwrap(),
        );
    }
    let dkg_res = ProtocolMeter::new("mp12_trapdoor_dkg_3of4_high_node_id", [0x71; 32])
        .run(&mut dkg_parties);
    assert!(dkg_res.errors.is_empty(), "dkg errors: {:?}", dkg_res.errors);
    reports.push(dkg_res.report);

    let mut mpk_e1 = None;
    let mut old_shares = BTreeMap::new();
    let mut finalized_anchors = BTreeMap::new();
    let mut raw_commits_e1 = BTreeMap::new();
    for (id, out) in dkg_res.outputs {
        let ProtocolOutput::TrapdoorDkg {
            mpk,
            share_commitment,
            replica_share,
            ..
        } = out
        else {
            panic!("expected TrapdoorDkg");
        };
        mpk_e1 = Some(mpk);
        finalized_anchors.insert(id, ByteArray::new(share_commitment));
        raw_commits_e1.insert(id, share_commitment);
        old_shares.insert(id, replica_share);
    }
    let mpk_e1 = mpk_e1.unwrap();
    let e1_check_map: BTreeMap<NodeId, _> = old_shares
        .iter()
        .map(|(&id, b)| (id, (**b).clone()))
        .collect();
    rta_mpc::tkd_trapdoor_dkg::verify_joint_mp12_material(&e1_check_map, &raw_commits_e1)
        .expect("Sans-I/O TrapdoorDkgStateMachine fresh DKG material must verify");

    // Reshare from quorum `[21, 25, 42]` into a dynamic 6-party committee `[21, 25, 33, 42, 50, 61]` (`4-of-6`):
    let roster_e2 = vec![21u32, 25, 33, 42, 50, 61];
    let old_quorum = vec![21u32, 25, 42];
    let mut privs_e2 = BTreeMap::new();
    let mut pubs_e2 = BTreeMap::new();
    for &id in &roster_e2 {
        let p = MpcPeerPrivateIdentity::generate_random(id, &mut rng);
        pubs_e2.insert(id, p.public_identity());
        privs_e2.insert(id, p);
    }
    let mut reshare_parties = BTreeMap::new();
    for &id in &roster_e2 {
        reshare_parties.insert(
            id,
            TrapdoorDkgStateMachine::new_reshare(
                "rta-meter-1",
                2,
                2,
                4,
                mpk_e1.clone(),
                roster_e2.clone(),
                old_quorum.clone(),
                old_shares.remove(&id),
                finalized_anchors.clone(),
                privs_e2.remove(&id).unwrap(),
                pubs_e2.clone(),
                false,
            )
            .unwrap(),
        );
    }
    let reshare_res = ProtocolMeter::new("mp12_trapdoor_reshare_3of4_to_4of6", [0x72; 32])
        .run(&mut reshare_parties);
    assert!(
        reshare_res.errors.is_empty(),
        "reshare errors: {:?}",
        reshare_res.errors
    );
    let mut e2_replicas = BTreeMap::new();
    let mut e2_commits = BTreeMap::new();
    for (id, out) in reshare_res.outputs {
        let ProtocolOutput::TrapdoorDkg {
            mpk,
            share_commitment,
            replica_share,
            ..
        } = out
        else {
            panic!("expected TrapdoorDkg");
        };
        assert_eq!(mpk.rho_a, mpk_e1.rho_a);
        assert_eq!(mpk.b_packed, mpk_e1.b_packed);
        e2_commits.insert(id, share_commitment);
        e2_replicas.insert(id, *replica_share);
    }
    rta_mpc::tkd_trapdoor_dkg::verify_joint_mp12_material(&e2_replicas, &e2_commits)
        .expect("Sans-I/O TrapdoorDkgStateMachine reshare material must verify");
    reports.push(reshare_res.report);

    // 2. Offline Pre-Signature Ceremony (`4` slots, `3-of-5`) + Online Sign (`3-of-5`):
    let dkg_dsa = run_profile_p2_dkg("meter-dsa", 2, 3, 5, &mut rng).unwrap();
    let dsa_roster = vec![1u32, 2, 3, 4, 5];
    let mut off_privs = BTreeMap::new();
    let mut off_pubs = BTreeMap::new();
    for &id in &dsa_roster {
        let p = MpcPeerPrivateIdentity::generate_random(id, &mut rng);
        off_pubs.insert(id, p.public_identity());
        off_privs.insert(id, p);
    }
    let mut off_parties = BTreeMap::new();
    for &id in &dsa_roster {
        off_parties.insert(
            id,
            OfflinePresigStateMachine::new(
                "rta-meter-1",
                1,
                100,
                4,
                dkg_dsa.transcript.clone(),
                dsa_roster.clone(),
                off_privs.remove(&id).unwrap(),
                off_pubs.clone(),
            )
            .unwrap(),
        );
    }
    let off_res = ProtocolMeter::new("mldsa65_offline_presig_3of5_4slots", [0x73; 32])
        .run(&mut off_parties);
    assert!(off_res.errors.is_empty());
    reports.push(off_res.report);

    let mut pub_b = None;
    let mut loc_s = BTreeMap::new();
    for (id, out) in off_res.outputs {
        let ProtocolOutput::OfflineBundle(b) = out else {
            panic!();
        };
        pub_b = Some(b.public_bundle);
        loc_s.insert(id, b.local_share);
    }
    let pub_b = pub_b.unwrap();

    let signers = vec![1u32, 3, 5];
    let (on_privs, on_pubs) = build_peer_identities(&signers, &mut rng);
    let mut on_parties = BTreeMap::new();
    for &id in &signers {
        on_parties.insert(
            id,
            OnlineSignStateMachine::new(
                "rta-meter-1",
                1,
                1,
                dkg_dsa.transcript.clone(),
                dkg_dsa.replicas[&id].clone(),
                pub_b.clone(),
                loc_s[&id].clone(),
                signers.clone(),
                Arc::clone(&on_privs[&id]),
                on_pubs.clone(),
                b"meter-benchmark-tbs".to_vec(),
                b"".to_vec(),
            )
            .unwrap(),
        );
    }
    let on_res = ProtocolMeter::new("mldsa65_online_sign_3of5", [0x74; 32])
        .run_with_wal(&mut on_parties, SimulatedWalDisk::new());
    assert!(on_res.errors.is_empty());
    reports.push(on_res.report);

    let snapshot_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("misc")
        .join("benchmarks")
        .join("protocol_meter_v1.json");
    write_meter_benchmark_snapshot(&snapshot_path, &reports).unwrap();
    assert!(snapshot_path.is_file());
}
