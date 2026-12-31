//! Refusal & Dispute-Path Altered-Message Taint Harness (`RTA-CN-UPGRADE` §2.4).
//!
//! Invoked by `scripts/ct_altered_runner.py` with `ALTER=list` or `ALTER=<hop>:<byte>` (and
//! optionally under Linux Valgrind Memcheck with `--features rta-ct/valgrind-taint`).
//!
//! Covers all multi-round threshold & post-quantum refusal/dispute termination paths:
//! 1. `OfflinePresigStateMachine` (`Offline` phase: handshake sig / AEAD tag / RS degree / SPDZ MAC / manifest sig),
//! 2. `OnlineSignStateMachine` (`Online` phase: honest pass, all-slots-rejected, equivocation, SPDZ MAC abort, Echo divergence),
//! 3. `TrapdoorDkgStateMachine` (`Keygen` phase: dynamic `NodeId > 20` Module-MP12 trapdoor DKG),
//! 4. `BeaconWorkerStateMachine` (`Beacon` phase: receipt sig, bound check sig, manifest sig, reveal share),
//! 5. `tkd_ibe_decrypt` FO implicit-rejection refusal path + `DeterministicMlDsaFaultGuard` signature checks.

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rta_core::beacon_pke::{beacon_pke_encrypt, run_beacon_batch_keygen, BeaconBatchParams};
use rta_core::pq_tkd::{
    build_derived_identity_key, expand_mp12_public_matrices, hash_identity_to_syndrome_mp12,
    pack_poly_slice_mp12_30, signed_to_mp12, sub_mp12_fast, tkd_ibe_decrypt, tkd_ibe_encrypt,
    NttPolyMp12, PolyMp12, TkdIbeMasterPublicKeyV3, MP12_N, Q_MP12, TKD_GADGET_DIGITS, TKD_K_MP12,
    TKD_M0_MP12, TKD_M1_MP12, TKD_SK_POLYS_MP12,
};
use rta_mpc::aead_channel::MpcPeerPrivateIdentity;
use rta_mpc::online::SignAttemptOutcome;
use rta_mpc::protocol_core::{
    compute_frozen_beacon_seed_set_root, BeaconWorkerStateMachine, DeterministicMlDsaFaultGuard,
    OfflinePresigStateMachine, OnlineSignStateMachine, ProtocolOutput, RuleMask,
    TrapdoorDkgStateMachine,
};
use rta_testkit::dkg::run_profile_p2_dkg;
use rta_testkit::meter::{
    reset_global_alter_counters, set_global_alter_counters, MeterRunResult, ProtocolMeter,
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;
use std::sync::Arc;

fn classify_meter_end(phase_label: &str, res: &MeterRunResult) {
    if !res.disputes.is_empty() {
        eprintln!("end {phase_label} dispute:{}", res.disputes.len());
    } else if !res.errors.is_empty() {
        // Emit deterministic refusal reason tag (first error in canonical NodeId order):
        let (_, first_err) = res.errors.iter().next().unwrap();
        let code = first_err.split(':').next().unwrap_or(first_err.as_str());
        eprintln!("end {phase_label} err:{code}");
    } else {
        eprintln!("end {phase_label} ok:{}", res.outputs.len());
    }
}

#[test]
fn ct_altered_protocol_suite() {
    reset_global_alter_counters();
    let only_phase = std::env::var("RTA_ALTER_ONLY_PHASE")
        .ok()
        .filter(|s| !s.is_empty());
    let init_counters: Option<(usize, usize)> = std::env::var("RTA_ALTER_INIT_COUNTERS")
        .ok()
        .and_then(|s| {
            let (m, h) = s.split_once(':')?;
            Some((m.parse().ok()?, h.parse().ok()?))
        });
    let should_run = |phase: &str| only_phase.as_deref().is_none_or(|p| p == phase);
    let restore_target_counters = || {
        if let Some((m, h)) = init_counters {
            set_global_alter_counters(m, h);
        }
    };

    let roster = vec![1u32, 2, 3, 4];
    let dkg = if should_run("Offline") || should_run("Online") {
        let mut dkg_rng = ChaCha20Rng::seed_from_u64(0x51A0_0001);
        Some(run_profile_p2_dkg("ct-altered-dsa", 2, 3, 4, &mut dkg_rng).unwrap())
    } else {
        None
    };

    // 1. Offline Pre-Signature Ceremony (`3-of-4`, `2` slots for crisp fast altered sweeps):
    if should_run("Offline") {
        let dkg = dkg.as_ref().unwrap();
        let mut off_rng = ChaCha20Rng::seed_from_u64(0x51A0_0011);
        let mut off_privs = BTreeMap::new();
        let mut off_pubs = BTreeMap::new();
        for &id in &roster {
            let p = MpcPeerPrivateIdentity::generate_random(id, &mut off_rng);
            off_pubs.insert(id, p.public_identity());
            off_privs.insert(id, p);
        }
        let mut off_parties = BTreeMap::new();
        for &id in &roster {
            off_parties.insert(
                id,
                OfflinePresigStateMachine::new(
                    "rta-ct-altered",
                    1,
                    1,
                    2,
                    dkg.transcript.clone(),
                    roster.clone(),
                    off_privs.remove(&id).unwrap(),
                    off_pubs.clone(),
                )
                .unwrap(),
            );
        }
        restore_target_counters();
        let off_res = ProtocolMeter::new("ct-offline", [0x81; 32]).run(&mut off_parties);
        classify_meter_end("Offline", &off_res);
    }

    // 2. Online Signing Ceremony (`3-of-4`, using an untampered fixture bundle so Online hops
    //    always execute identically whether Offline was run or altered):
    if should_run("Online") {
        let dkg = dkg.as_ref().unwrap();
        let mut fix_rng = ChaCha20Rng::seed_from_u64(0x51A0_0002);
        let mut fix_privs = BTreeMap::new();
        let mut fix_pubs = BTreeMap::new();
        for &id in &roster {
            let p = MpcPeerPrivateIdentity::generate_random(id, &mut fix_rng);
            fix_pubs.insert(id, p.public_identity());
            fix_privs.insert(id, p);
        }
        let saved_alter = std::env::var("RTA_ALTER").ok();
        let saved_alter2 = std::env::var("ALTER").ok();
        std::env::remove_var("RTA_ALTER");
        std::env::remove_var("ALTER");
        let mut fix_off = BTreeMap::new();
        for &id in &roster {
            fix_off.insert(
                id,
                OfflinePresigStateMachine::new(
                    "rta-ct-fix",
                    1,
                    9,
                    4,
                    dkg.transcript.clone(),
                    roster.clone(),
                    fix_privs.remove(&id).unwrap(),
                    fix_pubs.clone(),
                )
                .unwrap(),
            );
        }
        let fix_res = ProtocolMeter::new("ct-fixture-off", [0x82; 32]).run(&mut fix_off);
        if let Some(v) = saved_alter {
            std::env::set_var("RTA_ALTER", v);
        }
        if let Some(v) = saved_alter2 {
            std::env::set_var("ALTER", v);
        }

        let mut pub_bundle = None;
        let mut nonce_shares = BTreeMap::new();
        for (id, out) in fix_res.outputs {
            if let ProtocolOutput::OfflineBundle(b) = out {
                pub_bundle = Some(b.public_bundle);
                nonce_shares.insert(id, b.local_share);
            }
        }
        let pub_bundle = pub_bundle.unwrap();

        let mut on_rng = ChaCha20Rng::seed_from_u64(0x51A0_0012);
        let signers = vec![1u32, 2, 3];
        let mut on_privs = BTreeMap::new();
        let mut on_pubs = BTreeMap::new();
        for &id in &signers {
            let p = MpcPeerPrivateIdentity::generate_random(id, &mut on_rng);
            on_pubs.insert(id, p.public_identity());
            on_privs.insert(id, Arc::new(p));
        }
        let mut on_parties = BTreeMap::new();
        for &id in &signers {
            on_parties.insert(
                id,
                OnlineSignStateMachine::new(
                    "rta-ct-altered",
                    1,
                    1,
                    dkg.transcript.clone(),
                    dkg.replicas[&id].clone(),
                    pub_bundle.clone(),
                    nonce_shares[&id].clone(),
                    signers.clone(),
                    Arc::clone(&on_privs[&id]),
                    on_pubs.clone(),
                    b"ct-altered-online-message".to_vec(),
                    b"".to_vec(),
                )
                .unwrap(),
            );
        }
        restore_target_counters();
        let on_res = ProtocolMeter::new("ct-online", [0x83; 32]).run(&mut on_parties);
        if let Some(ProtocolOutput::OnlineSign(SignAttemptOutcome::AllSlotsRejected { .. })) =
            on_res.outputs.get(&1)
        {
            eprintln!("end Online ok:all_rejected");
        } else {
            classify_meter_end("Online", &on_res);
        }
    }

    // 3. Trapdoor DKG (`Keygen` phase, dynamic `NodeId > 20`, `3-of-4` `mp12_offline_privacy` `f = 1`):
    if should_run("Keygen") {
        let mut tkd_rng = ChaCha20Rng::seed_from_u64(0x51A0_0013);
        let tkd_roster = vec![21u32, 24, 29, 34];
        let mut tkd_privs = BTreeMap::new();
        let mut tkd_pubs = BTreeMap::new();
        for &id in &tkd_roster {
            let p = MpcPeerPrivateIdentity::generate_random(id, &mut tkd_rng);
            tkd_pubs.insert(id, p.public_identity());
            tkd_privs.insert(id, p);
        }
        let mut tkd_parties = BTreeMap::new();
        for &id in &tkd_roster {
            tkd_parties.insert(
                id,
                TrapdoorDkgStateMachine::new_dkg(
                    "rta-ct-altered",
                    1,
                    1,
                    3,
                    [0x4B; 32],
                    tkd_roster.clone(),
                    tkd_privs.remove(&id).unwrap(),
                    tkd_pubs.clone(),
                    false,
                )
                .unwrap(),
            );
        }
        restore_target_counters();
        let tkd_res = ProtocolMeter::new("ct-tkd-dkg", [0x84; 32]).run(&mut tkd_parties);
        classify_meter_end("Keygen", &tkd_res);
    }

    // 4. `StrongBeacon` Worker Ceremony (`Beacon` phase):
    if should_run("Beacon") {
        let mut b_rng = ChaCha20Rng::seed_from_u64(0x51A0_0014);
        let b_members = vec![1u32, 2, 3];
        let (b_manifest, mut b_pks, b_vaults) =
            run_beacon_batch_keygen("rta-ct-beacon", 1, 1, 5, 2, 2, &b_members, &mut b_rng)
                .unwrap();
        let (r_pk, r_proof) = b_pks.remove(&5).unwrap();
        let b_params = BeaconBatchParams {
            batch_id: 1,
            epoch: 1,
            start_round: 5,
            count: 2,
            threshold: 2,
            members: b_members.clone(),
        };
        let mut b_seeds = BTreeMap::new();
        let mut b_auth_pks = BTreeMap::new();
        for &id in &b_members {
            let s = [0xA0 + id as u8; 32];
            let ident = MpcPeerPrivateIdentity::from_seeds(id, &s, &[0x12; 64]);
            b_seeds.insert(id, s);
            b_auth_pks.insert(id, ident.auth_pk);
        }
        let ct_seed =
            beacon_pke_encrypt("rta-ct-beacon", &r_pk, &[0x55; 32], &mut b_rng).unwrap();
        let subs = vec![(1, ct_seed)];
        let frozen_root = compute_frozen_beacon_seed_set_root("rta-ct-beacon", 5, &subs);
        let mut b_parties = BTreeMap::new();
        for &id in &b_members {
            b_parties.insert(
                id,
                BeaconWorkerStateMachine::new(
                    "rta-ct-beacon",
                    b_params.clone(),
                    *b_manifest.batch_pk_root,
                    [0xCD; 32],
                    5,
                    r_pk.clone(),
                    r_proof.clone(),
                    frozen_root,
                    subs.clone(),
                    &b_vaults[&id],
                    b_seeds[&id],
                    b_auth_pks.clone(),
                )
                .unwrap(),
            );
        }
        restore_target_counters();
        let b_res = ProtocolMeter::new("ct-beacon", [0x85; 32]).run(&mut b_parties);
        classify_meter_end("Beacon", &b_res);
    }

    // 5. Constant-time `tkd_ibe_decrypt` FO implicit-rejection refusal path + `DeterministicMlDsaFaultGuard`:
    let mut rng = ChaCha20Rng::seed_from_u64(0x51A0_0015);
    let rho_a = [0x99u8; 32];
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let mut b_polys = vec![PolyMp12::ZERO; TKD_K_MP12 * TKD_M1_MP12];
    for row in 0..TKD_K_MP12 {
        for d in 0..TKD_GADGET_DIGITS {
            b_polys[row * TKD_M1_MP12 + row * TKD_GADGET_DIGITS + d].0[0] = 1u32 << (6 * d);
        }
    }
    let _ = &pub_mats.a0_ntt[0][0];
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
    let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, "chain:ct", "bob");
    let mut sk_box: Box<[[i32; MP12_N]; TKD_SK_POLYS_MP12]> =
        vec![[0i32; MP12_N]; TKD_SK_POLYS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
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
                sk_box[TKD_M0_MP12 + row * TKD_GADGET_DIGITS + d][m] = dig;
            }
        }
    }
    let _ = (signed_to_mp12(0), sub_mp12_fast(1, 1), Q_MP12, NttPolyMp12::ZERO);
    let sk_id = build_derived_identity_key(&mpk, "chain:ct", "bob", sk_box).unwrap();
    let mut ct = tkd_ibe_encrypt(&mpk, "chain:ct", "bob", b"secret-msg", &mut rng);
    ct.kem_packed[17] ^= 0x01; // Tamper KEM ciphertext -> triggers constant-time FO implicit rejection!
    assert!(tkd_ibe_decrypt(&mpk, &sk_id, &ct).is_err());

    let mut dsa_guard = DeterministicMlDsaFaultGuard::from_seed([0x3C; 32], RuleMask::ALL_ENABLED);
    let (mut dsa_sig, _, _) = dsa_guard.try_sign_checked(b"ct-vote", None).unwrap();
    dsa_sig[100] ^= 0x01;
    assert!(!dsa_guard.verify_payload(b"ct-vote", &dsa_sig));
}
