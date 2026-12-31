//! Dedicated cryptographic & protocol fast-path benchmarks (`rta-core`).
//!
//! Run with:
//! ```bash
//! CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo bench -p rta-core --bench crypto_fast_paths
//! ```
//!
//! Keeping wall-clock throughput and latency gates inside this dedicated benchmark binary
//! prevents transient hypervisor / vCPU preemption noise on shared CI runners from flaking
//! functional unit tests (`cargo test` / `cargo nextest run`), while `cargo check --all-targets`
//! and `cargo clippy --all-targets` continuously type-check the benchmark suite.
//!
//! Pass `-- --no-assert` (or set `RTA_STRICT_PERF_BUDGETS=0`) to collect measurements without
//! enforcing latency/speedup assertions on constrained or emulated hosts.

#![deny(warnings, clippy::all)]

use core::hint::black_box;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rta_core::fast_mldsa::{PreparedMlDsa44PrivateKey, PreparedMlDsa65PrivateKey};
use rta_core::mtc_plants::tiled_log::MtcTiledIssuanceLog;
use rta_core::mtc_plants::{
    assemble_landmark_relative_mtc_x509_der, build_subtree_inclusion_proof_from_leaf_hashes,
    build_tbs_certificate_log_entry, build_unsigned_mtc_ca_certificate_der, mth_from_leaf_hashes,
    verify_mtc_certificate, MtcAuthMode, MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy,
    MtcCosignerSigAlg, MtcLeafCertParams, MtcLogEntry, MtcVerifierContext, TrustedLandmarkSubtree,
    MTC_MIN_SERIAL, RTA_DEFAULT_PEN, TRACK_A_MAX_CERT_LIFETIME_SECS,
    TRACK_A_SHORTLIVED_LIFETIME_SECS,
};
use rta_core::pq_tkd::{
    add_mp12, build_derived_identity_key, compute_mpk_digest, derive_public_transport_keypair,
    expand_mp12_public_matrices, hash_identity_to_syndrome_mp12, pack_poly_slice_mp12_30,
    tkd_ibe_batch_trial_decrypt, tkd_ibe_decrypt, tkd_ibe_encrypt, verify_transport_keypair,
    NttPolyMp12, PolyMp12, TkdDerivedIdentityKeyV3, TkdIbeMasterPublicKeyV3, MP12_N, Q_MP12,
    TKD_GADGET_DIGITS, TKD_K_MP12, TKD_M0_MP12, TKD_M1_MP12, TKD_SHORT_ETA, TKD_SK_POLYS_MP12,
};
use rta_core::x509::DistinguishedName;
use serde_bytes::{ByteArray, ByteBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BATCHES: usize = 5;

fn median_duration<F: FnMut()>(batches: usize, iters_per_batch: usize, mut f: F) -> Duration {
    f();
    let mut samples: Vec<Duration> = (0..batches)
        .map(|_| {
            let t0 = Instant::now();
            for _ in 0..iters_per_batch {
                f();
            }
            t0.elapsed()
        })
        .collect();
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn signed_to_mod_q(x: i64) -> u32 {
    let q = i64::from(Q_MP12);
    x.rem_euclid(q) as u32
}

fn bench_prepared_mldsa(enforce: bool, full_bench: bool) {
    let iters = if full_bench { 500 } else { 4 };
    let xi = [0x5Au8; 32];

    // ML-DSA-65 (`Simplex` BFT & L1/L2 auth hot path):
    let (ref_pk65, ref_sk65) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let (fast_pk65, _) = PreparedMlDsa65PrivateKey::keygen_from_seed(&xi);
    let sig65 = ref_sk65
        .try_sign_with_seed(&[0u8; 32], b"simplex-vote-bench", b"RTA-COMMONWARE-SIG-V1")
        .unwrap();

    let dt_ref65 = median_duration(BATCHES, iters, || {
        assert!(black_box(&ref_pk65).verify(
            black_box(b"simplex-vote-bench"),
            black_box(&sig65),
            b"RTA-COMMONWARE-SIG-V1",
        ));
    });
    let dt_fast65 = median_duration(BATCHES, iters, || {
        assert!(black_box(&fast_pk65).verify_bounded_256b(
            black_box(b"simplex-vote-bench"),
            black_box(&sig65),
            b"RTA-COMMONWARE-SIG-V1",
        ));
    });

    // ML-DSA-44 (`PLANTS` MTC cosigner hot path):
    let (ref_pk44, ref_sk44) = ml_dsa_44::KG::keygen_from_seed(&xi);
    let (fast_pk44, _) = PreparedMlDsa44PrivateKey::keygen_from_seed(&xi);
    let sig44 = ref_sk44
        .try_sign_with_seed(&[0u8; 32], b"c2sp-mtc-checkpoint-note", b"")
        .unwrap();

    let dt_ref44 = median_duration(BATCHES, iters, || {
        assert!(black_box(&ref_pk44).verify(
            black_box(b"c2sp-mtc-checkpoint-note"),
            black_box(&sig44),
            b"",
        ));
    });
    let dt_fast44 = median_duration(BATCHES, iters, || {
        assert!(black_box(&fast_pk44).verify_bounded_256b(
            black_box(b"c2sp-mtc-checkpoint-note"),
            black_box(&sig44),
            b"",
        ));
    });

    println!(
        "[bench] PreparedMlDsa65 verify ({iters} iters median): fast={:.2} us vs fips204={:.2} us ({:.2}x)",
        dt_fast65.as_secs_f64() * 1e6 / iters as f64,
        dt_ref65.as_secs_f64() * 1e6 / iters as f64,
        dt_ref65.as_secs_f64() / dt_fast65.as_secs_f64().max(1e-9),
    );
    println!(
        "[bench] PreparedMlDsa44 verify ({iters} iters median): fast={:.2} us vs fips204={:.2} us ({:.2}x)",
        dt_fast44.as_secs_f64() * 1e6 / iters as f64,
        dt_ref44.as_secs_f64() * 1e6 / iters as f64,
        dt_ref44.as_secs_f64() / dt_fast44.as_secs_f64().max(1e-9),
    );

    if enforce {
        assert!(
            dt_fast65 < dt_ref65,
            "PreparedMlDsa65PublicKey ({dt_fast65:?}) must outperform fips204::ml_dsa_65 ({dt_ref65:?})"
        );
        assert!(
            dt_fast44 < dt_ref44,
            "PreparedMlDsa44PublicKey ({dt_fast44:?}) must outperform fips204::ml_dsa_44 ({dt_ref44:?})"
        );
    }
}

fn build_pq_tkd_8_identity_fixture() -> (TkdIbeMasterPublicKeyV3, Vec<TkdDerivedIdentityKeyV3>) {
    let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0008);
    let rho_a = [0x44u8; 32];
    let mats = expand_mp12_public_matrices(&rho_a);
    let mut r_ntt = vec![vec![NttPolyMp12::ZERO; TKD_M1_MP12]; TKD_M0_MP12];
    for row_ntt in r_ntt.iter_mut().take(TKD_M0_MP12) {
        for slot in row_ntt.iter_mut().take(TKD_M1_MP12) {
            let poly = PolyMp12(core::array::from_fn(|_| {
                let c = rng.random_range(-TKD_SHORT_ETA..=TKD_SHORT_ETA);
                signed_to_mod_q(i64::from(c))
            }));
            *slot = poly.ntt();
        }
    }
    let mut b_polys = Vec::with_capacity(TKD_K_MP12 * TKD_M1_MP12);
    for row in 0..TKD_K_MP12 {
        for col in 0..TKD_M1_MP12 {
            let g_row = col / TKD_GADGET_DIGITS;
            let g_dig = col % TKD_GADGET_DIGITS;
            let mut acc = NttPolyMp12::ZERO;
            for (l, r_row) in r_ntt.iter().enumerate().take(TKD_M0_MP12) {
                acc.add_assign(&mats.a0_ntt[row][l].pointwise_mul(&r_row[col]));
            }
            let mut ar = acc.inv_ntt();
            for v in &mut ar.0 {
                if *v != 0 {
                    *v = Q_MP12 - *v;
                }
            }
            if g_row == row {
                ar.0[0] = add_mp12(ar.0[0], 1u32 << (6 * g_dig));
            }
            b_polys.push(ar);
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
    let mpk = TkdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: Arc::new(ByteBuf::from(b_packed)),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold: 3,
        num_parties: 5,
        dealer_count: 5,
    };

    let scope = "app:mailbox-v1";
    let keys: Vec<TkdDerivedIdentityKeyV3> = (0..8)
        .map(|idx| {
            let id = format!("recipient-{idx}");
            let u_id = hash_identity_to_syndrome_mp12(&mpk_digest, scope, &id);
            let mut z_digits = vec![[0i32; MP12_N]; TKD_M1_MP12];
            for (row, u_poly) in u_id.iter().enumerate().take(TKD_K_MP12) {
                for (m, &u_coeff) in u_poly.0.iter().enumerate() {
                    let mut rem = i64::from(u_coeff);
                    for d in 0..TKD_GADGET_DIGITS {
                        let mut dig = if d + 1 < TKD_GADGET_DIGITS {
                            (rem & 63) as i32
                        } else {
                            rem as i32
                        };
                        if dig >= 32 && d + 1 < TKD_GADGET_DIGITS {
                            dig -= 64;
                        }
                        rem = (rem - i64::from(dig)) >> 6;
                        z_digits[row * TKD_GADGET_DIGITS + d][m] = dig;
                    }
                }
            }
            let z_ntt: Vec<NttPolyMp12> = z_digits
                .iter()
                .take(TKD_M1_MP12)
                .map(|col| PolyMp12(core::array::from_fn(|m| signed_to_mod_q(i64::from(col[m])))).ntt())
                .collect();
            let mut sk_box: Box<[[i32; MP12_N]; TKD_SK_POLYS_MP12]> =
                vec![[0i32; MP12_N]; TKD_SK_POLYS_MP12]
                    .into_boxed_slice()
                    .try_into()
                    .unwrap();
            for (l, r_row) in r_ntt.iter().enumerate().take(TKD_M0_MP12) {
                let mut acc = NttPolyMp12::ZERO;
                for col in 0..TKD_M1_MP12 {
                    acc.add_assign(&r_row[col].pointwise_mul(&z_ntt[col]));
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
            sk_box[TKD_M0_MP12..(TKD_M0_MP12 + TKD_M1_MP12)].copy_from_slice(&z_digits);
            build_derived_identity_key(&mpk, scope, &id, sk_box).unwrap()
        })
        .collect();
    (mpk, keys)
}

fn bench_pq_tkd_batch_trial_decrypt(enforce: bool, full_bench: bool) {
    let iters = if full_bench { 32 } else { 2 };
    let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0009);
    let (mpk, keys) = build_pq_tkd_8_identity_fixture();
    let mut blind_ct =
        tkd_ibe_encrypt(&mpk, "app:mailbox-v1", "recipient-7", b"bench-payload-64b", &mut rng);
    blind_ct.identity.clear();

    let candidate_ids: Vec<String> = (0..8).map(|i| format!("recipient-{i}")).collect();
    let dt_naive8 = median_duration(BATCHES, iters, || {
        let mut found = None;
        for (k_idx, sk) in keys.iter().enumerate() {
            let mut per_cand_ct = blind_ct.clone();
            per_cand_ct.identity.clone_from(&candidate_ids[k_idx]);
            if let Ok(pt) = tkd_ibe_decrypt(black_box(&mpk), black_box(sk), black_box(&per_cand_ct))
            {
                found = Some((k_idx, pt));
            }
        }
        assert_eq!(found.as_ref().map(|(i, _)| *i), Some(7));
    });

    let dt_batch8 = median_duration(BATCHES, iters, || {
        let res =
            tkd_ibe_batch_trial_decrypt(black_box(&mpk), black_box(&keys), black_box(&blind_ct))
                .unwrap();
        assert_eq!(res.as_ref().map(|(i, _)| *i), Some(7));
    });

    println!(
        "[bench] PQ-TKD N=8 blind batch trial decrypt ({iters} iters median): batch={:.2} us vs 8x-naive={:.2} us ({:.2}x)",
        dt_batch8.as_secs_f64() * 1e6 / iters as f64,
        dt_naive8.as_secs_f64() * 1e6 / iters as f64,
        dt_naive8.as_secs_f64() / dt_batch8.as_secs_f64().max(1e-9),
    );

    if enforce {
        assert!(
            dt_naive8.as_nanos() > dt_batch8.as_nanos() * 5,
            "expected > 5x speedup for 8-identity batch trial decrypt: naive={dt_naive8:?}, batch={dt_batch8:?}"
        );
    }
}

fn bench_mtc_landmark_verify_and_tiled_append(enforce: bool, full_bench: bool) {
    let track = MtcCaTrack::TrackAPublicWebPki;
    let ca_id = track.ca_id(RTA_DEFAULT_PEN);
    let (ca_pk, _) = ml_dsa_44::KG::keygen_from_seed(&[0x11; 32]);
    let ca_cert_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
        ca_id: ca_id.clone(),
        cosigner_alg: MtcCosignerSigAlg::MlDsa44,
        cosigner_public_key: ca_pk.into_bytes().to_vec(),
        serial_number: 1,
        not_before_unix: 1_750_000_000,
        not_after_unix: 1_900_000_000,
        min_serial: MTC_MIN_SERIAL,
        max_serial: (10u64 << 48) | 0xFFFF_FFFF_FFFF,
    })
    .unwrap();

    let base_t = 1_780_000_000u64;
    let now_unix = 1_780_100_000u64;
    let mut leaves = Vec::with_capacity(16);
    let mut leaf_hashes = Vec::with_capacity(16);
    for idx in 0..16u8 {
        let (l_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0x80 + idx; 32]);
        let l_pk_b = l_pk.into_bytes();
        let dn = DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: format!("svc-{idx}.rootance.org"),
        }
        .to_der();
        let params = MtcLeafCertParams::track_a_tls_server_mldsa65(
            ca_id.clone(),
            dn,
            &l_pk_b,
            vec![
                format!("svc-{idx}.rootance.org"),
                format!("api-{idx}.rootance.org"),
            ],
            vec!["203.0.113.10".parse().unwrap()],
            base_t,
            base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS - 1,
        );
        let (tbs_entry, spki_der) = build_tbs_certificate_log_entry(&params).unwrap();
        leaf_hashes.push(MtcLogEntry::tbs_cert(tbs_entry.clone()).leaf_hash().unwrap());
        leaves.push((tbs_entry, spki_der));
    }

    let lm_subtree_hash = mth_from_leaf_hashes(&leaf_hashes[0..16]);
    let lm_inc_proof =
        build_subtree_inclusion_proof_from_leaf_hashes(&leaf_hashes, 0, 16, 10).unwrap();
    let landmark_der = assemble_landmark_relative_mtc_x509_der(
        &leaves[10].0,
        Vec::new(),
        1,
        10,
        &leaves[10].1,
        0,
        16,
        lm_inc_proof,
    )
    .unwrap();
    let ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_cert_der,
        track,
        MtcCosignerPolicy::track_a_cqrp(),
        TRACK_A_MAX_CERT_LIFETIME_SECS,
        Vec::new(),
        vec![TrustedLandmarkSubtree {
            log_number: 1,
            landmark_number: 1,
            start: 0,
            end: 16,
            subtree_hash: lm_subtree_hash,
            expiry_unix: base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS,
        }],
        Vec::new(),
    )
    .unwrap();

    let verify_iters = if full_bench { 10_000 } else { 16 };
    let dt_verify = median_duration(BATCHES, verify_iters, || {
        let cert = verify_mtc_certificate(black_box(&landmark_der), black_box(&ctx), now_unix)
            .unwrap();
        assert_eq!(
            cert.auth_mode,
            MtcAuthMode::LandmarkRelative { landmark_number: 1 }
        );
        black_box(cert.serial_number);
    });
    let avg_verify_us = dt_verify.as_secs_f64() * 1e6 / verify_iters as f64;
    println!(
        "[bench] Landmark-Relative 12-step MTC verify ({verify_iters} iters median): {avg_verify_us:.3} us (cert={} B)",
        landmark_der.len()
    );

    let entries: Vec<MtcLogEntry> = (0..1_000usize)
        .map(|i| MtcLogEntry::new_tbs_cert(leaves[i & 15].0.clone()))
        .collect();
    let append_batches = if full_bench { BATCHES } else { 1 };
    let dt_append = median_duration(append_batches, 1, || {
        let mut mem_log = MtcTiledIssuanceLog::new(ca_id.clone(), track, 1, None).unwrap();
        let (first_idx, serials) = mem_log.append_entries(black_box(&entries)).unwrap();
        assert_eq!(first_idx, 0);
        assert_eq!(serials.len(), 1_000);
        black_box(mem_log.root_hash());
    });
    let append_ms = dt_append.as_secs_f64() * 1_000.0;
    println!(
        "[bench] MtcTiledIssuanceLog 1,000-entry parallel batch append (median): {append_ms:.3} ms"
    );

    if enforce {
        assert!(
            avg_verify_us <= 5.0,
            "Landmark-Relative MTC verify exceeded 5.0 us budget: {avg_verify_us:.3} us"
        );
        assert!(
            dt_append.as_millis() <= 25,
            "1,000-entry parallel MTC batch append exceeded 25 ms budget: {dt_append:?}"
        );
    }
}

fn bench_public_transport_cache(enforce: bool, full_bench: bool) {
    let scope = "chain:bench-fast-paths|beacon-round:7";
    let t0 = Instant::now();
    let (pk, sk) = derive_public_transport_keypair("bench-fast-paths", scope, "seed");
    let cold = t0.elapsed();
    verify_transport_keypair(&pk, &sk).unwrap();

    let iters = if full_bench { 10_000 } else { 16 };
    let dt_hits = median_duration(BATCHES, iters, || {
        let (cached_pk, _) =
            black_box(derive_public_transport_keypair("bench-fast-paths", scope, "seed"));
        assert!(Arc::ptr_eq(&pk.b_tpk_packed, &cached_pk.b_tpk_packed));
    });
    let avg_hit = dt_hits / iters as u32;
    println!(
        "[bench] Public transport RLWE-2048 derivation: cold={cold:?}, cached_hit={avg_hit:?}"
    );

    if enforce {
        assert!(
            avg_hit * 100 < cold,
            "expected cached transport derivation ({avg_hit:?}) to be >100x faster than cold ({cold:?})"
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let is_cargo_bench = args.iter().any(|a| a == "--bench");
    let explicit_assert = args.iter().any(|a| a == "--assert");
    let explicit_no_assert = args.iter().any(|a| a == "--no-assert");
    let env_opt_out = std::env::var_os("RTA_STRICT_PERF_BUDGETS").is_some_and(|v| v == "0");
    let env_opt_in = std::env::var_os("RTA_STRICT_PERF_BUDGETS").is_some_and(|v| v != "0");

    let full_bench = is_cargo_bench || explicit_assert || env_opt_in;
    let enforce = !explicit_no_assert && !env_opt_out && full_bench;

    bench_prepared_mldsa(enforce, full_bench);
    bench_pq_tkd_batch_trial_decrypt(enforce, full_bench);
    bench_mtc_landmark_verify_and_tiled_append(enforce, full_bench);
    bench_public_transport_cache(enforce, full_bench);
}
