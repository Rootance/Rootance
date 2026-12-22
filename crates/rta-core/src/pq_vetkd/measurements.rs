//! Paired, deterministic experiments for docs/research/pq-vetkd. Test data only.
//! Never expose seed decoding or experimental rounding through a production API.
use super::*;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::{hint::black_box, time::Instant};

#[test]
fn independent_coefficient_vector() {
    let csv = include_str!("../../../../docs/research/pq-vetkd/coefficients.csv");
    let mut a = PolyMp12([0; MP12_N]);
    let mut b = PolyMp12([0; MP12_N]);
    let mut expected = [0; MP12_N];
    let mut rows = 0;
    for (i, line) in csv.lines().skip(1).enumerate() {
        let row: Vec<u32> = line.split(',').map(|s| s.parse().unwrap()).collect();
        assert_eq!((row.len(), row[0] as usize), (6, i));
        a.0[i] = row[1];
        b.0[i] = row[2];
        expected[i] = row[3];
        let y = compress_8(a.0[i]);
        assert_eq!((u32::from(y), decompress_8(y)), (row[4], row[5]));
        rows += 1;
    }
    assert_eq!(rows, MP12_N);
    assert_eq!(a.ntt().pointwise_mul(&b.ntt()).inv_ntt().0, expected);
}

fn fixture(seed: u64) -> (ValidatedVetKdMpk, VetKdDerivedIdentityKeyV3, ChaCha20Rng) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (mpk, replicas) =
        run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 1, &BTreeMap::new(), &mut rng).unwrap();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 1_893_456_000,
    }
    .canonical_scope_for_chain("measurement");
    let (shares, _) = derive_quorum_encrypted_vetkd_shares(
        &replicas,
        &[1, 3, 5],
        1,
        0,
        &scope,
        "public",
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let aggregate = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
    let sk =
        client_recover_and_verify_identity_key(&mpk, &tsk, &scope, "public", &aggregate).unwrap();
    (ValidatedVetKdMpk::try_new(mpk).unwrap(), sk, rng)
}

// Separate rounding and decision loop, sharing the production unpacker, NTT,
// centering and scalar decompression. Round coefficients, never NTT evaluations.
// d=30 is an exact copy (also exercises both transforms). The reference stops
// BEFORE FO, so the result is not a trivial rejection of changed wire bytes.
fn seed_errors(kem: &[u8], sk: &[NttPolyMp12], seed: &[u8; 32], d: u32) -> u32 {
    let q = u64::from(Q_MP12);
    let scale = 1u64 << d;
    let mut acc = NttPolyMp12::ZERO;
    let mut polys = kem[..VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES]
        .chunks_exact(VETKD_CT_C_POLY_BYTES);
    for (raw, secret) in polys.by_ref().zip(sk) {
        let mut coeffs = [0u32; MP12_N];
        unpack_one_poly_decompressed_27(raw, &mut coeffs);
        let mut c = PolyMp12(coeffs);
        if d < 27 {
            for x in &mut c.0 {
                let y = ((u64::from(*x) * scale + q / 2) / q) % scale;
                *x = ((y * q + scale / 2) / scale) as u32;
            }
        }
        acc.add_assign(&c.ntt().pointwise_mul(secret));
    }
    let inner = acc.inv_ntt();
    let cv = &kem[VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES..];
    assert_eq!(cv.len(), MP12_N);
    (0..MP12_N)
        .filter(|&j| {
            let v = sub_mp12_fast(decompress_8(cv[j]), inner.0[j]);
            let bit = (center_mp12(v).unsigned_abs() > Q_MP12 / 4) as u8;
            bit != (seed[j / 8] >> (j % 8)) & 1
        })
        .count() as u32
}

#[test]
#[ignore = "paired research sample, see docs/research/pq-vetkd"]
fn rounding_study() {
    const N: usize = 256;
    const WIDTHS: [u32; 6] = [30, 29, 28, 27, 26, 17];
    for rep in 0..4 {
        let (mpk, sk, mut rng) = fixture(0x514d_0000 + rep);
        let mut signed = sk.reconstruct_sk_signed();
        let norm: i64 = signed.iter().flatten().map(|&x| i64::from(x).pow(2)).sum();
        let mut ntts: Vec<_> = signed
            .iter()
            .map(|row| PolyMp12(row.map(|x| signed_to_mp12(i64::from(x)))).ntt())
            .collect();
        signed.iter_mut().for_each(Zeroize::zeroize);
        let mut counts = [(0, 0); WIDTHS.len()];
        for _ in 0..N {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let (mut coins, mut key, _) =
                derive_fo_g_coins(mpk.mpk_digest(), &sk.canister_scope, "public", &seed);
            let kem = pack_deterministic_kem_streaming(
                &mpk.cached,
                &sk.u_id_mont_centered,
                &seed,
                &coins,
            );
            for (&d, (failures, errors)) in WIDTHS.iter().zip(&mut counts) {
                let err = seed_errors(&kem, &ntts, &seed, d);
                *failures += u32::from(err != 0);
                *errors += err;
            }
            coins.zeroize();
            key.zeroize();
            seed.zeroize();
        }
        for row in &mut ntts {
            row.0.zeroize();
        }
        for (d, (failed, bits)) in WIDTHS.into_iter().zip(counts) {
            eprintln!("rounding,{rep},{norm},{d},{N},{failed},{bits}");
        }
        assert_eq!(counts[0], (0, 0));
        assert!(
            counts.last().unwrap().0 > 0,
            "re-evaluate the 17-bit exclusion if parameters change"
        );
    }
}

#[test]
#[ignore = "machine-dependent timing, no latency assertion"]
fn offline_timings() {
    let (mpk, sk, mut rng) = fixture(0x514d_0000);
    let scope = &sk.canister_scope;
    let ct = mpk.encrypt(scope, "public", &[1; 64], &mut rng).unwrap();
    assert_eq!(mpk.decrypt(&sk, &ct).unwrap(), [1; 64]);
    for trial in 0..=15 {
        let time = |label: &str, n, f: &mut dyn FnMut()| {
            let start = Instant::now();
            for _ in 0..n {
                f();
            }
            if trial != 0 {
                eprintln!("timing,{trial},{label},{n},{}", start.elapsed().as_nanos());
            }
        };
        time("raw_id", 32, &mut || {
            black_box(mpk.raw_mpk().master_key_id().unwrap());
        });
        time("clone", 1024, &mut || {
            black_box(mpk.clone());
        });
        time("raw_enc", 32, &mut || {
            black_box(
                try_vetkd_ibe_encrypt(mpk.raw_mpk(), scope, "public", &[1; 64], &mut rng).unwrap(),
            );
        });
        time("enc", 256, &mut || {
            black_box(mpk.encrypt(scope, "public", &[1; 64], &mut rng).unwrap());
        });
        time("dec", 256, &mut || {
            black_box(mpk.decrypt(&sk, &ct).unwrap());
        });
    }
}

/// Separate the immutable-buffer fast path, an independently decoded equal key,
/// and an uncached key. Exclude fixture generation and cache management from the timer.
#[test]
#[ignore = "machine-dependent timing, no latency assertion"]
fn master_id_cache_paths() {
    let (handle, _, _) = fixture(0x514d_0000);
    let shared = handle.raw_mpk();
    let mut independent = shared.clone();
    independent.b_packed = Arc::new(shared.b_packed.as_ref().clone());
    assert!(!Arc::ptr_eq(&shared.b_packed, &independent.b_packed));
    let measure = |trial, path, key: &PqVetKdMasterPublicKey| {
        let start = Instant::now();
        for _ in 0..32 {
            black_box(black_box(key).master_key_id().unwrap());
        }
        let ns = start.elapsed().as_nanos();
        if trial != 0 { eprintln!("id_path,{trial},{path},32,{ns}"); }
    };
    for trial in 0..=15 {
        get_cached_mpk_ntt(shared).unwrap();
        assert_eq!(independent.master_key_id().unwrap(),handle.master_key_id());
        measure(trial, "shared", shared);
        measure(trial, "equal_bytes", &independent);
        mpk_cache().write().unwrap().remove(&*shared.mpk_digest);
        measure(trial, "uncached", &independent);
    }
}
