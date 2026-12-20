use super::*;
use crate::field_ext::FsChallengeStream;
use std::time::Instant;

fn poly_mul_mod(a: &[u32; 256], b: &[u32; 256]) -> [u32; 256] {
    mp12_poly_mul_with_quotient(a, b).0
}

fn trit_to_poly_mod(t: &[i8; 256]) -> [u32; 256] {
    core::array::from_fn(|m| match t[m] {
        -1 => (Q_MP12 - 1) as u32,
        0 => 0,
        1 => 1,
        _ => unreachable!(),
    })
}

fn sample_poly(fs: &mut FsChallengeStream) -> [u32; 256] {
    core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32)
}

fn sample_trit(fs: &mut FsChallengeStream) -> [i8; 256] {
    core::array::from_fn(|_| (fs.sample_mod(3) as i8) - 1)
}

#[test]
fn vetkd_extract_share_air_112x4096_supports_dynamic_11_of_16_and_node_id_gt_20() {
    let mut fs = FsChallengeStream::from_seed([0x5Au8; 32]);

    // Dynamic `11-of-16` committee with `NodeId = 27 > 20` (zero `9-of-13` / `<= 13` cap!).
    let node_id = 27u32;
    let epoch = 2u64;
    let session_id = 109u64;
    let perturb_slot_id = 7u64;
    let mu_lagrange = fs.sample_mod(Q_MP12) as u32;
    let lambda_lagrange = (fs.sample_mod(Q_MP12 - 1) + 1) as u32;

    let a0_polys = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_poly(&mut fs))
    }));
    let a_bind_polys = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_poly(&mut fs))
    }));
    let a_pad_polys = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_poly(&mut fs))
    }));
    let a_tpk_polys = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_poly(&mut fs))
    }));
    let b_tpk_polys = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_poly(&mut fs))
    }));

    // Replica's trapdoor share `R^{(i)} ∈ R_Q^{12 x 30}` and zero-kernel pad `(S_pad, E_pad)`:
    let r_trap: Vec<[[u32; 256]; VETKD_M1_MP12]> = (0..VETKD_M0_MP12)
        .map(|_| core::array::from_fn(|_| sample_poly(&mut fs)))
        .collect();
    let s_pad = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_trit(&mut fs))
    }));
    let e_pad = Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| sample_trit(&mut fs))
    }));
    let pad_trit_polys = pack_pad_trit_polys_canonical(&s_pad, &e_pad);

    // Public `Y_R^{(i)} = A_0 R^{(i)} mod Q` and `Z_R^{(i)} = A_bind R^{(i)} + S_pad A_pad + E_pad mod Q`:
    let mut yr_polys = Box::new([[[0u32; 256]; VETKD_M1_MP12]; VETKD_K_MP12]);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = [0u32; 256];
            for l in 0..VETKD_M0_MP12 {
                let prod = poly_mul_mod(&a0_polys[row][l], &r_trap[l][col]);
                for m in 0..256 {
                    acc[m] = add_mp12(acc[m], prod[m]);
                }
            }
            yr_polys[row][col] = acc;
        }
    }
    let mut zr_polys = Box::new([[[0u32; 256]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]);
    for row in 0..VETKD_BIND_ROWS_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = trit_to_poly_mod(&e_pad[row][col]);
            for l in 0..VETKD_M0_MP12 {
                let prod = poly_mul_mod(&a_bind_polys[row][l], &r_trap[l][col]);
                for m in 0..256 {
                    acc[m] = add_mp12(acc[m], prod[m]);
                }
            }
            for p in 0..VETKD_K_TPK {
                let sp = trit_to_poly_mod(&s_pad[row][p]);
                let prod = poly_mul_mod(&a_pad_polys[p][col], &sp);
                for m in 0..256 {
                    acc[m] = add_mp12(acc[m], prod[m]);
                }
            }
            zr_polys[row][col] = acc;
        }
    }

    let z_polys = Box::new(core::array::from_fn(|_| sample_poly(&mut fs)));
    let perturb_polys = Box::new(core::array::from_fn(|_| sample_poly(&mut fs)));

    // Honest linear share `y_0 = mu * p_0 + lambda * R^{(i)} z`, `y_1 = mu * p_1 + lambda * z`:
    let mut y_share_polys = Box::new([[0u32; 256]; VETKD_SK_POLYS_MP12]);
    for l in 0..VETKD_M0_MP12 {
        let mut rz = [0u32; 256];
        for n in 0..VETKD_M1_MP12 {
            let prod = poly_mul_mod(&r_trap[l][n], &z_polys[n]);
            for m in 0..256 {
                rz[m] = add_mp12(rz[m], prod[m]);
            }
        }
        for m in 0..256 {
            y_share_polys[l][m] = add_mp12(
                mul_mp12(mu_lagrange, perturb_polys[l][m]),
                mul_mp12(lambda_lagrange, rz[m]),
            );
        }
    }
    for n in 0..VETKD_M1_MP12 {
        for m in 0..256 {
            y_share_polys[VETKD_M0_MP12 + n][m] = add_mp12(
                mul_mp12(mu_lagrange, perturb_polys[VETKD_M0_MP12 + n][m]),
                mul_mp12(lambda_lagrange, z_polys[n][m]),
            );
        }
    }

    // Honest transport LWE encryption `(U_i, V_i)` under `(A_tpk, B_tpk)`:
    let r_tpk_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));
    let e_u_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));
    let e_v_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));

    let r_mod: [[u32; 256]; VETKD_K_TPK] =
        core::array::from_fn(|l| trit_to_poly_mod(&r_tpk_polys[l]));
    let mut u_ct_polys = Box::new([[0u32; 256]; VETKD_K_TPK]);
    for k in 0..VETKD_K_TPK {
        let mut acc = trit_to_poly_mod(&e_u_polys[k]);
        for l in 0..VETKD_K_TPK {
            let prod = poly_mul_mod(&a_tpk_polys[l][k], &r_mod[l]);
            for m in 0..256 {
                acc[m] = add_mp12(acc[m], prod[m]);
            }
        }
        u_ct_polys[k] = acc;
    }
    let delta_u32 = VETKD_TPK_DELTA as u32;
    let shift_const = mul_mp12(16384, delta_u32);
    let mut v_ct_polys = Box::new([[0u32; 256]; VETKD_TPK_COLS]);
    for j in 0..VETKD_TPK_COLS {
        let mut acc = trit_to_poly_mod(&e_v_polys[j]);
        for l in 0..VETKD_K_TPK {
            let prod = poly_mul_mod(&b_tpk_polys[l][j], &r_mod[l]);
            for m in 0..256 {
                acc[m] = add_mp12(acc[m], prod[m]);
            }
        }
        let sk_idx = j / 2;
        let is_hi = j % 2 == 1;
        for m in 0..256 {
            let limb15 = if is_hi {
                y_share_polys[sk_idx][m] >> 15
            } else {
                y_share_polys[sk_idx][m] & 0x7FFF
            };
            let scaled = sub_mp12(mul_mp12(delta_u32, limb15), shift_const);
            acc[m] = add_mp12(acc[m], scaled);
        }
        v_ct_polys[j] = acc;
    }

    let salt_pad = [0x11u8; 32];
    let salt_aux0 = [0x22u8; 32];
    let salt_perturb = [0x33u8; 32];
    let salt_quot = [0x44u8; 32];
    let epoch_pad_commitment =
        compute_mp12_ternary_pad_commitment(epoch, node_id, &pad_trit_polys, &salt_pad)
            .unwrap();
    let flat_perturb: Vec<u32> = perturb_polys.iter().flatten().copied().collect();
    let perturbation_commitment = compute_mp12_perturbation_commitment(
        epoch,
        perturb_slot_id,
        node_id,
        &flat_perturb,
        &salt_perturb,
    )
    .unwrap();

    let b_mpk: Vec<[[u32; 256]; VETKD_M1_MP12]> = (0..VETKD_K_MP12)
        .map(|_| core::array::from_fn(|_| sample_poly(&mut fs)))
        .collect();
    let image = core::array::from_fn(|r| {
        let mut v = [0u32; 256];
        for (p, a) in perturb_polys
            .iter()
            .zip(a0_polys[r].iter().chain(&b_mpk[r]))
        {
            for (x, y) in v.iter_mut().zip(poly_mul_mod(p, a)) {
                *x = add_mp12(*x, y);
            }
        }
        v
    });
    let mut stmt = VetKdExtractStatementV3 {
        b_mpk_polys: b_mpk.as_slice().try_into().unwrap(),
        perturb_image: &image,
        context_digest: [0xABu8; 32],
        epoch,
        session_id,
        perturb_slot_id,
        node_id,
        mu_lagrange,
        lambda_lagrange,
        a0_polys: &a0_polys,
        a_bind_polys: &a_bind_polys,
        a_pad_polys: &a_pad_polys,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &z_polys,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &u_ct_polys,
        v_ct_polys: &v_ct_polys,
        epoch_pad_commitment,
        perturbation_commitment,
        session_aux_commitment: [0u8; 32],
        quotient_commitment: [0u8; 32],
    };
    let wit = VetKdExtractWitnessV3 {
        pad_trit_polys: &pad_trit_polys,
        salt_pad: &salt_pad,
        r_tpk_polys: &r_tpk_polys,
        e_u_polys: &e_u_polys,
        e_v_polys: &e_v_polys,
        y_share_polys: &y_share_polys,
        salt_aux0: &salt_aux0,
        perturb_polys: &perturb_polys,
        salt_perturb: &salt_perturb,
        salt_quot: &salt_quot,
    };

    // Warm up preprocessed table once before steady-state measurement.
    let _ = prove_vetkd_extract_share(&stmt, &wit).unwrap();

    let t0 = Instant::now();
    let (aux0_com, quot_com, proof) = prove_vetkd_extract_share(&stmt, &wit).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    stmt.session_aux_commitment = aux0_com;
    stmt.quotient_commitment = quot_com;

    let t1 = Instant::now();
    verify_vetkd_extract_share(&stmt, &proof).unwrap();
    let mut changed = image;
    changed[0][0] = add_mp12(changed[0][0], 1);
    let inconsistent = VetKdExtractStatementV3 {
        perturb_image: &changed,
        ..stmt.clone()
    };
    assert!(verify_vetkd_extract_share(&inconsistent, &proof).is_err());
    assert!(prove_vetkd_extract_share(&inconsistent, &wit).is_err());
    let verify_ms = t1.elapsed().as_secs_f64() * 1_000.0;
    eprintln!(
        "VetKdExtractShareAir (112x4096 KoalaBear V3, node_id={node_id}): proof={} B, prove={prove_ms:.2} ms, verify={verify_ms:.2} ms",
        proof.len()
    );
    assert!(!classify_vetkd_extract_share_mismatch(&stmt, &proof).unwrap());

    // Negative 1: Tamper encrypted share `V_i`
    let mut bad_v = v_ct_polys.clone();
    bad_v[17][9] = add_mp12(bad_v[17][9], 1);
    let mut bad_stmt = stmt.clone();
    bad_stmt.v_ct_polys = &bad_v;
    assert!(verify_vetkd_extract_share(&bad_stmt, &proof).is_err());
    assert!(classify_vetkd_extract_share_mismatch(&bad_stmt, &proof).unwrap());
    assert!(prove_vetkd_extract_share(&bad_stmt, &wit).is_err());

    // Negative 2: Poison `y_0` in `ker(A_0)` without matching `Z_R^{(i)}` -> zero-kernel rejection!
    let mut poisoned_y = y_share_polys.clone();
    poisoned_y[0][0] = add_mp12(poisoned_y[0][0], 1);
    let bad_wit = VetKdExtractWitnessV3 {
        y_share_polys: &poisoned_y,
        ..wit
    };
    assert!(prove_vetkd_extract_share(&stmt, &bad_wit).is_err());

    // Negative 3: Non-ternary noise injection (`|e_U| = 2 > 1`)
    let mut big_eu = e_u_polys.clone();
    big_eu[0][0] = 2;
    let big_wit = VetKdExtractWitnessV3 {
        e_u_polys: &big_eu,
        ..wit
    };
    assert!(prove_vetkd_extract_share(&stmt, &big_wit).is_err());

    // Negative 4 (P0 #1): Fiat-Shamir challenge `gamma` MUST bind `zr_polys`, `yr_polys`,
    // public matrices, and `pad_target` directly (independent of `context_digest`).
    let base_gamma = derive_extract_gamma_with_target(&stmt, None);
    let mut bad_zr = zr_polys.clone();
    bad_zr[0][0][0] = add_mp12(bad_zr[0][0][0], 1);
    let bad_zr_stmt = VetKdExtractStatementV3 {
        zr_polys: &bad_zr,
        ..stmt.clone()
    };
    assert_ne!(derive_extract_gamma_with_target(&bad_zr_stmt, None), base_gamma);
    assert!(verify_vetkd_extract_share(&bad_zr_stmt, &proof).is_err());

    let mut bad_yr = yr_polys.clone();
    bad_yr[0][0][0] = add_mp12(bad_yr[0][0][0], 1);
    let bad_yr_stmt = VetKdExtractStatementV3 {
        yr_polys: &bad_yr,
        ..stmt.clone()
    };
    assert_ne!(derive_extract_gamma_with_target(&bad_yr_stmt, None), base_gamma);

    let mut bad_abind = a_bind_polys.clone();
    bad_abind[0][0][0] = add_mp12(bad_abind[0][0][0], 1);
    let bad_abind_stmt = VetKdExtractStatementV3 {
        a_bind_polys: &bad_abind,
        ..stmt.clone()
    };
    assert_ne!(derive_extract_gamma_with_target(&bad_abind_stmt, None), base_gamma);

    let target_a = [[0u32; 256]; VETKD_BIND_ROWS_MP12];
    let mut target_b = target_a;
    target_b[0][0] = 1;
    assert_ne!(
        derive_extract_gamma_with_target(&stmt, Some(&target_a)),
        base_gamma
    );
    assert_ne!(
        derive_extract_gamma_with_target(&stmt, Some(&target_a)),
        derive_extract_gamma_with_target(&stmt, Some(&target_b))
    );
}
